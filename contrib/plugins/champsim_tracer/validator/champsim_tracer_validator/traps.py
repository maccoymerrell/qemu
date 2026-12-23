#
# ChampSim Tracer validator: the trap cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.traps --isa riscv64 --build-dir DIR -o OUT
#
# What a target's traps and returns make of a program's thread, address space and depth, on
# machines whose every instruction is the guest file's own (traps_riscv64.S): a kernel at the
# supervisor's privilege and at the machine's, a kernel that calls firmware, a hypervisor.
# Each guest boots twice under the build's qemu-system, bare and traced; the build's cst_decode
# reads the trace, and a cell holds it to a table: under which thread, in which address space
# and how deep each label of the guest runs, and how many times.  The tables follow from the
# guest's text and the count it is built with, and what the bare run prints is the guest's own
# word that it ran as written.  OUT must not exist.  Exit status: 0 every cell held; 1 a cell
# failed; 2 the cells could not run.
# PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target: content gate, thread
# naming"

import argparse
import collections
import os
import resource
import subprocess
import sys

from .build import Failure, symbols, tool
from .run import CODECS

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_SOURCE = os.path.dirname(os.path.dirname(HERE))
BOOT, DECODE = 8 << 30, 2 << 30     # the address space a boot and a decode may take, in bytes
ROUNDS = 3                      # the turns of the program's loop; the guest is built with it

# What one target's guests need: the toolchain's prefix (`TOOL`, as symbols() reads it) and its
# flags, and the machine they run on.
Target = collections.namedtuple('Target', 'TOOL flags qemu machine')
TARGETS = {
    'riscv64': Target('riscv64-linux-gnu-', ['-march=rv64gc', '-Wa,-march=rv64gch'],
                      'qemu-system-riscv64',
                      ['-M', 'virt', '-cpu', 'rv64,h=true', '-m', '128M', '-smp', '1',
                       '-bios', 'none']),
}

# One guest: its macros, the line it prints, a label only each of its threads runs, and the
# table: {label: {(thread, space, depth): times}}.  A thread is its place in `threads`; a space
# is the symbol of its root table, and None where the plan does not say which it is.
Guest = collections.namedtuple('Guest', 'name macros said threads table stacks')

# Where the first thread's blocks end in a call, and END's block, the last of the trace.
CALLS_A = {'a_yield': ROUNDS, 'a_move': 1, 'a_moved': 1, 'a_report': 1, 'a_end': 1}
YIELDS = ROUNDS + 1             # of each thread
MADE_A = YIELDS + 2             # the calls of the first that the trace holds the handler of


# PLAN 02 §5.2: "Where the kernel writes the per-thread pointer register to a different value, a
# switch happened there; the work after it belongs to the thread the next return to user
# resumes."
# PLAN 02 §5.2: "A stack-pointer change the kernel makes (a signal frame, `sigaltstack`,
# `sigreturn`) is never a new thread"
def kernel(name, macros, machine=False, split=False, virtual=False):
    """A kernel under the two threads of its program.  Its work is the thread's whose stack it
    is on, switched out and switched in, one level deep, and two in the trap it takes itself; the
    first thread is the same one after the kernel has moved its stack.  A supervisor's kernel
    works in the root of the thread it is entered from until it writes the next one's, and in its
    own where the threads are in a virtual machine; the firmware it calls is one level deeper
    than the call.  Machine mode translates nothing, so where a machine-mode kernel gives each
    thread a root its own work is in no space the table names."""
    other = 'root_b' if split else 'root_a'
    space, its = (None, None) if machine and split else ('root_a', other)
    if virtual:
        space = its = 'root_b'
    firm = 0 if machine else ROUNDS
    table = {label: {(0, 'root_a', 0): times} for label, times in CALLS_A.items()}
    table['b_yield'] = {(1, other, 0): YIELDS}
    table['k_trap'] = {(0, space, 1): MADE_A + firm, (0, space, 2): 1, (1, its, 1): YIELDS}
    table['k_switch'] = {(0, space, 1): YIELDS, (1, its, 1): YIELDS}
    table['k_switched'] = {(0, space, 1): YIELDS, (1, its, 1): YIELDS}
    table['k_nested'] = {(0, space, 1): 1}
    table['k_broke'] = {(0, space, 2): 1}
    table['k_fixed'] = {(0, space, 1): 1}
    if not machine:
        table['a_firm'] = {(0, 'root_a', 0): firm}
        table['k_firm'] = {(0, space, 1): firm}
        table['fw_trap'] = {(0, space, 2): firm}
    return Guest(name, macros, 'TRAPS %d 1 %d' % (2 * YIELDS, firm), ('a_yield', 'b_yield'), table,
                 {'k_switched': ('stack_a', 'stack_b')})


# PLAN 02 §5.1: "At every committed change of the address space governing execution, the bytes
# at that address are read through the live context"
# PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
# calls, `hvc`/`smc`) is that thread's work one level deeper."
def hypervisor(name, macros):
    """A hypervisor under a virtual machine: its work is in its own address space, at one level
    from the program and at two from the virtual machine's supervisor.  It is the work of the
    thread whose trap it serves, and is traced whether its own address space maps the program
    or not: the program is in the virtual machine's.  The firmware runs in no address space,
    and the thread's is the one it was called from."""
    calls = ROUNDS + 1
    table = {'v_call': {(0, 'root_a', 0): ROUNDS}, 'v_break': {(0, 'root_a', 0): ROUNDS},
             'v_report': {(0, 'root_a', 0): 1}, 'v_end': {(0, 'root_a', 0): 1},
             'vs_trap': {(0, 'root_a', 1): calls}, 'vs_call': {(0, 'root_a', 1): calls},
             'vs_after': {(0, 'root_a', 1): calls}, 'fw_trap': {(0, 'root_a', 2): calls},
             'hs_trap': {(0, 'root_b', 1): ROUNDS, (0, 'root_b', 2): calls}}
    return Guest(name, macros, 'TRAPS %d %d %d' % (calls, ROUNDS + calls, ROUNDS), ('v_call',),
                 table, {})


GUESTS = {
    'riscv64': (
        kernel('supervisor kernel', []),
        kernel('machine-mode kernel', ['KERNEL_M'], machine=True),
        kernel('supervisor kernel, a root a thread', ['SPLIT'], split=True),
        kernel('machine-mode kernel, a root a thread', ['KERNEL_M', 'SPLIT'], machine=True,
               split=True),
        kernel('hypervisor kernel, virtual threads', ['VIRTUAL'], virtual=True),
        hypervisor('hypervisor', ['HYPER']),
        hypervisor('hypervisor without the program', ['HYPER', 'SPLIT']),
    ),
}


def capped(most):
    return lambda: resource.setrlimit(resource.RLIMIT_AS, (most, most))


def must(done, what):
    if done.returncode != 0:
        raise Failure('%s: %s' % (what, done.stderr.decode(errors='replace')[-600:]))
    return done.stdout.decode(errors='replace')


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def markers(isa, out):
    """The marker macros the guests are assembled with, by the tracer's own encodings."""
    generator = os.path.join(out, 'system_markers')
    must(tool(['c++', '-O1', '-std=c++17', '-I' + PLUGIN_SOURCE, '-o', generator,
               os.path.join(HERE, 'system_markers.cc')]), 'the marker generator does not build')
    with open(os.path.join(out, 'markers.inc'), 'w') as f:
        f.write(must(tool([generator, isa]), 'no marker'))


def build(isa, target, guest, out, elf):
    source = os.path.join(HERE, 'traps_' + isa)
    macros = ['-D%s=1' % m for m in guest.macros] + ['-DROUNDS=%d' % ROUNDS]
    must(tool([target.TOOL + 'gcc', '-nostdlib', '-static', '-Wl,--no-relax',
               '-Wl,--build-id=none', '-Wl,--no-warn-rwx-segments', '-Wa,-I' + out,
               '-T', source + '.ld'] + target.flags + macros + [source + '.S', '-o', elf]),
         'the guest does not build')
    return symbols(target, elf)


def boot(args, target, elf, base, option=None):
    """One boot of the guest; its exit status and the line it printed, if it printed one."""
    command = [os.path.join(args.build_dir, target.qemu)] + target.machine + [
        '-nographic', '-kernel', elf] + (['-plugin', option] if option else [])
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command, env={}, timeout=args.timeout,
                                    preexec_fn=capped(BOOT), stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err).returncode
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise Failure('%s: %s' % (command[0], problem))
    with open(base + '.out', errors='replace') as console:
        said = [line.strip() for line in console if line.startswith('TRAPS')]
    return status, said[0] if len(said) == 1 else str(said[:3])


def traced(args, target, elf, base):
    """A traced boot, decoded to TSV: the exit statuses of the two, and what the guest said."""
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    option = ('%s,outfile=%s,trace_window=marker,wp=0,memdata=0,regdata=1'
              % (os.path.join(plugins, 'libchampsim_tracer.so'), base))
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    status, said = boot(args, target, elf, base, option)
    with open(base + '.tsv', 'wb') as rows, open(base + '.decode', 'wb') as err:
        decoded = subprocess.run([os.path.join(plugins, 'cst_decode'), '--format=tsv',
                                  base + '.cst'], stdout=rows, stderr=err, timeout=args.timeout,
                                 preexec_fn=capped(DECODE)).returncode
    return status, decoded, said


class Reading:
    """One pass over a decoded trace: how often each watched label ran, by the thread, the root
    and the depth of its entry, and what a watched instruction left in its destination."""

    def __init__(self, labels):
        self.labels = labels                        # {address: label}
        self.watched = collections.defaultdict(list)    # template: [(index, label)]
        self.roots, self.entry = {}, None
        self.ran = collections.defaultdict(collections.Counter)
        self.left = collections.defaultdict(collections.Counter)
        self.threads, self.ended = set(), False

    def row(self, f):
        if f[0] == 'insn' and int(f[3], 16) in self.labels:
            self.watched[f[1]].append((int(f[2]), self.labels[int(f[3], 16)]))
        elif f[0] == 'space' and f[2]:
            self.roots[f[1]] = int(f[2], 16)
        elif f[0] == 'entry':
            self.entry = f
            self.threads.add(f[3])
            for index, label in self.watched[f[2]]:
                if int(f[5]) <= index < int(f[6]):
                    self.ran[label][(f[3], self.roots.get(f[4]), int(f[8]))] += 1
        elif f[0] == 'cell' and f[2] == '-1' and f[5] == 'DST_REG' and f[6] == '0':
            label = self.labels.get(int(f[4], 16))
            if label is not None:
                self.left[label][(self.entry[3], int(f[7], 16))] += 1
        elif f[0] == 'end':
            self.ended = True


def read(path, labels):
    reading = Reading(labels)
    with open(path) as rows:
        for line in rows:
            reading.row(line.rstrip('\n').split('\t'))
    return reading


def named(reading, guest):
    """The guest's threads as the trace names them, each by where its own code ran."""
    found = [sorted({t for t, _, _ in reading.ran[label]}) for label in guest.threads]
    return [ids[0] if len(ids) == 1 else None for ids in found], found


def differing(reading, guest, names, at):
    """The labels that ran otherwise than the guest's table has it: (label, found, wanted)."""
    who = {name: place for place, name in enumerate(names) if name is not None}
    root = {at[r]: r for r in ('root_a', 'root_b')}
    wrong = []
    for label, wanted in guest.table.items():
        unsaid = any(space is None for _, space, _ in wanted)
        found = collections.Counter()
        for (thread, space, depth), times in reading.ran[label].items():
            found[(who.get(thread, 'id ' + thread), None if unsaid else root.get(space, space),
                   depth)] += times
        if dict(found) != wanted:
            wrong.append((label, dict(found), wanted))
    return wrong


def astray(reading, guest, names, at):
    """The switches that left a thread on another's kernel stack: the instruction at a label of
    `stacks` loads the stack pointer, and the page below each symbol is its thread's stack."""
    wrong, checked = [], 0
    for label, stacks in guest.stacks.items():
        for (thread, value), times in reading.left[label].items():
            checked += times
            own = [name for name, top in zip(names, stacks) if at[top] - 4096 <= value < at[top]]
            if own != [thread]:
                wrong.append((label, 'id ' + thread, hex(value), times))
    return checked, wrong


# PLAN 02 §5.2: "Splitting one thread in two is the lesser error; two live threads under one id
# is never acceptable."
def judged(guest, reading, at):
    names, found = named(reading, guest)
    wrong = differing(reading, guest, names, at)
    checked, strays = astray(reading, guest, names, at)
    want = len(guest.threads)
    cells = [
        (guest.name + ': threads', None not in names and len(set(names)) == want and
         reading.threads == set(names),
         'the code of the %d threads ran under %s; every id %s'
         % (want, found, sorted(reading.threads)[:8])),
        (guest.name + ': whose, where and how deep', not wrong,
         '%d labels, %d not as the guest runs them %s' % (len(guest.table), len(wrong),
                                                         wrong[:4])),
    ]
    if guest.stacks:
        cells.append((guest.name + ': kernel stacks', checked == 2 * YIELDS and not strays,
                      '%d switches of %d, %d to a stack not the thread\'s %s'
                      % (checked, 2 * YIELDS, len(strays), strays[:4])))
    return cells


# PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program ending in
# user mode would"
def run_guest(args, target, guest, place):
    base = os.path.join(args.out, 'g%d' % place)
    at = build(args.isa, target, guest, args.out, base + '.elf')
    status, said = boot(args, target, base + '.elf', base + '.bare')
    cells = [(guest.name + ': bare run', status == 0 and said == guest.said,
              'exit %d, "%s", of "%s"' % (status, said, guest.said))]
    status, decoded, said = traced(args, target, base + '.elf', base)
    labels = {at[label]: label for label in guest.table}
    reading = read(base + '.tsv', labels)
    with open(base + '.err') as err:
        alerts = [line.strip()[:200] for line in err if 'ALERT' in line]
    cells.append((guest.name + ': traced to END', status == 0 and decoded == 0 and
                  said == guest.said and reading.ended and not alerts,
                  'exit %d, decode exit %d, "%s", %d alerts %s'
                  % (status, decoded, said, len(alerts), alerts[:1])))
    return cells + judged(guest, reading, at)


def run_all(args):
    os.makedirs(args.out)
    markers(args.isa, args.out)
    cells = []
    for place, guest in enumerate(GUESTS[args.isa]):
        cells += run_guest(args, TARGETS[args.isa], guest, place)
    return cells


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.traps')
    parser.add_argument('--isa', required=True, choices=sorted(TARGETS))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(CODECS))
    parser.add_argument('--timeout', type=int, default=120, help='seconds a run may take')
    args = parser.parse_args()
    args.out = os.path.abspath(args.out)
    try:
        cells = run_all(args)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[traps] cannot run: %s' % problem, file=sys.stderr)
        return 2
    for name, held, found in cells:
        print('%s %s: %s' % ('HOLD' if held else 'FAIL', name, found))
    failed = sum(not held for _, held, _ in cells)
    print('[traps] %s: %d held, %d failed' % (args.isa, len(cells) - failed, failed))
    return 1 if failed or not cells else 0


if __name__ == '__main__':
    sys.exit(main())
