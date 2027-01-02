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
# supervisor's privilege and at the machine's, a kernel that calls firmware, a hypervisor, and
# machine mode alone, whose second exception goes to the handler of its resumable NMI.
# PLAN 04 §2.3: "RISC-V `riscv_cpu_do_interrupt` non-interrupt causes"
#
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
import threading

from .build import Failure, symbols, tool
from .run import CODECS
from .system_cells import UNSEEN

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
# is the symbol of its root table, and None where the plan does not say which it is.  Then the
# processor it runs on, where that is not its target's, with %(symbol)#x for a symbol's address,
# and whether its trace records the handlers of faults.  Last, the times its work resumes as
# another thread than the one it ran as with no switch seen before.
Guest = collections.namedtuple('Guest',
                               'name macros said threads table stacks cpu faults unseen',
                               defaults=(None, 1, 0))

# Where the first thread's blocks end in a call, and END's block, the last of the trace.
CALLS_A = {'a_yield': ROUNDS, 'a_move': 1, 'a_moved': 1, 'a_report': 1, 'a_end': 1}
YIELDS = ROUNDS + 1             # of each thread
MADE_A = YIELDS + 2             # the calls of the first that the trace holds the handler of


# PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
# address space enter or leave the kernel at the same stack pointer"
# PLAN 02 §5.2: "A stack-pointer change the kernel makes (a signal frame, `sigaltstack`,
# `sigreturn`) is never a new thread"
# PLAN 02 §5.2: "Splitting one thread in two is the lesser error; two live threads under one id
# is never acceptable."
def kernel(name, macros, machine=False, split=False, virtual=False, calls=False,
           one_stack=False):
    """A kernel under the two threads of its program.  Its work is the thread's whose stack it
    is on, one level deep, and two in the trap it takes itself; the first thread is the same one
    after the kernel has moved its stack, and on the stack aside the kernel writes its report
    on.  A supervisor's kernel works in the root of the thread it is entered from until it
    writes the next one's, and in its own where the threads are in a virtual machine; the
    firmware it calls is one level deeper than the call.  Machine mode translates nothing, so
    where a machine-mode kernel gives each thread a root its own work is in no space the table
    names.

    A switch is the load of the stack pointer at `k_switched`: the load is the last work of the
    thread switched out, in the next thread's root where the kernel wrote one, and what follows
    is the thread's that was left on the stack loaded.  The second thread was left on none
    before its first run: the kernel made a frame for it, and the thread begins where the
    return to the program is made from that frame.  A kernel that `calls` switches inside a
    call a thread waits in until a return takes it up.  No switch goes unseen, and there is no
    alert.

    A kernel with `one_stack` does both threads' work on it, keeps the frame of the thread
    that does not run in that thread's own memory, and copies the next one's in its place: it
    loads the stack pointer nowhere, so nothing inside it shows a switch.  Its work up to the
    return to the program is the thread's that entered it, the thread that goes on is the one
    that entered the kernel at the stack pointer the program resumes at, and each such return
    is counted with the alert.  Each of its threads has a root, by which the second is told
    from the first at its first run."""
    other = 'root_b' if split else 'root_a'
    space, its = (None, None) if machine and split else ('root_a', other)
    if virtual:
        space = its = 'root_b'
    firm = 0 if machine else ROUNDS
    table = {label: {(0, 'root_a', 0): times} for label, times in CALLS_A.items()}
    table['b_yield'] = {(1, other, 0): YIELDS}
    table['k_trap'] = {(0, space, 1): MADE_A + firm, (0, space, 2): 1, (1, its, 1): YIELDS}
    table['k_switch'] = {(0, space, 1): YIELDS, (1, its, 1): YIELDS}
    table['k_switched'] = {(0, its, 1): YIELDS, (1, space, 1): YIELDS}
    if calls:
        table['k_back'] = {(0, space, 1): YIELDS, (1, its, 1): YIELDS - 1}
    for label in ('k_nested', 'k_fixed', 'k_aside', 'k_returned'):
        table[label] = {(0, space, 1): 1}
    table['k_broke'] = {(0, space, 2): 1}
    if not machine:
        table['a_firm'] = {(0, 'root_a', 0): firm}
        table['k_firm'] = {(0, space, 1): firm}
        table['fw_trap'] = {(0, space, 2): firm}
    stacks = {} if one_stack else {'k_switched': ('stack_b', 'stack_a')}
    return Guest(name, macros, 'TRAPS %d 1 %d' % (2 * YIELDS, firm), ('a_end', 'b_yield'), table,
                 stacks, unseen=2 * YIELDS * one_stack)


# PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
# address space enter or leave the kernel at the same stack pointer"
def reborn(name, macros):
    """The kernel that switches in a call, whose second thread ends where it waits in its call
    once the rounds are over, and whose stack the kernel gives a third, begun on a frame the
    kernel made.  The third yields once, and inside that call, at the stack pointer the second
    was left at, takes a trap the kernel enters by checking its stack with the stack pointer
    and loading it again.  The load comes back to where the trap came, on the stack of the
    thread that took it: the handler is the third thread's, two levels deep, and the second,
    which never runs again, is taken up nowhere."""
    base, k = kernel(name, macros, calls=True), 'root_a'
    table = dict(base.table, a_reborn={(0, k, 0): 1}, k_reborn={(0, k, 1): 1})
    table['b_yield'] = {(1, k, 0): ROUNDS}
    table['c_yield'] = {(2, k, 0): 1}
    table['k_trap'] = {(0, k, 1): MADE_A + 1 + ROUNDS, (0, k, 2): 1, (1, k, 1): ROUNDS,
                       (2, k, 1): 1, (2, k, 2): 1}
    for label in ('k_switch', 'k_switched', 'k_went_on'):
        table[label] = {(0, k, 1): YIELDS, (1, k, 1): ROUNDS, (2, k, 1): 1}
    table['k_back'] = {(0, k, 1): YIELDS, (1, k, 1): ROUNDS - 1}
    table['k_broke'] = {(0, k, 2): 1, (2, k, 2): 1}
    table['k_stale'] = {(2, k, 1): 1}
    return base._replace(said='TRAPS %d 2 %d' % (2 * YIELDS, ROUNDS),
                         threads=('a_end', 'b_yield', 'c_yield'), table=table,
                         stacks={'k_switched': ('stack_b', 'stack_a', 'stack_a')})


# PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
# address space enter or leave the kernel at the same stack pointer"
def unwound(name, macros):
    """The same kernel and threads, whose third takes no trap in the kernel: inside its call, at
    the stack pointer the second was left at, it keeps the stack pointer in another register,
    makes a frame below and takes the stack pointer back from the register, as a function that
    realigns its frame does.  The load lands where the second is on record as resting, among
    the third's own frames: it moves the third along its stack, and the second, which never
    runs again, is taken up nowhere."""
    base, k = reborn(name, macros), 'root_a'
    table = dict(base.table, k_broke={(0, k, 2): 1})
    table['k_trap'] = {(0, k, 1): MADE_A + 1 + ROUNDS, (0, k, 2): 1, (1, k, 1): ROUNDS,
                       (2, k, 1): 1}
    return base._replace(said='TRAPS %d 1 %d' % (2 * YIELDS, ROUNDS), table=table)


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


# PLAN 04 §2.3: "RISC-V `riscv_cpu_do_interrupt` non-interrupt causes"
# PLAN 02 §4: "**`faults=0`.** A synchronous handler is excluded the same way an asynchronous one
# is."
def resumable(faults):
    """Machine mode alone, which meets an encoding that is no instruction twice.  Each time it is
    a fault: its handler runs one level deeper where the handlers of faults are recorded, and is
    not in the trace where they are left out, whichever of the two handlers it goes to."""
    table = {label: {(0, None, 0): 1} for label in ('r_level', 'r_between', 'r_after', 'r_end')}
    table.update((label, {(0, None, 1): 1} if faults else {}) for label in ('r_trap', 'r_again'))
    return Guest('an exception to the resumable NMI, faults=%d' % faults, ['RESUMABLE'],
                 'TRAPS 1 1', ('r_level',), table, {},
                 'rv64,smrnmi=true,smdbltrp=true,rnmi-interrupt-vector=%(r_again)#x', faults)


GUESTS = {
    'riscv64': (
        kernel('supervisor kernel', []),
        kernel('machine-mode kernel', ['KERNEL_M'], machine=True),
        kernel('supervisor kernel, a root a thread', ['SPLIT'], split=True),
        kernel('machine-mode kernel, a root a thread', ['KERNEL_M', 'SPLIT'], machine=True,
               split=True),
        kernel('hypervisor kernel, virtual threads', ['VIRTUAL'], virtual=True),
        kernel('supervisor kernel, switched in a call', ['CALLS'], calls=True),
        reborn('supervisor kernel, a stack given to a new thread', ['CALLS', 'REBORN']),
        unwound('supervisor kernel, a new thread unwinds on a stack given to it',
                ['CALLS', 'REBORN', 'UNWOUND']),
        kernel('supervisor kernel, one stack, a root a thread', ['ONESTACK', 'SPLIT'],
               split=True, one_stack=True),
        hypervisor('hypervisor', ['HYPER']),
        hypervisor('hypervisor without the program', ['HYPER', 'SPLIT']),
        resumable(1),
        resumable(0),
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
    """One boot of the guest; its exit status, the line it printed, if it printed one, and the
    most memory the emulator held resident, in bytes.  A boot that has not ended in its time is
    killed, and its status says so."""
    command = [os.path.join(args.build_dir, target.qemu)] + target.machine + [
        '-nographic', '-kernel', elf] + (['-plugin', option] if option else [])
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            child = subprocess.Popen(command, env={}, preexec_fn=capped(BOOT),
                                     stdin=subprocess.DEVNULL, stdout=out, stderr=err)
            late = threading.Timer(args.timeout, child.kill)
            late.start()
            _, status, used = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            late.cancel()
    except OSError as problem:
        raise Failure('%s: %s' % (command[0], problem))
    with open(base + '.out', errors='replace') as console:
        said = [line.strip() for line in console if line.startswith('TRAPS')]
    return child.returncode, said[0] if len(said) == 1 else str(said[:3]), used.ru_maxrss << 10


def traced(args, target, elf, base, faults):
    """A traced boot, decoded to TSV: the exit statuses of the two, what the guest said, and
    the most memory the emulator held resident."""
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    option = ('%s,outfile=%s,trace_window=marker,wp=0,memdata=0,regdata=1,interrupts=0,faults=%d'
              % (os.path.join(plugins, 'libchampsim_tracer.so'), base, faults))
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    status, said, peak = boot(args, target, elf, base, option)
    with open(base + '.tsv', 'wb') as rows, open(base + '.decode', 'wb') as err:
        decoded = subprocess.run([os.path.join(plugins, 'cst_decode'), '--format=tsv',
                                  base + '.cst'], stdout=rows, stderr=err, timeout=args.timeout,
                                 preexec_fn=capped(DECODE)).returncode
    return status, decoded, said, peak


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


# PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
# address space enter or leave the kernel at the same stack pointer"
def astray(reading, guest, names, at):
    """The switches that took the kernel to a stack other than the next thread's: the
    instruction at a label of `stacks` loads the stack pointer as the last work of the thread
    switched out, and the page below each symbol is the stack the thread of its place is
    switched to, which two threads may share where each is switched to the same one.  Returns
    how many were read, and of each that went elsewhere (label, thread, the threads whose
    switches go there, times)."""
    wrong, checked = [], 0
    for label, stacks in guest.stacks.items():
        for (thread, value), times in sorted(reading.left[label].items()):
            checked += times
            goes = [name for name, top in zip(names, stacks) if at[top] - 4096 <= value < at[top]]
            if thread not in goes:
                wrong.append((label, thread, goes, times))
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
                      '%d switches of %d, %d not to the next thread\'s stack %s'
                      % (checked, 2 * YIELDS, len(strays), strays[:4])))
    return cells


# PLAN 04 §3.5: "Alerts (03 T4) each increment a counter (T10) and print one line per segment."
def unseen(guest, base):
    """The alert of work that resumes as another thread with no switch seen before it: the line
    once in a run that has such a place and in no other, and the sidecar's count of them the
    guest's own."""
    with open(base + '.err', errors='replace') as err:
        alerts = [line.strip()[:200] for line in err if 'ALERT' in line]
    counted, lines = None, []
    if os.path.exists(base + '.stats.log'):     # a guest that ends ahead of START leaves none
        with open(base + '.stats.log', errors='replace') as sidecar:
            lines = [line.split() for line in sidecar]
    for words in lines:
        if words[:1] == ['resume_without_switch']:
            counted = int(words[1])
    return (guest.name + ': switches not seen',
            alerts == [UNSEEN] * bool(guest.unseen) and counted == guest.unseen,
            '%d alerts %s, %s counted of %d'
            % (len(alerts), alerts[:1], counted, guest.unseen))


# PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program ending in
# user mode would"
def run_guest(args, target, guest, place):
    base = os.path.join(args.out, 'g%d' % place)
    at = build(args.isa, target, guest, args.out, base + '.elf')
    if guest.cpu:
        machine = [guest.cpu % at if before == '-cpu' else flag
                   for before, flag in zip([None] + target.machine, target.machine)]
        target = target._replace(machine=machine)
    status, said, _ = boot(args, target, base + '.elf', base + '.bare')
    cells = [(guest.name + ': bare run', status == 0 and said == guest.said,
              'exit %d, "%s", of "%s"' % (status, said, guest.said))]
    status, decoded, said, _ = traced(args, target, base + '.elf', base, guest.faults)
    labels = {at[label]: label for label in guest.table}
    reading = read(base + '.tsv', labels)
    cells.append((guest.name + ': traced to END', status == 0 and decoded == 0 and
                  said == guest.said and reading.ended,
                  'exit %d, decode exit %d, "%s"' % (status, decoded, said)))
    return cells + [unseen(guest, base)] + judged(guest, reading, at)


# The ticks of the machine's timer two storms last, a millisecond and a second; how many more
# faults the longer must take for the two to be told apart; and the bytes it may hold resident
# beyond the shorter.
STORMS = (10000, 10000000)
STORM_MORE, STORM_GROWTH = 10000, 64 << 20

# PLAN 03 §P3: "The queue never drops. The plugin drains at the start of every `after` callback"
# PLAN 02 §3.1: "An **instruction-fetch fault** inside a block has no instruction"
def storm(args, target):
    """A supervisor whose trap vector cannot be fetched takes fault upon fault and retires
    nothing, until the machine's timer puts code at the vector.  Each fault is a level, and the
    handler reached at last runs under them all, so END's entry tells how many were taken.
    Their events are applied as they come: the longer storm holds no more memory than the
    shorter."""
    source, runs = os.path.join(HERE, 'traps_'), []
    for ticks in STORMS:
        base = os.path.join(args.out, 'storm%d' % ticks)
        must(tool([target.TOOL + 'gcc', '-nostdlib', '-static', '-Wl,--no-relax',
                   '-Wl,--build-id=none', '-Wl,--no-warn-rwx-segments', '-Wa,-I' + args.out,
                   '-DTICKS=%d' % ticks,
                   '-T', source + args.isa + '.ld'] + target.flags +
                  [source + 'storm_' + args.isa + '.S', '-o', base + '.elf']),
             'the storm guest does not build')
        status, decoded, said, peak = traced(args, target, base + '.elf', base, 1)
        reading = read(base + '.tsv', {})
        runs.append((status == 0 and decoded == 0 and said == 'TRAPS' and reading.ended,
                     int(reading.entry[8]) if reading.entry else 0, peak))
    (short, few, low), (long, many, high) = runs
    return [('a storm of fetch faults: memory', short and long and many - few >= STORM_MORE and
             high - low < STORM_GROWTH,
             'traced to END: %s and %s; %d and %d faults taken with no instruction between; '
             'the emulator held %d and %d MiB at most'
             % (short, long, few, many, low >> 20, high >> 20))]

def run_all(args):
    os.makedirs(args.out)
    markers(args.isa, args.out)
    cells = []
    for place, guest in enumerate(GUESTS[args.isa]):
        cells += run_guest(args, TARGETS[args.isa], guest, place)
    return cells + storm(args, TARGETS[args.isa])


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
