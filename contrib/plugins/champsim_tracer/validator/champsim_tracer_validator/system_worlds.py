#
# ChampSim Tracer validator: the cells of a world switch
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.system_worlds --build-dir DIR -o OUT
#
# A bare-metal AArch64 guest (system_worlds_aarch64.S) runs two worlds by turns under a
# hypervisor at EL2 and a monitor at EL3, every one of them under tables of its own, and is
# traced from a marker in the first world's program.  What the trace must hold is worked out here
# from the guest's text alone: which of its code each thread runs, in order, how deep, and
# under which table; its symbols say where each is.  The guest is built once with START mapped in
# every table and once for each of the tables that then do not map it.  A world's own code under
# a table that does not map START is no part of the trace.  The hypervisor's and the monitor's
# work for a world is that world's thread's, a level deeper, whatever their own tables map: it
# is left out only where neither its table nor the world's maps START.  OUT must not exist.
# Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not run.
# PLAN 02 §5.1: "At every committed change of the address space governing execution, the bytes
# at that address are read through the live context"
# PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
# calls, `hvc`/`smc`) is that thread's work one level deeper."

import argparse
import collections
import os
import resource
import subprocess
import sys

from .build import Failure, tool
from .run import CODECS

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_SOURCE = os.path.dirname(os.path.dirname(HERE))
TOOL = 'aarch64-linux-gnu-'
QEMU = ['qemu-system-aarch64', '-M', 'virt,virtualization=on,secure=on', '-cpu', 'max', '-m',
        '128M', '-smp', '1', '-nographic', '-semihosting-config', 'enable=on,target=native']
ADDRESS_SPACE = 8 << 30         # the address-space cap of every run, in bytes
ROUNDS = 6                      # the first world's rounds between START and END
COUNTED = 42                    # the exit status of a guest whose own counts are right

# The code the trace is judged by: a name of its own, and the labels it lies between.
REGIONS = (('user_a', 'user_a', 'user_a_end'), ('user_a', 'start_marker', 'start_marker_end'),
           ('kern_a', 'vectors_a', 'kern_a_end'), ('user_b', 'user_b', 'user_b_end'),
           ('kern_b', 'vectors_b', 'kern_b_end'), ('hyp', 'hyp_vectors', 'hyp_in'),
           ('hyp_in', 'hyp_in', 'hyp_end'), ('mon', 'mon_vectors', 'mon_in'),
           ('mon_in', 'mon_in', 'mon_end'))
# A guest: its name, and the tables that do not map START's page, each by its build switch.
Guest = collections.namedtuple('Guest', 'name file apart')
SWITCHES = {'table_hyp': 'MAPS_HYP', 'table_mon_1': 'MAPS_MON', 'table_b': 'MAPS_B'}
GUESTS = (Guest('every table maps START', 'all', ()),
          Guest('the hypervisor\'s does not', 'hyp', ('table_hyp',)),
          Guest('a monitor\'s does not', 'mon', ('table_mon_1',)),
          Guest('the other world\'s does not', 'b', ('table_b',)))
# A stretch of one thread's instructions: the region, the depth and the table's name.
Stretch = collections.namedtuple('Stretch', 'region depth table')


def capped():
    resource.setrlimit(resource.RLIMIT_AS, (ADDRESS_SPACE, ADDRESS_SPACE))


def must(done, what):
    if done.returncode != 0:
        raise Failure('%s: %s' % (what, done.stderr.decode(errors='replace')[-600:]))
    return done.stdout.decode(errors='replace')


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def markers(out):
    generator = os.path.join(out, 'system_markers')
    must(tool(['c++', '-O1', '-std=c++17', '-I' + PLUGIN_SOURCE, '-o', generator,
               os.path.join(HERE, 'system_markers.cc')]), 'the marker generator does not build')
    with open(os.path.join(out, 'markers.inc'), 'w') as f:
        f.write(must(tool([generator, 'aarch64']), 'no marker'))


def build(out, guest):
    """The guest program and its {label: address}."""
    elf = os.path.join(out, guest.file + '.elf')
    maps = ['-D%s=%d' % (switch, table not in guest.apart)
            for table, switch in SWITCHES.items()]
    must(tool([TOOL + 'gcc', '-nostdlib', '-static', '-Wa,-I' + out, '-DROUNDS=%d' % ROUNDS] +
              maps + ['-Wl,--build-id=none', '-Wl,-Ttext=0x40200000', '-Wl,-Tdata=0x40400000',
                      '-Wl,--section-start=.marker=0x40600000',
                      os.path.join(HERE, 'system_worlds_aarch64.S'), '-o', elf]),
         'the guest does not build')
    rows = (line.split() for line in must(tool([TOOL + 'nm', elf]), 'nm').splitlines())
    return elf, {row[2]: int(row[0], 16) for row in rows if len(row) == 3}


def run(command, base, timeout):
    """A command with what it prints in base.out and base.err; its exit status."""
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            return subprocess.run(command, env={}, timeout=timeout, preexec_fn=capped,
                                  stdin=subprocess.DEVNULL, stdout=out, stderr=err).returncode
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise Failure('%s: %s' % (command[0], problem))


# PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
# calls, `hvc`/`smc`) is that thread's work one level deeper."
def stretched(steps, apart, world):
    """The stretches of the steps of a thread whose own code is under the table `world`, and
    what is then alike side by side made one.  A stretch under a table that does not map START
    is left out, unless it is the hypervisor's or the monitor's work for a world whose table
    does map it."""
    out = []
    for step in steps:
        traced = step.table not in apart or (step.table != world and world not in apart)
        if traced and out[-1:] != [step]:
            out.append(step)
    return out


# PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts: a
# level is entered where one is saved and left at the return that consumes it."
def expected(apart):
    """What each of the guest's two threads runs from START to END.  A thread's kernel is one
    level deep, and what its kernel calls two; what it traps to from EL0 is one.  The hypervisor
    has one stack, so its work for a switch is the thread's that called it, whole: the other
    goes on from the return the hypervisor makes to the place it was left at, and the second
    begins where a return is first made to its kernel.  The monitor is on its second table at
    START, and leaves by the other at each call."""
    # PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
    # taking over a thread never changes its id"
    user = Stretch('user_a', 0, 'table_a')
    kernel = Stretch('kern_a', 1, 'table_a')
    first, second = [user], []
    for k in range(ROUNDS):
        tables = ('table_mon_1', 'table_mon_0') if k % 2 == 0 else ('table_mon_0', 'table_mon_1')
        first += [kernel, Stretch('hyp', 2, 'table_hyp'), Stretch('hyp_in', 2, 'table_hyp'),
                  kernel, user]
        first += [Stretch('hyp', 1, 'table_hyp'), user]
        first += [Stretch('hyp', 1, 'table_hyp'), Stretch('hyp_in', 1, 'table_hyp'), user]
        first += [kernel, Stretch('mon', 2, tables[0]), Stretch('mon_in', 2, tables[1]), kernel,
                  user]
    kernel = Stretch('kern_b', 1, 'table_b')
    for _ in range(2 * ROUNDS):
        second += [kernel, Stretch('user_b', 0, 'table_b'), kernel,
                   Stretch('hyp', 2, 'table_hyp'), Stretch('hyp_in', 2, 'table_hyp')]
    return [stretched(first, apart, 'table_a'), stretched(second, apart, 'table_b')]


class Reading:
    """One pass over a decoded trace: each thread's stretches, and of each region the
    instructions the trace holds under each root."""

    def __init__(self, labels):
        self.regions = [(labels[lo], labels[hi], name) for name, lo, hi in REGIONS]
        self.tables = {address: name for name, address in labels.items()
                       if name in ('table_a', 'table_mon_0') or name in SWITCHES}
        self.pcs, self.roots = {}, {}
        self.threads = collections.defaultdict(list)
        self.under = collections.Counter()
        self.ended = None

    def region(self, pc):
        for lo, hi, name in self.regions:
            if lo <= pc < hi:
                return name
        return hex(pc)

    # PLAN 02 §5.4: "Every record carries its address space, as 01 §3.6 states it: the
    # page-table root."
    def row(self, f):
        if f[0] == 'insn':
            self.pcs[(f[1], int(f[2]))] = int(f[3], 16)
        elif f[0] == 'space' and f[2]:
            root = int(f[2], 16)
            self.roots[f[1]] = self.tables.get(root, hex(root))
        elif f[0] == 'end':
            self.ended = int(f[1])
        elif f[0] == 'entry':
            table, thread = self.roots.get(f[4], '?'), self.threads[int(f[3])]
            for i in range(int(f[5]), int(f[6])):
                step = Stretch(self.region(self.pcs[(f[2], i)]), int(f[8]), table)
                self.under[(step.region, table)] += 1
                if thread[-1:] != [step]:
                    thread.append(step)


def read(path, labels):
    reading = Reading(labels)
    with open(path) as f:
        for line in f:
            reading.row(line.rstrip('\n').split('\t'))
    return reading


# PLAN 02 §5.4: "A change is recorded where it happens, so a consumer re-establishes its TLB
# model there"
def rooted(name, r, want):
    """Each region's instructions are under the tables the guest runs it under, every such
    pair is in the trace, and nothing else is."""
    pairs = {(step.region, step.table) for steps in want for step in steps}
    seen = set(r.under)
    return (name + ': roots', seen == pairs,
            '%d pairs of code and table of %d; not of the guest\'s %s, missing %s'
            % (len(seen & pairs), len(pairs),
               sorted((p, r.under[p]) for p in seen - pairs)[:4], sorted(pairs - seen)[:4]))


def parting(steps, want):
    """Where a thread's stretches part from the ones wanted."""
    for k, pair in enumerate(zip(steps, want)):
        if pair[0] != pair[1]:
            return 'at %d of %d: %s for %s' % (k, len(want), tuple(pair[0]), tuple(pair[1]))
    return '%d for %d' % (len(steps), len(want)) if len(steps) != len(want) else 'as the guest'


# PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is claimed."
def threaded(name, r, want):
    """The trace's threads are the two worlds' programs, and each runs what the guest's text
    has it run, in order, each stretch at its depth and under its table."""
    found, notes = [], []
    for world, steps in zip('ab', want):
        own = [t for t, ran in r.threads.items()
               if any(step.region == 'user_' + world for step in ran)]
        # a world whose own table does not map START shows in the hypervisor's code alone
        if not own and all(step.region != 'user_' + world for step in steps):
            own = [t for t, ran in r.threads.items()
                   if not any(step.region.startswith('user_') for step in ran)]
        found += own
        notes.append('%s under %s, %s' % (world, own, parting(r.threads[own[0]], steps)
                                          if own else 'nowhere'))
    held = (len(found) == 2 and set(found) == set(r.threads) and
            all(r.threads[t] == steps for t, steps in zip(found, want)))
    return (name + ': worlds', held, '; '.join(notes) + '; %d threads' % len(r.threads))


def cells(args, guest):
    """The guest bare and traced, and the cells of its trace."""
    elf, labels = build(args.out, guest)
    base = os.path.join(args.out, guest.file)
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    command = [os.path.join(args.build_dir, QEMU[0])] + QEMU[1:] + ['-kernel', elf]
    option = ('%s,outfile=%s,trace_window=marker,wp=0,memdata=0,regdata=1,interrupts=0'
              % (os.path.join(plugins, 'libchampsim_tracer.so'), base))
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    bare = run(command, base + '.bare', args.timeout)
    status = run(command + ['-plugin', option], base + '.traced', args.timeout)
    failed = run([os.path.join(plugins, 'cst_decode'), '--format=tsv', base + '.cst'],
                 base + '.tsv', args.timeout)
    out = [(guest.name + ': runs', bare == COUNTED, 'the guest exits %d alone, of %d'
            % (bare, COUNTED)),
           (guest.name + ': decodes', failed == 0, 'cst_decode exits %d' % failed)]
    if failed:
        return out
    r, want = read(base + '.tsv.out', labels), expected(guest.apart)
    # PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program ending
    # in user mode would"
    out.append((guest.name + ': ended at END', status == 0 and bool(r.ended),
                'exit %d, %s entries' % (status, r.ended)))
    return out + [rooted(guest.name, r, want), threaded(guest.name, r, want)]


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.system_worlds')
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(CODECS))
    parser.add_argument('--timeout', type=int, default=300, help='seconds a run may take')
    args = parser.parse_args()
    try:
        os.makedirs(args.out)
        markers(args.out)
        results = [cell for guest in GUESTS for cell in cells(args, guest)]
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[worlds] cannot run: %s' % problem, file=sys.stderr)
        return 2
    for name, held, found in results:
        print('%s %s: %s' % ('HOLD' if held else 'FAIL', name, found))
    failed = sum(not held for _, held, _ in results)
    print('[worlds] aarch64: %d held, %d failed' % (len(results) - failed, failed))
    return 1 if failed or not results else 0


if __name__ == '__main__':
    sys.exit(main())
