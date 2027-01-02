#
# ChampSim Tracer validator: the seeded program and its model run
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# A program is generated from a seed alone: the same seed gives the same assembly text, byte
# for byte.  It is built from regions, each a small shape a trace has to get right (straight
# computation, loads and stores, a diamond, branches to the instruction behind them, a counted
# loop, direct and indirect calls with their returns, a jump through a table, atomics, a system
# call, an instruction the program writes over one of its own, a second thread), and every
# instruction of it comes from the ISA module with what it does on the model machine.  Whatever
# values flow, the program stays inside its own memory and ends: addresses are constants above
# a base, loops are counted in a register no region writes, and indirect targets come from a
# table of the program's labels.
# PLAN 04 §4.2: "correct-path attribution, memop counts, branch outcome consistency, REP/MOPS
# one entry per iteration (02 §1.4), metaflags reconstruction, multi-thread isolation, SMC
# revisions"
# Two regions take a signal, one inside a block and one between two.
# PLAN 02 §3.4: "Delivery changes the PC, stack pointer and argument registers and starts the
# handler; `sigreturn` restores the interrupted state."

import collections
import random

from . import signals
from .machine import FRAMES, Machine

SLOTS = 64                              # doublewords of a thread's window of the arena
WINDOW = 8 * SLOTS
LIMIT = 1000000                         # instructions a thread of the model may run
PID = 1000                              # the run's -pid: the id of the process


class Builder:
    """The program as it is generated: its instructions by number, the lines of each section,
    the data, and the instructions a patch writes."""

    def __init__(self, isa, rng):
        self.isa, self.rng = isa, rng
        self.insts = []
        self.sections = collections.OrderedDict((name, []) for name in ('main', 'leaf',
                                                                         'handler', 'donor',
                                                                         'patched'))
        self.current = 'main'
        self.signalled = False          # whether the program takes signals (generate)
        self.labels = 0
        self.data = []
        self.patches = []               # (the patched label, the numbers of its variants)

    def label(self, kind='L'):
        self.labels += 1
        return 'cv_%s%d' % (kind, self.labels)

    def bind(self, label):
        self.sections[self.current].append('%s:' % label)

    # Every instruction has a symbol of its own and one behind it, so its PC and its size are
    # read from the linked program and the model needs no encoder.
    # PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a
    # record names the bytes that executed"
    def emit(self, insts):
        for inst in insts:
            n = len(self.insts)
            self.sections[self.current].append('cv_i%d: %s\ncv_e%d:' % (n, inst.asm, n))
            self.insts.append(inst)

    def into(self, section):
        previous, self.current = self.current, section
        return previous


def straight(b):
    for _ in range(b.rng.randrange(3, 9)):
        rd, ra, rb = (b.rng.choice(b.isa.SCRATCH) for _ in range(3))
        b.emit(b.isa.compute(b.rng, rd, ra, rb))


# PLAN 02 §1.2: "One access per architectural access, with its true address and size"
def memory(b):
    for _ in range(b.rng.randrange(3, 8)):
        reg, slot = b.rng.choice(b.isa.SCRATCH), b.rng.randrange(SLOTS)
        access = b.isa.store if b.rng.random() < 0.5 else b.isa.load
        b.emit(access(b.rng, reg, b.isa.BASE, slot))


# PLAN 02 §2: "**Conditional branch:** taken or not, and the landing PC."
def diamond(b):
    other, join = b.label(), b.label()
    ra, rb = (b.rng.choice(b.isa.SCRATCH) for _ in range(2))
    b.emit(b.isa.branch(b.rng, ra, rb, other))
    straight(b)
    b.emit(b.isa.jump(join))
    b.bind(other)
    memory(b)
    b.bind(join)


# The register counts down from two, so the first branch is taken and the second is not.
# PLAN 02 §2: "a branch whose target is its own fall-through still has a direction"
def coincident(b):
    """Two conditional branches and a jump, each to the instruction behind it."""
    reg = b.rng.choice(b.isa.SCRATCH)

    def down(behind):
        return b.isa.count_down(reg, behind)
    b.emit(b.isa.small(reg, 2))
    for transfer in (down, down, b.isa.jump):
        behind = b.label()
        b.emit(transfer(behind))
        b.bind(behind)


def loop(b):
    top = b.label()
    b.emit(b.isa.small(b.isa.COUNTER, b.rng.randrange(2, 7)))
    b.bind(top)
    straight(b)
    memory(b)
    b.emit(b.isa.count_down(b.isa.COUNTER, top))


# PLAN 02 §2: "**Return:** the return flag, never a plain indirect jump"
def call(b):
    entry = b.label()
    was = b.into('leaf')
    b.bind(entry)
    straight(b)
    b.emit(b.isa.ret())
    b.into(was)
    if b.rng.random() < 0.5:
        b.emit(b.isa.call(entry))
    else:
        b.emit(b.isa.address(b.isa.POINTER, entry))
        b.emit(b.isa.call_reg(b.isa.POINTER))


# PLAN 02 §2: "**Indirect jump, indirect call:** taken, and the target the instruction used."
def table_jump(b):
    targets, join, table = [b.label() for _ in range(3)], b.label(), b.label('T')
    b.data += ['%s:' % table] + ['    .quad %s' % target for target in targets]
    b.emit(b.isa.address(b.isa.POINTER, table, 8 * b.rng.randrange(3)))
    b.emit(b.isa.load_pointer(b.isa.POINTER, b.isa.POINTER, 0))
    b.emit(b.isa.jump_reg(b.isa.POINTER))
    for target in targets:
        b.bind(target)
        straight(b)
        b.emit(b.isa.jump(join))
    b.bind(join)


# PLAN 02 §1.5: "an atomic read-modify-write is its arithmetic operation, an exchange or
# compare-and-swap is an exchange, a load- or store-exclusive is a load or a store"
def atomic(b):
    b.emit(b.isa.offset(b.isa.POINTER, b.isa.BASE, 8 * b.rng.randrange(SLOTS)))
    b.emit(b.isa.atomics(b.rng, b.isa.POINTER, b.isa.SCRATCH))


# PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path alike"
def bulk(b):
    """Bulk-memory instructions on the thread's window, on an ISA that has them."""
    if b.isa.HAS_SELFLOOP:
        b.emit(b.isa.bulk(b.rng, b.isa.BASE, WINDOW))


# PLAN 02 §3.2: "In user mode the OS services the call outside the trace"
def write(b):
    text, said = b.label('S'), 'cv %08x\\n' % b.rng.getrandbits(32)
    b.data += ['%s:' % text, '    .ascii "%s"' % said, '    .balign 8']
    b.emit(b.isa.write_call(text, 12))


# The patched instruction is run, written over with another, run, written back and run again.
# PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again"
def patched(b):
    isa, site, donors = b.isa, b.label(), [b.label(), b.label()]
    reg, values = b.rng.choice(isa.SCRATCH), b.rng.sample(isa.SMALL, 2)
    was = b.into('patched')
    b.bind(site)
    b.emit(isa.small(reg, values[0]))
    b.emit(isa.ret())
    b.into('donor')
    numbers = []
    for donor, value in zip(donors, values):
        b.bind(donor)
        numbers.append(len(b.insts))
        b.emit(isa.small(reg, value))
    b.into(was)
    b.patches.append((site, numbers))
    b.emit(isa.address(isa.SITE, site))
    b.emit(isa.call(site))
    for donor in reversed(donors):
        b.emit(isa.address(isa.DONOR, donor))
        b.emit(isa.patch(isa.SITE, isa.DONOR, isa.WORD))
        b.emit(isa.call(site))


# The second thread's code lies in the first one's path, which jumps over it: a conditional
# branch reaches it wherever the program has grown to.
# PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
def spawn(b):
    child, over = b.label(), b.label()
    b.emit(b.isa.spawn(child, 'cv_stack', 'cv_tid'))
    b.emit(b.isa.jump(over))
    b.bind(child)
    b.emit(b.isa.address(b.isa.BASE, 'cv_arena', WINDOW))
    for region in (straight, memory, loop, diamond, memory, bulk):
        region(b)
    b.emit(b.isa.exit_thread())
    b.bind(over)


def join(b):
    again = b.label()
    b.bind(again)
    b.emit(b.isa.join('cv_tid', again))


# PLAN 02 §3.4: "Each is recorded as a register-file update of every register the OS changed,
# plus the redirect to its target. A `sigreturn` to the PC where an entry was cut continues that
# block."
def fault(b):
    signals.faulting(b, straight)
    signals.faulting_slot(b, straight)
    signals.retried(b, straight)
    signals.undefined_slot(b, straight)


def told(b):
    signals.telling(b, PID)
    signals.answered(b)


REGIONS = (straight, memory, diamond, coincident, loop, call, table_jump, atomic, write,
           patched)

# The regions that take a signal.  A program has them, and its handlers, where it is generated
# `signalled`, and no other program has: the offline sources run a seed's programs too, and a
# proxy kernel or a simulator's own system calls deliver no signal.
# PLAN validation §3: "PIN (x86), Spike (RISC-V), gem5 (all four) on the same binaries"
SIGNALLED = (fault, told)


# A program of one thread is what two runs are held to be the same on, and a program of two
# what the threads cells read: how two threads' entries interleave is the host's.
# PLAN 02 §9.5: "The only channels through which the host reaches the trace are the measured
# time shift (§7.2), the interleaving of parallel vCPUs, and the opt-in wall-clock dead latch"
def generate(isa, seed, threads, signalled=False):
    """The program of a seed: every kind of region at least once, in a shuffled order; with
    `threads`, a second thread is started somewhere along the way and waited for at the end;
    `signalled`, it installs its handlers first and has the regions that take a signal too."""
    rng = random.Random(seed)
    b = Builder(isa, rng)
    b.signalled = signalled
    b.bind('_start')
    b.emit(isa.stack('cv_top'))
    b.emit(isa.address(isa.BASE, 'cv_arena'))
    for reg in isa.SCRATCH:
        b.emit(isa.small(reg, rng.choice(isa.SMALL)))
    if signalled:
        # PLAN 02 §3.4: "Delivery changes the PC, stack pointer and argument registers and
        # starts the handler; `sigreturn` restores the interrupted state."
        signals.install(b, (straight, memory, loop))
    kinds = REGIONS + (SIGNALLED if signalled else ()) + ((bulk,) if isa.HAS_SELFLOOP else ())
    order = list(kinds) + [rng.choice(kinds) for _ in kinds]
    rng.shuffle(order)
    starts = rng.randrange(1, len(order))
    for k, region in enumerate(order):
        if threads and k == starts:
            # atomics with one thread and with two: an emulator may run them differently once
            # threads run side by side, and a trace has to be right both ways
            atomic(b)
            spawn(b)
            atomic(b)
        region(b)
    if threads:
        join(b)
    b.emit(isa.exit_process())
    return b


def assembly(b):
    """The program's assembly text."""
    lines = [b.isa.PROLOGUE.rstrip('\n'), '    .text', '    .globl _start']
    for name in ('main', 'leaf', 'handler', 'donor'):
        lines += b.sections[name]
    lines += ['    .section .cv_patched, "awx", @progbits'] + b.sections['patched']
    lines += ['    .data', '    .balign 8', 'cv_arena:']
    lines += ['    .quad 0x%016x' % b.rng.getrandbits(64) for _ in range(2 * SLOTS)]
    if not b.signalled:
        lines += ['cv_tid:', '    .quad 0', '    .zero 4096', 'cv_stack:', '    .quad 0',
                  '    .zero 4096', 'cv_top:', '    .quad 0'] + b.data
        return '\n'.join(lines) + '\n'
    # The page the program closes to itself is one nothing else is on, and the first thread's
    # stack holds a signal's frame, which saves every register the thread has.
    # PLAN 02 §3.4: "`sigreturn` restores the interrupted state. Both are the OS's doing."
    lines += ['    .balign %d' % signals.PAGE, 'cv_page:']
    lines += ['    .quad 0x%016x' % b.rng.getrandbits(64) for _ in range(8)]
    lines += ['    .balign %d' % signals.PAGE]
    lines += ['cv_tid:', '    .quad 0', '    .zero 4096', 'cv_stack:', '    .quad 0',
              '    .zero %d' % FRAMES, 'cv_top:', '    .quad 0', 'cv_time:', '    .quad 0, 0',
              '    .zero 256', 'cv_side:', '    .quad 0']
    lines += b.data
    return '\n'.join(lines) + '\n'


# PLAN 04 §4.2: "the seed-driven generator and checks of the golden's `validator.rst`, written
# to 02"
def model(b, symbols, image):
    """Run the linked program on the model machine: the Machine, each thread run to its exit."""
    def placed(k):
        """What instruction k does and its size, as the link placed it."""
        return (b.insts[k].run, symbols['cv_e%d' % k] - symbols['cv_i%d' % k])

    def form(k):
        return bytes(image[symbols['cv_i%d' % k] + j] for j in range(placed(k)[1]))
    code = {symbols['cv_i%d' % k]: placed(k) for k in range(len(b.insts))}
    patches = {symbols[site]: {form(k): placed(k) for k in numbers}
               for site, numbers in b.patches}
    machine = Machine(image, code, symbols, patches, PID)
    machine.spawn(symbols['_start'], b.isa.initial_registers())
    machine.run(LIMIT)
    return machine
