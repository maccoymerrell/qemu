#
# ChampSim Tracer validator: the model machine
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The validator's oracle.  A generated program is run here, on a model of the machine written
# from the architecture, and what the model says each instruction did is what a trace of the
# program must hold: the expectation is computed, never taken from an earlier trace.
# PLAN 04 §4.2: "**Validator** (new, `validator/`): the seed-driven generator and checks of the
# golden's `validator.rst`, written to 02"
#
# The model knows nothing of the tracer.  It holds registers, memory and the program's
# instructions, each of which says what it does through its ISA module; a thread is run to its
# exit and leaves one Step for every instruction it retired.

import collections

MASK = (1 << 64) - 1

# The signals a program takes, numbered alike on every target: the one an encoding that is no
# instruction raises, the one an access to closed memory raises, and one the program sends
# itself.
# PLAN 02 §3.4: "Each is recorded as a register-file update of every register the OS changed,
# plus the redirect to its target."
ILL, SEGV, ALRM = 4, 11, 14
FRAMES = 16384                          # the bytes of stack a signal's frame lies within

# One memory access: the address, the size in bytes and the datum moved (None: a datum the
# model cannot know).
Access = collections.namedtuple('Access', 'addr size value')

# What one execution of an instruction did, as its ISA module states it: the registers written
# as (the trace's name of the register, the value after; None: a value the model cannot know),
# the loads and the stores in order, where control went for an instruction that decides it as
# (taken, target), whether the thread ends here, and the delay slot behind it: None where
# there is none, True where the slot executes before control goes there, False where it is
# annulled.
# PLAN 02 §2: "A not-taken branch-likely annuls its slot: the slot is never recorded."
Effect = collections.namedtuple('Effect', 'dsts loads stores outcome exits slot')

# One retired instruction of a thread: the Effect, at its PC, with the bytes the instruction
# had when it ran.
# PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
# names the bytes that executed"
Step = collections.namedtuple('Step', 'pc raw dsts loads stores outcome exits slot')

# One instruction of a program: its assembly text and what it does: run(machine, thread)
# returns its Effect.  Where it lies and how long it is are the linked program's to say.
# PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
# names the bytes that executed"
Inst = collections.namedtuple('Inst', 'asm run')


# An ISA defines some of what an instruction leaves behind and not all of it: a flag it
# calls undefined is a bit the model does not know, beside the bits it does.
# PLAN 04 §4.2: "REP/MOPS one entry per iteration (02 §1.4), metaflags reconstruction"
class Partial:
    """A value the model knows in part: `known` masks the bits it knows, and it is equal to
    any recorded value that has them."""

    def __init__(self, value, known):
        self.value, self.known = value & known, known

    def __eq__(self, other):
        return isinstance(other, int) and other & self.known == self.value

    def __repr__(self):
        return 'Partial(0x%x of 0x%x)' % (self.value, self.known)


def effect(dsts=(), loads=(), stores=(), outcome=None, exits=False, slot=None):
    return Effect(list(dsts), list(loads), list(stores), outcome, exits, slot)


class Unmodelled(Exception):
    """The program left what the model covers: a defect of the generator, never of a trace."""


# PLAN 02 §1.6: "It does not retire; the exception follows (§3.1)."
class Fault(Exception):
    """An instruction that does not retire: an access to memory the program closed, or an
    encoding that is no instruction.  It holds the signal the system hands the thread."""

    def __init__(self, signal=SEGV):
        super().__init__()
        self.signal = signal


# What the system did to a thread between two of its instructions: how many it had retired, a
# SIGNAL or a RETURN, the PC the thread goes on at, and the registers before and after.  A
# RETURN is a signal's, or the answer of a call that no instruction makes.
# PLAN 02 §3.4: "Each is recorded as a register-file update of every register the OS changed,
# plus the redirect to its target."
Transfer = collections.namedtuple('Transfer', 'at kind target before after')
SIGNAL, RETURN = 'SIGNAL', 'RETURN'


# Where in the stack a signal's frame lies is the system's to choose; that it lies in the
# stack, below what the thread had there, is its contract with the program.
# PLAN 02 §3.4: "Delivery changes the PC, stack pointer and argument registers and starts the
# handler"
class Within:
    """An address in [low, high), a multiple of `align`."""

    def __init__(self, low, high, align=1):
        self.low, self.high, self.align = low, high, align

    def __eq__(self, other):
        return (isinstance(other, int) and self.low <= other < self.high and
                other % self.align == 0)

    def __repr__(self):
        return 'Within(0x%x, 0x%x, %d)' % (self.low, self.high, self.align)


class Thread:
    """One guest thread: its registers by the ISA's own numbering, and what it retired."""

    def __init__(self, pc, regs):
        self.pc = pc
        self.next = pc                  # the address behind the instruction being run
        self.regs = dict(regs)
        self.start_pc, self.start_regs = pc, dict(regs)
        self.steps = []
        self.done = False
        self.reservation = None         # the address a load-reserved holds
        # what the system does once the instruction being run has retired, what it did, and
        # the (PC, registers) each signal being handled interrupted
        # PLAN 02 §3.4: "`sigreturn` restores the interrupted state. Both are the OS's doing."
        self.then = None
        self.transfers = []
        self.interrupted = []
        # how many instructions it had retired with each one that left a handler for good
        # PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a
        # fixup, a signal, another task) still ends its level"
        self.left = []


class Machine:
    """Memory as bytes by address, the program's instructions by PC, and its threads."""

    def __init__(self, image, code, symbols, patches, pid):
        self.mem = dict(image)
        self.code = dict(code)
        self.symbols = symbols
        self.patches = patches          # a patched PC -> {the bytes of a form: what
        #                                 it does and its size, as `code` has them}
        self.pid = pid                  # the id of the process; its threads count on from it
        self.threads = []
        self.output = bytearray()       # what the program wrote to its standard output
        # the ranges the program closed to itself, and for each signal the handler's PC and
        # what the ISA's system leaves in a thread's registers at it: leaves(thread, signal, PC)
        # PLAN 02 §3.4: "Delivery changes the PC, stack pointer and argument registers and
        # starts the handler"
        self.closed = set()
        self.handlers = {}

    def span(self, addr, size):
        """The bytes at addr (None: an unknown byte); the program's image holds them all."""
        if any(addr + k not in self.mem for k in range(size)):
            raise Unmodelled('the program reaches 0x%x, outside its image' % addr)
        if any(addr < high and low < addr + size for low, high in self.closed):
            raise Fault()
        return [self.mem[addr + k] for k in range(size)]

    def raw(self, addr, size):
        return bytes(self.span(addr, size))

    def load(self, addr, size):
        """The datum at addr, little-endian; None where a byte of it is unknown."""
        data = self.span(addr, size)
        return None if None in data else int.from_bytes(bytes(data), 'little')

    # PLAN 02 §1.7: "Changed bytes under a block's start PC mint a new revision of that block"
    def store(self, addr, size, value):
        """Write the datum of `size` bytes (None: unknown bytes); a write over a patched
        instruction changes the instruction the model runs there."""
        self.span(addr, size)
        whole = (1 << 8 * size) - 1     # an access may be wider than a register
        data = [None] * size if value is None else list((value & whole).to_bytes(size, 'little'))
        for k in range(size):
            self.mem[addr + k] = data[k]
        for site, forms in self.patches.items():
            width = len(next(iter(forms)))
            if site < addr + size and addr < site + width:
                self.repatch(site, forms, self.span(site, width))

    def repatch(self, site, forms, written):
        """The instruction at a patched site after a write that reached it: the form whose
        bytes it now holds, and none while it holds part of one and part of another."""
        form = None if None in written else forms.get(bytes(written))
        if form:
            self.code[site] = form
        else:
            self.code.pop(site, None)

    def spawn(self, pc, regs):
        thread = Thread(pc, regs)
        self.threads.append(thread)
        return thread

    # PLAN 02 §0: "Entries are recorded in commit order within each thread"
    # PLAN 02 §2: "The slot is part of the branch's block, recorded in the order [branch,
    # slot] with real PCs."
    # PLAN 02 §2: "A fault in a slot re-executes the branch: neither retires, and the entry's
    # range ends before the branch."
    def step(self, thread):
        pc, retired = thread.pc, len(thread.steps)
        try:
            did = self.retire(thread, pc)
            if did.slot:
                self.retire(thread, thread.next)
        except Fault as fault:
            del thread.steps[retired:]
            thread.pc = pc
            self.deliver(thread, fault.signal)
            return
        thread.done = did.exits
        thread.pc = did.outcome[1] if did.outcome else thread.next
        then, thread.then = thread.then, None
        if then:
            then()

    # PLAN 02 §3.4: "Delivery changes the PC, stack pointer and argument registers and starts
    # the handler; `sigreturn` restores the interrupted state."
    def deliver(self, thread, signal):
        """The system hands the thread a signal: its handler runs next."""
        handler, leaves = self.handlers[signal]
        thread.interrupted.append((thread.pc, dict(thread.regs)))
        self.replace(thread, SIGNAL, handler, leaves(thread, signal, handler))

    def resume(self, thread):
        """The system puts back what the signal handled last interrupted."""
        self.replace(thread, RETURN, *thread.interrupted.pop())

    # PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a
    # fixup, a signal, another task) still ends its level; the trace continues at the actual
    # target."
    def abandon(self, thread):
        """The instruction being run leaves the handler of the signal handled last for good:
        what that signal interrupted is never put back."""
        thread.interrupted.pop()
        thread.left.append(len(thread.steps) + 1)

    def replace(self, thread, kind, target, regs):
        """The system changes the registers `regs` of a thread and sends it to `target`; a
        value it chooses itself is one the model does not know from there on."""
        before, after = dict(thread.regs), {**thread.regs, **regs}
        thread.transfers.append(Transfer(len(thread.steps), kind, target, before, after))
        thread.regs = {n: None if isinstance(value, Within) else value
                       for n, value in after.items()}
        thread.pc = target

    def retire(self, thread, pc):
        """Execute the instruction at pc and keep its Step; what it did."""
        if pc not in self.code:
            raise Unmodelled('the program reaches 0x%x, which holds no instruction of it' % pc)
        run, size = self.code[pc]
        raw = self.raw(pc, size)
        thread.pc, thread.next = pc, pc + size
        did = run(self, thread)
        thread.steps.append(Step(pc, raw, *did))
        return did

    # A thread is run to its exit before the next one starts: the generator gives each thread
    # memory of its own, so the order the threads really ran in changes nothing a thread sees.
    # PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is claimed."
    def run(self, limit):
        """Run every thread to its exit; threads a thread starts join the list."""
        for thread in self.threads:
            while not thread.done:
                if len(thread.steps) >= limit:
                    raise Unmodelled('a thread ran %d instructions without ending' % limit)
                self.step(thread)
