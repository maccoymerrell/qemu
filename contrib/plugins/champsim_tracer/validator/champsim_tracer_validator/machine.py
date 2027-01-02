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

# One memory access: the address, the size in bytes and the datum moved (None: a datum the
# model cannot know).
Access = collections.namedtuple('Access', 'addr size value')

# What one execution of an instruction did, as its ISA module states it: the registers written
# as (the trace's name of the register, the value after; None: a value the model cannot know),
# the loads and the stores in order, where control went for an instruction that ends a block
# as (taken, target), and whether the thread ends here.
Effect = collections.namedtuple('Effect', 'dsts loads stores outcome exits')

# One retired instruction of a thread: the Effect, at its PC, with the bytes the instruction
# had when it ran.
# PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
# names the bytes that executed"
Step =collections.namedtuple('Step', 'pc raw dsts loads stores outcome exits')

# One instruction of a program: its assembly text, its size in bytes and what it does:
# run(machine, thread) returns its Effect.
Inst = collections.namedtuple('Inst', 'asm size run')


def effect(dsts=(), loads=(), stores=(), outcome=None, exits=False):
    return Effect(list(dsts), list(loads), list(stores), outcome, exits)


class Unmodelled(Exception):
    """The program left what the model covers: a defect of the generator, never of a trace."""


class Thread:
    """One guest thread: its registers by the ISA's own numbering, and what it retired."""

    def __init__(self, pc, regs):
        self.pc = pc
        self.regs = dict(regs)
        self.start_pc, self.start_regs = pc, dict(regs)
        self.steps = []
        self.done = False
        self.reservation = None         # the address a load-reserved holds


class Machine:
    """Memory as bytes by address, the program's instructions by PC, and its threads."""

    def __init__(self, image, code, symbols, patches, pid):
        self.mem = dict(image)
        self.code = dict(code)
        self.symbols = symbols
        self.patches = patches          # a patched PC -> {the bytes written there: Inst}
        self.pid = pid                  # the id of the process; its threads count on from it
        self.threads = []
        self.output = bytearray()       # what the program wrote to its standard output

    def span(self, addr, size):
        """The bytes at addr (None: an unknown byte); the program's image holds them all."""
        if any(addr + k not in self.mem for k in range(size)):
            raise Unmodelled('the program reaches 0x%x, outside its image' % addr)
        return [self.mem[addr + k] for k in range(size)]

    def raw(self, addr, size):
        return bytes(self.span(addr, size))

    def load(self, addr, size):
        """The datum at addr, little-endian; None where a byte of it is unknown."""
        data = self.span(addr, size)
        return None if None in data else int.from_bytes(bytes(data), 'little')

    # PLAN 02 §1.7: "Changed bytes under a block's start PC mint a new revision of that block"
    def store(self, addr, size, value):
        """Write the datum (None: unknown bytes); a write over a patched instruction changes
        the instruction the model runs there."""
        self.span(addr, size)
        data = [None] * size if value is None else list((value & MASK).to_bytes(8, 'little'))
        for k in range(size):
            self.mem[addr + k] = data[k]
        if addr in self.patches:
            written = self.raw(addr, size)
            if written not in self.patches[addr]:
                raise Unmodelled('0x%x is patched with bytes of no variant' % addr)
            self.code[addr] = self.patches[addr][written]

    def spawn(self, pc, regs):
        thread = Thread(pc, regs)
        self.threads.append(thread)
        return thread

    def step(self, thread):
        inst = self.code.get(thread.pc)
        if inst is None:
            raise Unmodelled('the program reaches 0x%x, which holds no instruction of it'
                             % thread.pc)
        pc, raw = thread.pc, self.raw(thread.pc, inst.size)
        did = inst.run(self, thread)
        thread.steps.append(Step(pc, raw, *did))
        thread.done = did.exits
        thread.pc = did.outcome[1] if did.outcome else pc + inst.size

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
