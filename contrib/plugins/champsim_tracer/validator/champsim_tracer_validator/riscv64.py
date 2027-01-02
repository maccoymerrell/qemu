#
# ChampSim Tracer validator: RISC-V (RV64G, user mode)
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# What the generator needs of an ISA: the instructions it builds programs from, each with its
# assembly text and with what it does on the model machine, written from the ISA's own
# definition; the registers it may use; and how the trace names a register.  One instruction
# of the program is one instruction of the architecture, so a Step of the model is an
# instruction of the trace.
# PLAN 04 §7: "M1 and M2 run **one ISA end to end first** — RISC-V, whose decode sites are all
# decodetree, and for which Spike and gem5 both exist"

from . import signals
from .machine import FRAMES, MASK, Access, Inst, Unmodelled, Within, effect

NAME = 'riscv64'
TRACE_ISA = 3                           # the header's isa (reference.rst, "ISA identifiers")
TOOL = 'riscv64-linux-gnu-'
CC_FLAGS = ['-march=rv64g', '-mabi=lp64']
# No compressed encodings and no linker relaxation: the program is the instructions written.
PROLOGUE = '    .option norvc\n    .option norelax\n'

# PLAN 02 §9.3: "integer flags register, x86 (EFLAGS) and AArch64 (NZCV); RISC-V and MIPS have
# none, so no byte."
HAS_FLAGS = False
# PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path alike"
HAS_SELFLOOP = False                    # no REP string and no MOPS instruction on this ISA
# PLAN 02 §2: "A fault in a slot re-executes the branch: neither retires, and the entry's range
# ends before the branch."
HAS_SLOT = False                        # no branch of this ISA has a delay slot
# PLAN 02 §9.4: "wherever its registers change with no instruction to show it"
HAS_ANSWERED_PAGE = False               # no page the system answers a call into

# The registers a program computes in, its memory base, its loop counter and its pointer; x1
# and x5 are the link registers of the return-address-stack hint and are no pointer here.
SCRATCH = [6, 7, 29, 30, 31, 13, 14, 15, 16]
BASE, COUNTER, POINTER, SITE, DONOR = 28, 9, 18, 19, 20
KEPT_TID, WORD = 21, 22
SMALL = range(-2048, 2048)              # the constants one instruction sets a register to

CLONE_FLAGS = 0x350f00                  # VM FS FILES SIGHAND THREAD SYSVSEM PARENT_SETTID
#                                         CHILD_CLEARTID: a thread, its id written and cleared


def sext(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`; the
# architected `SP`, `LR`, frame pointer → their singletons)"
def reg_name(n):
    return {0: 'REG_ZERO', 1: 'REG_LR', 2: 'REG_SP', 8: 'REG_FP_REG'}.get(n, 'REG_GPR%d' % n)


def initial_registers():
    """The registers a process starts with under qemu-user: its stack pointer, and zeroes."""
    regs = {n: 0 for n in range(1, 32)}
    regs[2] = None
    return regs


def _read(t, n):
    return 0 if n == 0 else t.regs[n]


# PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register the architecture
# names, so a read or write of it is recorded"
def _write(t, n, value):
    if n == 0:
        return ('REG_ZERO', 0)
    t.regs[n] = None if value is None else value & MASK
    return (reg_name(n), t.regs[n])


def _known(*values):
    if None in values:
        raise Unmodelled('the program decides on a value the model does not know')


ALU = {
    'add': lambda a, b: a + b, 'sub': lambda a, b: a - b, 'and': lambda a, b: a & b,
    'or': lambda a, b: a | b, 'xor': lambda a, b: a ^ b, 'mul': lambda a, b: a * b,
    'sll': lambda a, b: a << (b & 63), 'srl': lambda a, b: a >> (b & 63),
    'sra': lambda a, b: sext(a, 64) >> (b & 63),
    'slt': lambda a, b: int(sext(a, 64) < sext(b, 64)), 'sltu': lambda a, b: int(a < b),
}
IMMEDIATE = {'addi': 'add', 'andi': 'and', 'ori': 'or', 'xori': 'xor', 'slti': 'slt',
             'sltiu': 'sltu', 'slli': 'sll', 'srli': 'srl', 'srai': 'sra'}
SHIFTS = ('slli', 'srli', 'srai')
CONDS = {
    'beq': lambda a, b: a == b, 'bne': lambda a, b: a != b,
    'blt': lambda a, b: sext(a, 64) < sext(b, 64), 'bge': lambda a, b: sext(a, 64) >= sext(b, 64),
    'bltu': lambda a, b: a < b, 'bgeu': lambda a, b: a >= b,
}
LOADS = {'lb': (1, True), 'lbu': (1, False), 'lh': (2, True), 'lhu': (2, False),
         'lw': (4, True), 'lwu': (4, False), 'ld': (8, False)}
STORES = {'sb': 1, 'sh': 2, 'sw': 4, 'sd': 8}
AMOS = {'amoadd': ALU['add'], 'amoand': ALU['and'], 'amoor': ALU['or'], 'amoxor': ALU['xor'],
        'amoswap': lambda a, b: b}


def _binary(f, rd, ra, value_of_b):
    def run(m, t):
        a, b = _read(t, ra), value_of_b(t)
        return effect(dsts=[_write(t, rd, None if None in (a, b) else f(a, b))])
    return run


def small(rd, value):
    """rd = a constant of SMALL: one instruction, which a program may write over another."""
    return [Inst('addi x%d, x0, %d' % (rd, value),
                 _binary(ALU['add'], rd, 0, lambda t: value & MASK))]


def offset(rd, base, off):
    return [Inst('addi x%d, x%d, %d' % (rd, base, off),
                 _binary(ALU['add'], rd, base, lambda t: off & MASK))]


def _upper(rd, value_of):
    def run(m, t):
        return effect(dsts=[_write(t, rd, sext((value_of(m) + 0x800) >> 12 << 12, 32))])
    return run


def _lower(rd, value_of):
    def run(m, t):
        return effect(dsts=[_write(t, rd, _read(t, rd) + sext(value_of(m), 12))])
    return run


# An instruction says its text and what it does; where it lies and how long it is are the
# linked program's to say.
# PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
# names the bytes that executed"
def number(rd, value):
    """rd = a constant of thirty-two bits."""
    return [Inst('lui x%d, %d' % (rd, (value + 0x800) >> 12 & 0xfffff),
                 _upper(rd, lambda m: value)),
            Inst('addi x%d, x%d, %d' % (rd, rd, sext(value, 12)), _lower(rd, lambda m: value))]


def address(rd, symbol, off=0):
    """rd = the address of a symbol of the program, as the linker resolves it."""
    where = '%s+%d' % (symbol, off)
    return [Inst('lui x%d, %%hi(%s)' % (rd, where),
                 _upper(rd, lambda m: m.symbols[symbol] + off)),
            Inst('addi x%d, x%d, %%lo(%s)' % (rd, rd, where),
                 _lower(rd, lambda m: m.symbols[symbol] + off))]


def stack(symbol):
    """Stand the thread on the stack that ends at a symbol."""
    return address(2, symbol)


def compute(rng, rd, ra, rb):
    """One arithmetic or logic instruction, of two registers or of a register and a constant."""
    if rng.random() < 0.5:
        op = rng.choice(sorted(ALU))
        return [Inst('%s x%d, x%d, x%d' % (op, rd, ra, rb),
                     _binary(ALU[op], rd, ra, lambda t: _read(t, rb)))]
    op = rng.choice(sorted(IMMEDIATE))
    imm = rng.randrange(64) if op in SHIFTS else rng.randrange(-2048, 2048)
    return [Inst('%s x%d, x%d, %d' % (op, rd, ra, imm),
                 _binary(ALU[IMMEDIATE[op]], rd, ra, lambda t: imm & MASK))]


# PLAN 02 §1.2: "One access per architectural access, with its true address and size"
def _load(kind, rd, base, off):
    size, signed = LOADS[kind]

    def run(m, t):
        addr = (_read(t, base) + off) & MASK
        datum = m.load(addr, size)
        value = sext(datum, 8 * size) if signed and datum is not None else datum
        return effect(dsts=[_write(t, rd, value)], loads=[Access(addr, size, datum)])
    return Inst('%s x%d, %d(x%d)' % (kind, rd, off, base), run)


def _store(kind, rs, base, off):
    size = STORES[kind]

    def run(m, t):
        addr, value = (_read(t, base) + off) & MASK, _read(t, rs)
        datum = None if value is None else value & ((1 << 8 * size) - 1)
        m.store(addr, size, datum)
        return effect(stores=[Access(addr, size, datum)])
    return Inst('%s x%d, %d(x%d)' % (kind, rs, off, base), run)


def load(rng, rd, base, slot):
    """A load of a random size and extension from the doubleword `slot` above the base."""
    kind = rng.choice(sorted(LOADS))
    size = LOADS[kind][0]
    return [_load(kind, rd, base, 8 * slot + size * rng.randrange(8 // size))]


def store(rng, rs, base, slot):
    kind = rng.choice(sorted(STORES))
    size = STORES[kind]
    return [_store(kind, rs, base, 8 * slot + size * rng.randrange(8 // size))]


def load_pointer(rd, base, off):
    return [_load('ld', rd, base, off)]


# PLAN 02 §2: "The direction is the one that executed, never inferred from the successor"
def _branch(cond, ra, rb, label):
    def run(m, t):
        a, b = _read(t, ra), _read(t, rb)
        _known(a, b)
        taken = CONDS[cond](a, b)
        return effect(outcome=(taken, m.symbols[label] if taken else t.next))
    return Inst('%s x%d, x%d, %s' % (cond, ra, rb, label), run)


def branch(rng, ra, rb, label):
    return [_branch(rng.choice(sorted(CONDS)), ra, rb, label)]


def count_down(reg, label):
    """reg -= 1, and back to the label while it is not zero."""
    return offset(reg, reg, -1) + [_branch('bne', reg, 0, label)]


def _jal(rd, label):
    def run(m, t):
        return effect(dsts=[_write(t, rd, t.next)], outcome=(True, m.symbols[label]))
    return Inst('jal x%d, %s' % (rd, label), run)


def _jalr(rd, rs):
    def run(m, t):
        target = _read(t, rs)
        _known(target)
        return effect(dsts=[_write(t, rd, t.next)], outcome=(True, target & ~1 & MASK))
    return Inst('jalr x%d, x%d, 0' % (rd, rs), run)


def jump(label):
    return [_jal(0, label)]


def call(label):
    return [_jal(1, label)]


def ret():
    return [_jalr(0, 1)]


def call_reg(rs):
    return [_jalr(1, rs)]


def jump_reg(rs):
    return [_jalr(0, rs)]


# PLAN 02 §1.5: "a load- or store-exclusive is a load or a store, each flagged atomic"
def _lr(rd, ra, size):
    def run(m, t):
        addr = _read(t, ra)
        datum = m.load(addr, size)
        t.reservation = addr
        return effect(dsts=[_write(t, rd, sext(datum, 8 * size))],
                      loads=[Access(addr, size, datum)])
    return Inst('lr.%s x%d, (x%d)' % ('wd'[size == 8], rd, ra), run)


# PLAN 02 §1.5: "A store-exclusive that fails writes its status and performs no store."
def _sc(rd, rs, ra, size):
    def run(m, t):
        addr, held = _read(t, ra), t.reservation
        t.reservation = None
        if held != addr:
            return effect(dsts=[_write(t, rd, 1)])
        datum = _read(t, rs) & ((1 << 8 * size) - 1)
        m.store(addr, size, datum)
        return effect(dsts=[_write(t, rd, 0)], stores=[Access(addr, size, datum)])
    return Inst('sc.%s x%d, x%d, (x%d)' % ('wd'[size == 8], rd, rs, ra), run)


# PLAN 02 §1.5: "an atomic read-modify-write is its arithmetic operation"
def _amo(op, rd, rs, ra, size):
    def run(m, t):
        addr = _read(t, ra)
        old = m.load(addr, size)
        new = AMOS[op](sext(old, 8 * size) & MASK, _read(t, rs)) & ((1 << 8 * size) - 1)
        m.store(addr, size, new)
        return effect(dsts=[_write(t, rd, sext(old, 8 * size))],
                      loads=[Access(addr, size, old)], stores=[Access(addr, size, new)])
    return Inst('%s.%s x%d, x%d, (x%d)' % (op, 'wd'[size == 8], rd, rs, ra), run)


def atomics(rng, addr, regs):
    """A reserved load and its store, a store with no reservation (it fails), and an atomic
    read-modify-write, on the word or doubleword at the address in `addr`."""
    size = rng.choice((4, 8))
    a, b, c = rng.sample(regs, 3)
    return [_lr(a, addr, size), _sc(b, c, addr, size), _sc(b, c, addr, size),
            _amo(rng.choice(sorted(AMOS)), a, c, addr, size)]


def patch(site, donor, scratch):
    """Copy the instruction at the address in `donor` over the one at the address in `site`."""
    return [_load('lw', scratch, donor, 0), _store('sw', scratch, site, 0),
            Inst('fence.i', lambda m, t: effect())]


def _sys_write(m, t):
    count = _read(t, 12)
    m.output += m.raw(_read(t, 11), count)
    return count


# PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
def _sys_clone(m, t):
    child = dict(t.regs)
    child[10], child[2] = 0, _read(t, 11)
    m.spawn(t.next, child)
    tid = m.pid + len(m.threads) - 1    # -pid names the threads in the order they are made
    m.store(_read(t, 12), 4, tid)
    return tid


def _sys_futex(m, t):
    # The wait ends when the thread waited for has exited, which clears the word; whether the
    # call slept or found the word already cleared is the host's timing, so its result is not
    # a value the model knows.
    m.store(_read(t, 10), 4, 0)
    return None


# PLAN 02 §3.4: "Delivery changes the PC, stack pointer and argument registers and starts the
# handler"
def _delivered(t, signal, handler):
    """The registers a handler starts with: the signal, where the frame holds what the system
    says of it and the state interrupted, and a return to code of the system's own."""
    sp = _read(t, 2)
    frame = Within(sp - FRAMES, sp)
    return {1: Within(1, 1 << 63), 2: Within(sp - FRAMES, sp, 16), 10: signal, 11: frame,
            12: frame}


SIGSET = 8                              # the bytes of a signal set
SIGNAL_CALLS = {signals.ACTION: 134, signals.PROTECT: 226, signals.TELL: 131,
                signals.RETURN: 139}

SYSCALLS = {64: _sys_write, 98: _sys_futex, 220: _sys_clone,
            **signals.calls(SIGNAL_CALLS, lambda t, k: _read(t, 10 + k), lambda t: _read(t, 10),
                            8, 0, _delivered)}
EXITS = (93, 94)                        # exit, exit_group


# PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote) are
# recorded as the syscall's destinations"
def _ecall(m, t):
    call = _read(t, 17)
    if call in EXITS:
        return effect(exits=True)
    if call not in SYSCALLS:
        raise Unmodelled('system call %s' % call)
    return effect(dsts=[_write(t, 10, SYSCALLS[call](m, t))], outcome=(False, t.next))


def _syscall(call):
    return small(17, call) + [Inst('ecall', _ecall)]


def write_call(symbol, length):
    return small(10, 1) + address(11, symbol) + small(12, length) + _syscall(64)


# PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote) are
# recorded as the syscall's destinations"
def system(name, *args):
    """A call the program makes for its signals; an argument is a number or a symbol."""
    out = []
    for k, arg in enumerate(args):
        out += address(10 + k, arg) if isinstance(arg, str) else number(10 + k, arg)
    return out + _syscall(SIGNAL_CALLS[name])


# PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a fixup, a
# signal, another task) still ends its level"
def sigaction(signal, handler):
    """struct sigaction: the handler, SA_SIGINFO and SA_NODEFER, and no signal blocked: the
    signal may come again behind a handler left for good."""
    return ['    .quad %s, 0x40000004, 0' % handler]


# PLAN 02 §3.4: "`sigreturn` restores the interrupted state. Both are the OS's doing."
def signal_entry():
    return []                           # no computation of this ISA's uses the stack


def signal_return(signal):
    return _syscall(SIGNAL_CALLS[signals.RETURN])


def exit_process():
    return small(10, 0) + _syscall(94)


def exit_thread():
    return small(10, 0) + _syscall(93)


def spawn(child, stack, tid):
    """Start a thread at the label `child` on the stack at `stack`; its id is kept, and written
    by the system to the word at `tid`, which is cleared when the thread exits."""
    return (number(10, CLONE_FLAGS) + address(11, stack) + address(12, tid) + small(13, 0) +
            address(14, tid) + _syscall(220) + [_branch('beq', 10, 0, child)] +
            offset(KEPT_TID, 10, 0))


def join(tid, again):
    """Wait until the thread whose id the word at `tid` holds has exited; `again` labels the
    first instruction."""
    return (address(10, tid) + small(11, 0) + offset(12, KEPT_TID, 0) + small(13, 0) +
            _syscall(98) + address(WORD, tid) + [_load('lw', WORD, WORD, 0)] +
            [_branch('bne', WORD, 0, again)])
