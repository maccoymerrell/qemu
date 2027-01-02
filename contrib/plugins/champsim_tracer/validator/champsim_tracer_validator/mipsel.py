#
# ChampSim Tracer validator: MIPS (MIPS32 release 2, o32, little-endian, user mode)
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# What the generator needs of an ISA, for MIPS: the instructions it builds programs from, each
# with its assembly text and with what it does on the model machine, written from the MIPS32
# architecture; the registers it may use; and how the trace names a register.  A branch or jump
# comes with its delay slot, which this module writes behind it: the slot executes before
# control goes where the branch decided, and a branch-likely that is not taken annuls it.
# PLAN 02 §2: "The slot is part of the branch's block, recorded in the order [branch,
# slot] with real PCs. A not-taken branch-likely annuls its slot: the slot is never recorded."

from . import signals
from .machine import FRAMES, ILL, SEGV, Access, Fault, Inst, Unmodelled, Within, effect

NAME = 'mipsel'
TRACE_ISA = 4                           # the header's isa (reference.rst, "ISA identifiers")
TOOL = 'mipsel-linux-gnu-'
# The o32 ABI on a MIPS32 release 2 core, which qemu-mipsel's default core is, and no
# position-independent code.  The entry is named, the linker's own being __start; the text
# segment starts at its own page, not at address 0 with the file's headers; and the assembler
# puts no SYNC of its own before an LL (its Loongson-3 workaround).
CC_FLAGS = ['-march=mips32r2', '-mabi=32', '-EL', '-mno-abicalls', '-fno-pic',
            '-Wa,-mno-fix-loongson3-llsc', '-Wl,-e,_start', '-Wl,-z,max-page-size=4096']
# The assembler fills no delay slot, reorders nothing, takes no register for itself and
# expands no macro: the program is the instructions written.
PROLOGUE = '    .set noreorder\n    .set noat\n    .set nomacro\n'

# PLAN 02 §9.3: "integer flags register, x86 (EFLAGS) and AArch64 (NZCV); RISC-V and MIPS have
# none, so no byte."
HAS_FLAGS = False
# PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path alike"
HAS_SELFLOOP = False                    # no REP string and no MOPS instruction on this ISA
# PLAN 02 §2: "A fault in a slot re-executes the branch: neither retires, and the entry's range
# ends before the branch."
HAS_SLOT = True
# PLAN 02 §9.4: "wherever its registers change with no instruction to show it"
HAS_ANSWERED_PAGE = False               # no page the system answers a call into

WIDTH = (1 << 32) - 1                   # a register's bits

# The registers a program computes in ($30 among them, the frame pointer the trace names), its
# memory base, its loop counter and its pointer: $at is the assembler's, v0 and a0-a3 carry a
# system call, k0 and k1 are the kernel's, and $31 is the link.
SCRATCH = [8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 30]
BASE, COUNTER, POINTER, SITE, DONOR = 16, 17, 18, 19, 20
KEPT_TID, WORD = 21, 22
SMALL = range(-32768, 32768)            # the constants one instruction sets a register to

CLONE_FLAGS = 0x350f00                  # VM FS FILES SIGHAND THREAD SYSVSEM PARENT_SETTID
#                                         CHILD_CLEARTID: a thread, its id written and cleared


def sext(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`; the
# architected `SP`, `LR`, frame pointer → their singletons)"
def reg_name(n):
    return {0: 'REG_ZERO', 29: 'REG_SP', 30: 'REG_FP_REG', 31: 'REG_LR'}.get(n, 'REG_GPR%d' % n)


def initial_registers():
    """The registers a process starts with under qemu-user: its stack pointer, and zeroes."""
    regs = {n: 0 for n in range(1, 32)}
    regs[29] = None
    return regs


def _read(t, n):
    return 0 if n == 0 else t.regs[n]


# PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register the architecture
# names, so a read or write of it is recorded"
def _write(t, n, value):
    if n == 0:
        return ('REG_ZERO', 0)
    t.regs[n] = None if value is None else value & WIDTH
    return (reg_name(n), t.regs[n])


def _known(*values):
    if None in values:
        raise Unmodelled('the program decides on a value the model does not know')


# The register forms; a variable shift moves its first source by the second.
ALU = {
    'addu': lambda a, b: a + b, 'subu': lambda a, b: a - b, 'and': lambda a, b: a & b,
    'or': lambda a, b: a | b, 'xor': lambda a, b: a ^ b, 'nor': lambda a, b: ~(a | b),
    'slt': lambda a, b: int(sext(a, 32) < sext(b, 32)), 'sltu': lambda a, b: int(a < b),
    'sllv': lambda a, b: a << (b & 31), 'srlv': lambda a, b: a >> (b & 31),
    'srav': lambda a, b: sext(a, 32) >> (b & 31),
}
# The immediate forms: the operation, and how the immediate becomes an operand (sign-extended,
# zero-extended, or a shift amount).
IMMEDIATE = {'addiu': ('addu', 's'), 'slti': ('slt', 's'), 'sltiu': ('sltu', 's'),
             'andi': ('and', 'z'), 'ori': ('or', 'z'), 'xori': ('xor', 'z'),
             'sll': ('sllv', 'a'), 'srl': ('srlv', 'a'), 'sra': ('srav', 'a')}
IMMEDIATES = {'s': range(-32768, 32768), 'z': range(65536), 'a': range(32)}
# The branch tests: how many registers each compares, and the comparison.
TESTS = {
    'beq': (2, lambda a, b: a == b), 'bne': (2, lambda a, b: a != b),
    'blez': (1, lambda a, b: sext(a, 32) <= 0), 'bgtz': (1, lambda a, b: sext(a, 32) > 0),
    'bltz': (1, lambda a, b: sext(a, 32) < 0), 'bgez': (1, lambda a, b: sext(a, 32) >= 0),
}
LOADS = {'lb': (1, True), 'lbu': (1, False), 'lh': (2, True), 'lhu': (2, False),
         'lw': (4, False)}
STORES = {'sb': 1, 'sh': 2, 'sw': 4}


def _binary(f, rd, ra, value_of_b):
    def run(m, t):
        a, b = _read(t, ra), value_of_b(t)
        return effect(dsts=[_write(t, rd, None if None in (a, b) else f(a, b))])
    return run


def small(rd, value):
    """rd = a constant of SMALL: one instruction, which a program may write over another."""
    return [Inst('addiu $%d, $0, %d' % (rd, value),
                 _binary(ALU['addu'], rd, 0, lambda t: value & WIDTH))]


def offset(rd, base, off):
    return [Inst('addiu $%d, $%d, %d' % (rd, base, off),
                 _binary(ALU['addu'], rd, base, lambda t: off & WIDTH))]


# The upper half of an address, rounded for the sign-extended lower half added to it.
def _upper(rd, value_of):
    def run(m, t):
        return effect(dsts=[_write(t, rd, (value_of(m, t) + 0x8000) >> 16 << 16)])
    return run


def _lower(rd, value_of):
    def run(m, t):
        return effect(dsts=[_write(t, rd, _read(t, rd) + sext(value_of(m, t), 16))])
    return run


# An instruction says its text and what it does; where it lies and how long it is are the
# linked program's to say.
# PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
# names the bytes that executed"
def number(rd, value):
    """rd = a constant of thirty-two bits."""
    return [Inst('lui $%d, %d' % (rd, value >> 16 & 0xffff),
                 lambda m, t: effect(dsts=[_write(t, rd, value >> 16 << 16)])),
            Inst('ori $%d, $%d, %d' % (rd, rd, value & 0xffff),
                 _binary(ALU['or'], rd, rd, lambda t: value & 0xffff))]


def address(rd, symbol, off=0):
    """rd = the address of a symbol of the program, as the linker resolves it."""
    where = '%s+%d' % (symbol, off)
    return [Inst('lui $%d, %%hi(%s)' % (rd, where),
                 _upper(rd, lambda m, t: m.symbols[symbol] + off)),
            Inst('addiu $%d, $%d, %%lo(%s)' % (rd, rd, where),
                 _lower(rd, lambda m, t: m.symbols[symbol] + off))]


def stack(symbol):
    """Stand the thread on the stack that ends at a symbol."""
    return address(29, symbol)


def compute(rng, rd, ra, rb):
    """One arithmetic or logic instruction, of two registers or of a register and a constant."""
    if rng.random() < 0.5:
        op = rng.choice(sorted(ALU))
        return [Inst('%s $%d, $%d, $%d' % (op, rd, ra, rb),
                     _binary(ALU[op], rd, ra, lambda t: _read(t, rb)))]
    op = rng.choice(sorted(IMMEDIATE))
    alu, kind = IMMEDIATE[op]
    imm = rng.choice(IMMEDIATES[kind])
    return [Inst('%s $%d, $%d, %d' % (op, rd, ra, imm),
                 _binary(ALU[alu], rd, ra, lambda t: imm & WIDTH))]


# PLAN 02 §1.2: "One access per architectural access, with its true address and size"
def _load(kind, rd, base, off):
    size, signed = LOADS[kind]

    def run(m, t):
        addr = (_read(t, base) + off) & WIDTH
        datum = m.load(addr, size)
        value = sext(datum, 8 * size) if signed and datum is not None else datum
        return effect(dsts=[_write(t, rd, value)], loads=[Access(addr, size, datum)])
    return Inst('%s $%d, %d($%d)' % (kind, rd, off, base), run)


def _store(kind, rs, base, off):
    size = STORES[kind]

    def run(m, t):
        addr, value = (_read(t, base) + off) & WIDTH, _read(t, rs)
        datum = None if value is None else value & ((1 << 8 * size) - 1)
        m.store(addr, size, datum)
        return effect(stores=[Access(addr, size, datum)])
    return Inst('%s $%d, %d($%d)' % (kind, rs, off, base), run)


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
    return [_load('lw', rd, base, off)]


# The encoding of NOP is a shift of $zero into $zero: a write of the zero register.
def _nop():
    return Inst('nop', lambda m, t: effect(dsts=[_write(t, 0, 0)]))


# PLAN 02 §2: "A not-taken branch-likely annuls its slot: the slot is never recorded."
# PLAN 02 §2: "The direction is the one that executed, never inferred from the successor"
def _branch(test, likely, ra, rb, label):
    """A conditional branch; not taken, control goes to the instruction behind its slot, and a
    branch-likely annuls the slot."""
    count, holds = TESTS[test]

    def run(m, t):
        a, b = _read(t, ra), _read(t, rb)
        _known(a, b)
        taken = holds(a, b)
        return effect(outcome=(taken, m.symbols[label] if taken else t.pc + 8),
                      slot=taken or not likely)
    operands = '$%d, $%d' % (ra, rb) if count == 2 else '$%d' % ra
    return Inst('%s%s %s, %s' % (test, 'l' if likely else '', operands, label), run)


def branch(rng, ra, rb, label):
    """A conditional branch, a branch-likely as often as not, with an instruction of the
    program's computation in its slot."""
    test, likely = rng.choice(sorted(TESTS)), rng.random() < 0.5
    rd, rs, rt = (rng.choice(SCRATCH) for _ in range(3))
    return [_branch(test, likely, ra, rb if TESTS[test][0] == 2 else 0, label)] + \
        compute(rng, rd, rs, rt)


def count_down(reg, label):
    """reg -= 1, and back to the label while it is not zero."""
    return offset(reg, reg, -1) + [_branch('bne', False, reg, 0, label), _nop()]


def _to(text, link, target_of):
    """A jump: to where target_of says; with a link, $31 = the instruction behind its slot."""
    def run(m, t):
        target = target_of(m, t)
        _known(target)
        dsts = [_write(t, 31, t.pc + 8)] if link else []
        return effect(dsts=dsts, outcome=(True, target), slot=True)
    return Inst(text, run)


def jump(label):
    return [_to('j %s' % label, False, lambda m, t: m.symbols[label]), _nop()]


def call(label):
    return [_to('jal %s' % label, True, lambda m, t: m.symbols[label]), _nop()]


def ret():
    return jump_reg(31)


def call_reg(rs):
    return [_to('jalr $31, $%d' % rs, True, lambda m, t: _read(t, rs)), _nop()]


def jump_reg(rs):
    return [_to('jr $%d' % rs, False, lambda m, t: _read(t, rs)), _nop()]


# PLAN 02 §1.5: "a load- or store-exclusive is a load or a store, each flagged atomic"
def _ll(rd, ra):
    def run(m, t):
        addr = _read(t, ra)
        datum = m.load(addr, 4)
        t.reservation = addr
        return effect(dsts=[_write(t, rd, datum)], loads=[Access(addr, 4, datum)])
    return Inst('ll $%d, 0($%d)' % (rd, ra), run)


# PLAN 02 §1.5: "A store-exclusive that fails writes its status and performs no store."
def _sc(rt, ra):
    def run(m, t):
        addr, held = _read(t, ra), t.reservation
        t.reservation = None
        if held != addr:
            return effect(dsts=[_write(t, rt, 0)])
        datum = _read(t, rt)
        m.store(addr, 4, datum)
        return effect(dsts=[_write(t, rt, 1)], stores=[Access(addr, 4, datum)])
    return Inst('sc $%d, 0($%d)' % (rt, ra), run)


def atomics(rng, addr, regs):
    """A read-modify-write of the word at the address in `addr` (the linked load, an addition,
    the conditional store), and a conditional store with no link (it fails)."""
    a, b, c = rng.sample(regs, 3)
    return ([_ll(a, addr)] + [Inst('addu $%d, $%d, $%d' % (b, a, c),
                                   _binary(ALU['addu'], b, a, lambda t: _read(t, c)))] +
            [_sc(b, addr), _sc(c, addr)])


# PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB
# maintenance operation by address carry a synthesized effective address"
def _synci(rs):
    """The instruction cache made to hold what the data cache holds of a line: the address,
    and no datum."""
    return Inst('synci 0($%d)' % rs,
                lambda m, t: effect(loads=[Access(_read(t, rs) & WIDTH, 0, None)]))


def patch(site, donor, scratch):
    """Copy the instruction at the address in `donor` over the one at the address in `site`,
    and do what the architecture asks before the new one is executed: the instruction cache
    is made to hold the line (SYNCI), the store is waited for (SYNC), and the instruction
    hazard is cleared by a jump with a hazard barrier, here to the instruction behind its
    slot (the assembler's `.` is the address of the instruction it is written in)."""
    return [_load('lw', scratch, donor, 0), _store('sw', scratch, site, 0), _synci(site),
            Inst('sync', lambda m, t: effect()),
            Inst('lui $%d, %%hi(.+16)' % scratch, _upper(scratch, lambda m, t: t.pc + 16)),
            Inst('addiu $%d, $%d, %%lo(.+12)' % (scratch, scratch),
                 _lower(scratch, lambda m, t: t.pc + 12)),
            _to('jr.hb $%d' % scratch, False, lambda m, t: _read(t, scratch)), _nop()]


def _sys_write(m, t):
    count = _read(t, 6)
    m.output += m.raw(_read(t, 5), count)
    return count


# PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
def _sys_clone(m, t):
    child = dict(t.regs)
    child[2], child[7], child[29] = 0, 0, _read(t, 5)
    m.spawn(t.next, child)
    tid = m.pid + len(m.threads) - 1    # -pid names the threads in the order they are made
    m.store(_read(t, 6), 4, tid)
    return tid


def _sys_futex(m, t):
    # The wait ends when the thread waited for has exited, which clears the word; whether the
    # call slept or found the word already cleared is the host's timing, so neither its result
    # nor whether it failed is a value the model knows.
    m.store(_read(t, 4), 4, 0)
    return None


# The o32 system has two frames, each with its return: the one of SA_SIGINFO, which the first
# handler asks for, and the older one, which the second takes.
# PLAN 02 §3.4: "Delivery changes the PC, stack pointer and argument registers and starts the
# handler"
# PLAN 04 §2.3: "`do_sigreturn`/`do_rt_sigreturn` after the restore"
def _asks_info(signal):
    return signal == SEGV


def _delivered(t, signal, handler):
    """The registers a handler starts with: the signal, what the system says of it (in the
    older frame, nothing), where the frame holds the state interrupted, its own address in
    $25, and a return to code of the system's own."""
    sp = _read(t, 29)
    frame = Within(sp - FRAMES, sp)
    return {4: signal, 5: frame if _asks_info(signal) else 0, 6: frame, 25: handler,
            29: Within(sp - FRAMES, sp, 8), 31: Within(1, 1 << 31)}


SIGSET = 16                             # the bytes of a signal set
OLD_RETURN = 'sigreturn'
SIGNAL_CALLS = {signals.ACTION: 4194, signals.PROTECT: 4125, signals.TELL: 4266,
                signals.RETURN: 4193, OLD_RETURN: 4119}
RETURNS = (4193, 4119)                  # the calls that write no result of their own

SYSCALLS = {4004: _sys_write, 4238: _sys_futex, 4120: _sys_clone,
            **signals.calls(SIGNAL_CALLS, lambda t, k: _read(t, 4 + k), lambda t: _read(t, 2),
                            4, 4, _delivered)}
EXITS = (4001, 4246)                    # exit, exit_group


# PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote) are
# recorded as the syscall's destinations"
def _syscall_run(m, t):
    """The result in v0, and in a3 whether the call failed."""
    call = _read(t, 2)
    if call in EXITS:
        return effect(exits=True)
    if call not in SYSCALLS:
        raise Unmodelled('system call %s' % call)
    result = SYSCALLS[call](m, t)
    failed = _read(t, 7) if call in RETURNS else None if result is None else 0
    return effect(dsts=[_write(t, 2, result), _write(t, 7, failed)], outcome=(False, t.next))


def _syscall(call):
    return small(2, call) + [Inst('syscall', _syscall_run)]


def write_call(symbol, length):
    return small(4, 1) + address(5, symbol) + small(6, length) + _syscall(4004)


# PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote) are
# recorded as the syscall's destinations"
def system(name, *args):
    """A call the program makes for its signals; an argument is a number or a symbol."""
    out = []
    for k, arg in enumerate(args):
        out += address(4 + k, arg) if isinstance(arg, str) else number(4 + k, arg)
    return out + _syscall(SIGNAL_CALLS[name])


# PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a fixup, a
# signal, another task) still ends its level"
def sigaction(signal, handler):
    """struct sigaction: the flags, SA_NODEFER and SA_SIGINFO or not, the handler, no signal
    blocked, and the word the system leaves alone.  The signal may come again behind a handler
    left for good."""
    return ['    .word 0x%x, %s, 0, 0, 0, 0, 0'
            % (0x40000000 | (8 if _asks_info(signal) else 0), handler)]


# PLAN 02 §3.4: "`sigreturn` restores the interrupted state. Both are the OS's doing."
def signal_entry():
    return []                           # no computation of this ISA's uses the stack


def signal_return(signal):
    return _syscall(SIGNAL_CALLS[signals.RETURN if _asks_info(signal) else OLD_RETURN])


# PLAN 02 §2: "The slot is part of the branch's block, recorded in the order [branch,
# slot] with real PCs."
def jump_loading(label, rd, base):
    """A jump whose delay slot is a load."""
    return [jump(label)[0], _load('lw', rd, base, 0)]


# The word is a store of 64 bits, which a 32-bit processor has no instruction for.
# PLAN 02 §1.6: "The instruction is classified as illegal, with its length, in its block's
# template. It does not retire; the exception follows (§3.1)."
def jump_undefined(label):
    """A jump whose delay slot is no instruction."""
    def run(m, t):
        raise Fault(ILL)
    return [jump(label)[0], Inst('.word 0xfc000000', run)]


def exit_process():
    return small(4, 0) + _syscall(4246)


def exit_thread():
    return small(4, 0) + _syscall(4001)


def spawn(child, stack, tid):
    """Start a thread at the label `child` on the stack at `stack`; its id is kept, and written
    by the system to the word at `tid`, which is cleared when the thread exits.

    The o32 call is clone(flags, stack, parent's word, TLS, child's word): the four registers
    carry the first four (no TLS: the flags do not set one) and the fifth, the word the system
    clears at the thread's exit, is read from the caller's stack, 16 bytes above its pointer,
    past the home of the four.  The caller makes that frame and the parent takes it down."""
    return (number(4, CLONE_FLAGS) + address(5, stack) + address(6, tid) + small(7, 0) +
            offset(29, 29, -24) + [_store('sw', 6, 29, 16)] +
            _syscall(4120) + [_branch('beq', False, 2, 0, child), _nop()] +
            offset(29, 29, 24) + offset(KEPT_TID, 2, 0))


def join(tid, again):
    """Wait until the thread whose id the word at `tid` holds has exited; `again` labels the
    first instruction.  The o32 futex call has six arguments and the system reads the fifth
    and sixth from the caller's stack, as clone's fifth: the caller makes the frame."""
    return (address(4, tid) + small(5, 0) + offset(6, KEPT_TID, 0) + small(7, 0) +
            offset(29, 29, -24) + _syscall(4238) + offset(29, 29, 24) +
            address(WORD, tid) + [_load('lw', WORD, WORD, 0)] +
            [_branch('bne', False, WORD, 0, again), _nop()])
