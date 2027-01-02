#
# ChampSim Tracer validator: x86-64 (user mode)
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The instructions a program is built from on x86-64, each with its assembly text (AT&T) and
# with what it does on the model machine, written from the architecture's definition: the
# result, the six status flags (those an instruction leaves undefined are bits the model does
# not know), the registers a narrow write keeps, and every access.  Two things are the
# trace's own convention and are stated here as the trace has them: the order an
# instruction's destinations are named in, and the order of the two reads of CMPS, which the
# architecture does not fix.
# PLAN 04 §7: "x86-64, AArch64 and MIPS then each repeat M1–M2 against their own sources"

import collections

from . import signals
from .machine import (FRAMES, MASK, RETURN, Access, Inst, Partial, Unmodelled, Within,
                      effect)

NAME = 'x86_64'
TRACE_ISA = 1                           # the header's isa (reference.rst, "ISA identifiers")
TOOL = ''
CC_FLAGS = ['-no-pie']
PROLOGUE = ''

# PLAN 02 §9.3: "integer flags register, x86 (EFLAGS) and AArch64 (NZCV); RISC-V and MIPS have
# none, so no byte."
HAS_FLAGS = True
# PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path alike"
HAS_SELFLOOP = True
# PLAN 02 §2: "A fault in a slot re-executes the branch: neither retires, and the entry's range
# ends before the branch."
HAS_SLOT = False                        # no branch of this ISA has a delay slot
# PLAN 02 §9.4: "wherever its registers change with no instruction to show it"
HAS_ANSWERED_PAGE = True                # Linux's vsyscall page, which holds no code to run
GETTIMEOFDAY = -0xa00000                # its first entry point

NAMES = {
    8: 'rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15'.split(),
    4: 'eax ecx edx ebx esp ebp esi edi r8d r9d r10d r11d r12d r13d r14d r15d'.split(),
    2: 'ax cx dx bx sp bp si di r8w r9w r10w r11w r12w r13w r14w r15w'.split(),
    1: 'al cl dl bl spl bpl sil dil r8b r9b r10b r11b r12b r13b r14b r15b'.split(),
}
SUFFIX = {1: 'b', 2: 'w', 4: 'l', 8: 'q'}
SIZES = (1, 2, 4, 8)
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
FLAGS = 16                              # EFLAGS, beside the sixteen registers

# The registers a program computes in, its memory base, its loop counter and its pointer.  A
# system call takes its arguments in rdi, rsi, rdx, r10 and r8 and writes rax, rcx and r11;
# a string instruction counts in rcx and points with rsi and rdi.
SCRATCH = [RDX, RBX, RBP, 8, 9, 10]
BASE, COUNTER, POINTER, SITE, DONOR = 15, 14, 12, RDI, RSI
KEPT_TID, WORD = 13, 11
SMALL = range(-2048, 2048)              # the constants one instruction sets a register to

CLONE_FLAGS = 0x350f00                  # VM FS FILES SIGHAND THREAD SYSVSEM PARENT_SETTID
#                                         CHILD_CLEARTID: a thread, its id written and cleared

CF, PF, AF, ZF, SF, OF = 0x1, 0x4, 0x10, 0x40, 0x80, 0x800
STATUS = CF | PF | AF | ZF | SF | OF
RF = 0x10000
START_FLAGS = 0x202                     # bit 1, which is always set, and IF

# PLAN 04 §3.10: "`METAFLAGS` from the `FLAGS`-role destination's value by the per-ISA bit map
# of reference.rst"
CANONICAL = {'CST_METAFLAGS_Z': ZF, 'CST_METAFLAGS_N': SF, 'CST_METAFLAGS_C': CF,
             'CST_METAFLAGS_V': OF, 'CST_METAFLAGS_P': PF}

Reg = collections.namedtuple('Reg', 'n')
Imm = collections.namedtuple('Imm', 'value')
Mem = collections.namedtuple('Mem', 'base off')     # off(%base)


def _mask(size):
    return (1 << 8 * size) - 1


def sext(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`; the
# architected `SP`, `LR`, frame pointer → their singletons)"
def reg_name(n):
    return {RSP: 'REG_SP', RBP: 'REG_FP_REG', FLAGS: 'REG_FLAGS'}.get(n, 'REG_GPR%d' % n)


def initial_registers():
    """The registers a process starts with under qemu-user: its stack pointer, and zeroes."""
    regs = {n: 0 for n in range(16)}
    regs[RSP] = None
    regs[FLAGS] = Partial(START_FLAGS, MASK)
    return regs


def _known(*values):
    if None in values:
        raise Unmodelled('the program decides on a value the model does not know')


def _get(t, n, size=8):
    value = t.regs[n]
    return None if value is None else value & _mask(size)


# PLAN 02 §1.1: "A narrow write (`AL`, a `W` register, one lane) is the same register as the wide
# one, with the extent written recorded"
def _put(t, n, value, size=8):
    """Write the low `size` bytes of a register: four clear its upper half, one and two keep
    the rest of it."""
    old = t.regs[n]
    if value is None or (size < 4 and old is None):
        t.regs[n] = None
    elif size < 4:
        t.regs[n] = old & ~_mask(size) | value & _mask(size)
    else:
        t.regs[n] = value & _mask(size)
    return (reg_name(n), t.regs[n])


# PLAN 02 §1.1: "flags an ALU operation sets are written even when no later instruction consumes
# them"
def _flags(t, value, written, undefined=0):
    """EFLAGS after an instruction that writes the status flags `written` as `value` has them
    (None: from operands the model does not know) and leaves `undefined` undefined."""
    old = t.regs[FLAGS]
    if value is None:
        written, undefined, value = 0, written | undefined, 0
    t.regs[FLAGS] = Partial(old.value & ~(written | undefined) | value & written,
                            old.known & ~undefined | written)
    return (reg_name(FLAGS), t.regs[FLAGS])


def _flag(t, bits):
    """The status flags `bits` as they stand; None where one of them is not known."""
    flags = t.regs[FLAGS]
    return None if bits & ~flags.known else flags.value & bits


def _text(o, size):
    if isinstance(o, Reg):
        return '%' + NAMES[size][o.n]
    if isinstance(o, Imm):
        return '$%d' % o.value
    return '%d(%%%s)' % (o.off, NAMES[8][o.base])


def _addr(t, o):
    base = _get(t, o.base)
    _known(base)
    return (base + o.off) & MASK


# PLAN 02 §1.2: "One access per architectural access, with its true address and size"
def _fetch(m, t, o, size):
    """An operand's value on `size` bytes, and the load that brought it where one did."""
    if isinstance(o, Imm):
        return o.value & _mask(size), []
    if isinstance(o, Reg):
        return _get(t, o.n, size), []
    addr = _addr(t, o)
    datum = m.load(addr, size)
    return datum, [Access(addr, size, datum)]


def _szp(res, bits):
    """SF, ZF and PF of a result: its sign, whether it is zero, the parity of its low byte."""
    even = bin(res & 0xff).count('1') % 2 == 0
    return (SF if res >> (bits - 1) else 0) | (ZF if res == 0 else 0) | (PF if even else 0)


def _add(a, b, carry, bits):
    full = a + b + carry
    res = full & ((1 << bits) - 1)
    over = ((a ^ res) & (b ^ res)) >> (bits - 1) & 1
    return res, (_szp(res, bits) | (CF if full >> bits else 0) |
                 (AF if (a ^ b ^ res) & 0x10 else 0) | (OF if over else 0))


def _sub(a, b, borrow, bits):
    res = (a - b - borrow) & ((1 << bits) - 1)
    over = ((a ^ b) & (a ^ res)) >> (bits - 1) & 1
    return res, (_szp(res, bits) | (CF if a < b + borrow else 0) |
                 (AF if (a ^ b ^ res) & 0x10 else 0) | (OF if over else 0))


def _logic(f):
    def op(a, b, carry, bits):
        res = f(a, b)
        return res, _szp(res, bits)     # CF and OF are cleared
    return op


# An operation of two operands: what it computes, the status flags it writes and those it
# leaves undefined.  ADC and SBB read CF; CMP and TEST write the flags alone.
ALU = {
    'add': (lambda a, b, c, n: _add(a, b, 0, n), STATUS, 0),
    'adc': (_add, STATUS, 0),
    'sub': (lambda a, b, c, n: _sub(a, b, 0, n), STATUS, 0),
    'sbb': (_sub, STATUS, 0),
    'cmp': (lambda a, b, c, n: _sub(a, b, 0, n), STATUS, 0),
    'and': (_logic(lambda a, b: a & b), STATUS & ~AF, AF),
    'or': (_logic(lambda a, b: a | b), STATUS & ~AF, AF),
    'xor': (_logic(lambda a, b: a ^ b), STATUS & ~AF, AF),
    'test': (_logic(lambda a, b: a & b), STATUS & ~AF, AF),
}
CARRY_IN = ('adc', 'sbb')
COMPARES = ('cmp', 'test')
MODIFIES = sorted(set(ALU) - set(COMPARES))


def _binary(op, size, dst, src, lock=False):
    """dst = dst op src on `size` bytes; at most one of the two is in memory, and a destination
    in memory is read and written at one address."""
    f, written, undefined = ALU[op]

    def run(m, t):
        b, loads = _fetch(m, t, src, size)
        a, more = _fetch(m, t, dst, size)
        carry = _flag(t, CF) if op in CARRY_IN else 0
        res, value = (None, None) if None in (a, b, carry) else f(a, b, bool(carry), 8 * size)
        dsts, stores = [_flags(t, value, written, undefined)], []
        if op in COMPARES:
            pass
        elif isinstance(dst, Reg):
            dsts.append(_put(t, dst.n, res, size))
        else:
            m.store(more[0].addr, size, res)
            stores = [Access(more[0].addr, size, res)]
        return effect(dsts=dsts, loads=loads + more, stores=stores)
    return Inst('%s%s%s %s, %s' % ('lock ' if lock else '', op, SUFFIX[size],
                                    _text(src, size), _text(dst, size)), run)


def _shifted(op, a, count, bits):
    """(the result, the last bit shifted out, OF as a shift by one defines it)."""
    if op == 'shl':
        res = a << count & ((1 << bits) - 1)
        out = a >> (bits - count) & 1
        return res, out, (res >> (bits - 1)) ^ out
    if op == 'shr':
        return a >> count, a >> (count - 1) & 1, a >> (bits - 1)
    return sext(a, bits) >> count & ((1 << bits) - 1), sext(a, bits) >> (count - 1) & 1, 0


def _shift(op, size, n, count):
    """Shift a register by a constant that is not 0 and less than the operand's bits: OF is
    defined by a shift of one alone, AF by none."""
    bits = 8 * size
    written = STATUS & ~AF if count == 1 else STATUS & ~AF & ~OF
    undefined = STATUS & ~written

    def run(m, t):
        a = _get(t, n, size)
        if a is None:
            return effect(dsts=[_flags(t, None, written, undefined), _put(t, n, None, size)])
        res, out, over = _shifted(op, a, count, bits)
        value = _szp(res, bits) | (CF if out else 0) | (OF if over else 0)
        return effect(dsts=[_flags(t, value, written, undefined), _put(t, n, res, size)])
    return Inst('%s%s $%d, %s' % (op, SUFFIX[size], count, _text(Reg(n), size)), run)


def _imul(size, rd, rs):
    """rd = rd * rs, signed: CF and OF say the product did not fit; the other four are
    undefined."""
    bits = 8 * size

    def run(m, t):
        a, b = _get(t, rd, size), _get(t, rs, size)
        if None in (a, b):
            return effect(dsts=[_flags(t, None, STATUS), _put(t, rd, None, size)])
        full = sext(a, bits) * sext(b, bits)
        value = 0 if sext(full, bits) == full else CF | OF
        return effect(dsts=[_flags(t, value, CF | OF, STATUS & ~(CF | OF)),
                            _put(t, rd, full, size)])
    return Inst('imul%s %s, %s' % (SUFFIX[size], _text(Reg(rs), size), _text(Reg(rd), size)), run)


# NEG is 0 - a; INC and DEC are an addition and a subtraction of 1 that leave CF alone; NOT
# writes no flag.
UNARY = {
    'neg': (lambda a, n: _sub(0, a, 0, n), STATUS),
    'inc': (lambda a, n: _add(a, 1, 0, n), STATUS & ~CF),
    'dec': (lambda a, n: _sub(a, 1, 0, n), STATUS & ~CF),
    'not': (lambda a, n: (~a & ((1 << n) - 1), 0), 0),
}


def _unary(op, size, n):
    f, written = UNARY[op]

    def run(m, t):
        a = _get(t, n, size)
        res, value = (None, None) if a is None else f(a, 8 * size)
        dsts = [_flags(t, value, written)] if written else []
        return effect(dsts=dsts + [_put(t, n, res, size)])
    return Inst('%s%s %s' % (op, SUFFIX[size], _text(Reg(n), size)), run)


# A move: (the bytes read, the bytes of the register written, whether they are sign-extended).
MOVES = {
    'movb': (1, 1, False), 'movw': (2, 2, False), 'movl': (4, 4, False), 'movq': (8, 8, False),
    'movzbl': (1, 4, False), 'movzwl': (2, 4, False), 'movsbl': (1, 4, True),
    'movswl': (2, 4, True), 'movsbq': (1, 8, True), 'movswq': (2, 8, True),
    'movslq': (4, 8, True),
}
WHOLE = {1: 'movzbl', 2: 'movzwl', 4: 'movl', 8: 'movq'}    # a load that leaves no old byte


def _move(kind, rd, src):
    """rd = a register or a datum of memory, by one of the moves."""
    size, width, signed = MOVES[kind]

    def run(m, t):
        value, loads = _fetch(m, t, src, size)
        if signed and value is not None:
            value = sext(value, 8 * size)
        return effect(dsts=[_put(t, rd, value, width)], loads=loads)
    return Inst('%s %s, %s' % (kind, _text(src, size), _text(Reg(rd), width)), run)


def _store(size, rs, mem):
    def run(m, t):
        addr, datum = _addr(t, mem), _get(t, rs, size)
        m.store(addr, size, datum)
        return effect(stores=[Access(addr, size, datum)])
    return Inst('mov%s %s, %s' % (SUFFIX[size], _text(Reg(rs), size), _text(mem, size)), run)


def _lea(rd, text, value_of):
    """rd = an address the instruction computes and does not access."""
    def run(m, t):
        value = value_of(m, t)
        return effect(dsts=[_put(t, rd, value)])
    return Inst('leaq %s, %%%s' % (text, NAMES[8][rd]), run)


def small(rd, value):
    """rd = a constant of SMALL: one instruction of seven bytes, which a program may write
    over another."""
    return [Inst('movq $%d, %%%s' % (value, NAMES[8][rd]),
                 lambda m, t: effect(dsts=[_put(t, rd, value)]))]


def number(rd, value):
    """rd = a constant of thirty-two bits."""
    return [Inst('movl $%d, %%%s' % (value, NAMES[4][rd]),
                 lambda m, t: effect(dsts=[_put(t, rd, value, 4)]))]


def offset(rd, base, off):
    def value_of(m, t):
        value = _get(t, base)
        return None if value is None else value + off
    return [_lea(rd, '%d(%%%s)' % (off, NAMES[8][base]), value_of)]


def address(rd, symbol, off=0):
    """rd = the address of a symbol of the program, as the linker resolves it."""
    return [_lea(rd, '%s+%d(%%rip)' % (symbol, off), lambda m, t: m.symbols[symbol] + off)]


def stack(symbol):
    """Stand the thread on the stack that ends at a symbol: calls and returns use it."""
    return address(RSP, symbol)


# What a condition reads of the flags and whether it holds on them; each has its negation.
CONDS = {
    'o': (OF, lambda f: f & OF), 'b': (CF, lambda f: f & CF), 'e': (ZF, lambda f: f & ZF),
    'be': (CF | ZF, lambda f: f & (CF | ZF)), 's': (SF, lambda f: f & SF),
    'p': (PF, lambda f: f & PF), 'l': (SF | OF, lambda f: bool(f & SF) != bool(f & OF)),
    'le': (ZF | SF | OF, lambda f: f & ZF or bool(f & SF) != bool(f & OF)),
}
NEGATED = {'no': 'o', 'ae': 'b', 'ne': 'e', 'a': 'be', 'ns': 's', 'np': 'p', 'ge': 'l', 'g': 'le'}
CCS = sorted(CONDS) + sorted(NEGATED)


def _cond(t, cc):
    """Whether a condition holds; None where a flag it reads is not known."""
    bits, holds = CONDS[NEGATED.get(cc, cc)]
    flags = _flag(t, bits)
    return None if flags is None else bool(holds(flags)) != (cc in NEGATED)


# PLAN 02 §1.1: "A conditional move lists both sources and its destination even when the
# condition left the destination unchanged"
def _cmov(cc, size, rd, rs):
    """rd = rs where the condition holds; on four bytes the upper half is cleared either way."""
    def run(m, t):
        holds, a, b = _cond(t, cc), _get(t, rd, size), _get(t, rs, size)
        value = None if holds is None else b if holds else a
        return effect(dsts=[_put(t, rd, value, size)])
    return Inst('cmov%s %s, %s' % (cc, _text(Reg(rs), size), _text(Reg(rd), size)), run)


def _setcc(cc, rd):
    def run(m, t):
        holds = _cond(t, cc)
        return effect(dsts=[_put(t, rd, None if holds is None else int(holds), 1)])
    return Inst('set%s %s' % (cc, _text(Reg(rd), 1)), run)


def _push(rs):
    def run(m, t):
        addr, datum = _addr(t, Mem(RSP, -8)), _get(t, rs)
        m.store(addr, 8, datum)
        return effect(dsts=[_put(t, RSP, addr)], stores=[Access(addr, 8, datum)])
    return Inst('pushq %%%s' % NAMES[8][rs], run)


def _pop(rd):
    def run(m, t):
        addr = _addr(t, Mem(RSP, 0))
        datum = m.load(addr, 8)
        return effect(dsts=[_put(t, RSP, addr + 8), _put(t, rd, datum)],
                      loads=[Access(addr, 8, datum)])
    return Inst('popq %%%s' % NAMES[8][rd], run)


def _compare(ra, rb):
    return _binary('cmp', 8, Reg(ra), Reg(rb))


def _constant(rng, size):
    if size < 4 or rng.random() < 0.5:
        return rng.randrange(-128, 128)
    return rng.randrange(-1 << 31, 1 << 31)


def _scaled(rng, rd, ra, rb):
    scale, off = rng.choice((1, 2, 4, 8)), rng.randrange(-128, 128)

    def value_of(m, t):
        a, b = _get(t, ra), _get(t, rb)
        return None if None in (a, b) else a + b * scale + off
    return [_lea(rd, '%d(%%%s,%%%s,%d)' % (off, NAMES[8][ra], NAMES[8][rb], scale), value_of)]


# The forms a computation takes.  An operation of two operands works on its destination, so
# rd is given ra's value first where the form needs the three registers.
def _forms(rng, rd, ra, rb):
    size = rng.choice(SIZES)
    wide = rng.choice((2, 4, 8))
    copy = _move('movq', rd, Reg(ra))
    return [
        lambda: [copy, _binary(rng.choice(sorted(ALU)), size, Reg(rd), Reg(rb))],
        lambda: [copy, _binary(rng.choice(sorted(ALU)), size, Reg(rd),
                               Imm(_constant(rng, size)))],
        lambda: [copy, _shift(rng.choice(('shl', 'shr', 'sar')), size, rd,
                              rng.randrange(1, 8 * size))],
        lambda: [copy, _imul(wide, rd, rb)],
        lambda: [copy, _unary(rng.choice(sorted(UNARY)), size, rd)],
        lambda: _scaled(rng, rd, ra, rb),
        lambda: [_compare(ra, rb), _cmov(rng.choice(CCS), wide, rd, rb)],
        lambda: [_compare(ra, rb), _setcc(rng.choice(CCS), rd)],
        lambda: [_push(ra), _pop(rd)],
        lambda: [_move(rng.choice(sorted(MOVES)), rd, Reg(ra))],
    ]


def compute(rng, rd, ra, rb):
    """One computation of two registers or of a register and a constant into rd: arithmetic
    and logic on every operand size, a shift, a product, an address, a conditional move or
    set, a push and its pop, an extension."""
    forms = _forms(rng, rd, ra, rb)
    return forms[rng.randrange(len(forms))]()


def _slot(rng, base, slot, size):
    return Mem(base, 8 * slot + size * rng.randrange(8 // size))


def load(rng, rd, base, slot):
    """A load from the doubleword `slot` above the base: a move of a random size and
    extension, or an operation with its second operand in memory."""
    if rng.random() < 0.5:
        kind = rng.choice(sorted(MOVES))
        return [_move(kind, rd, _slot(rng, base, slot, MOVES[kind][0]))]
    size = rng.choice(SIZES)
    return [_binary(rng.choice(sorted(ALU)), size, Reg(rd), _slot(rng, base, slot, size))]


def store(rng, rs, base, slot):
    """A store to the doubleword `slot`: a move, or an operation on memory, which reads the
    datum it then writes."""
    size = rng.choice(SIZES)
    if rng.random() < 0.5:
        return [_store(size, rs, _slot(rng, base, slot, size))]
    return [_binary(rng.choice(MODIFIES), size, _slot(rng, base, slot, size), Reg(rs))]


def load_pointer(rd, base, off):
    return [_move('movq', rd, Mem(base, off))]


# PLAN 02 §2: "The direction is the one that executed, never inferred from the successor"
def _jcc(cc, label):
    def run(m, t):
        taken = _cond(t, cc)
        _known(taken)
        return effect(outcome=(taken, m.symbols[label] if taken else t.next))
    return Inst('j%s %s' % (cc, label), run)


def branch(rng, ra, rb, label):
    return [_compare(ra, rb), _jcc(rng.choice(CCS), label)]


def count_down(reg, label):
    """reg -= 1, and back to the label while it is not zero."""
    return [_binary('sub', 8, Reg(reg), Imm(1)), _jcc('ne', label)]


def jump(label):
    return [Inst('jmp %s' % label, lambda m, t: effect(outcome=(True, m.symbols[label])))]


def _target(t, rs):
    target = _get(t, rs)
    _known(target)
    return target


def jump_reg(rs):
    return [Inst('jmp *%%%s' % NAMES[8][rs],
                 lambda m, t: effect(outcome=(True, _target(t, rs))))]


# PLAN 02 §2: "**Direct jump, direct call:** taken, and the target."
def _call(text, target_of):
    """Push the address behind the call and go to the target."""
    def run(m, t):
        target, addr = target_of(m, t), _addr(t, Mem(RSP, -8))
        m.store(addr, 8, t.next)
        return effect(dsts=[_put(t, RSP, addr)], stores=[Access(addr, 8, t.next)],
                      outcome=(True, target))
    return Inst('call %s' % text, run)


def call(label):
    return [_call(label, lambda m, t: m.symbols[label])]


def call_reg(rs):
    return [_call('*%%%s' % NAMES[8][rs], lambda m, t: _target(t, rs))]


# PLAN 02 §2: "**Return:** the return flag, never a plain indirect jump"
def ret():
    def run(m, t):
        addr = _addr(t, Mem(RSP, 0))
        target = m.load(addr, 8)
        _known(target)
        return effect(dsts=[_put(t, RSP, addr + 8)], loads=[Access(addr, 8, target)],
                      outcome=(True, target))
    return [Inst('ret', run)]


def _xchg(size, rs, mem):
    def run(m, t):
        addr, new = _addr(t, mem), _get(t, rs, size)
        old = m.load(addr, size)
        m.store(addr, size, new)
        return effect(dsts=[_put(t, rs, old, size)], loads=[Access(addr, size, old)],
                      stores=[Access(addr, size, new)])
    return Inst('xchg%s %s, %s' % (SUFFIX[size], _text(Reg(rs), size), _text(mem, size)), run)


# PLAN 02 §1.5: "an atomic read-modify-write is its arithmetic operation, an exchange or
# compare-and-swap is an exchange"
def _xadd(size, rs, mem):
    """The sum goes to memory and what memory held to the register."""
    def run(m, t):
        addr, b = _addr(t, mem), _get(t, rs, size)
        old = m.load(addr, size)
        res, value = (None, None) if None in (old, b) else _add(old, b, 0, 8 * size)
        m.store(addr, size, res)
        return effect(dsts=[_put(t, rs, old, size), _flags(t, value, STATUS)],
                      loads=[Access(addr, size, old)], stores=[Access(addr, size, res)])
    return Inst('lock xadd%s %s, %s' % (SUFFIX[size], _text(Reg(rs), size), _text(mem, size)),
                run)


def _cmpxchg(size, rs, mem):
    """Compare the accumulator with memory: equal, memory takes the register; unequal, the
    accumulator takes memory, which is written what it held.  The destination is written
    either way."""
    def run(m, t):
        addr, acc, new = _addr(t, mem), _get(t, RAX, size), _get(t, rs, size)
        old = m.load(addr, size)
        _known(acc, old)
        _, value = _sub(acc, old, 0, 8 * size)
        datum = new if acc == old else old
        m.store(addr, size, datum)
        rax = (reg_name(RAX), t.regs[RAX]) if acc == old else _put(t, RAX, old, size)
        return effect(dsts=[rax, _flags(t, value, STATUS)], loads=[Access(addr, size, old)],
                      stores=[Access(addr, size, datum)])
    return Inst('lock cmpxchg%s %s, %s' % (SUFFIX[size], _text(Reg(rs), size),
                                           _text(mem, size)), run)


def atomics(rng, addr, regs):
    """On the datum at the address in `addr`: a locked exchange-and-add, a compare-and-swap
    that finds what it expects and one that does not, an exchange, and a locked operation on
    memory."""
    size = rng.choice(SIZES)
    a, b, c = rng.sample(regs, 3)
    cell = Mem(addr, 0)
    return [_xadd(size, a, cell), _move(WHOLE[size], RAX, cell), _cmpxchg(size, b, cell),
            _unary('not', 8, RAX), _cmpxchg(size, c, cell), _xchg(size, a, cell),
            _binary(rng.choice(MODIFIES), size, cell, Reg(c), lock=True)]


def patch(site, donor, scratch):
    """Copy the seven bytes of the instruction at the address in `donor` over the one at the
    address in `site`, as two moves of four that share a byte."""
    return [_move('movl', scratch, Mem(donor, 0)), _store(4, scratch, Mem(site, 0)),
            _move('movl', scratch, Mem(donor, 3)), _store(4, scratch, Mem(site, 3))]


# PLAN 02 §1.4: "Each iteration carries its own accesses and its own destination values"
def _element(m, t, kind, size):
    """One element of a string instruction: (destinations ahead of the count, loads, stores).
    CMPS reads the element at rdi before the one at rsi; DF is clear, so the pointers go up."""
    loads, stores, dsts = [], [], []
    to = _addr(t, Mem(RDI, 0))
    if kind in ('cmps', 'scas'):
        loads.append(Access(to, size, m.load(to, size)))
    if kind in ('movs', 'cmps'):
        source = _addr(t, Mem(RSI, 0))
        loads.append(Access(source, size, m.load(source, size)))
        dsts.append(_put(t, RSI, source + size))
    if kind in ('movs', 'stos'):
        datum = loads[0].value if kind == 'movs' else _get(t, RAX, size)
        m.store(to, size, datum)
        stores.append(Access(to, size, datum))
    dsts.append(_put(t, RDI, to + size))
    if kind in ('cmps', 'scas'):
        first = loads[1].value if kind == 'cmps' else _get(t, RAX, size)
        _known(first, loads[0].value)
        dsts.append(_flags(t, _sub(first, loads[0].value, 0, 8 * size)[1], STATUS))
    return dsts, loads, stores


# What a string instruction writes ahead of its count.
POINTERS = {'movs': (RSI, RDI), 'stos': (RDI,), 'cmps': (RSI, RDI, FLAGS), 'scas': (RDI, FLAGS)}


def _string(prefix, kind, size):
    """A repeated string instruction, an iteration at a time: with a count of zero it does
    nothing; otherwise it does one element, counts down, and repeats while the count is not
    zero and, for a comparison, ZF is as the prefix asks.  Until its last iteration the
    instruction is not complete, and RF is not a bit the model knows of it."""
    compares = kind in ('cmps', 'scas')

    def run(m, t):
        count = _get(t, RCX)
        _known(count)
        if count == 0:
            idle = [(reg_name(n), t.regs[n]) for n in POINTERS[kind]]
            return effect(dsts=idle + [(reg_name(RCX), 0)], outcome=(False, t.next))
        dsts, loads, stores = _element(m, t, kind, size)
        again = count > 1 and (not compares or bool(_flag(t, ZF)) == (prefix == 'repe'))
        if again and compares:
            flags = dsts[-1][1]
            dsts[-1] = (reg_name(FLAGS), Partial(flags.value, flags.known & ~RF))
        return effect(dsts=dsts + [_put(t, RCX, count - 1)], loads=loads, stores=stores,
                      outcome=(again, t.pc if again else t.next))
    return Inst('%s %s%s' % (prefix, kind, SUFFIX[size]), run)


def bulk(rng, base, window):
    """String instructions on the window above the base: a copy of a few elements, a
    comparison of the copy with its source that runs one element past it, a fill with a count
    of zero and one with a count, and a search of the source for one of its elements."""
    size, n = rng.choice(SIZES), rng.randrange(2, 6)
    half = window // 2
    src = 8 * rng.randrange((half - 8 * 7) // 8)
    dst = half + 8 * rng.randrange((half - 8 * 7) // 8)
    found = Mem(base, src + size * rng.randrange(n))
    return (offset(RSI, base, src) + offset(RDI, base, dst) + small(RCX, n) +
            [_string('rep', 'movs', size)] +
            offset(RSI, base, src) + offset(RDI, base, dst) + small(RCX, n + 2) +
            [_string('repe', 'cmps', size)] +
            small(RCX, 0) + [_string('rep', 'stos', size)] +
            small(RAX, rng.choice(SMALL)) + offset(RDI, base, dst) +
            small(RCX, rng.randrange(1, 4)) + [_string('rep', 'stos', size)] +
            [_move(WHOLE[size], RAX, found)] + offset(RDI, base, src) + small(RCX, n) +
            [_string('repne', 'scas', size)])


def _sys_write(m, t):
    count = _get(t, RDX)
    m.output += m.raw(_get(t, RSI), count)
    return count


# PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
def _sys_clone(m, t):
    child = dict(t.regs)
    child[RAX], child[RSP] = 0, _get(t, RSI)
    m.spawn(t.next, child)
    tid = m.pid + len(m.threads) - 1    # -pid names the threads in the order they are made
    m.store(_get(t, RDX), 4, tid)
    return tid


def _sys_futex(m, t):
    # The wait ends when the thread waited for has exited, which clears the word; whether the
    # call slept or found the word already cleared is the host's timing, so its result is not
    # a value the model knows.
    m.store(_get(t, RDI), 4, 0)
    return None


# PLAN 02 §3.4: "Delivery changes the PC, stack pointer and argument registers and starts the
# handler"
def _delivered(t, signal, handler):
    """The registers a handler starts with: the signal, where the frame holds what the system
    says of it and the state interrupted, and no vector register in a variable argument list.
    The stack pointer is where a call would have left it: eight below a multiple of 16."""
    sp = _get(t, RSP)
    frame = Within(sp - FRAMES, sp)
    return {RDI: signal, RSI: frame, RDX: frame, RAX: 0, RSP: Within(sp - FRAMES, sp, 8)}


SIGSET = 8                              # the bytes of a signal set
ARGUMENTS = (RDI, RSI, RDX, 10)
SIGNAL_CALLS = {signals.ACTION: 13, signals.PROTECT: 10, signals.TELL: 234, signals.RETURN: 15}

SYSCALLS = {1: _sys_write, 56: _sys_clone, 202: _sys_futex,
            **signals.calls(SIGNAL_CALLS, lambda t, k: _get(t, ARGUMENTS[k]),
                            lambda t: _get(t, RAX), 8, 0, _delivered)}
EXITS = (60, 231)                       # exit, exit_group


# The CS and SS of a 64-bit program under Linux, as the system's return leaves them: the base,
# the limit, the selector and the attributes (a present segment of level 3 in pages, the one
# 64-bit code, the other 32-bit data).
USER_CS = 0xa0fb0033ffffffff << 64
USER_SS = 0xc0f3002bffffffff << 64


# PLAN 02 §3.2: "its own architectural writes (x86 `SYSCALL` writes RCX and R11) are its
# destinations in either mode"
def _syscall_insn(m, t):
    """SYSCALL leaves the address behind it in rcx and the flags in r11, keeps the flags and
    the direction flag, which no program here sets, and loads CS and SS; the system then writes
    its result to rax."""
    call = _get(t, RAX)
    if call in EXITS:
        return effect(exits=True)
    if call not in SYSCALLS:
        raise Unmodelled('system call %s' % call)
    flags = t.regs[FLAGS]
    # what is not known of the flags is not known of r11, which nothing here reads back
    t.regs[11] = Partial(flags.value, flags.known) if ~flags.known & MASK else flags.value
    dsts = [_put(t, RCX, t.next), (reg_name(11), t.regs[11]), (reg_name(FLAGS), flags),
            ('REG_SYS', 0), ('REG_SEG0', USER_CS), ('REG_SEG5', USER_SS)]
    return effect(dsts=dsts + [_put(t, RAX, SYSCALLS[call](m, t))], outcome=(False, t.next))


def _syscall(call):
    return small(RAX, call) + [Inst('syscall', _syscall_insn)]


def write_call(symbol, length):
    return small(RDI, 1) + address(RSI, symbol) + small(RDX, length) + _syscall(1)


# PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote) are
# recorded as the syscall's destinations"
def system(name, *args):
    """A call the program makes for its signals; an argument is a number or a symbol."""
    out = []
    for reg, arg in zip(ARGUMENTS, args):
        out += address(reg, arg) if isinstance(arg, str) else number(reg, arg)
    return out + _syscall(SIGNAL_CALLS[name])


# PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a fixup, a
# signal, another task) still ends its level"
def sigaction(signal, handler):
    """struct sigaction: the handler, SA_SIGINFO, SA_RESTORER and SA_NODEFER, the code a
    handler that returns goes to, and no signal blocked: the signal may come again behind a
    handler left for good."""
    return ['    .quad %s, 0x44000004, %s, 0' % (handler, handler)]


# Where the system puts a frame is not the model's to know, and a computation may push: a
# handler computes on a stack of the program's own.
# PLAN 02 §3.4: "No register change the consumer cannot see is ever left out"
def signal_entry():
    return offset(POINTER, RSP, 0) + stack('cv_side')


def signal_return(signal):
    """A handler's own return would pop the address its frame begins with: the frame lies
    behind that address for the call."""
    return offset(RSP, POINTER, 8) + _syscall(SIGNAL_CALLS[signals.RETURN])


# PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
# wherever its registers change with no instruction to show it"
def answered_call(when):
    """gettimeofday by the vsyscall page, into the sixteen bytes at `when`, which no program
    reads: the system answers the fetch with the call's result and a return to the caller."""
    def answer(m, t):
        sp = _get(t, RSP)
        m.replace(t, RETURN, m.load(sp, 8), {RAX: 0, RSP: sp + 8})

    call = _call('*%%%s' % NAMES[8][POINTER], lambda m, t: _target(t, POINTER))

    def run(m, t):
        t.then = lambda: answer(m, t)
        return call.run(m, t)
    return (address(RDI, when) + small(RSI, 0) + small(POINTER, GETTIMEOFDAY) +
            [Inst(call.asm, run)])


def exit_process():
    return small(RDI, 0) + _syscall(231)


def exit_thread():
    return small(RDI, 0) + _syscall(60)


def spawn(child, stack_top, tid):
    """Start a thread at the label `child` on the stack that ends at `stack_top`; its id is
    kept, and written by the system to the word at `tid`, which is cleared when the thread
    exits."""
    return (number(RDI, CLONE_FLAGS) + address(RSI, stack_top) + address(RDX, tid) +
            address(10, tid) + small(8, 0) + _syscall(56) +
            [_binary('test', 8, Reg(RAX), Reg(RAX)), _jcc('e', child)] +
            offset(KEPT_TID, RAX, 0))


def join(tid, again):
    """Wait until the thread whose id the word at `tid` holds has exited; `again` labels the
    first instruction."""
    return (address(RDI, tid) + small(RSI, 0) + offset(RDX, KEPT_TID, 0) + small(10, 0) +
            _syscall(202) + address(WORD, tid) +
            [_move('movl', WORD, Mem(WORD, 0)), _binary('test', 4, Reg(WORD), Reg(WORD)),
             _jcc('ne', again)])
