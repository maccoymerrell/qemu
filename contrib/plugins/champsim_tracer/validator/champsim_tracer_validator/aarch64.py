#
# ChampSim Tracer validator: AArch64 (user mode)
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The instructions a program is built from on AArch64, each with its assembly text and with
# what it does on the model machine, written from the architecture's definition: the result,
# the four flags, the upper half a write of a W register clears, the base an indexed access
# writes back, and every access.  What the architecture leaves to an implementation is stated
# here as the trace has it: the order an instruction's destinations are named in, and how a
# memory copy or set divides its bytes among its three instructions and their iterations.
# PLAN 04 §7: "x86-64, AArch64 and MIPS then each repeat M1–M2 against their own sources"

from . import signals
from .machine import FRAMES, MASK, Access, Inst, Unmodelled, Within, effect

NAME = 'aarch64'
TRACE_ISA = 2                           # the header's isa (reference.rst, "ISA identifiers")
TOOL = 'aarch64-linux-gnu-'
# The atomic instructions of Armv8.1 and the memory copies and sets of Armv8.8.  The linker
# aligns a segment to the largest page AArch64 allows, 64 KiB, and would begin the first one,
# which holds the file's headers, at address 0: a program is linked for pages of 4 KiB.
CC_FLAGS = ['-march=armv8.8-a', '-Wl,-z,max-page-size=4096']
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
HAS_ANSWERED_PAGE = False               # no page the system answers a call into

# x0 to x30 by their numbers; the stack pointer, the flags and the zero register beside them.
# In an instruction's encoding register 31 is the stack pointer or the zero register, as the
# instruction has it; here each is itself.
LR, SP, FLAGS, ZR = 30, 31, 32, 33

# The registers a program computes in (the frame pointer is one of them), its memory base, its
# loop counter and its pointer.  A system call takes its number in x8 and its arguments in x0
# to x4 and answers in x0; a copy or a set points with x5 and x6 and counts in x7; an access
# that writes its base back, or indexes with a register, uses TEMP, and a pair's second
# register is PAIR.
SCRATCH = [9, 10, 11, 12, 13, 14, 15, 19, 29]
BASE, COUNTER, POINTER, SITE, DONOR = 21, 22, 23, 24, 25
KEPT_TID, WORD, TEMP, PAIR = 26, 27, 28, 18
TO, FROM, COUNT = 5, 6, 7
SMALL = range(-2048, 2048)              # the constants one instruction sets a register to

CLONE_FLAGS = 0x350f00                  # VM FS FILES SIGHAND THREAD SYSVSEM PARENT_SETTID
#                                         CHILD_CLEARTID: a thread, its id written and cleared

N, Z, C, V = 1 << 31, 1 << 30, 1 << 29, 1 << 28

# PLAN 04 §3.10: "`METAFLAGS` from the `FLAGS`-role destination's value by the per-ISA bit map
# of reference.rst"
CANONICAL = {'CST_METAFLAGS_Z': Z, 'CST_METAFLAGS_N': N, 'CST_METAFLAGS_C': C,
             'CST_METAFLAGS_V': V}

PAGE = 4096
STEP = 64                               # the most bytes an access carries a value for
SIZES = (1, 2, 4, 8)


def _mask(bits):
    return (1 << bits) - 1


def sext(value, bits):
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`; the
# architected `SP`, `LR`, frame pointer → their singletons)"
def reg_name(n):
    return {29: 'REG_FP_REG', LR: 'REG_LR', SP: 'REG_SP', FLAGS: 'REG_FLAGS',
            ZR: 'REG_ZERO'}.get(n, 'REG_GPR%d' % n)


def initial_registers():
    """The registers a process starts with: its stack pointer, and zeroes; every flag clear."""
    regs = {n: 0 for n in range(31)}
    regs[SP] = None
    regs[FLAGS] = 0
    return regs


def _known(*values):
    if None in values:
        raise Unmodelled('the program decides on a value the model does not know')


def _r(n, bits=64):
    """A register's name in an instruction that works on `bits` bits."""
    if n in (SP, ZR):
        return {(SP, 64): 'sp', (SP, 32): 'wsp', (ZR, 64): 'xzr', (ZR, 32): 'wzr'}[(n, bits)]
    return '%s%d' % ('x' if bits == 64 else 'w', n)


def _get(t, n, bits=64):
    if n == ZR:
        return 0
    value = t.regs[n]
    return None if value is None else value & _mask(bits)


# PLAN 02 §1.1: "A narrow write (`AL`, a `W` register, one lane) is the same register as the wide
# one, with the extent written recorded"
def _put(t, n, value, bits=64):
    """Write a register: a write of its W half clears the upper half.
    PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register the architecture
    names, so a read or write of it is recorded"."""
    if n == ZR:
        return (reg_name(ZR), 0)
    t.regs[n] = None if value is None else value & _mask(bits)
    return (reg_name(n), t.regs[n])


# PLAN 02 §1.1: "flags an ALU operation sets are written even when no later instruction consumes
# them"
def _set_flags(t, value):
    """NZCV as an instruction leaves it (None: from operands the model does not know)."""
    t.regs[FLAGS] = value
    return (reg_name(FLAGS), value)


def _nz(res, bits):
    return (N if res >> (bits - 1) else 0) | (Z if res == 0 else 0)


def _add(a, b, carry, bits):
    """a + b + carry: (the result, NZCV with the unsigned carry and the signed overflow)."""
    full = a + b + carry
    res = full & _mask(bits)
    over = (~(a ^ b) & (a ^ res)) >> (bits - 1) & 1
    return res, _nz(res, bits) | (C if full >> bits else 0) | (V if over else 0)


def _arith(negate, carried, sets):
    """An addition, or a subtraction as the addition of the complement it is defined as: with
    the carry flag where the instruction reads it, with 1 otherwise."""
    def op(a, b, carry, bits):
        return _add(a, ~b & _mask(bits) if negate else b,
                    carry if carried else int(negate), bits)
    return op, sets


def _logical(f, sets):
    def op(a, b, carry, bits):
        res = f(a, b) & _mask(bits)
        return res, _nz(res, bits)      # C and V are cleared
    return op, sets


# An operation of two operands: what it computes with the flags that go with it, and whether
# it writes them.
OPS = {
    'add': _arith(False, False, False), 'adds': _arith(False, False, True),
    'sub': _arith(True, False, False), 'subs': _arith(True, False, True),
    'adc': _arith(False, True, False), 'adcs': _arith(False, True, True),
    'sbc': _arith(True, True, False), 'sbcs': _arith(True, True, True),
    'and': _logical(lambda a, b: a & b, False), 'ands': _logical(lambda a, b: a & b, True),
    'bic': _logical(lambda a, b: a & ~b, False), 'bics': _logical(lambda a, b: a & ~b, True),
    'orr': _logical(lambda a, b: a | b, False), 'orn': _logical(lambda a, b: a | ~b, False),
    'eor': _logical(lambda a, b: a ^ b, False), 'eon': _logical(lambda a, b: a ^ ~b, False),
}
CARRIED = ('adc', 'adcs', 'sbc', 'sbcs')            # take a register and the carry flag
SUMS = ('add', 'adds', 'sub', 'subs')               # take a constant or an extended register
MASKED = ('and', 'ands', 'eor', 'orr')              # take a bit-mask constant
LOGIC = ('and', 'ands', 'bic', 'bics', 'eon', 'eor', 'orn', 'orr')
# Constants the logical instructions can encode: a run of ones, rotated and repeated.
BITMASKS = {
    32: (0xff, 0xffff, 0xff00ff00, 0x55555555, 0x7ffffffe, 0xfffff000, 0x00ff00ff),
    64: (0xff, 0xffff, 0xffffffff, 0xff00ff00ff00ff00, 0x5555555555555555,
         0x7ffffffffffffffe, 0xfffffffffffff000, 0x0000ffff0000ffff),
}


def _carry(t):
    flags = t.regs[FLAGS]
    return None if flags is None else int(bool(flags & C))


def _shift(kind, value, amount, bits):
    if kind == 'lsl':
        return value << amount & _mask(bits)
    if kind == 'lsr':
        return value >> amount
    if kind == 'asr':
        return sext(value, bits) >> amount & _mask(bits)
    return (value >> amount | value << (bits - amount)) & _mask(bits)      # ror


# A second operand: its text and its value on the thread's registers.
def _plain(bits, rb):
    return _r(rb, bits), lambda t: _get(t, rb, bits)


def _constant(value, text='#%d'):
    return text % value, lambda t: value


def _shifted(rng, bits, rb, kinds):
    kind, amount = rng.choice(kinds), rng.randrange(bits)

    def value_of(t):
        b = _get(t, rb, bits)
        return None if b is None else _shift(kind, b, amount, bits)
    return '%s, %s #%d' % (_r(rb, bits), kind, amount), value_of


EXTENDS = {'uxtb': (8, False), 'uxth': (16, False), 'uxtw': (32, False),
           'sxtb': (8, True), 'sxth': (16, True), 'sxtw': (32, True)}


def _extended(rng, bits, rb):
    """The low byte, half or word of a register, extended and shifted left by up to 4."""
    kind, amount = rng.choice(sorted(EXTENDS)), rng.randrange(5)
    width, signed = EXTENDS[kind]

    def value_of(t):
        b = _get(t, rb, width)
        return None if b is None else (sext(b, width) if signed else b) << amount & _mask(bits)
    return '%s, %s #%d' % (_r(rb, 32), kind, amount), value_of


def _dp(op, bits, rd, ra, operand):
    """rd = ra op the operand, on `bits` bits; the flags behind the register where the
    operation sets them."""
    f, sets = OPS[op]
    text, value_of = operand

    def run(m, t):
        a, b = _get(t, ra, bits), value_of(t)
        carry = _carry(t) if op in CARRIED else 0
        res, nzcv = (None, None) if None in (a, b, carry) else f(a, b, carry, bits)
        dsts = [_put(t, rd, res, bits)]
        return effect(dsts=dsts + ([_set_flags(t, nzcv)] if sets else []))
    return Inst('%s %s, %s, %s' % (op, _r(rd, bits), _r(ra, bits), text), run)


def _result(text, rd, bits, sources, f):
    """rd = f of the sources' values, each read on `bits` bits."""
    def run(m, t):
        values = [_get(t, n, bits) for n in sources]
        return effect(dsts=[_put(t, rd, None if None in values else f(*values), bits)])
    return Inst(text, run)


def _shift_by(rng, bits, rd, ra, rb):
    """A shift or a rotation by a constant, or by a register's value modulo the width."""
    kind = rng.choice(('lsl', 'lsr', 'asr', 'ror'))
    if rng.random() < 0.5:
        amount = rng.randrange(1, bits)
        return _result('%s %s, %s, #%d' % (kind, _r(rd, bits), _r(ra, bits), amount), rd, bits,
                       [ra], lambda a: _shift(kind, a, amount, bits))
    return _result('%s %s, %s, %s' % (kind, _r(rd, bits), _r(ra, bits), _r(rb, bits)), rd, bits,
                   [ra, rb], lambda a, b: _shift(kind, a, b % bits, bits))


def _quotient(signed, a, b, bits):
    """Division rounds toward zero; by zero it gives 0, and nothing traps."""
    if b == 0:
        return 0
    if not signed:
        return a // b
    a, b = sext(a, bits), sext(b, bits)
    return (abs(a) // abs(b)) * (1 if (a < 0) == (b < 0) else -1)


def _multiply(rng, bits, rd, ra, rb):
    """A product added to or taken from rd, a quotient, or the high half of a product."""
    names = tuple(_r(n, bits) for n in (rd, ra, rb))
    form = rng.randrange(4)
    if form == 0:
        return _result('madd %s, %s, %s, %s' % (names + names[:1]), rd, bits, [ra, rb, rd],
                       lambda a, b, c: c + a * b)
    if form == 1:
        return _result('msub %s, %s, %s, %s' % (names + names[:1]), rd, bits, [ra, rb, rd],
                       lambda a, b, c: c - a * b)
    if form == 2:
        signed = rng.random() < 0.5
        return _result('%s %s, %s, %s' % (('sdiv' if signed else 'udiv',) + names), rd, bits,
                       [ra, rb], lambda a, b: _quotient(signed, a, b, bits))
    if rng.random() < 0.5:
        return _result('umulh x%d, x%d, x%d' % (rd, ra, rb), rd, 64, [ra, rb],
                       lambda a, b: a * b >> 64)
    return _result('smulh x%d, x%d, x%d' % (rd, ra, rb), rd, 64, [ra, rb],
                   lambda a, b: sext(a, 64) * sext(b, 64) >> 64)


UNARY = {
    'clz': lambda a, bits: bits - a.bit_length(),
    'rbit': lambda a, bits: int(format(a, '0%db' % bits)[::-1], 2),
    'rev': lambda a, bits: int.from_bytes(a.to_bytes(bits // 8, 'little'), 'big'),
}


def _unary(rng, bits, rd, ra):
    """A count of leading zeros, a reversal of bits or of bytes, or an extension of the low
    byte, half or word: a signed one into the X register, an unsigned one into the W."""
    if rng.random() < 0.5:
        op = rng.choice(sorted(UNARY))
        return _result('%s %s, %s' % (op, _r(rd, bits), _r(ra, bits)), rd, bits, [ra],
                       lambda a: UNARY[op](a, bits))
    kind = rng.choice(('sxtb', 'sxth', 'sxtw', 'uxtb', 'uxth'))
    width, signed = EXTENDS[kind]
    to = 64 if signed else 32
    return _result('%s %s, %s' % (kind, _r(rd, to), _r(ra, 32)), rd, to, [ra],
                   lambda a: sext(a, width) if signed else a & _mask(width))


def _move_keep(rng, bits, rd):
    """Sixteen bits of rd are replaced; it keeps the rest."""
    value, at = rng.getrandbits(16), 16 * rng.randrange(bits // 16)
    return _result('movk %s, #0x%x, lsl #%d' % (_r(rd, bits), value, at), rd, bits, [rd],
                   lambda a: a & ~(0xffff << at) | value << at)


def small(rd, value):
    """rd = a constant of SMALL: one instruction, which a program may write over another."""
    text = 'movz x%d, #%d' % (rd, value) if value >= 0 else 'movn x%d, #%d' % (rd, ~value)
    return [_result(text, rd, 64, [], lambda: value)]


def number(rd, value):
    """rd = a constant of thirty-two bits: its low half, then its high half."""
    return [_result('movz w%d, #%d' % (rd, value & 0xffff), rd, 32, [], lambda: value & 0xffff),
            _result('movk w%d, #%d, lsl #16' % (rd, value >> 16 & 0xffff), rd, 32, [rd],
                    lambda a: a & 0xffff | value >> 16 << 16)]


def offset(rd, base, off):
    op = 'add' if off >= 0 else 'sub'
    return [_dp(op, 64, rd, base, _constant(abs(off)))]


# An instruction says its text and what it does; where it lies is the linked program's to say.
# PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
# names the bytes that executed"
def address(rd, symbol, off=0):
    """rd = the address of a symbol of the program: its page, then its place in the page."""
    where = '%s+%d' % (symbol, off)

    def page(m, t):
        return effect(dsts=[_put(t, rd, (m.symbols[symbol] + off) & ~(PAGE - 1))])

    def place(m, t):
        return effect(dsts=[_put(t, rd, _get(t, rd) + ((m.symbols[symbol] + off) & (PAGE - 1)))])
    return [Inst('adrp x%d, %s' % (rd, where), page),
            Inst('add x%d, x%d, :lo12:%s' % (rd, rd, where), place)]


def _aligned(rd, ra):
    """rd = ra rounded down to sixteen bytes, as a stack pointer has to be when it is used."""
    return _dp('and', 64, rd, ra, _constant(MASK & ~15, '#0x%x'))


def stack(symbol):
    """Stand the thread on the stack that ends at a symbol."""
    return address(TEMP, symbol) + [_aligned(SP, TEMP)]


# What a condition reads of the flags; each has its negation.
CONDS = {
    'eq': lambda f: bool(f & Z), 'cs': lambda f: bool(f & C), 'mi': lambda f: bool(f & N),
    'vs': lambda f: bool(f & V), 'hi': lambda f: bool(f & C) and not f & Z,
    'ge': lambda f: bool(f & N) == bool(f & V),
    'gt': lambda f: not f & Z and bool(f & N) == bool(f & V),
}
NEGATED = {'ne': 'eq', 'cc': 'cs', 'pl': 'mi', 'vc': 'vs', 'ls': 'hi', 'lt': 'ge', 'le': 'gt'}
CCS = sorted(CONDS) + sorted(NEGATED)


def _cond(t, cc):
    """Whether a condition holds; None where the flags are not known."""
    flags = t.regs[FLAGS]
    return None if flags is None else CONDS[NEGATED.get(cc, cc)](flags) != (cc in NEGATED)


SELECTS = {'csel': lambda b: b, 'csinc': lambda b: b + 1, 'csinv': lambda b: ~b,
           'csneg': lambda b: -b}


# PLAN 02 §1.1: "A conditional move lists both sources and its destination even when the
# condition left the destination unchanged"
def _select(op, bits, rd, ra, rb, cc):
    """rd = ra where the condition holds, and otherwise rb, incremented, inverted or negated
    as the instruction has it."""
    def run(m, t):
        holds, a, b = _cond(t, cc), _get(t, ra, bits), _get(t, rb, bits)
        value = None if None in (holds, a, b) else a if holds else SELECTS[op](b)
        return effect(dsts=[_put(t, rd, value, bits)])
    return Inst('%s %s, %s, %s, %s' % (op, _r(rd, bits), _r(ra, bits), _r(rb, bits), cc), run)


def _set_on(bits, rd, cc):
    def run(m, t):
        holds = _cond(t, cc)
        return effect(dsts=[_put(t, rd, None if holds is None else int(holds), bits)])
    return Inst('cset %s, %s' % (_r(rd, bits), cc), run)


def _compare(ra, rb):
    """The flags of ra - rb: a subtraction whose result goes to the zero register."""
    return _dp('subs', 64, ZR, ra, _plain(64, rb))


def _compare_on(rng, bits, ra, rb, cc):
    """Where the condition holds, the flags of a comparison of ra with a register or a
    constant (CCMN: of their sum); where it does not, the four the instruction carries."""
    op, other = rng.choice(('ccmp', 'ccmn')), rng.randrange(16)
    text, value_of = _plain(bits, rb) if rng.random() < 0.5 else _constant(rng.randrange(32))

    def run(m, t):
        holds, a, b = _cond(t, cc), _get(t, ra, bits), value_of(t)
        if None in (holds, a, b):
            return effect(dsts=[_set_flags(t, None)])
        nzcv = OPS['subs' if op == 'ccmp' else 'adds'][0](a, b, 0, bits)[1]
        return effect(dsts=[_set_flags(t, nzcv if holds else other << 28)])
    return Inst('%s %s, %s, #%d, %s' % (op, _r(ra, bits), text, other, cc), run)


# PLAN 02 §1.2: "One access per architectural access, with its true address and size"
def _address(t, base, off):
    value = _get(t, base)
    _known(value)
    return (value + off) & MASK


# Where an access is made: (its text, its address on the thread's registers, and the base it
# writes back with what is added to the address for it).
def _at(base, off):
    return '[%s, #%d]' % (_r(base), off), lambda t: _address(t, base, off), None


def _before(base, off):
    return '[%s, #%d]!' % (_r(base), off), lambda t: _address(t, base, off), (base, 0)


def _after(base, off):
    return '[%s], #%d' % (_r(base), off), lambda t: _address(t, base, 0), (base, off)


def _indexed(rng, base, index, scale):
    """base + index << scale, the index a whole register or its low word extended."""
    kind = rng.choice(('lsl', 'sxtx', 'uxtw', 'sxtw'))
    width = 32 if kind.endswith('w') else 64

    def addr_of(t):
        value = _get(t, index, width)
        _known(value)
        return _address(t, base, (sext(value, width) if kind[0] == 's' else value) << scale)
    text = '%s, %s #%d' % (_r(index, width), kind, scale) if scale else \
        _r(index, width) if kind == 'lsl' else '%s, %s' % (_r(index, width), kind)
    return '[%s, %s]' % (_r(base), text), addr_of, None


def _back(t, back, addr):
    """The base an access writes back, as a destination behind the register loaded."""
    return [_put(t, back[0], addr + back[1])] if back else []


# A load: (the mnemonic, the bytes read, whether they are sign-extended, the register's bits).
LOADS = (('ldrb', 1, False, 32), ('ldrh', 2, False, 32), ('ldr', 4, False, 32),
         ('ldr', 8, False, 64), ('ldrsb', 1, True, 32), ('ldrsb', 1, True, 64),
         ('ldrsh', 2, True, 32), ('ldrsh', 2, True, 64), ('ldrsw', 4, True, 64))
WHOLE = {1: LOADS[0], 2: LOADS[1], 4: LOADS[2], 8: LOADS[3]}    # that leave no old bit
STORES = {1: 'strb', 2: 'strh', 4: 'str', 8: 'str'}


def _load(kind, where, rd):
    mnemonic, size, signed, bits = kind
    text, addr_of, back = where

    def run(m, t):
        addr = addr_of(t)
        datum = m.load(addr, size)
        value = sext(datum, 8 * size) if signed and datum is not None else datum
        return effect(dsts=[_put(t, rd, value, bits)] + _back(t, back, addr),
                      loads=[Access(addr, size, datum)])
    return Inst('%s %s, %s' % (mnemonic, _r(rd, bits), text), run)


def _store(size, where, rs):
    text, addr_of, back = where

    def run(m, t):
        addr, datum = addr_of(t), _get(t, rs, 8 * size)
        m.store(addr, size, datum)
        return effect(dsts=_back(t, back, addr), stores=[Access(addr, size, datum)])
    return Inst('%s %s, %s' % (STORES[size], _r(rs, 64 if size == 8 else 32), text), run)


# PLAN 02a §2: "an access the emulator performs in pieces is reported as the one access the
# architecture performs"
def _load_pair(size, signed, where, r1, r2):
    """Two registers from one access of twice their size; LDPSW sign-extends its two words."""
    text, addr_of, back = where
    bits = 64 if signed else 8 * size

    def run(m, t):
        addr = addr_of(t)
        datum = m.load(addr, 2 * size)
        halves = [None, None] if datum is None else [datum & _mask(8 * size), datum >> 8 * size]
        if signed and datum is not None:
            halves = [sext(half, 8 * size) for half in halves]
        dsts = [_put(t, r1, halves[0], bits), _put(t, r2, halves[1], bits)]
        return effect(dsts=dsts + _back(t, back, addr), loads=[Access(addr, 2 * size, datum)])
    return Inst('%s %s, %s, %s' % ('ldpsw' if signed else 'ldp', _r(r1, bits), _r(r2, bits),
                                    text), run)


def _store_pair(size, where, r1, r2):
    text, addr_of, back = where

    def run(m, t):
        addr, low, high = addr_of(t), _get(t, r1, 8 * size), _get(t, r2, 8 * size)
        datum = None if None in (low, high) else low | high << 8 * size
        m.store(addr, 2 * size, datum)
        return effect(dsts=_back(t, back, addr), stores=[Access(addr, 2 * size, datum)])
    return Inst('stp %s, %s, %s' % (_r(r1, 8 * size), _r(r2, 8 * size), text), run)


def _reached(rng, base, off, size, access):
    """The instructions of one access of `size` bytes at base + off, by a way of addressing
    chosen at random: an offset, a base written back before or after the access, or an index
    register.  `access` makes the instruction from where it is made."""
    way = rng.randrange(4)
    if way == 0:
        return [access(_at(base, off))]
    if way == 3:
        scale = rng.choice((0, size.bit_length() - 1))
        return small(TEMP, off >> scale) + [access(_indexed(rng, base, TEMP, scale))]
    step = rng.randrange(-256, 256)
    if way == 1:
        return offset(TEMP, base, off - step) + [access(_before(TEMP, step))]
    return offset(TEMP, base, off) + [access(_after(TEMP, step))]


def _pair_at(rng, base, slot):
    """Where a pair of words is: the doubleword `slot`, by a pointer of its own."""
    step = 4 * rng.randrange(-64, 64)
    way = rng.randrange(3)
    if way == 0:
        return offset(TEMP, base, 8 * slot), _at(TEMP, 0)
    if way == 1:
        return offset(TEMP, base, 8 * slot - step), _before(TEMP, step)
    return offset(TEMP, base, 8 * slot), _after(TEMP, step)


def load(rng, rd, base, slot):
    """A load from the doubleword `slot` above the base: of a random size and extension by a
    random way of addressing, or of the slot's two words as a pair."""
    if rng.random() < 0.2:
        before, where = _pair_at(rng, base, slot)
        return before + [_load_pair(4, rng.random() < 0.5, where, rd, PAIR)]
    kind = rng.choice(LOADS)
    off = 8 * slot + kind[1] * rng.randrange(8 // kind[1])
    return _reached(rng, base, off, kind[1], lambda where: _load(kind, where, rd))


def store(rng, rs, base, slot):
    if rng.random() < 0.2:
        before, where = _pair_at(rng, base, slot)
        return before + [_store_pair(4, where, rs, PAIR)]
    size = rng.choice(SIZES)
    off = 8 * slot + size * rng.randrange(8 // size)
    return _reached(rng, base, off, size, lambda where: _store(size, where, rs))


def load_pointer(rd, base, off):
    return [_load(WHOLE[8], _at(base, off), rd)]


# The forms a computation takes.  A multiply-accumulate and a move that keeps work on rd, so rd
# is given ra's value first there; a pair is pushed and popped through the stack pointer.
def _forms(rng, rd, ra, rb):
    bits, cc = rng.choice((32, 64)), rng.choice(CCS)
    copy = _dp('orr', 64, rd, ZR, _plain(64, ra))
    return [
        lambda: [_dp(rng.choice(SUMS), bits, rd, ra,
                     _shifted(rng, bits, rb, ('lsl', 'lsr', 'asr')))],
        lambda: [_dp(rng.choice(LOGIC), bits, rd, ra,
                     _shifted(rng, bits, rb, ('lsl', 'lsr', 'asr', 'ror')))],
        lambda: [_dp(rng.choice(CARRIED), bits, rd, ra, _plain(bits, rb))],
        lambda: [_dp(rng.choice(SUMS), bits, rd, ra, _constant(rng.randrange(4096)))],
        lambda: [_dp(rng.choice(SUMS), bits, rd, ra, _extended(rng, bits, rb))],
        lambda: [_dp(rng.choice(MASKED), bits, rd, ra,
                     _constant(rng.choice(BITMASKS[bits]), '#0x%x'))],
        lambda: [_shift_by(rng, bits, rd, ra, rb)],
        lambda: [copy, _multiply(rng, bits, rd, ra, rb)],
        lambda: [_unary(rng, bits, rd, ra)],
        lambda: [copy, _move_keep(rng, bits, rd)],
        lambda: [_compare(ra, rb), _select(rng.choice(sorted(SELECTS)), bits, rd, ra, rb, cc)],
        lambda: [_compare(ra, rb), _compare_on(rng, bits, ra, rb, rng.choice(CCS)),
                 _set_on(bits, rd, cc)],
        lambda: [_store_pair(8, _before(SP, -16), ra, rb),
                 _load_pair(8, False, _after(SP, 16), rd, PAIR)],
    ]


def compute(rng, rd, ra, rb):
    """One computation of two registers or of a register and a constant into rd: arithmetic
    and logic on both operand sizes with a shifted, an extended or a constant operand, with
    and without the flags; a shift, a product, a quotient, a count, an extension, a move that
    keeps; a conditional select or set behind a comparison; a pair pushed and popped."""
    forms = _forms(rng, rd, ra, rb)
    return forms[rng.randrange(len(forms))]()


# PLAN 02 §2: "The direction is the one that executed, never inferred from the successor"
def _branch(text, label, taken_on):
    def run(m, t):
        taken = taken_on(t)
        _known(taken)
        return effect(outcome=(taken, m.symbols[label] if taken else t.next))
    return Inst('%s %s' % (text, label), run)


def _on_flags(cc, label):
    return _branch('b.%s' % cc, label, lambda t: _cond(t, cc))


def _on_zero(nonzero, bits, rt, label):
    def taken_on(t):
        value = _get(t, rt, bits)
        return None if value is None else (value != 0) == nonzero
    return _branch('%s %s,' % ('cbnz' if nonzero else 'cbz', _r(rt, bits)), label, taken_on)


def _on_bit(nonzero, rt, bit, label):
    def taken_on(t):
        value = _get(t, rt)
        return None if value is None else bool(value >> bit & 1) == nonzero
    return _branch('%s x%d, #%d,' % ('tbnz' if nonzero else 'tbz', rt, bit), label, taken_on)


def branch(rng, ra, rb, label):
    """A branch on the flags of a comparison (or of one made on a condition), on a register
    being zero, or on one bit of a register."""
    way, nonzero = rng.randrange(4), rng.random() < 0.5
    if way == 0:
        return [_compare(ra, rb), _on_flags(rng.choice(CCS), label)]
    if way == 1:
        return [_compare(ra, rb), _compare_on(rng, 64, ra, rb, rng.choice(CCS)),
                _on_flags(rng.choice(CCS), label)]
    if way == 2:
        return [_on_zero(nonzero, rng.choice((32, 64)), ra, label)]
    return [_on_bit(nonzero, ra, rng.randrange(64), label)]


def count_down(reg, label):
    """reg -= 1, and back to the label while it is not zero."""
    return [_dp('subs', 64, reg, reg, _constant(1)), _on_flags('ne', label)]


def _target(t, rs):
    target = _get(t, rs)
    _known(target)
    return target


# PLAN 02 §2: "**Direct jump, direct call:** taken, and the target."
def jump(label):
    return [Inst('b %s' % label, lambda m, t: effect(outcome=(True, m.symbols[label])))]


def call(label):
    return [Inst('bl %s' % label, lambda m, t: effect(dsts=[_put(t, LR, t.next)],
                                                      outcome=(True, m.symbols[label])))]


def call_reg(rs):
    def run(m, t):
        target = _target(t, rs)
        return effect(dsts=[_put(t, LR, t.next)], outcome=(True, target))
    return [Inst('blr x%d' % rs, run)]


def jump_reg(rs):
    return [Inst('br x%d' % rs, lambda m, t: effect(outcome=(True, _target(t, rs))))]


# PLAN 02 §2: "**Return:** the return flag, never a plain indirect jump"
def ret():
    return [Inst('ret', lambda m, t: effect(outcome=(True, _target(t, LR))))]


SIZED = {1: 'b', 2: 'h', 4: '', 8: ''}


def _bits(size):
    """The bits of the register an access of `size` bytes is made with."""
    return 64 if size == 8 else 32


# PLAN 02 §1.5: "a load- or store-exclusive is a load or a store, each flagged atomic"
def _load_exclusive(size, rt, rn):
    def run(m, t):
        addr = _address(t, rn, 0)
        datum = m.load(addr, size)
        t.reservation = (addr, size)
        return effect(dsts=[_put(t, rt, datum, _bits(size))], loads=[Access(addr, size, datum)])
    return Inst('ldxr%s %s, [x%d]' % (SIZED[size], _r(rt, _bits(size)), rn), run)


# PLAN 02 §1.5: "A store-exclusive that fails writes its status and performs no store."
def _store_exclusive(size, rs, rt, rn):
    def run(m, t):
        addr, held = _address(t, rn, 0), t.reservation
        t.reservation = None
        if held != (addr, size):
            return effect(dsts=[_put(t, rs, 1, 32)])
        datum = _get(t, rt, 8 * size)
        m.store(addr, size, datum)
        return effect(dsts=[_put(t, rs, 0, 32)], stores=[Access(addr, size, datum)])
    return Inst('stxr%s w%d, %s, [x%d]' % (SIZED[size], rs, _r(rt, _bits(size)), rn), run)


# What an atomic instruction leaves in memory, of what was there and of its register.
ATOMIC = {
    'ldadd': lambda old, v, bits: old + v, 'ldclr': lambda old, v, bits: old & ~v,
    'ldeor': lambda old, v, bits: old ^ v, 'ldset': lambda old, v, bits: old | v,
    'ldsmax': lambda old, v, bits: max(sext(old, bits), sext(v, bits)),
    'ldsmin': lambda old, v, bits: min(sext(old, bits), sext(v, bits)),
    'ldumax': lambda old, v, bits: max(old, v), 'ldumin': lambda old, v, bits: min(old, v),
    'swp': lambda old, v, bits: v,
}


# PLAN 02 §1.5: "an atomic read-modify-write is its arithmetic operation, an exchange or
# compare-and-swap is an exchange"
def _atomic(op, size, rs, rt, rn):
    """Memory takes the operation's result, and rt what memory held."""
    def run(m, t):
        addr, v = _address(t, rn, 0), _get(t, rs, 8 * size)
        old = m.load(addr, size)
        new = None if None in (old, v) else ATOMIC[op](old, v, 8 * size) & _mask(8 * size)
        m.store(addr, size, new)
        return effect(dsts=[_put(t, rt, old, _bits(size))], loads=[Access(addr, size, old)],
                      stores=[Access(addr, size, new)])
    return Inst('%s%s %s, %s, [x%d]' % (op, SIZED[size], _r(rs, _bits(size)),
                                        _r(rt, _bits(size)), rn), run)


def _compare_swap(size, rs, rt, rn):
    """rs takes what memory held; memory takes rt where it held what rs expected, and is not
    written where it did not."""
    def run(m, t):
        addr, expected, new = _address(t, rn, 0), _get(t, rs, 8 * size), _get(t, rt, 8 * size)
        old = m.load(addr, size)
        _known(old, expected)
        stores = []
        if old == expected:
            m.store(addr, size, new)
            stores = [Access(addr, size, new)]
        return effect(dsts=[_put(t, rs, old, _bits(size))], loads=[Access(addr, size, old)],
                      stores=stores)
    return Inst('cas%s %s, %s, [x%d]' % (SIZED[size], _r(rs, _bits(size)), _r(rt, _bits(size)),
                                         rn), run)


def atomics(rng, addr, regs):
    """On the datum at the address in `addr`: an exclusive load and its store, a store with
    no reservation (it fails), an atomic read-modify-write, and two compare-and-swaps: one
    that expects what the datum holds, and one that expects its complement."""
    size = rng.choice(SIZES)
    a, b, c = rng.sample(regs, 3)
    return [_load_exclusive(size, a, addr), _store_exclusive(size, b, c, addr),
            _store_exclusive(size, b, c, addr),
            _atomic(rng.choice(sorted(ATOMIC)), size, c, a, addr),
            _load(WHOLE[size], _at(addr, 0), a), _compare_swap(size, a, b, addr),
            _dp('orn', 64, a, ZR, _plain(64, a)), _compare_swap(size, a, c, addr)]


# PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB
# maintenance operation by address carry a synthesized effective address"
def _by_address(text, rn):
    """A cache operation on the line an address lies in: the address, and no datum."""
    return Inst('%s, x%d' % (text, rn),
                lambda m, t: effect(loads=[Access(_address(t, rn, 0), 0, None)]))


def patch(site, donor, scratch):
    """Copy the instruction at the address in `donor` over the one at the address in `site`,
    and do what the architecture asks before the new one is executed: the data cache's line is
    cleaned, the instruction cache's invalidated, and the two are waited for."""
    wait = Inst('dsb ish', lambda m, t: effect())
    return [_load(WHOLE[4], _at(donor, 0), scratch), _store(4, _at(site, 0), scratch),
            _by_address('dc cvau', site), wait, _by_address('ic ivau', site), wait,
            Inst('isb', lambda m, t: effect())]


# A memory copy or set is three instructions, a prologue, a main part and an epilogue, and how
# its bytes fall among them is the implementation's to choose.  The trace has the choice the
# prologue's flags state (all four clear): the prologue moves what lies before the next page
# boundary of either address and leaves the pointers at the end and the count as minus what
# is left, or, where a copy has to go downward, leaves the pointers and counts what is left;
# the main part moves whole pages; the epilogue moves the rest.
# PLAN 02 §1.4: "Each iteration carries its own accesses and its own destination values"
def _up(addr):
    return PAGE - addr % PAGE           # the bytes from an address to the end of its page


def _down(addr):
    return addr % PAGE + 1              # the bytes from the start of its page to an address


def _most(size, apart=0):
    """What one iteration moves of `size` bytes: no more than an access carries a value for,
    and a copy no more than lie between its two addresses, so that what it loaded still
    stands when it has stored."""
    return min(size, STEP, apart) if apart else min(size, STEP)


def _moved(m, to, source, size):
    """One iteration of a copy: (its load, its store), each as a list."""
    datum = m.load(source, size)
    m.store(to, size, datum)
    return [Access(source, size, datum)], [Access(to, size, datum)]


def _filled(m, t, to, size, rs):
    """One iteration of a set: its store, as a list."""
    byte = _get(t, rs, 8)
    datum = None if byte is None else int.from_bytes(bytes([byte]) * size, 'little')
    m.store(to, size, datum)
    return [Access(to, size, datum)]


def _operands(t, regs):
    values = [_get(t, n) for n in regs]
    _known(*values)
    return values


def _ended(t, regs, values, more, loads, stores, flags=None):
    """What an execution of one of the instructions leaves: the registers as given, the
    flags a prologue names (clear where it ends, as they stand until then), and an exit to
    the instruction itself while its stage has more to move.
    PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path alike"
    """
    dsts = [_put(t, n, value) for n, value in zip(regs, values)]
    if flags:
        dsts.append(_set_flags(t, t.regs[FLAGS] if more else 0))
    return effect(dsts=dsts, loads=loads, stores=stores,
                  outcome=(True, t.pc) if more else (False, t.next))


def _copy_prologue(move):
    """CPYFP copies upward; CPYP downward where the source lies below the destination and
    reaches into it.  Each execution decides that anew on what is left."""
    def run(m, t):
        to, source, n = _operands(t, (TO, FROM, COUNT))
        if move and source < to < source + n:
            stage = min(n, _down(to + n - 1), _down(source + n - 1))
            step = _most(stage, to - source)
            loads, stores = _moved(m, to + n - step, source + n - step, step)
            return _ended(t, (TO, FROM, COUNT), (to, source, n - step), stage - step,
                          loads, stores, flags=True)
        stage = min(n, _up(to), _up(source))
        step = _most(stage, abs(to - source))
        loads, stores = _moved(m, to, source, step) if step else ([], [])
        to, source, n, more = to + step, source + step, n - step, stage - step
        after = (to, source, n) if more else (to + n, source + n, -n)
        return _ended(t, (TO, FROM, COUNT), after, more, loads, stores, flags=True)
    return run


def _left(count):
    """The bytes a main part or an epilogue has to move: the count the prologue left is minus
    them.  A program here leaves a main part no whole page, and a copy that goes downward is
    finished by its prologue."""
    left = -count & MASK
    if left >= PAGE:
        raise Unmodelled('a copy or a set with whole pages to move, or a copy downward that '
                         'its prologue left unfinished')
    return left


def _main(regs):
    """A main part moves whole pages, and a program here leaves it none: it names its
    registers and moves nothing."""
    def run(m, t):
        _left(_operands(t, regs)[-1])
        return _ended(t, regs, [t.regs[n] for n in regs], 0, [], [])
    return run


def _copy_epilogue(m, t):
    to, source, n = _operands(t, (TO, FROM, COUNT))
    left = _left(n)
    at, of = (to - left) & MASK, (source - left) & MASK
    step = min(_most(left, abs(to - source)), _up(at), _up(of))
    loads, stores = _moved(m, at, of, step) if step else ([], [])
    return _ended(t, (TO, FROM, COUNT), (to, source, step - left), left - step, loads, stores)


def _copy(move):
    """The three instructions of a copy of x7 bytes from the address in x6 to the one in x5."""
    name = 'cpy' if move else 'cpyf'
    stages = (('p', _copy_prologue(move)), ('m', _main((TO, FROM, COUNT))),
              ('e', _copy_epilogue))
    return [Inst('%s%s [x%d]!, [x%d]!, x%d!' % (name, stage, TO, FROM, COUNT), run)
            for stage, run in stages]


def _set_prologue(rs):
    def run(m, t):
        to, n = _operands(t, (TO, COUNT))
        stage = min(n, _up(to))
        step = _most(stage)
        stores = _filled(m, t, to, step, rs) if step else []
        to, n, more = to + step, n - step, stage - step
        return _ended(t, (TO, COUNT), (to, n) if more else (to + n, -n), more, [], stores,
                      flags=True)
    return run


def _set_epilogue(rs):
    def run(m, t):
        to, n = _operands(t, (TO, COUNT))
        left = _left(n)
        at = (to - left) & MASK
        step = min(_most(left), _up(at))
        stores = _filled(m, t, at, step, rs) if step else []
        return _ended(t, (TO, COUNT), (to, step - left), left - step, [], stores)
    return run


def _set(rs):
    """The three instructions of a set of x7 bytes at the address in x5 to rs's low byte."""
    stages = (('p', _set_prologue(rs)), ('m', _main((TO, COUNT))),
              ('e', _set_epilogue(rs)))
    return [Inst('set%s [x%d]!, x%d!, %s' % (stage, TO, COUNT, _r(rs)), run)
            for stage, run in stages]


def _ranged(to, source, count, base):
    """Point x5 and x6 above the base and count in x7."""
    return offset(TO, base, to) + offset(FROM, base, source) + small(COUNT, count)


def _under(rng):
    """Point x5 a few bytes under the page the stack pointer is in.  The window lies in one
    page; a thread's stack does not, and between a program's instructions it holds nothing: a
    copy or a set from here goes over a page boundary, so its prologue stops there and its
    epilogue has the rest."""
    return ([_dp('add', 64, TO, SP, _constant(0)),
             _dp('and', 64, TO, TO, _constant(MASK & -PAGE, '#0x%x'))] +
            offset(TO, TO, -rng.randrange(1, STEP)))


def bulk(rng, base, window):
    """Memory copies and sets on the window above the base: a copy of more bytes than one
    iteration moves; a move upward and one downward within its own source, which go a few
    bytes at a time; a set with a count of zero and one with a count; and a copy and a set
    that go over a page boundary."""
    half = window // 2
    n, short, gap = rng.randrange(130, 200), rng.randrange(40, 100), rng.randrange(8, 20)
    src, dst = rng.randrange(half - n), half + rng.randrange(half - n)
    low = rng.randrange(window - short - gap)
    return (_ranged(dst, src, n, base) + _copy(False) +
            _ranged(low + gap, low, short, base) + _copy(True) +
            _ranged(low, low + gap, short, base) + _copy(rng.random() < 0.5) +
            small(COUNT, 0) + _set(rng.choice(SCRATCH)) +
            offset(TO, base, rng.randrange(window - n)) + small(COUNT, n) +
            _set(rng.choice(SCRATCH + [ZR])) +
            _under(rng) + offset(FROM, base, src) + small(COUNT, n) + _copy(False) +
            _under(rng) + small(COUNT, n) + _set(rng.choice(SCRATCH)))


def _sys_write(m, t):
    count = _get(t, 2)
    m.output += m.raw(_get(t, 1), count)
    return count


# PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
def _sys_clone(m, t):
    child = dict(t.regs)
    child[0], child[SP] = 0, _get(t, 1)
    m.spawn(t.next, child)
    tid = m.pid + len(m.threads) - 1    # -pid names the threads in the order they are made
    m.store(_get(t, 2), 4, tid)
    return tid


def _sys_futex(m, t):
    # The wait ends when the thread waited for has exited, which clears the word; whether the
    # call slept or found the word already cleared is the host's timing, so its result is not
    # a value the model knows.
    m.store(_get(t, 0), 4, 0)
    return None


# PLAN 02 §3.4: "Delivery changes the PC, stack pointer and argument registers and starts the
# handler"
def _delivered(t, signal, handler):
    """The registers a handler starts with: the signal, where the frame holds what the system
    says of it and the state interrupted, a frame record, and the return the program gave
    (its handler: this one never returns by it)."""
    sp = _get(t, SP)
    frame = Within(sp - FRAMES, sp)
    return {0: signal, 1: frame, 2: frame, 29: Within(sp - FRAMES, sp, 16), LR: handler,
            SP: Within(sp - FRAMES, sp, 16)}


SIGSET = 8                              # the bytes of a signal set
SIGNAL_CALLS = {signals.ACTION: 134, signals.PROTECT: 226, signals.TELL: 131,
                signals.RETURN: 139}

SYSCALLS = {64: _sys_write, 98: _sys_futex, 220: _sys_clone,
            **signals.calls(SIGNAL_CALLS, _get, lambda t: _get(t, 0), 8, 0, _delivered)}
EXITS = (93, 94)                        # exit, exit_group


# PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote) are
# recorded as the syscall's destinations"
def _svc(m, t):
    call = _get(t, 8)
    if call in EXITS:
        return effect(exits=True)
    if call not in SYSCALLS:
        raise Unmodelled('system call %s' % call)
    return effect(dsts=[_put(t, 0, SYSCALLS[call](m, t))], outcome=(False, t.next))


def _syscall(call):
    return small(8, call) + [Inst('svc #0', _svc)]


def write_call(symbol, length):
    return small(0, 1) + address(1, symbol) + small(2, length) + _syscall(64)


# PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote) are
# recorded as the syscall's destinations"
def system(name, *args):
    """A call the program makes for its signals; an argument is a number or a symbol."""
    out = []
    for k, arg in enumerate(args):
        out += address(k, arg) if isinstance(arg, str) else number(k, arg)
    return out + _syscall(SIGNAL_CALLS[name])


# PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a fixup, a
# signal, another task) still ends its level"
def sigaction(signal, handler):
    """struct sigaction: the handler, SA_SIGINFO, SA_RESTORER and SA_NODEFER, the code a
    handler that returns goes to, and no signal blocked: the signal may come again behind a
    handler left for good."""
    return ['    .quad %s, 0x44000004, %s, 0' % (handler, handler)]


# Where the system puts a frame is not the model's to know, and a computation may push a pair:
# a handler computes on a stack of the program's own.
# PLAN 02 §3.4: "No register change the consumer cannot see is ever left out"
def signal_entry():
    return offset(POINTER, SP, 0) + stack('cv_side')


# PLAN 02 §3.4: "`sigreturn` restores the interrupted state. Both are the OS's doing."
def signal_return(signal):
    """The system restores from the frame it left the stack pointer at."""
    return offset(SP, POINTER, 0) + _syscall(SIGNAL_CALLS[signals.RETURN])


def exit_process():
    return small(0, 0) + _syscall(94)


def exit_thread():
    return small(0, 0) + _syscall(93)


def spawn(child, stack_top, tid):
    """Start a thread at the label `child` on the stack that ends at `stack_top`; its id is
    kept, and written by the system to the word at `tid`, which is cleared when the thread
    exits."""
    return (number(0, CLONE_FLAGS) + address(1, stack_top) + [_aligned(1, 1)] +
            address(2, tid) + small(3, 0) + address(4, tid) + _syscall(220) +
            [_on_zero(False, 64, 0, child)] + offset(KEPT_TID, 0, 0))


def join(tid, again):
    """Wait until the thread whose id the word at `tid` holds has exited; `again` labels the
    first instruction."""
    return (address(0, tid) + small(1, 0) + offset(2, KEPT_TID, 0) + small(3, 0) +
            _syscall(98) + address(WORD, tid) +
            [_load(WHOLE[4], _at(WORD, 0), WORD), _on_zero(True, 32, WORD, again)])
