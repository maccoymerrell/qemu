#!/usr/bin/env python3
#
# ChampSim Tracer: the offline referee
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# PLAN 04 §4.2: "LLVM MC and Capstone, through their Python bindings, over a trace's recorded
# bytes, scoring opcode class, register sets and access rows against the trace"
#
# The referee reads the templates of a trace through cst_decode and hands the recorded bytes of
# every instruction to two reference decoders.  Each says what the instruction is: its mnemonic,
# its register operands and how each is accessed, its implicit registers, whether it loads or
# stores.  To that the referee adds what the architecture states and no decoder carries (the
# register a CSR number names, the group a vector register stands for), derives what the trace
# should hold (the opcode class of reference.rst, the kind and flags of 02 §2, the register
# sets, the memory positions) and compares.  A difference is a recorded correct choice of the
# tracer, a recorded defect of a reference decoder, or a disagreement, and a disagreement fails
# the run.
# PLAN validation §3: "a run passes when every difference is a recorded choice and fails on any
# other"
#
# Everything the referee holds for one ISA is one `Isa` record; the decoders and the comparison
# are the same for all of them.
#
# The referee runs after a trace exists and nothing in the plugin, the emulator or the build
# reaches it.  Capstone is its Python module.  This host has no Python binding of LLVM's MC
# layer, so LLVM is reached by its own two doors: llvm-mc disassembles the bytes into MCInsts,
# and the instruction descriptions those name are read out of libLLVM through ctypes.
# PLAN validation §0: "They are run after a trace exists, over the bytes the trace recorded, by
# programs under `tools/` and `validator/` that never run in-process."
#
# Exit status: 0 every difference is recorded; 1 a disagreement; 2 the referee could not score
# (no instructions, a decoder that answers nothing, an instrument that fails its own check).

import argparse
import collections
import concurrent.futures
import ctypes
import itertools
import re
import struct
import subprocess
import sys
import tempfile


class Failure(Exception):
    """The referee cannot score: a subject is missing or an instrument does not answer."""


# One instruction as the trace states it.  `where` is the template and index it was first met.
Insn = collections.namedtuple(
    'Insn', 'pc raw opcode kind flags srcs dsts loads stores imm deps where')

# One instruction as a reference states it: the mnemonic, the generic registers read and
# written, whether it may load and may store, the registers of its memory operand's address
# where the decoder marks one (None where it does not), the register operands in encoding
# order, each with its access ('r', 'w' or 'rw'), and the numbers among its operands (FIELD
# for one the decoder gives as its encoded field and not as the architecture counts it).
Said = collections.namedtuple('Said', 'name reads writes load store base regs numbers')
FIELD = 'field'


def said(name, regs, uses, defs, load, store, base, numbers):
    """What a decoder says, from its register operands and its implicit registers."""
    reads = {reg for reg, access in regs if 'r' in access} | set(uses)
    writes = {reg for reg, access in regs if 'w' in access} | set(defs)
    return Said(name, frozenset(reads), frozenset(writes), load, store, base, tuple(regs),
                tuple(numbers))


# A decoder may name several registers as one (a register list, an accumulator): the ISA's
# `generic` joins their names with `+`, and its `stated` takes them apart.
# PLAN validation §1: "`regs_read`/`regs_write`, operand access, memory operands, branch
# classification; a second decoder beside LLVM"
def expand(regs):
    return frozenset(part for reg in regs for part in reg.split('+'))


# What the referee holds for one ISA.
#   llvm         (backend, triple, llvm-mc's options) of LLVM's target
#   mnemonic     (the decoder, its own name of the instruction, the text it printed) to
#                the mnemonic the rows below are written in
#   registers    [(architectural name, encoding)]: the first register operand LLVM decodes from
#                the encoding is that register; [(name, encoding, n)]: operand n is
#   implicit     [(LLVM opcode, 'uses' or 'defs', names)]: the registers no operand names
#   prefixes     the LLVM opcodes that are a prefix of the instruction after them
#   capstone     (architecture, modes, syntax; None where it has one) of Capstone's
#   operand      (Capstone's module, an operand) to the registers the operand carries
#                beside its own register or address, [(register, access; None: its own)], and
#                its numbers beside an address's offset
#   address      where the numbers of an address are no immediate (x86's scale and
#                displacement), the kinds of LLVM's operands of one; None where an offset is
#                the instruction's immediate
#   generic      an architectural register name to the trace's generic register
#   stated       what a decoder said of some bytes, with what the architecture adds to it
#   opcode       a mnemonic to its opcode class, None where reference.rst states none
#   atomic       whether a mnemonic is an atomic memory operation
#   kind         (branch type, flags) of what a decoder said
#   choices      the recorded correct choices of the tracer
#   workarounds  the recorded defects of the reference decoders
#   variants     the instruction sets beside the usual one that give its encodings another
#                meaning, by name: LLVM's options (None where it does not decode the set),
#                Capstone's modes, the registers only this set's encodings witness, and what
#                of the fields above the set has its own of.  A trace does not say which its
#                CPU had, so the command line does (--variant).
#   fatal        the encodings, as bytes in hexadecimal, that end the process Capstone decodes
#                them in: it is not asked about them, and a row records that it says nothing
# PLAN validation §1: "`regs_read`/`regs_write`, operand access, memory operands, branch
# classification; a second decoder beside LLVM"
Isa = collections.namedtuple('Isa', 'llvm mnemonic registers implicit prefixes capstone '
                             'operand address generic stated opcode atomic kind choices '
                             'workarounds variants fatal', defaults=({}, None))
Variant = collections.namedtuple('Variant', 'options modes registers rules',
                                 defaults=((), {}))


def varied(isa, variant):
    """The rules of an ISA with its decoders set to one of its variants."""
    if variant is None:
        return isa
    if variant not in isa.variants:
        raise Failure('the ISA has no variant %s (it has: %s)' % (
            variant, ', '.join(sorted(isa.variants)) or 'none'))
    own = Variant(*isa.variants[variant])
    return isa._replace(llvm=own.options and isa.llvm[:2] + (own.options, isa.llvm[2],
                                                             own.registers),
                        capstone=(isa.capstone[0], own.modes, isa.capstone[2]), **own.rules)


# PLAN validation §1: "`regs_read`/`regs_write`, operand access, memory operands, branch
# classification; a second decoder beside LLVM"
def counted(what, count):
    """`what` with `count` made of each number the decoder did not give as a field."""
    return what._replace(numbers=tuple(n if n == FIELD else count(n) for n in what.numbers))


def plain_operand(cs, op):
    """The `operand` of an ISA whose Capstone operands are a register, an address or a number."""
    return [], [op.imm] if op.type == cs.CS_OP_IMM else []


# --- the trace -----------------------------------------------------------------------------------

TRACE_ISAS = {1: 'x86_64', 2: 'aarch64', 3: 'riscv64', 4: 'mipsel'}


# The rows are read one at a time, from a file of them or from the decoder as it writes them: a
# file of rows may hold a trace's whole body, which has no bound to hold it under.
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."
def trace_rows(args):
    """The decoder's tab-separated rows of the trace's dictionary, each as it is read."""
    if args.tsv:
        with open(args.tsv, encoding='utf-8') as f:
            yield from f
        return
    if not (args.trace and args.cst_decode):
        raise Failure('give TRACE.cst with --cst-decode, or --tsv FILE')
    with tempfile.TemporaryFile() as problem:
        with subprocess.Popen([args.cst_decode, '--format=tsv', '--templates-only', args.trace],
                              stdout=subprocess.PIPE, stderr=problem, text=True) as run:
            yield from run.stdout
        if run.returncode != 0:
            problem.seek(0)
            raise Failure('cst_decode exited %d: %s'
                          % (run.returncode, problem.read(300).decode(errors='replace').strip()))


def names(column):
    return [n for n in column.split(',') if n]


# Overlapping blocks hold the same instruction, so each (pc, bytes) is scored once.
# PLAN 03 §T2: "every template ending at this branch (overlapping blocks share one)"
def read_trace(lines):
    """(isa name, the distinct instructions of the dictionary), of the rows `lines` yields."""
    isa, rows = None, collections.OrderedDict()
    for line in lines:
        c = line.rstrip('\n').split('\t')
        if c[:2] == ['header', 'isa']:
            isa = TRACE_ISAS.get(int(c[2]))
        elif c[0] == 'insn':
            rows[(c[1], c[2])] = Insn(
                pc=int(c[3], 16), raw=c[14], opcode=c[4], kind=c[5], flags=frozenset(names(c[7])),
                srcs=names(c[8]), dsts=names(c[9]), loads=int(c[10]), stores=int(c[11]),
                imm=int(c[12]) if c[12] else None, deps={}, where=(c[1], c[2]))
        elif c[0] == 'dep':
            rows[(c[1], c[2])].deps.setdefault(c[3], {})[int(c[4])] = int(c[5], 16)
    if isa is None:
        raise Failure('the rows carry no header: is this cst_decode --format=tsv output?')
    distinct = collections.OrderedDict()
    for insn in rows.values():
        distinct.setdefault((insn.pc, insn.raw), insn)
    if not distinct:
        raise Failure('the trace holds no instruction: there is nothing to score')
    return isa, list(distinct.values())


# --- the differences a run expects ---------------------------------------------------------------

# One field on which the trace and a reference differ: the values only the trace holds and the
# values only the reference holds.
Diff = collections.namedtuple('Diff', 'who field name trace ref')

# A row records part of a difference: for the decoder `who` ('*': either) and the field, on a
# mnemonic the pattern matches, the values the trace may hold beyond the reference and the
# values the reference may hold beyond the trace, with the ruling.  A difference is recorded
# when rows cover all of it; a row never makes a difference required.
# PLAN validation §3: "each such difference is written down once (the adjudication list below)
# and then expected"
Row = collections.namedtuple('Row', 'who field pattern trace ref why')


def only(*values):
    return frozenset(values)


def recorded(diff, rows):
    """The rows that together cover the difference; [] when they do not."""
    rows = [r for r in rows if r.who in ('*', diff.who) and r.field == diff.field and
            re.fullmatch(r.pattern, diff.name)]
    covered_trace = frozenset().union(*[r.trace for r in rows])
    covered_ref = frozenset().union(*[r.ref for r in rows])
    if diff.trace <= covered_trace and diff.ref <= covered_ref:
        return [r for r in rows if r.trace & diff.trace or r.ref & diff.ref]
    return []


# --- riscv64: registers --------------------------------------------------------------------------

# The referee's own register table: an architectural name to the generic register the trace
# must carry for it.
# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`; the
# architected `SP`, `LR`, frame pointer → their singletons)"
# PLAN 04 §3.2: "RISC-V `vstart → REG_VSTART`, `vcsr`/MSACSR → `REG_VCSR`, every other `SYS →
# REG_SYS`."
RISCV_NAMED = {
    'x0': 'REG_ZERO', 'x1': 'REG_LR', 'x2': 'REG_SP', 'x8': 'REG_FP_REG',
    'vl': 'REG_VCTRL', 'vtype': 'REG_VCTRL', 'vxrm': 'REG_VCSR', 'vxsat': 'REG_VCSR',
    'vcsr': 'REG_VCSR', 'vstart': 'REG_VSTART', 'frm': 'REG_FCSR', 'fflags': 'REG_FCSR',
    'fcsr': 'REG_FCSR', 'ssp': 'REG_SYS', 'sstatus': 'REG_FLAGS', 'mstatus': 'REG_FLAGS',
}
RISCV_BANKS = {'x': 'REG_GPR', 'f': 'REG_FPR', 'v': 'REG_VEC'}

# The names Capstone prints, in register-number order.
RISCV_ABI_X = ('zero ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 s2 s3 s4 s5 s6 s7 s8 '
               's9 s10 s11 t3 t4 t5 t6').split()
RISCV_ABI_F = ('ft0 ft1 ft2 ft3 ft4 ft5 ft6 ft7 fs0 fs1 fa0 fa1 fa2 fa3 fa4 fa5 fa6 fa7 fs2 '
               'fs3 fs4 fs5 fs6 fs7 fs8 fs9 fs10 fs11 ft8 ft9 ft10 ft11').split()


def riscv_generic(name):
    """The generic register of an architectural name such as x5, a0, f10, v3 or vl."""
    name = {'fp': 's0'}.get(name, name)
    if name in RISCV_ABI_X:
        name = 'x%d' % RISCV_ABI_X.index(name)
    elif name in RISCV_ABI_F:
        name = 'f%d' % RISCV_ABI_F.index(name)
    if name in RISCV_NAMED:
        return RISCV_NAMED[name]
    if name[:1] in RISCV_BANKS and name[1:].isdigit():
        return '%s%d' % (RISCV_BANKS[name[0]], int(name[1:]))
    raise Failure('the referee has no generic register for `%s`' % name)


def group(first, count):
    """The vector registers of a group."""
    return {'REG_VEC%d' % n for n in range(first, first + count)}


def riscv_witnesses():
    """[(register name, an encoding whose first register operand it is)].  LLVM numbers an FP
    register once per width and a vector register group apart from its first register."""
    words = []
    for n in range(32):
        words += [('x%d' % n, 0x00000013 | n << 7),         # addi xN, x0, 0
                  ('f%d' % n, 0x20000053 | n << 7),         # fsgnj.s fN, f0, f0
                  ('f%d' % n, 0x22000053 | n << 7),         # fsgnj.d fN, f0, f0
                  ('f%d' % n, 0x24000053 | n << 7),         # fsgnj.h fN, f0, f0
                  ('v%d' % n, 0x02000057 | n << 7)]         # vadd.vv vN, v0, v0
    for nr in (2, 4, 8):                                    # vmv<nr>r.v vN, v0
        words += [('v%d' % n, 0x9e003057 | (nr - 1) << 15 | n << 7) for n in range(0, 32, nr)]
    return [(name, word.to_bytes(4, 'little').hex()) for name, word in words]


# The registers no operand names.  LLVM 18 describes no other implicit register for RISC-V.
RISCV_IMPLICIT = [('VSETVLI', 'defs', ['vtype', 'vl']), ('VFADD_VV', 'uses', ['frm']),
                  ('SSPUSH', 'uses', ['ssp'])]


# --- riscv64: classes, kinds ---------------------------------------------------------------------

# A compressed instruction is its expansion: the classes and kinds below are stated for the
# base instruction it stands for (The RISC-V Instruction Set Manual, "C" chapter).
RVC = {
    'c.addi4spn': 'addi', 'c.lw': 'lw', 'c.ld': 'ld', 'c.sw': 'sw', 'c.sd': 'sd',
    'c.nop': 'addi', 'c.addi': 'addi', 'c.addiw': 'addiw', 'c.li': 'addi', 'c.addi16sp': 'addi',
    'c.lui': 'lui', 'c.srli': 'srli', 'c.srai': 'srai', 'c.andi': 'andi', 'c.sub': 'sub',
    'c.xor': 'xor', 'c.or': 'or', 'c.and': 'and', 'c.subw': 'subw', 'c.addw': 'addw',
    'c.j': 'jal', 'c.beqz': 'beq', 'c.bnez': 'bne', 'c.slli': 'slli', 'c.lwsp': 'lw',
    'c.ldsp': 'ld', 'c.jr': 'jalr', 'c.mv': 'add', 'c.ebreak': 'ebreak', 'c.jalr': 'jalr',
    'c.add': 'add', 'c.swsp': 'sw', 'c.sdsp': 'sd', 'c.fld': 'fld', 'c.fsd': 'fsd',
    'c.fldsp': 'fld', 'c.fsdsp': 'fsd',
}

# The opcode class of a mnemonic, where reference.rst (Generic opcodes) states one.  A mnemonic
# no row matches has no stated class and is counted as unscored, never passed as agreeing.
# PLAN 04 §4.2: "scoring opcode class, register sets and access rows against the trace (01
# §3.11)"
RISCV_CLASSES = [(re.compile(pattern), opcode) for pattern, opcode in [
    (r'addi?w?|add\.uw', 'GEN_OP_INT_ADD'), (r'subw?', 'GEN_OP_INT_SUB'),
    (r'mul(h|hu|hsu|w)?', 'GEN_OP_INT_MUL'), (r'(div|rem)u?w?', 'GEN_OP_INT_DIV'),
    (r'andi?', 'GEN_OP_AND'), (r'ori?', 'GEN_OP_OR'), (r'xori?', 'GEN_OP_XOR'),
    (r'slli?w?|slli\.uw', 'GEN_OP_SHL'), (r'sr[la]i?w?', 'GEN_OP_SHR'),
    (r'rolw?', 'GEN_OP_ROL'), (r'rori?w?', 'GEN_OP_ROR'),
    (r'(clz|ctz|cpop)w?', 'GEN_OP_BITMANIP'),
    (r'l[bhwd]u?|fl[hwdq]|lr\.[wd]', 'GEN_OP_LOAD'),
    (r's[bhwd]|fs[hwdq]|sc\.[wd]', 'GEN_OP_STORE'),
    (r'amo(swap|cas|maxu?|minu?)\.[bhwdq]', 'GEN_OP_XCHG'),
    (r'amoadd\.[bhwd]', 'GEN_OP_INT_ADD'), (r'amoand\.[bhwd]', 'GEN_OP_AND'),
    (r'amoor\.[bhwd]', 'GEN_OP_OR'), (r'amoxor\.[bhwd]', 'GEN_OP_XOR'),
    (r'auipc|sh[123]add(\.uw)?', 'GEN_OP_LEA'),
    (r'sext\.[bh]', 'GEN_OP_MOVSX'), (r'zext\.[hw]', 'GEN_OP_MOVZX'),
    (r'jalr?|beq|bne|bltu?|bgeu?', 'GEN_OP_BRANCH'), (r'ecall|ebreak', 'GEN_OP_SYSCALL'),
    (r'fence(\.i)?', 'GEN_OP_FENCE'), (r'slti?u?', 'GEN_OP_SETCC'),
    (r'fadd\.[hsdq]', 'GEN_OP_FP_ADD'), (r'fsub\.[hsdq]', 'GEN_OP_FP_SUB'),
    (r'fmul\.[hsdq]', 'GEN_OP_FP_MUL'), (r'fdiv\.[hsdq]', 'GEN_OP_FP_DIV'),
    (r'fsqrt\.[hsdq]', 'GEN_OP_FP_SQRT'), (r'fmadd\.[hsdq]', 'GEN_OP_FP_MADD'),
    (r'fmsub\.[hsdq]', 'GEN_OP_FP_MSUB'), (r'fcvt\..*', 'GEN_OP_FP_CVT'),
    (r'f(eq|lt|le)\.[hsdq]', 'GEN_OP_FP_CMP'),
    (r'prefetch\.[irw]', 'GEN_OP_PREFETCH'), (r'cbo\.(clean|flush|inval)', 'GEN_OP_CACHE_FLUSH'),
    (r'sfence\.vma|hfence\.[gv]vma|hinval\.[gv]vma|sinval\.vma', 'GEN_OP_TLB_FLUSH'),
    (r'cm\.popretz?', 'GEN_OP_RET'), (r'cm\.push', 'GEN_OP_PUSH'), (r'cm\.pop', 'GEN_OP_POP'),
    (r'vf?w?addu?\.[vw][vxif]|vadc\.v[vxi]m', 'GEN_OP_VEC_ADD'),
    (r'vf?w?subu?\.[vw][vxf]|vsbc\.v[vx]m', 'GEN_OP_VEC_SUB'),
    (r'vf?w?mul(h|hu|hsu|u|su)?\.v[vxf]', 'GEN_OP_VEC_MUL'),
    (r'vf?(div|rem)u?\.v[vxf]|vfrdiv\.vf', 'GEN_OP_VEC_DIV'), (r'vfsqrt\.v', 'GEN_OP_VEC_SQRT'),
    (r'v(and|or|xor)\.v[vxi]|vm(and|nand|andn|xor|or|nor|orn|xnor)\.mm', 'GEN_OP_VEC_LOGIC'),
    (r'vf?m(acc|add)\.v[vxf]', 'GEN_OP_VEC_MADD'), (r'vfm(sac|sub)\.v[vf]', 'GEN_OP_VEC_MSUB'),
    (r'vmv\.v\.[vxi]|vfmv\.v\.f|vmv\dr\.v', 'GEN_OP_VEC_MOV'),
    (r'vrgather(ei16)?\.v[vxi]|vslide(up|down)\.v[xi]|vf?slide1(up|down)\.v[xf]|vcompress\.vm|'
     r'vf?merge\.v[vxif]m', 'GEN_OP_VEC_SHUF'),
]]

# The exclusive-monitor pair and every atomic read-modify-write (reference.rst, the atomic flag).
RISCV_ATOMIC = re.compile(r'(amo\w+|lr|sc)\.[bhwdq]')

RISCV_LINK = ('REG_LR', 'REG_GPR5')     # x1 and x5, the link registers of the hint table


# PLAN validation §1: "instruction descriptions, implicit uses and defs, `mayLoad`/`mayStore`,
# operand classes"
def riscv_mnemonic(who, name, text):
    """LLVM's opcode name is the mnemonic no alias hides; Capstone prints it first."""
    return name.lower().replace('_', '.') if who == 'llvm' else text.split()[0]


def riscv_base(name):
    """The base instruction a mnemonic stands for: its expansion, without ordering hints."""
    return re.sub(r'\.(aq\.rl|aqrl|aq|rl)$', '', RVC.get(name, name))


def riscv_opcode(name):
    for pattern, opcode in RISCV_CLASSES:
        if pattern.fullmatch(riscv_base(name)):
            return opcode
    return None


def riscv_atomic(name):
    return bool(RISCV_ATOMIC.fullmatch(riscv_base(name)))


def gpr(regs):
    """The one integer register among `regs`, None where there is none or more than one."""
    found = [r for r in regs if r.startswith('REG_GPR') or r in ('REG_ZERO', 'REG_LR', 'REG_SP',
                                                                  'REG_FP_REG')]
    return found[0] if len(found) == 1 else None


# PLAN 02 §2: "A RISC-V `jalr` whose `rd` and `rs1` are both link registers and differ is the
# spec's pop-then-push and carries both the return and the call flag"
# PLAN 04 §2.1: "The RISC-V link-register rule is the spec's return-address-stack hint over
# `rd`/`rs1` (02 §2). The return flag never comes from a mnemonic alias."
def riscv_kind(what):
    """(branch type, flags) of 02 §2 for what a decoder says the instruction is."""
    base = riscv_base(what.name)
    rd = gpr(what.writes) or 'REG_ZERO'
    if base in ('beq', 'bne', 'blt', 'bltu', 'bge', 'bgeu'):
        return 'BRANCH_DIRECT', {'CST_INSN_FLAG_BRANCH_COND'}
    if base == 'jal':
        return 'BRANCH_DIRECT', set() if rd == 'REG_ZERO' else {'CST_INSN_FLAG_CALL'}
    if base == 'jalr':
        rs1 = gpr(what.reads)
        push, pop = rd in RISCV_LINK, rs1 in RISCV_LINK and rs1 != rd
        flags = ({'CST_INSN_FLAG_CALL'} if push else set()) | (
            {'CST_INSN_FLAG_RETURN'} if pop else set())
        return 'BRANCH_INDIRECT', flags
    if base in ('ecall', 'ebreak'):
        return 'BRANCH_SYSCALL', set()
    if base in ('sret', 'mret', 'dret', 'mnret'):
        return 'BRANCH_ERET', set()
    return 'BRANCH_NONE', set()


# --- riscv64: what the architecture adds to a decoder's statement --------------------------------

# A CSR instruction reads and writes the CSR its encoding names, which the decoders carry as a
# number.  The referee states it from the Zicsr fields.  A read-only identification register is
# no operand; a CSR with no generic register of its own is REG_SYS.
# PLAN 02 §1.1: "A system or control register is a source exactly when the architecture lets
# software write it at any time, so that a dependency on its last writer is real"
RISCV_CSRS = {0x001: 'fflags', 0x002: 'frm', 0x003: 'fcsr', 0x008: 'vstart', 0x009: 'vxsat',
              0x00a: 'vxrm', 0x00f: 'vcsr', 0x011: 'ssp', 0xc20: 'vl', 0xc21: 'vtype',
              0x100: 'sstatus', 0x300: 'mstatus'}
RISCV_IDENTITY_CSRS = (0xc22, 0xf11, 0xf12, 0xf13, 0xf14, 0xf15)    # vlenb, the machine ids


def riscv_csr(word, what):
    """`what` with the CSR operand of a CSR instruction among its reads and writes."""
    csr, source = word >> 20, word >> 15 & 31
    if not re.fullmatch(r'csrr[wsc]i?', what.name) or csr in RISCV_IDENTITY_CSRS:
        return what
    reg = riscv_generic(RISCV_CSRS[csr]) if csr in RISCV_CSRS else 'REG_SYS'
    swaps = what.name.startswith('csrrw')
    reads = what.reads | {reg} if not swaps or word >> 7 & 31 else what.reads
    writes = what.writes | {reg} if swaps or source else what.writes
    return what._replace(reads=frozenset(reads), writes=frozenset(writes))


# A vector operand names a register group: EMUL registers from a number that is a multiple of
# EMUL (V specification, vector register grouping).  EMUL follows vtype, which no instruction
# word carries, so the referee states the largest group each operand has over the vtypes the
# encoding is legal under: those where its numbers are groups and none overlaps another but as
# the specification lets it (riscv_legal).
# PLAN 02 §1.1: "every register it may read and every register it may write, whether or not"
#
# One row per operand shape: the mnemonics, then what the vd (or vs3), vs2 and vs1 fields are.
#   L     a group of LMUL registers             W    a group of 2 LMUL (a widened operand)
#   ext   a group of LMUL / f                   idx  an index group: EEW / SEW of LMUL
#   one   one register (a mask, the element group a cipher's .vs form takes)
#   elem  one register, of which element 0 is the operand, SEW wide; welem, twice that
#   n     exactly n registers
#   state a group of LMUL registers read and written: the state a cipher's round works on
#   mask  one register holding a mask result: its old value is a source, because the bits past
#         vl are kept whatever vtype says (limitations.rst, the tail-undisturbed bound)
#   keep  a group of LMUL registers, the first of which are a source (riscv_kept): a slide up
#         leaves the elements below its offset as they were whatever vtype says
# PLAN 02 §1.3: "RVV `vstart`/tail-undisturbed) stand exactly as stated there."
# PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge) names the old value
# as a read"
V_SHAPES = [(re.compile(pattern), fields) for pattern, *fields in [
    (r'vmv(?P<n>\d)r\.v', 'n', 'n', None),
    (r'vl(?P<n>\d)re\d+\.v', 'n', None, None), (r'vs(?P<n>\d)r\.v', 'n', None, None),
    (r'vlm\.v', 'mask', None, None), (r'vsm\.v', 'one', None, None),
    (r'v[ls]s?(seg(?P<nf>\d))?e\d+(ff)?\.v', 'L', None, None),
    (r'v[ls][uo]x(seg(?P<nf>\d))?ei(?P<eew>\d+)\.v', 'L', 'idx', None),
    (r'vmv\.v\.v', 'L', None, 'L'), (r'vmv\.v\.[xi]|vfmv\.v\.f|vid\.v', 'L', None, None),
    (r'vmv\.s\.x|vfmv\.s\.f', 'one', None, None),
    (r'vmv\.x\.s|vfmv\.f\.s|vcpop\.m|vfirst\.m', None, 'one', None),
    (r'vms[bio]f\.m', 'mask', 'one', None), (r'viota\.m', 'L', 'one', None),
    (r'vm\w+\.mm', 'mask', 'one', 'one'),
    (r'vm([sf]\w+|adc)\.vvm?', 'mask', 'L', 'L'), (r'vm([sf]\w+|adc)\.v[xif]m?', 'mask', 'L', None),
    (r'vf?red\w+\.vs', 'elem', 'L', 'elem'), (r'vf?wred\w+\.vs', 'welem', 'L', 'welem'),
    (r'vcompress\.vm', 'L', 'L', 'one'),
    (r'v[sz]ext\.vf(?P<f>\d)', 'L', 'ext', None),
    (r'vrgatherei(?P<eew>\d+)\.vv', 'L', 'L', 'idx'), (r'vslideup\.v[xi]', 'keep', 'L', None),
    (r'vf?w\w+\.wv', 'W', 'W', 'L'), (r'vf?w\w+\.w[xf]', 'W', 'W', None),
    (r'(vaes[ed][fm]|vsm4r|vgmul)\.vv|(vaeskf2|vsm3c)\.vi', 'state', 'L', None),
    (r'(vaes[ed][fm]|vaesz|vsm4r)\.vs', 'state', 'one', None),
    (r'(vghsh|vsha2(ms|c[hl]))\.vv', 'state', 'L', 'L'),
    (r'vf?w\w+\.vv', 'W', 'L', 'L'), (r'vf?w[\w.]+\.v[xif]?', 'W', 'L', None),
    (r'vf?n\w+\.wv', 'L', 'W', 'L'), (r'vf?n[\w.]+\.w[xi]?', 'L', 'W', None),
    (r'v\w+\.vvm?', 'L', 'L', 'L'), (r'v[\w.]+\.v[xif]?m?', 'L', 'L', None),
]]


def riscv_shape(name):
    """(the kinds of the vd, vs2 and vs1 fields, the sizes the mnemonic names)."""
    for pattern, kinds in V_SHAPES:
        m = pattern.fullmatch(name)
        if m:
            return kinds, {key: int(value) for key, value in m.groupdict().items() if value}
    raise Failure('the referee states no vector operand shape for `%s`' % name)


# The instructions no source group of which the destination may overlap at all, each by its own
# section of the V or the vector cryptography specification; the stores, whose vd field is a
# source; and the multiply-adds, whose vd is both.
V_APART = re.compile(r'vrgather.*|vslideup.*|vf?slide1up.*|vcompress.*|viota.*|vl[uo]xseg.*|'
                     r'v(aes|sm4r).*\.vs')
V_STORE = re.compile(r'vs([uo]x|s)?(seg\d)?ei?\d+\.v|vs\dr\.v|vsm\.v')
V_ADDEND = re.compile(r'vf?w?n?m(acc|sac|add|sub)\w*\.v[vxf]')

ONE_REGISTER = ('one', 'mask', 'elem', 'welem')

# An operand's registers under a vtype, with the width of its elements: 1 for a mask, None where
# the encoding fixes the registers.  `whole` says that its EMUL is at least 1.
Span = collections.namedtuple('Span', 'kind eew first count whole')


def riscv_span(kind, number, sizes, sew, eighths):
    """The registers of an operand under SEW and an LMUL of so many eighths; None where its
    number, its width or its EMUL is none the specification allows."""
    if kind in ONE_REGISTER or kind == 'n':
        width = {'one': 1, 'mask': 1, 'elem': sew, 'welem': 2 * sew}.get(kind)
        return Span(kind, width, number, sizes['n'] if kind == 'n' else 1, True)
    over, under = {'W': (2, 1), 'ext': (1, sizes.get('f', 1)),
                   'idx': (sizes.get('eew', sew), sew)}.get(kind, (1, 1))
    eew, emul = sew * over // under, eighths * over / under
    count = max(1, int(emul) // 8)
    fields = 1 if kind == 'idx' else sizes.get('nf', 1)
    if not (8 <= eew <= 64 and 1 <= emul <= 64 and number % count == 0 and
            count * fields <= 8 and number + count * fields <= 32):
        return None
    return Span(kind, eew, number, count * fields, emul >= 8)


def meet(a, b):
    return a.first < b.first + b.count and b.first < a.first + a.count


def riscv_legal(name, spans, masked, strict):
    """Whether the operands may stand together (V specification 5.2 and 5.3).  A destination may
    overlap a source of its own width, the first registers of a source of wider elements, or
    with its last registers a source of narrower ones whose EMUL is at least 1; it may overlap
    v0 as the mask only if it is a mask or a scalar itself.  No register is read as elements of
    two widths, a mask's being 1; without `strict`, v0 as the mask is let off that."""
    to, mask = spans[0], [Span('mask', 1, 0, 1, True)] if masked else []
    sources = [s for s in spans[1:] if s and s.eew]
    if to and to.eew and 'elem' not in to.kind and not V_STORE.fullmatch(name):
        for s in sources:
            lowest, highest = to.first == s.first, to.first + to.count == s.first + s.count
            if meet(to, s) and (V_APART.fullmatch(name) or not (
                    to.eew == s.eew or (lowest if to.eew < s.eew else highest and s.whole))):
                return False
        if to.kind != 'mask' and any(meet(to, s) for s in mask):
            return False
    if to and to.eew and (to.kind == 'state' or V_STORE.fullmatch(name) or
                          V_ADDEND.fullmatch(name)):
        sources.append(to)
    return all(a.eew == b.eew or not meet(a, b) for a, b in
               itertools.combinations(sources + (mask if strict else []), 2))


def riscv_spans(name, kinds, numbers, sizes, masked):
    """The most registers each of the vd, vs2 and vs1 fields stands for over the vtypes the
    encoding is legal under; 0 for no operand.  vadc.vvm v8, v24, v0, v0 reads v0 at two widths
    whatever vtype says: it is reserved, a machine may run it, and one that does has for it the
    vtypes the other rules leave."""
    vtypes = []
    for sew, eighths in itertools.product((8, 16, 32, 64), (1, 2, 4, 8, 16, 32, 64)):
        spans = [kind and riscv_span(kind, n, sizes, sew, eighths)
                 for kind, n in zip(kinds, numbers)]
        if 8 * eighths >= sew and all(s or not k for k, s in zip(kinds, spans)):
            vtypes.append(spans)
    legal = [spans for spans in vtypes if riscv_legal(name, spans, masked, True)] or \
            [spans for spans in vtypes if riscv_legal(name, spans, masked, False)]
    if not legal:
        raise Failure('no vtype is legal for the operands of `%s` %s' % (name, numbers))
    return [max(s.count if s else 0 for s in column) for column in zip(*legal)]


def riscv_kept(name, field):
    """The registers of its group a slide up may keep elements of: those that hold one below its
    offset, which x[rs1] may put past them all and x0 puts below the first.  An immediate one is
    counted in the widest elements, 64 bits, two to a register of the V extension's least VLEN."""
    return 8 if name.endswith('.vx') and field else (field + 1) // 2


def riscv_vector(word, what):
    """`what` with each vector operand standing for the whole of its register group, and with
    the stride register or the index group among the registers of its memory operand."""
    vec = [(int(reg[7:]), access) for reg, access in what.regs if reg.startswith('REG_VEC')]
    if not vec:
        return what
    kinds, sizes = riscv_shape(what.name)
    numbers = (word >> 7 & 31, word >> 20 & 31, word >> 15 & 31)
    # With vm clear the instruction reads v0, one register, as its mask or its carry.  A decoder
    # names it last (v0.t) or not at all (the v0 of vmerge.vvm and vadc.vvm is fixed text).
    # PLAN 02 §1.1: "every register it may read and every register it may write, whether or not"
    masked = not word >> 25 & 1
    spans = riscv_spans(what.name, kinds, numbers, sizes, masked)
    named = masked and vec[-1] == (0, 'r') and len(vec) > sum(map(bool, kinds))
    operands = vec[:-1] if named else vec
    reads, writes = group(0, 1 if masked else 0), set()
    for n, access in operands:
        mine = [span for span, number in zip(spans, numbers) if span and number == n]
        if not mine or ('w' in access and not (spans[0] and numbers[0] == n)):
            raise Failure('the vector operands of `%s` do not fit the shape the referee states'
                          % what.name)
        reads |= group(n, max(mine) if 'r' in access else 0)
        writes |= group(n, spans[0] if 'w' in access else 0)
    if any(span and number not in dict(operands) for span, number in zip(spans, numbers)):
        raise Failure('a decoder names no register for a vector operand of `%s`' % what.name)
    # PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge) names the old
    # value as a read"
    if kinds[0] in ('mask', 'state'):
        reads |= group(numbers[0], spans[0])
    elif kinds[0] == 'keep':
        reads |= group(numbers[0], min(spans[0], riscv_kept(what.name, numbers[2])))
    base = what.base
    if base is not None and kinds[1] == 'idx':
        base |= group(numbers[1], spans[1])
    elif base is not None and re.fullmatch(r'v[ls]s(seg\d)?e\d+\.v', what.name):
        base |= {riscv_generic('x%d' % numbers[1])}

    def scalar(regs):
        return {reg for reg in regs if not reg.startswith('REG_VEC')}

    return what._replace(reads=frozenset(scalar(what.reads) | reads),
                         writes=frozenset(scalar(what.writes) | writes), base=base)


# PLAN 02 §1.1: "every register it may read and every register it may write, whether or not"
def riscv_paired(word, what):
    """A 128-bit compare-and-swap names the even register of each of its two pairs, of which
    the decoders list that one; x0 stands for a pair of zeros and has no second register."""
    rd, rs2 = word >> 7 & 31, word >> 20 & 31
    if not what.name.startswith('amocas.q'):
        return what
    odd = [{riscv_generic('x%d' % (n + 1))} if n else set() for n in (rd, rs2)]
    return what._replace(reads=frozenset(what.reads.union(*odd)),
                         writes=frozenset(what.writes | odd[0]))


# PLAN 02 §1.1: "every register it may read and every register it may write, whether or not"
def riscv_listed(word, what):
    """The Zcmp instructions name registers by a list (ra, ra and s0, and so on to ra and s0 to
    s11; there is no list without s11 that has s10) or by the numbers of two saved registers.
    LLVM gives the list as a number and moves the pair the wrong way; Capstone gives neither."""
    if not what.name.startswith('cm.') or what.name.startswith('cm.j'):
        return what
    saved = [8, 9] + list(range(18, 28))
    sp, a0_a1 = {'REG_SP'}, {riscv_generic('x10'), riscv_generic('x11')}
    if what.name.startswith('cm.mv'):
        pair = {riscv_generic('x%d' % saved[word >> at & 7]) for at in (7, 2)}
        reads, writes = (a0_a1, pair) if what.name == 'cm.mvsa01' else (pair, a0_a1)
        return what._replace(reads=frozenset(reads), writes=frozenset(writes))
    rlist = word >> 4 & 15
    listed = {riscv_generic('x%d' % n) for n in [1] + saved[:rlist - 4 + (rlist == 15)]}
    if what.name == 'cm.push':
        return what._replace(reads=frozenset(sp | listed), writes=frozenset(sp), load=False,
                             store=True)
    # a return goes where the ra it pops says; POPRETZ returns zero in a0 besides
    zero = {riscv_generic('x10')} if what.name == 'cm.popretz' else set()
    return what._replace(reads=frozenset(sp), writes=frozenset(sp | listed | zero), load=True,
                         store=False)


# PLAN 03 §P1: "bits index src[], then load positions, then imm"
def riscv_stated(raw, what):
    """The immediate of LUI and AUIPC is the 20 bits in their place, and that of FENCE its two
    sets of accesses, side by side as the encoding has them.  The landing pad is AUIPC with x0
    for a destination, and its immediate, the label, the 20 bits."""
    word = int.from_bytes(bytes.fromhex(raw), 'little')
    if word & 0xfff == 0x017:
        what = what._replace(name='lpad')
    elif what.name in ('lui', 'auipc', 'c.lui'):
        what = counted(what, lambda n: n << 12)
    elif what.name == 'fence' and FIELD not in what.numbers:
        pred, succ = what.numbers
        what = what._replace(numbers=(pred << 4 | succ,))
    elif what.name.startswith('vsetvl') and not word & 0xf8f80:
        # with x0 for rd and for rs1 the length asked for is the one there is, which vl holds
        what = what._replace(reads=what.reads | {'REG_VCTRL'})
    elif re.fullmatch(TH_LOAD_BACK + '|' + TH_STORE_BACK, what.name):
        # the step is five bits with their sign, shifted by two more
        step = ((word >> 20 & 31 ^ 16) - 16) << (word >> 25 & 3)
        what = what._replace(numbers=(step,))
    elif re.fullmatch(r'th\.[ls](d|wu?)d', what.name):
        # the offset is two bits in units of the two registers' size
        what = what._replace(numbers=((word >> 25 & 3) << (4 if what.name[4] == 'd' else 3),))
    elif what.name in ('th.ext', 'th.extu') and word >> 26 < word >> 20 & 63:
        # a field whose top bit is below its bottom one is none, and the machine writes nothing
        what = what._replace(writes=frozenset())
    return riscv_vector(word, riscv_csr(word, riscv_listed(word, riscv_paired(word, what))))


# --- riscv64: the two tables ---------------------------------------------------------------------

FP_ROUNDS = r'f(add|sub|mul|div|sqrt|n?madd|n?msub|round(nx)?)\.[hsdq](\.inx)?|fcvt\..*'
FP_STATE = (r'f(add|sub|mul|div|sqrt|n?madd|n?msub|round(nx)?|minm?|maxm?|sgnjn?x?)\.[hsdq]|'
            r'f(eq|lt|le|leq|ltq|li)\.[hsdq]|fcvt(mod)?\..*|fmv\.[hwdq]\.x|fl[hwdq]|'
            r'c\.fl[wd](sp)?|th\.flu?r[wd]')
# The vendor's loads and stores: by an index register that a field shifts, and with the base
# written back before or after.
TH_INDEXED = r'th\.f?[ls]u?r[bhwd]u?'
TH_LOAD_BACK, TH_STORE_BACK = r'th\.l[bhwd]u?i[ab]', r'th\.s[bhwd]i[ab]'
VEC =frozenset(group(0, 32))
XREGS = frozenset(riscv_generic('x%d' % n) for n in range(32))

RISCV_CHOICES = [
    Row('llvm', 'immediate', r'csrr[wsc]', only('none'), only('a number'),
        'the CSR field names a register, stated as one, and is no immediate'),
    Row('llvm', 'immediate', FP_ROUNDS + r'|fcvtmod\..*', only('none'), only('a number'),
        'the rounding-mode field says how the operation rounds, and is no immediate'),
    Row('*', 'immediate', TH_INDEXED, only('none'), only('a number'),
        'the field shifts the index register, a choice of the address and no immediate'),
    Row('*', 'opcode', r'lpad', only('GEN_OP_CMP'), only('GEN_OP_LEA'),
        'AUIPC with x0 for a destination is the landing pad of Zicfilp, which compares its label '
        'and computes no address; the decoders know it as AUIPC'),
    Row('*', 'writes', r'lpad', only(), only('REG_ZERO'),
        'the landing pad names no destination (Zicfilp)'),
    Row('*', 'reads', r'mop\.rr?\.\d+|moprr?\d+', only(), XREGS,
        'a may-be-operation writes zero and reads no register until an extension redefines it '
        '(Zimop); the decoders list the fields it may come to read'),
    Row('*', 'decode', r'GEN_OP_(XCHG|INT_ADD|AND|OR|XOR|BITMANIP) [2a]f[0189]\w*',
        only('decoded'), only('undecoded'),
        'no decoder of this host has the byte and halfword atomics (Zabha), so nothing scores '
        'them'),
    Row('*', 'reads', r'auipc|jalr?|c\.j|c\.jr|c\.jalr', only('REG_PC'), only(),
        'an instruction that computes from its own address reads the PC (auipc, the target and '
        'the link value of a jump); the decoders name encoded operands only'),
    Row('*', 'reads', r'c\.(li|beqz|bnez|nop)', only('REG_ZERO'), only(),
        'the C chapter defines the instruction as a base instruction that reads x0, and a read '
        'of the zero register is recorded (02 §1.1)'),
    Row('*', 'writes', r'c\.(j|jr|nop)', only('REG_ZERO'), only(),
        'the C chapter defines the instruction as a base instruction whose rd is x0, and a '
        'write of the zero register is recorded (02 §1.1)'),
    # PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register the
    # architecture names, so a read or write of it is recorded"
    Row('*', 'store_addr', r'.*', only('REG_ZERO'), only(),
        'an instruction that states the zero register as a source names it in every row of '
        'the map it writes, the address of a store of x0 among them: which rows it feeds is '
        'not told apart, and naming it is always right (maintainer, 2026-11-25)'),
    Row('*', 'writes', r'ecall', only('REG_GPR10'), only(),
        'in user mode the registers the OS changed are the syscall\'s destinations (02 §3.2)'),
    # PLAN 02 §1.1: "Every architectural write is a destination."
    Row('*', 'reads', r'e(call|break)|[ms]ret', only('REG_FLAGS', 'REG_PC', 'REG_SYS'), only(),
        'with a kernel traced, a trap saves its own address and keeps part of mstatus, and a '
        'return goes where it was saved; the decoders name none of the CSRs'),
    Row('*', 'writes', r'e(call|break)|[ms]ret', only('REG_FLAGS', 'REG_SYS'), only(),
        'the same for the CSRs a trap and a return leave: mstatus, the cause, the saved PC'),
    # PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB maintenance
    # operation by address carry a synthesized effective address"
    Row('*', 'load', r'sfence\.vma', only(True), only(False),
        'an operation by address names the address it acts on as a position that moves no '
        'datum (02 §1.2)'),
    Row('*', 'reads', FP_ROUNDS, only('REG_FCSR'), only(),
        'FP arithmetic that rounds by the dynamic rounding mode reads the FP control register '
        '(02 §1.3)'),
    Row('*', 'writes', FP_STATE, only('REG_FLAGS'), only(),
        'an instruction that changes FP state sets mstatus.FS to Dirty, an architectural write '
        'of the status register (02 §1.1)'),
    Row('*', 'writes', r'v[a-z0-9.]+', only('REG_FLAGS'), only(),
        'a vector instruction may set mstatus.VS to Dirty, and the V specification lets an '
        'implementation do so at any time: a write of the status register (02 §1.1)'),
    Row('*', 'reads', r'v(s(addu?|subu?|mul|sr[la])|a(add|sub)u?|nclipu?)\..*', only('REG_VCSR'),
        only(), 'a fixed-point instruction rounds as vxrm says or adds to what vxsat holds, and '
        'the decoders list neither (02 §1.3)'),
    Row('*', 'writes', r'v(s(addu?|subu?|mul)|nclipu?)\..*', only('REG_VCSR'), only(),
        'an instruction that saturates sets vxsat, an architectural write the decoders do not '
        'list (02 §1.1)'),
    Row('*', 'writes', r'vl(seg\d)?e\d+ff\.v', only('REG_VCTRL'), only(),
        'a fault-only-first load may shorten vl, an architectural write the decoders do not '
        'list (02 §1.1)'),
    Row('*', 'reads', r'vf?mv\.s\.[xf]', only(), VEC,
        'the decoders tie the old destination to the result for the tail-undisturbed case, '
        'which is the stated modelling bound (01 §3.10)'),
]

# PLAN validation §1: "in the referee's workaround table for a Capstone or LLVM defect"
RISCV_WORKAROUNDS = [
    Row('*', 'load', r'sc\.[wd](\.\w+)*', only(False), only(True),
        'both decoders mark a store-conditional as reading memory; it writes memory '
        'conditionally and reads none (A extension)'),
    Row('*', 'store', r'prefetch\.[irw]', only(False), only(True),
        'both decoders mark a prefetch hint as storing; it stores nothing (Zicbop)'),
    Row('*', 'reads', r'vf[a-z0-9.]+', only('REG_VCTRL'), only(),
        'both decoders list frm as the one implicit use of a vector FP instruction, without the '
        'vl and vtype every vector instruction reads (02 §1.3)'),
    Row('capstone', 'writes',
        r'vf?mv\.s\.[xf]|vf?w?n?m(acc|sac|add|sub)(u|su|us|bf16)?\.v[vxf]', VEC, only(),
        'Capstone marks a destination that is tied to a source as read only'),
    Row('capstone', 'writes', r'amocas\.[wdq](\.\w+)*|c\.([sz]ext\.[bhw]|not)|th\.mul[as]h?w?|'
        r'th\.mv(eq|ne)z|' + TH_LOAD_BACK + '|' + TH_STORE_BACK, XREGS, only(),
        'Capstone marks a destination that is tied to a source as read only'),
    Row('capstone', 'load', r'th\.f?lur[bhwd]u?', only(True), only(False),
        'Capstone marks no load on one whose index is a zero-extended word'),
    Row('capstone', 'store', r'th\.f?sur[bhwd]', only(True), only(False),
        'Capstone marks no store on one whose index is a zero-extended word'),
    Row('capstone', 'decode', r'GEN_OP_CMOV \w7[be][0-9a-f]{5}', only('decoded'),
        only('undecoded'), 'Capstone does not have the conditional masks of XVentanaCondOps'),
    Row('capstone', 'immediate', r'fli\.[hsdq]|cm\.(push|pop\w*)', only('a number'),
        only('none'), 'Capstone prints the constant or the stack adjustment the fields stand '
        'for and has no operand for it'),
]

# The extensions a hart may have whatever it does for floating point and for code size.
RISCV_EVERY = ('-mattr=+m,+a,+zicsr,+zifencei,+zba,+zbb,+zbc,+zbs,+zicond,+zicbom,+zicbop,'
               '+zicboz,+zihintpause,+zawrs,+zknd,+zkne,+zknh,+zksed,+zksh,+zbkb,+zbkc,+zbkx,'
               '+experimental-zacas,+experimental-zimop,')
RISCV_BITS = ('CS_MODE_RISCV64', 'CS_MODE_RISCV_C', 'CS_MODE_RISCV_A', 'CS_MODE_RISCV_ZBA',
              'CS_MODE_RISCV_ZBB', 'CS_MODE_RISCV_ZBC', 'CS_MODE_RISCV_ZBS')
# Zfinx has its operands in the integer registers, Zcmp and Zcmt their instructions where Zcd has
# the compressed loads and stores of doubles, and the vendor's are custom encodings.
RISCV_VARIANTS = {
    'zfinx': ([RISCV_EVERY + '+c,+zcb,+zfinx,+zdinx,+zhinx'],
              RISCV_BITS + ('CS_MODE_RISCV_ZFINX', 'CS_MODE_RISCV_ZDINX', 'CS_MODE_RISCV_ZHINX')),
    'zce': ([RISCV_EVERY + '+f,+d,+zfh,+zfa,+zca,+zcb,+zcmp,+zcmt'],
            RISCV_BITS + ('CS_MODE_RISCV_FD', 'CS_MODE_RISCV_ZCMP_ZCMT_ZCE')),
    'xthead': ([RISCV_EVERY + '+f,+d,+c,+zfh,+zfa,+zcb,+xtheadba,+xtheadbb,+xtheadbs,+xtheadcmo,'
                '+xtheadcondmov,+xtheadfmemidx,+xtheadmac,+xtheadmemidx,+xtheadmempair,'
                '+xtheadsync,+xventanacondops'],
               RISCV_BITS + ('CS_MODE_RISCV_FD', 'CS_MODE_RISCV_THEAD')),
}

RISCV = Isa(
    llvm=('RISCV', 'riscv64',
          [RISCV_EVERY + '+f,+d,+c,+v,+zfh,+zfa,+zcb,+zvfh,+zvbb,+zvbc,+zvkg,+zvkned,+zvknhb,'
           '+zvksed,+zvksh,+experimental-zfbfmin,+experimental-zvfbfmin,'
           '+experimental-zvfbfwma']),
    mnemonic=riscv_mnemonic, registers=riscv_witnesses(), implicit=RISCV_IMPLICIT, prefixes=(),
    capstone=('CS_ARCH_RISCV', RISCV_BITS + ('CS_MODE_RISCV_FD', 'CS_MODE_RISCV_V'),
              'CS_OPT_SYNTAX_NO_ALIAS_TEXT'), operand=plain_operand, address=None,
    generic=riscv_generic, stated=riscv_stated, opcode=riscv_opcode, atomic=riscv_atomic,
    kind=riscv_kind, choices=RISCV_CHOICES, workarounds=RISCV_WORKAROUNDS,
    variants=RISCV_VARIANTS)


# --- x86_64: registers ---------------------------------------------------------------------------

# An x86 register is named by the register it is part of: every sub-register of a general
# register is that register, rsp the stack pointer and rbp the frame pointer; an x87 register
# and the MMX register of its number are one; XMM and YMM of a number are one.
# PLAN 02 §1.1: "A narrow write (`AL`, a `W` register, one lane) is the same register as the
# wide one, with the extent written recorded"
# PLAN 04 §3.2: "x86 segments → `REG_SEG{n}`, MIPS `HI/LO n → REG_ACCHI{n}/REG_ACC{n}`"
X86_G64 = 'rax rcx rdx rbx rsp rbp rsi rdi'.split() + ['r%d' % n for n in range(8, 16)]
X86_G32 = 'eax ecx edx ebx esp ebp esi edi'.split() + ['r%dd' % n for n in range(8, 16)]
X86_G16 = 'ax cx dx bx sp bp si di'.split() + ['r%dw' % n for n in range(8, 16)]
X86_G8 = 'al cl dl bl spl bpl sil dil'.split() + ['r%db' % n for n in range(8, 16)]
X86_G8H = 'ah ch dh bh'.split()
X86_GPR = {name: n for names in (X86_G64, X86_G32, X86_G16, X86_G8, X86_G8H)
           for n, name in enumerate(names)}
X86_SEG = 'cs ds es fs gs ss'.split()            # reference.rst: REG_SEG0 .. REG_SEG5
# The direction flag, the x87 status word and the shadow-stack pointer are system registers:
# the first is written by CLD and STD alone and the second by every x87 instruction, so neither
# is the flags.  MXCSR and the x87 control word are what FP arithmetic rounds by.
# PLAN 04 §3.2: "`FPCTRL → REG_FCSR`, `VECCTRL → REG_VCTRL`, `THREADPTR → REG_TLS`"
X86_NAMED = {
    'rip': 'REG_PC', 'eip': 'REG_PC', 'ip': 'REG_PC', 'rflags': 'REG_FLAGS',
    'eflags': 'REG_FLAGS', 'df': 'REG_SYS',
    'fpsw': 'REG_SYS', 'ssp': 'REG_SYS', 'fpcw': 'REG_FCSR', 'mxcsr': 'REG_FCSR',
}
X86_BANKS = [(re.compile(pattern), bank) for pattern, bank in [
    (r'[xy]mm(\d+)', 'REG_VEC'), (r'st\((\d)\)', 'REG_FPR'), (r'mm(\d)', 'REG_FPR'),
    (r'bnd(\d)', 'REG_BOUND')]]


def x86_generic(name):
    """The generic register of an architectural name such as eax, r9b, xmm3, st(1) or fs."""
    if name in X86_GPR:
        return {4: 'REG_SP', 5: 'REG_FP_REG'}.get(X86_GPR[name], 'REG_GPR%d' % X86_GPR[name])
    if name in X86_SEG:
        return 'REG_SEG%d' % X86_SEG.index(name)
    if name in X86_NAMED:
        return X86_NAMED[name]
    if re.fullmatch(r'[cd]r\d+', name):         # each family is one generic register
        return 'REG_CTRL' if name[0] == 'c' else 'REG_DEBUG'
    for pattern, bank in X86_BANKS:
        m = pattern.fullmatch(name)
        if m:
            return bank + m.group(1)
    raise Failure('the referee has no generic register for `%s`' % name)


def x86_witnesses():
    """[(register name, an encoding whose first register operand it is)].  LLVM numbers every
    sub-register apart, so each is witnessed: `inc` of a general register at each width,
    `movaps` and `vmovaps` of a vector register with itself, `fadd st(i)`, `movq` of an MMX
    register with itself, a move to a segment, a control or a debug register, a jump through
    [rip]."""
    out = []
    for n in range(16):
        b, low = n >> 3, n & 7
        modrm = 0xc0 | low << 3 | low
        rex8 = [0x41] if b else ([0x40] if low >= 4 else [])
        out += [(X86_G64[n], [0x48 | b, 0xff, 0xc0 | low]),
                (X86_G32[n], [0x41] * b + [0xff, 0xc0 | low]),
                (X86_G16[n], [0x66] + [0x41] * b + [0xff, 0xc0 | low]),
                (X86_G8[n], rex8 + [0xfe, 0xc0 | low]),
                ('xmm%d' % n, [0x45] * b + [0x0f, 0x28, modrm]),
                ('ymm%d' % n, ([0xc4, 0x41, 0x7c] if b else [0xc5, 0xfc]) + [0x28, modrm])]
    for n in range(8):
        out += [('st(%d)' % n, [0xd8, 0xc0 | n]), ('mm%d' % n, [0x0f, 0x6f, 0xc0 | n << 3 | n])]
    out += [(X86_G8H[n], [0xfe, 0xc4 | n]) for n in range(4)]
    out += [(name, [0x8e, 0xc0 | n << 3]) for n, name in enumerate('es cs ss ds fs gs'.split())]
    out += [('rip', [0xff, 0x25, 0, 0, 0, 0]), ('cr8', [0x44, 0x0f, 0x22, 0xc0])]
    out += [('cr%d' % n, [0x0f, 0x22, 0xc0 | n << 3]) for n in (0, 2, 3, 4)]
    out += [('dr%d' % n, [0x0f, 0x23, 0xc0 | n << 3]) for n in range(8)]
    return [(name, bytes(code).hex()) for name, code in out]


# The registers no operand names: the flags, the direction flag, the x87 status and control
# words, MXCSR and the shadow-stack pointer.
X86_IMPLICIT = [('CLC', 'defs', ['eflags']), ('CLD', 'defs', ['df']),
                ('FLDCW16m', 'defs', ['fpsw', 'fpcw']), ('LDMXCSR', 'defs', ['mxcsr']),
                ('CALL64pcrel32', 'uses', ['ssp'])]


# --- x86_64: mnemonics, classes, kinds -----------------------------------------------------------

# The legacy prefixes LLVM decodes as an MCInst of their own, before the instruction's.
# PLAN validation §1: "instruction descriptions, implicit uses and defs, `mayLoad`/`mayStore`,
# operand classes"
X86_PREFIXES = ('LOCK_PREFIX', 'REP_PREFIX', 'REPNE_PREFIX', 'DATA16_PREFIX', 'REX64_PREFIX',
                'CS_PREFIX', 'DS_PREFIX', 'ES_PREFIX', 'FS_PREFIX', 'GS_PREFIX', 'SS_PREFIX',
                'XACQUIRE_PREFIX', 'XRELEASE_PREFIX')
# The words a decoder prints for a prefix.  `lock` is part of what any instruction is and a
# repeat of what a string instruction is; a repeat before another instruction and every other
# prefix change nothing the referee scores (`rep ret`, `bnd jmp`, a segment override the
# decoder also shows in the operand).
# PLAN validation §1: "instruction descriptions, implicit uses and defs, `mayLoad`/`mayStore`,
# operand classes"
X86_REPEATS = {'rep': 'rep', 'repe': 'rep', 'repz': 'rep', 'repne': 'repne', 'repnz': 'repne'}
X86_PREFIX_WORDS = ('lock', 'notrack', 'bnd', 'data16', 'addr32', 'rex64', 'cs', 'ds', 'es',
                    'fs', 'gs', 'ss', 'xacquire', 'xrelease') + tuple(X86_REPEATS)
X86_STRINGS = r'(movs|cmps|scas|lods|stos|ins|outs)[bwdq]'


# PLAN validation §1: "`regs_read`/`regs_write`, operand access, memory operands, branch
# classification; a second decoder beside LLVM"
def x86_mnemonic(who, name, text):
    """A mnemonic as the rows below are written, from the text a decoder prints: `lock`, then
    `rep` or `repne` before a string instruction, then the instruction's own word."""
    words = text.split()
    own = next((word for word in words if word not in X86_PREFIX_WORDS), None)
    if own is None:
        raise Failure('no mnemonic in `%s`' % text)
    before = words[:words.index(own)]
    lock = ['lock'] if 'lock' in before else []
    repeats = [X86_REPEATS[word] for word in before if word in X86_REPEATS]
    return ' '.join(lock + (repeats[:1] if re.fullmatch(X86_STRINGS, own) else []) + [own])


def x86_base(name):
    """The instruction's own word, without `lock` or a repeat."""
    return name.split()[-1]


X86_CC = r'(n?[aceglopszb]|n?[abgl]e|p[eo])'
X86_JUMPS = r'j' + X86_CC + r'|j[er]?cxz|loop(n?e)?'
X86_FMA = r'vfn?m%s(132|213|231)'
# reference.rst (Generic opcodes), by the mnemonic an x86 instruction is written with; a
# mnemonic the reference gives no class by name or by plain definition has none here.
# PLAN 04 §4.2: "scoring opcode class, register sets and access rows against the trace (01
# §3.11)"
X86_CLASSES = [(re.compile(pattern), opcode) for pattern, opcode in [
    (r'add|adc|adcx|adox|xadd', 'GEN_OP_INT_ADD'), (r'sub|sbb', 'GEN_OP_INT_SUB'),
    (r'i?mul|mulx', 'GEN_OP_INT_MUL'), (r'i?div', 'GEN_OP_INT_DIV'),
    (r'andn?', 'GEN_OP_AND'), (r'or', 'GEN_OP_OR'), (r'xor', 'GEN_OP_XOR'),
    (r'not', 'GEN_OP_NOT'), (r'neg', 'GEN_OP_NEG'), (r'inc', 'GEN_OP_INC'),
    (r'dec', 'GEN_OP_DEC'), (r'shl|sal|shld|shlx', 'GEN_OP_SHL'),
    (r'shr|sar|shrd|shrx|sarx', 'GEN_OP_SHR'), (r'rol|rcl', 'GEN_OP_ROL'),
    (r'ror|rcr|rorx', 'GEN_OP_ROR'),
    (r'bextr|blsi|blsmsk|blsr|bzhi|pdep|pext|popcnt|lzcnt|tzcnt|bsf|bsr', 'GEN_OP_BITMANIP'),
    (r'mov|movabs|movsreg', 'GEN_OP_MOV'), (r'movsxd?', 'GEN_OP_MOVSX'),
    (r'movzx', 'GEN_OP_MOVZX'),
    (r'lea', 'GEN_OP_LEA'), (r'push\w*|enter', 'GEN_OP_PUSH'), (r'pop\w*|leave', 'GEN_OP_POP'),
    (r'xchg|cmpxchg(8b|16b)?', 'GEN_OP_XCHG'), (r'cmp|bndc[lu]', 'GEN_OP_CMP'),
    (r'test|bt[crs]?', 'GEN_OP_TEST'), (r'jmp|call|' + X86_JUMPS, 'GEN_OP_BRANCH'),
    (r'ret[fq]?|iret[dq]?', 'GEN_OP_RET'),
    (r'syscall|sysenter|int[13]?|ud[012]|vmcall', 'GEN_OP_SYSCALL'),
    (r'[mls]fence|invd|wbinvd|serialize', 'GEN_OP_FENCE'),
    (r'cmov' + X86_CC, 'GEN_OP_CMOV'), (r'set' + X86_CC, 'GEN_OP_SETCC'),
    (r'lods[bwdq]|stos[bwdq]|ins[bwd]|outs[bwd]', 'GEN_OP_INT_ADD'),
    (r'fldcw|fldenv|f?xrstor\w*|lgdt|lidt|lldt|ltr|bndldx', 'GEN_OP_LOAD'),
    (r'fxsave\w*|xsave\w*|fn?stcw|fn?stenv|s[gi]dt|stmxcsr|clrssbsy|clzero|bndstx|maskmov\w+',
     'GEN_OP_STORE'),
    (r'vp?gather\w+', 'GEN_OP_VEC_LOAD'), (r'vp?scatter\w+', 'GEN_OP_VEC_STORE'),
    (r'prefetch\w*', 'GEN_OP_PREFETCH'), (r'clflush(opt)?|clwb|cldemote', 'GEN_OP_CACHE_FLUSH'),
    (r'invlpga?', 'GEN_OP_TLB_FLUSH'), (r'nop', 'GEN_OP_NOP'),
    (r'v?(pinsr[bwdq]|pextr[bwdq]|insertps|extractps)', 'GEN_OP_VEC_SHUF'),
    (r'v?adds[sd]|fi?addp?', 'GEN_OP_FP_ADD'), (r'v?subs[sd]|fi?subr?p?', 'GEN_OP_FP_SUB'),
    (r'v?muls[sd]|fi?mulp?', 'GEN_OP_FP_MUL'), (r'v?divs[sd]|fi?divr?p?', 'GEN_OP_FP_DIV'),
    (r'v?sqrts[sd]|fsqrt', 'GEN_OP_FP_SQRT'),
    (r'v?u?comis[sd]|fu?comi?p?p?', 'GEN_OP_FP_CMP'),
    (r'v?cvtt?s[sd]2(si|s[sd])|v?cvtsi2s[sd]', 'GEN_OP_FP_CVT'),
    (X86_FMA % 'add' + r's[sd]', 'GEN_OP_FP_MADD'), (X86_FMA % 'sub' + r's[sd]', 'GEN_OP_FP_MSUB'),
    (X86_FMA % 'add' + r'p[sd]', 'GEN_OP_VEC_MADD'),
    (X86_FMA % 'sub' + r'p[sd]', 'GEN_OP_VEC_MSUB'),
    (r'v?(addp[sd]|padd[bwdq])', 'GEN_OP_VEC_ADD'), (r'v?(subp[sd]|psub[bwdq])', 'GEN_OP_VEC_SUB'),
    (r'v?(mulp[sd]|pmul[a-z]+)', 'GEN_OP_VEC_MUL'), (r'v?(divp[sd]|rcpps)', 'GEN_OP_VEC_DIV'),
    (r'v?(sqrtp[sd]|rsqrtps)', 'GEN_OP_VEC_SQRT'),
    (r'v?mov(ap[sd]|up[sd]|dqa|dqu)', 'GEN_OP_VEC_MOV'),
    (r'v?(p(and|andn|or|xor)|(and|andn|or|xor)p[sd])', 'GEN_OP_VEC_LOGIC'),
]]


def x86_opcode(name):
    for pattern, opcode in X86_CLASSES:
        if pattern.fullmatch(x86_base(name)):
            return opcode
    return None


# reference.rst: "x86 ``xadd``) classifies as the arithmetic op with ``MF_ATOMIC``".
# PLAN 02 §1.5: "an atomic read-modify-write is its arithmetic operation, an exchange or
# compare-and-swap is an exchange"
def x86_atomic(name):
    return name.startswith('lock ') or x86_base(name) == 'xadd'


# PLAN 04 §2.1: "`SYSCALL`, `SYSENTER`, `INT n`, `INT3`, `UD2`, `VMCALL` (`HLT` is NONE, 02
# §1.8)"
def x86_kind(what):
    """(branch type, flags) of 02 §2 for what a decoder says the instruction is."""
    words = what.name.split()
    base = words[-1]
    if {'rep', 'repne'} & set(words[:-1]) and re.fullmatch(X86_STRINGS, base):
        return 'BRANCH_REP', set()
    if re.fullmatch(X86_JUMPS, base):
        return 'BRANCH_DIRECT', {'CST_INSN_FLAG_BRANCH_COND'}
    if base in ('jmp', 'call', 'ljmp', 'lcall'):
        flags = {'CST_INSN_FLAG_CALL'} if base.endswith('call') else set()
        return ('BRANCH_INDIRECT' if what.regs or what.load else 'BRANCH_DIRECT'), flags
    if re.fullmatch(r'ret(fq?|q)?', base):
        return 'BRANCH_INDIRECT', {'CST_INSN_FLAG_RETURN'}
    if re.fullmatch(r'iret[dq]?|sysretq?|sysexitq?', base):
        return 'BRANCH_ERET', set()
    if re.fullmatch(r'syscall|sysenter|int[13]?|ud[012]|vmcall', base):
        return 'BRANCH_SYSCALL', set()
    return 'BRANCH_NONE', set()


# --- x86_64: what the architecture adds to a decoder's statement ---------------------------------

X86_OVERRIDES = {0x26: 'es', 0x2e: 'cs', 0x36: 'ss', 0x3e: 'ds'}
X86_LEGACY = (0x66, 0x67, 0xf0, 0xf2, 0xf3, 0x64, 0x65) + tuple(X86_OVERRIDES)


def x86_encoding(raw):
    """(the legacy prefixes, the REX prefix or 0, the bytes from the opcode on) of an
    instruction with no VEX prefix.  A REX prefix counts only where the opcode follows it."""
    code = bytes.fromhex(raw)
    at = rex = 0
    while at < len(code) and (code[at] in X86_LEGACY or code[at] & 0xf0 == 0x40):
        rex = code[at] if code[at] & 0xf0 == 0x40 else 0
        at += 1
    return [byte for byte in code[:at] if byte in X86_LEGACY], rex, code[at:]


# AH, CH, DH and BH are the second byte of their registers: the extent one is written with
# holds the byte below it too, which the instruction keeps.
# PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge) names the old
# value as a read"
def x86_second_byte(rex, code):
    """The registers of which LAHF, MOV or SETcc writes the second byte alone."""
    byte = 0
    if not rex and code[0] == 0x9f:                                         # LAHF
        byte = 4
    elif not rex and code[0] & 0xf8 == 0xb0:                                # MOV r8, imm8
        byte = code[0] & 7
    elif not rex and code[0] == 0x8a:                                       # MOV r8, r/m8
        byte = code[1] >> 3 & 7
    elif not rex and code[0] in (0x88, 0xc6) and code[1] >= 0xc0:           # MOV r/m8
        byte = code[1] & 7
    elif not rex and code[0] == 0x0f and code[1] & 0xf0 == 0x90 and code[2] >= 0xc0:    # SETcc
        byte = code[2] & 7
    return {'REG_GPR%d' % (byte & 3)} if byte >= 4 else set()


# The flags a shift leaves depend on its count: by CL it may be zero and the flags stay, so
# they are read; an immediate that masks to zero moves nothing and writes none.  In 64-bit mode
# an ES, CS, SS or DS override names no segment.  An instruction with an MMX register, which is
# an x87 one, leaves the x87 stack top at zero and every tag valid, and keeps the rest of the
# status word.
# PLAN 02 §1.1: "every register it may read and every register it may write, whether or not"
# The number of a relative branch is its offset from the next instruction; Capstone gives the
# target, of the instruction at address zero.
def x86_stated(raw, what):
    if re.fullmatch(r'jmp|call|' + X86_JUMPS, x86_base(what.name)):
        what = counted(what, lambda n: n - len(raw) // 2)
    prefixes, rex, code = x86_encoding(raw)
    ignored = {x86_generic(X86_OVERRIDES[p]) for p in prefixes if p in X86_OVERRIDES}
    reads = set(what.reads) - ignored | x86_second_byte(rex, code)
    writes = set(what.writes)
    if 0xf3 in prefixes and code[:2] == b'\x0f\x7e' and X86_FPRS & reads:
        what = what._replace(name='rep movq')       # LLVM's: the row on it says what it is
    if what.name == 'mov' and code[0] == 0x8e:
        what = what._replace(name='movsreg')        # to a segment register: the rows on it
    if what.name[0] != 'f' and X86_FPRS & (reads | writes):
        reads.add('REG_SYS')
        writes.add('REG_SYS')
    if re.fullmatch(r'sh[lr]d?|sa[lr]', x86_base(what.name)):
        by_cl = code[0] in (0xd2, 0xd3) or code[:2] in (b'\x0f\xa5', b'\x0f\xad')
        by_imm = code[0] in (0xc0, 0xc1) or code[:2] in (b'\x0f\xa4', b'\x0f\xac')
        if by_cl:
            reads.add('REG_FLAGS')
        if by_imm and code[-1] & (0x3f if rex & 8 else 0x1f) == 0:
            writes.discard('REG_FLAGS')
    if x86_base(what.name) in ('extrq', 'insertq') and len(what.numbers) == 2:
        # the length and the index are the two bytes of one number
        what = what._replace(numbers=(int.from_bytes(code[-2:], 'little'),))
    return what._replace(reads=frozenset(reads), writes=frozenset(writes))


# --- x86_64: the two tables ----------------------------------------------------------------------

X86_GPRS = frozenset(x86_generic(name) for name in X86_G64)
X86_FPRS = frozenset('REG_FPR%d' % n for n in range(8))
X86_VECS = frozenset('REG_VEC%d' % n for n in range(16))
X86_SEGS = frozenset('REG_SEG%d' % n for n in range(6))
X87 = r'f(?!xsave|xrstor|emms)\w+'
X86_KEEPS = (r'(lock )?(inc|dec|bt[crs]?|ro[lr]|rc[lr]|cmpxchg(8|16)b)|sahf|popfq?|clc|stc|cmc|'
             r'cli|sti|clac|stac')
X86_BOUNDS = frozenset('REG_BOUND%d' % n for n in range(4))
X86_STATE = X86_FPRS | X86_VECS | X86_BOUNDS | only('REG_FCSR', 'REG_SYS')
X86_STORES = (r'v?mov(up[sd]|ap[sd]|dqa|dqu|ntdq|nti|ntp[sd]|q|d|s[sd]|[lh]p[sd])|fi?stt?p?|'
              r'fn?stcw|v?stmxcsr|vcvtps2ph|v?p?maskmov\w+|v?pextr[bwdq]|v?extractps|'
              r'vextract[fi]128|set' + X86_CC)
X86_ROTATES = r'ro[lr]|rc[lr]'
X86_PREFIX = r'(?:26|2e|36|3e|6[4-7]|f[023]|4[0-9a-f])*'    # any prefixes, of an encoding's bytes
X86_UNMODELLED_LOAD = (r'f?emms|fxsave\w*|[lms]fence|pause|(rd|wr)[fg]sbase|rdssp[dq]|'
                       r'v?p?maskmov\w+')
X86_UNMODELLED_STORE = (r'clflush\w*|clwb|f?emms|fxrstor\w*|v?ldmxcsr|[lms]fence|pause|'
                        r'prefetch\w*|(rd|wr)[fg]sbase|rdssp[dq]|xrstor\w*')

X86_CHOICES = [
    Row('*', 'decode', r'GEN_OP_FP_(MOV|CMP) ' + X86_PREFIX + r'(d9d[89a-f]|dcd\w|ddc[89a-f]|'
        r'ded[0-7]|df(c[89a-f]|d\w))', only('decoded'), only('undecoded'),
        'second encodings of FCOM, FCOMP, FXCH and FSTP, which Intel reserves and every '
        'processor executes'),
    Row('llvm', 'immediate', r'(set|cmov)' + X86_CC + r'|cmp' + X86_CC + r'xadd', only('none'),
        only('a number'), 'the condition is part of the opcode, and no immediate'),
    Row('llvm', 'opcode', r'movsxd', only('GEN_OP_MOV'), only('GEN_OP_MOVSX'),
        'MOVSXD without REX.W moves 32 bits and extends none (SDM, MOVSX/MOVSXD)'),
    Row('*', 'reads', r'l[sfg]s|movsreg', only('REG_SYS'), only(),
        'a load of a segment register takes its descriptor from the table whose address GDTR '
        'or LDTR holds'),
    Row('*', 'load', r'movsreg', only(True), only(False),
        'the descriptor a load of a segment register takes is read from memory'),
    Row('*', 'store', r'l[sfg]s|movsreg', only(True), only(False),
        'a load of a segment register sets the accessed bit of its descriptor'),
    # PLAN 02 §1.1: "every register it may read and every register it may write, whether or not"
    Row('*', 'writes', r'cli|sti', only('REG_FLAGS'), only(),
        'the interrupt flag CLI and STI change is a bit of the flags'),
    Row('*', 'reads', r'swapgs|wr[fg]sbase', only('REG_SEG3', 'REG_SEG4', 'REG_SYS'), only(),
        'these change the base of FS or GS and keep its selector and limits (02a §1: a write '
        'that keeps part names the old value as a read); SWAPGS takes the base from an MSR'),
    Row('*', 'writes', r'swapgs|wr[fg]sbase', only('REG_SEG3', 'REG_SEG4', 'REG_SYS'), only(),
        'the same for the segment register they write, and the MSR that takes the old base'),
    Row('*', 'reads', r'rdpkru|wrpkru|rdtscp', X86_GPRS | only('REG_SYS'), only(),
        'RDPKRU and WRPKRU check ecx, and WRPKRU edx, for zero; PKRU and the processor number '
        'RDTSCP reads are registers no field names'),
    Row('*', 'writes', r'rdpkru|wrpkru', X86_GPRS | only('REG_SYS'), only(),
        'RDPKRU writes eax and edx, and WRPKRU the register PKRU'),
    Row('*', 'reads', r'sysretq?|iret[dq]?', X86_SEGS | only('REG_SYS'), only(),
        'SYSRET takes its selectors from an MSR, and IRET its descriptors from the table; a '
        'return to a lower privilege keeps the data segments that privilege may use'),
    Row('*', 'writes', r'sysretq?|iret[dq]?', X86_SEGS | only('REG_SYS'), only(),
        'a return loads CS and SS and the flags, the direction flag among them, and clears '
        'the data segments the lower privilege may not use'),
    Row('*', 'load', r'iret[dq]?', only(True), only(False),
        'an interrupt return takes its frame from the stack'),
    Row('*', 'reads', r'lahf', only('REG_GPR0'), only(),
        'LAHF writes AH and keeps the rest of rax (02a §1: a write that keeps part names the '
        'old value as a read)'),
    Row('*', 'reads', r'wait', only('REG_SYS'), only(),
        'WAIT raises the x87 exception the status word holds as pending'),
    Row('capstone', 'immediate', r'sh[lr]|sa[lr]|ro[lr]|rc[lr]', only('none'), only('a number'),
        'the opcode of a shift by one implies the count: its encoding holds no number'),
    Row('capstone', 'immediate', r'v?cmp[a-z_]+[sp][sd]', only('a number'), only('none'),
        'Capstone writes the predicate, a byte of the encoding, into the mnemonic'),
    Row('*', 'reads', r'call|jmp|' + X86_JUMPS + r'|syscall', only('REG_PC'), only(),
        'a relative branch computes its target from its own address, a call pushes it and '
        'SYSCALL saves it in rcx; the decoders name encoded operands only'),
    Row('*', 'reads', X86_KEEPS + r'|syscall', only('REG_FLAGS'), only(),
        'an instruction that writes some flags and keeps the others depends on the old flags '
        '(02a §1: a write that keeps part names the old value as a read); SYSCALL saves them'),
    Row('*', 'reads', r'syscall', only('REG_SYS'), only(),
        'SYSCALL saves the flags in r11, the direction flag among them, and keeps of that '
        'flag what IA32_FMASK does not clear (02a §1: a write that keeps part names the old '
        'value as a read)'),
    Row('*', 'writes', r'syscall',
        X86_GPRS | only('REG_FLAGS', 'REG_SYS', 'REG_SEG0', 'REG_SEG5'), only(),
        'SYSCALL writes rcx and r11, masks the flags and the direction flag and loads CS and '
        'SS; in user mode the register the OS changed is a destination (02 §3.2)'),
    # PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote)
    # are recorded as the syscall's destinations"
    Row('*', 'writes', r'int', only('REG_GPR0'), only(),
        'in user mode the register the OS answers a call made through INT n in is the '
        'instruction\'s destination; the decoders name encoded operands only'),
    Row('*', 'reads', X87, X86_FPRS | only('REG_FCSR', 'REG_SYS'), only(),
        'an x87 operand is st(i) from a stack top known only at execution: every x87 '
        'instruction states all eight registers, of which an execution\'s lane masks say the '
        'ones it read, and the status word that holds the top; and the control word masks the '
        'exceptions it can raise'),
    Row('*', 'writes', X87, X86_FPRS | only('REG_SYS'), only(),
        'the same for the registers an x87 instruction writes, and the status word wherever '
        'the architecture defines its effect on the stack top, a tag or a condition code'),
    Row('*', 'reads', r'f?emms', only('REG_SYS'), only(),
        'EMMS tags every x87 register empty, leaves the stack top at zero and keeps the '
        'condition codes (02a §1: a write that keeps part names the old value as a read)'),
    Row('*', 'writes', r'fldcw|fn?stcw|fn?stenv|fn?stsw|fcmov\w+|wait', only(), only('REG_SYS'),
        'LLVM lists the status word as defined where the condition codes are only left '
        'undefined: an undefined result is a write exactly where the emulated machine writes'),
    Row('*', 'writes', r'i?div', only(), only('REG_FLAGS'),
        'the flags are undefined after a division and the emulated machine leaves them'),
    Row('*', 'writes', r'f?emms', only('REG_SYS'), only(),
        'EMMS writes the stack top and the tags; the decoders name encoded operands only'),
    Row('capstone', 'reads', r'((rep|repne) )?' + X86_STRINGS + r'|pushfq?', only('REG_SYS'),
        only('REG_FLAGS'), 'the direction flag is a register of its own, written by CLD and '
        'STD alone (LLVM\'s DF); Capstone folds it into rflags'),
    Row('capstone', 'writes', r'cld|std|popfq?', only('REG_SYS'), only('REG_FLAGS'),
        'the direction flag is a register of its own; Capstone folds it into rflags'),
    Row('capstone', 'writes', r'call|jmp|' + X86_JUMPS + r'|ret[fq]?|syscall|'
        r'sysretq?|iret[dq]?', only(), only('REG_PC'), 'a branch\'s write of the PC is its resolved target, which the '
        'block\'s outcome carries (02 §1.1, §2)'),
    Row('*', 'reads', r'rd[fg]sbase', only('REG_SEG3', 'REG_SEG4'), only(),
        'RDFSBASE and RDGSBASE read the segment register\'s base'),
    Row('*', 'reads', r'bs[fr]', X86_GPRS, only(),
        'a zero source leaves the destination as it was: the old value is a read'),
    Row('*', 'reads', r'vzeroupper', X86_VECS, only(),
        'VZEROUPPER keeps the low half of every register: a write that keeps part names the '
        'old value as a read (02a §1)'),
    Row('*', 'reads', r'f?xsave\w*|f?xrstor\w*|xgetbv', X86_STATE, only(),
        'a state save reads the registers it saves (XSAVE the bound registers, their '
        'configuration and PKRU among them), and XSAVE, XRSTOR and XGETBV read XCR0'),
    Row('*', 'writes', r'f?xrstor\w*', X86_STATE, only(),
        'a state restore writes the registers it restores'),
    Row('*', 'reads', r'nop', only(), X86_GPRS | X86_SEGS,
        'a NOP uses nothing of its ModRM operand; the decoders list that operand\'s registers'),
    Row('llvm', 'reads', r'call|rdssp[dq]', only(), X86_GPRS | only('REG_SYS'),
        'the emulated machine has no shadow stack: a call reads no SSP and RDSSP is a NOP'),
    Row('llvm', 'writes', r'rdssp[dq]', only(), X86_GPRS,
        'the emulated machine has no shadow stack: RDSSP is a NOP'),
]

# PLAN validation §1: "in the referee's workaround table for a Capstone or LLVM defect"
X86_WORKAROUNDS = [
    Row('llvm', 'decode', r'GEN_OP_SHL ' + X86_PREFIX + r'(c[01]|d[0-3])[37bf][0-7]\w*|'
        r'GEN_OP_TEST ' + X86_PREFIX + r'f[67][048c][89a-f]\w*', only('decoded'),
        only('undecoded'), 'LLVM does not have the second encodings of SHL and TEST'),
    Row('llvm', 'decode', r'GEN_OP_MOV 66f3c7\w+', only('decoded'), only('undecoded'),
        'LLVM does not decode a 16-bit MOV of a number behind XRELEASE'),
    Row('capstone', 'decode', r'GEN_OP_\w+ ' + X86_PREFIX + r'(0fb[abcdef]\w+|63\w+)',
        only('decoded'), only('undecoded'), 'Capstone does not decode BT, BSF, BSR and MOVSX '
        'behind an F2 or F3 prefix, which they ignore, nor MOVSXD without REX.W'),
    Row('capstone', 'decode', r'GEN_OP_INT_ADD c4[ec]2\w\we\w{3,}', only('decoded'),
        only('undecoded'), 'Capstone does not have CMPccXADD'),
    Row('llvm', 'load', r'movntq', only(False), only(True),
        'LLVM marks the memory MOVNTQ writes as read'),
    Row('capstone', 'load', r'mov(ntq|nts[sd])', only(False), only(True),
        'Capstone marks the memory of MOVNTQ, MOVNTSS and MOVNTSD as read'),
    Row('capstone', 'store', r'mov(ntq|nts[sd])', only(True), only(False),
        'Capstone marks the memory of MOVNTQ, MOVNTSS and MOVNTSD as read'),
    Row('capstone', 'reads', r'v?pcmpestr[im]', only('REG_GPR0', 'REG_GPR2'), only(),
        'Capstone leaves out the lengths PCMPESTRx takes from rax and rdx'),
    Row('capstone', 'writes', r'v?pcmp[ei]str[im]', only('REG_FLAGS', 'REG_VEC0', 'REG_GPR1'),
        only(), 'Capstone leaves out the flags and the result of PCMPxSTRx'),
    Row('capstone', 'writes', r'vcvtpd2ps|vbroadcasti128', X86_VECS, only(),
        'Capstone gives the operands of these from memory no access'),
    Row('capstone', 'load', r'vcvtpd2ps|vbroadcasti128', only(True), only(False),
        'Capstone gives the operands of these from memory no access'),
    Row('*', 'load', r'((rep|repne) )?(lods|movs|cmps|scas)[bwdq]', only(True), only(False),
        'neither decoder marks the memory a string instruction reads'),
    Row('*', 'store', r'((rep|repne) )?(movs|stos)[bwdq]', only(True), only(False),
        'neither decoder marks the memory a string instruction writes'),
    Row('*', 'reads', r'leave', only(), only('REG_SP'),
        'both decoders list rsp as read by LEAVE, which loads rsp from rbp'),
    Row('*', 'writes', r'cdq|cqo|cwd', only(), only('REG_GPR0'),
        'both decoders list rax as written by the sign extension into rdx'),
    Row('*', 'reads', r'cmpxchg', X86_GPRS, only(),
        'both decoders leave out the destination register CMPXCHG compares with rax'),
    Row('*', 'reads', r'fcmov\w+', only('REG_FLAGS'), only(),
        'both decoders leave out the flags FCMOVcc tests'),
    Row('*', 'reads', r'ffreep?', only(), X86_FPRS,
        'both decoders list st(i) as read by FFREE, which only tags it empty'),
    Row('*', 'reads', r's[gi]dt', only('REG_SYS'), only(),
        'both decoders leave out the register SGDT and SIDT store'),
    Row('*', 'writes', r'l[sfg]s', only('REG_SEG3', 'REG_SEG4', 'REG_SEG5'), only(),
        'both decoders leave out the segment register a far pointer load is named for'),
    Row('llvm', 'load', r'l[sfg]s', only(True), only(False),
        'LLVM marks no load on a far pointer load'),
    Row('llvm', 'store', r's[gi]dt|push', only(True), only(False),
        'LLVM marks no store on SGDT, SIDT and the push of a segment register'),
    *[Row('llvm', field, r'rep movq', ours, theirs,
          'with REX.W LLVM takes the F3 of MOVQ xmm, xmm/m64 for a repeat prefix and decodes '
          'the MMX move of 0F 7E behind it; the prefix is the opcode\'s, and W is ignored')
      for field, ours, theirs in (
          ('reads', X86_VECS, X86_FPRS | only('REG_SYS')),
          ('writes', X86_VECS, X86_GPRS | only('REG_SYS')),
          ('load', only(True), only(False)), ('store', only(False), only(True)))],
    Row('capstone', 'decode', r'GEN_OP_\w+ c4\w(1[89a-f][159d]c[45]|2[89a-f][159d](06|2b)|'
        r'3[89a-f][159d](1[45]|20|6[0-3]))\w+', only('decoded'), only('undecoded'),
        'Capstone has no VEX.W=1 form of VPINSRW, VPEXTRW, VPHADDSW, VPACKUSDW, VPEXTRB, '
        'VPINSRB and the string comparisons, which ignore W or take the size of their '
        'lengths from it; the processor executes them'),
    Row('capstone', 'reads', r'push', only('REG_SP'), only(),
        'Capstone lists the stack pointer of a segment register\'s push as written only'),
    Row('llvm', 'reads', r'push', only('REG_SP', 'REG_SEG3', 'REG_SEG4'), only(),
        'LLVM gives the push of a segment register no registers'),
    Row('llvm', 'writes', r'push', only('REG_SP'), only(),
        'LLVM gives the push of a segment register no registers'),
    Row('llvm', 'reads', r'sysretq?|iret[dq]?',
        only('REG_GPR1', 'REG_GPR11', 'REG_FLAGS', 'REG_SP'), only(),
        'LLVM gives SYSRET and IRET no registers: the one returns to rcx with the flags in '
        'r11, the other by the frame rsp points at'),
    Row('llvm', 'writes', r'sysretq?|iret[dq]?', only('REG_FLAGS', 'REG_SP'), only(),
        'LLVM gives SYSRET and IRET no registers: both load the flags, and IRET rsp'),
    Row('llvm', 'reads', r'.*', only('REG_SEG3', 'REG_SEG4'), only(),
        'LLVM gives a segment override that another prefix follows as an instruction of its '
        'own, before the one it belongs to'),
    Row('capstone', 'reads', r'((rep|repne) )?' + X86_STRINGS + r'|xlatb|v?maskmov(q|dqu)',
        only('REG_SEG3', 'REG_SEG4'), only(),
        'Capstone does not say which segment an implicit address is in'),
    Row('capstone', 'reads', r'fi?comp?', only(), only('REG_SEG1', 'REG_SEG5'),
        'Capstone lists DS or SS as read by a compare with memory, whatever its segment'),
    Row('capstone', 'writes', r'fxam', only(), X86_FPRS,
        'Capstone lists the register FXAM classifies as written'),
    Row('capstone', 'writes', r'fnsave|frstor', X86_FPRS | only('REG_FCSR', 'REG_SYS'), only(),
        'Capstone gives FNSAVE and FRSTOR none of the registers they store and load'),
    Row('capstone', 'load', r'frstor', only(True), only(False),
        'Capstone marks the memory FRSTOR loads as written'),
    Row('capstone', 'store', r'frstor', only(False), only(True),
        'Capstone marks the memory FRSTOR loads as written'),
    Row('capstone', 'reads', r'cvtt?pd2pi|cvtpi2pd', X86_GPRS | X86_VECS | only('REG_FCSR'),
        X86_FPRS | only('REG_SYS'), 'Capstone takes prefix 66 over the F2 or F3 that makes '
        'the encoding a conversion between a general register and an SSE one'),
    Row('capstone', 'writes', r'cvtt?pd2pi|cvtpi2pd', X86_GPRS, X86_FPRS | only('REG_SYS'),
        'Capstone takes prefix 66 over the F2 or F3 that makes the encoding a conversion '
        'between a general register and an SSE one'),
    # PLAN validation §1: "in the referee's workaround table for a Capstone or LLVM defect"
    Row('capstone', 'reads', r'bswap', X86_GPRS, only(),
        'Capstone gives the operand of a 16-bit BSWAP no access'),
    Row('capstone', 'writes', r'bswap', X86_GPRS, only(),
        'Capstone gives the operand of a 16-bit BSWAP no access'),
    Row('capstone', 'load_addr', r'(lock )?bt[crs]?', X86_GPRS, only(),
        'Capstone leaves out the bit offset, which says how far from its address a bit string '
        'instruction goes'),
    Row('capstone', 'store_addr', r'(lock )?bt[crs]?', X86_GPRS, only(),
        'Capstone leaves out the bit offset, which says how far from its address a bit string '
        'instruction goes'),
    Row('llvm', 'reads', r'ret[fq]?|enter|loop(n?e)?|(rep|repne) \w+',
        only('REG_SP', 'REG_FP_REG', 'REG_GPR1'), only(),
        'LLVM gives RET and ENTER no stack registers and a repeat or LOOP no count register'),
    Row('llvm', 'writes', r'ret[fq]?|call|enter|loop(n?e)?|(rep|repne) \w+',
        only('REG_SP', 'REG_FP_REG', 'REG_GPR1'), only(),
        'LLVM gives RET, CALL and ENTER no stack registers and a repeat or LOOP no count'),
    Row('llvm', 'load', r'ret[fq]?', only(True), only(False), 'LLVM marks no load on RET'),
    Row('llvm', 'store', r'call|enter', only(True), only(False),
        'LLVM marks no store on CALL and ENTER'),
    Row('llvm', 'load', X86_UNMODELLED_LOAD, only(False), only(True),
        'LLVM marks an instruction it does not model as possibly loading'),
    Row('llvm', 'store', X86_UNMODELLED_STORE, only(False), only(True),
        'LLVM marks an instruction it does not model as possibly storing'),
    Row('llvm', 'writes', r'f?emms', only(), X86_FPRS,
        'LLVM lists the eight registers EMMS marks empty as written; it writes the tag word'),
    Row('capstone', 'load', r'leave|pop\w*|ret[fq]?|xlatb|xsave\w*', only(True), only(False),
        'Capstone gives an implicit memory read (the stack, XLAT\'s table, the XSAVE header) '
        'no operand'),
    Row('capstone', 'load', r'v?rounds[sd]', only(True), only(False),
        'Capstone gives the memory source of ROUNDSS and ROUNDSD no access'),
    Row('capstone', 'store', r'push\w*|call|enter|(lock )?cmpxchg(8b|16b)?', only(True),
        only(False), 'Capstone gives an implicit stack write no operand and marks the memory '
        'operand of CMPXCHG as read only'),
    Row('capstone', 'load', X86_STORES + r'|lea|nop|v?p?maskmov\w+', only(False), only(True),
        'Capstone marks the memory destination of a store, and the address operand of LEA and '
        'NOP, as read'),
    Row('capstone', 'store', X86_STORES + r'|(lock )?(' + X86_ROTATES + ')', only(True),
        only(False), 'Capstone marks the memory destination of a store and of a rotate as read '
        'only'),
    Row('capstone', 'reads', r'.*', only('REG_FCSR'), only(),
        'Capstone lists neither MXCSR nor the x87 control word'),
    Row('capstone', 'writes', r'fldcw|fldenv|fninit|fn?stenv|v?ldmxcsr', only('REG_FCSR'),
        only(), 'Capstone lists neither MXCSR nor the x87 control word'),
    Row('capstone', 'reads', r'cmov' + X86_CC + r'|adox|adcx|xlatb|(lock )?cmpxchg(8|16)b',
        X86_GPRS, only(), 'Capstone marks a destination that is also a source as write only, '
        'and gives XLAT and CMPXCHG16B no implicit registers'),
    Row('capstone', 'writes', r'xlatb|(lock )?cmpxchg(8|16)b|(lock )?xadd',
        X86_GPRS | only('REG_FLAGS'), only(),
        'Capstone gives XLAT, CMPXCHG16B and XADD their implicit destinations incompletely'),
    Row('capstone', 'writes', r'test', only('REG_FLAGS'), X86_GPRS,
        'Capstone marks the first operand of TEST as written, and leaves out the flags and '
        'every access of the TEST of a byte in memory'),
    Row('capstone', 'reads', r'test', X86_GPRS, only(),
        'Capstone gives the operands of the TEST of a byte in memory no access'),
    Row('capstone', 'load', r'test', only(True), only(False),
        'Capstone gives the operands of the TEST of a byte in memory no access'),
    Row('capstone', 'reads', r'v?(cvt\w+|sqrts[sd]|rsqrtss|rcpss|rounds[sd]|vp?gather\w+)',
        X86_VECS, only(), 'Capstone marks the destination a scalar result merges into, and '
        'the destination and mask of a gather, as write only'),
    Row('capstone', 'writes', r'vp?gather\w+', X86_VECS, only(),
        'Capstone marks the mask a gather clears as read only'),
    Row('capstone', 'reads', r'ret[fq]?', only(), only('REG_SEG5'),
        'Capstone lists SS as read by a return; in 64-bit mode it is not'),
]

# PLAN validation §0: "They are run after a trace exists, over the bytes the trace recorded"
X86 = Isa(
    llvm=('X86', 'x86_64', ['--output-asm-variant=1']), mnemonic=x86_mnemonic,
    registers=x86_witnesses(), implicit=X86_IMPLICIT, prefixes=X86_PREFIXES,
    capstone=('CS_ARCH_X86', ('CS_MODE_64',), 'CS_OPT_SYNTAX_INTEL'), operand=plain_operand,
    address=r'Reg Imm Reg (Imm|Expr) Reg', generic=x86_generic, stated=x86_stated,
    opcode=x86_opcode, atomic=x86_atomic, kind=x86_kind, choices=X86_CHOICES,
    workarounds=X86_WORKAROUNDS)


# --- aarch64: registers --------------------------------------------------------------------------

# An AArch64 register is named by the register it is part of: w<n> is x<n>; b, h, s, d, q and
# v<n> are the low part of z<n>; pn<n> is p<n>.  Register 31 of an encoding is the zero
# register or the stack pointer, and the decoders say which.  The frame pointer is x29 and the
# link register x30.  FPCR and FPSR are the FP control register; FFR and the vector length are
# the vector control register.  ZA, which the trace does not state (01 §3.10), is one name here.
# PLAN 02 §1.1: "A narrow write (`AL`, a `W` register, one lane) is the same register as the
# wide one, with the extent written recorded"
# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`; the
# architected `SP`, `LR`, frame pointer → their singletons)"
# PLAN 04 §3.2: "`FPCTRL → REG_FCSR`, `VECCTRL → REG_VCTRL`, `THREADPTR → REG_TLS`"
A64_NAMED = {
    'sp': 'REG_SP', 'wsp': 'REG_SP', 'xzr': 'REG_ZERO', 'wzr': 'REG_ZERO',
    'x29': 'REG_FP_REG', 'w29': 'REG_FP_REG', 'fp': 'REG_FP_REG',
    'x30': 'REG_LR', 'w30': 'REG_LR', 'lr': 'REG_LR',
    'nzcv': 'REG_FLAGS', 'fpcr': 'REG_FCSR', 'fpsr': 'REG_FCSR', 'ffr': 'REG_VCTRL',
    'vg': 'REG_VCTRL', 'zt0': 'ZA',
}
A64_BANKS = [(re.compile(pattern), bank) for pattern, bank in [
    (r'[xw](\d+)', 'REG_GPR'), (r'[bhsdqvz](\d+)', 'REG_VEC'), (r'pn?(\d+)', 'REG_PRED')]]


def a64_generic(name):
    """The generic register of an architectural name such as w3, q7, pn9 or za1h; of names
    joined by `+` (a register list), theirs joined by `+`."""
    if '+' in name:
        return '+'.join(a64_generic(part) for part in name.split('+'))
    if name in A64_NAMED:
        return A64_NAMED[name]
    for pattern, bank in A64_BANKS:
        m = pattern.fullmatch(name)
        if m:
            return bank + m.group(1)
    if name.startswith('za'):       # the array, a tile of it, a slice of one
        return 'ZA'
    raise Failure('the referee has no generic register for `%s`' % name)


def a64_witnesses():
    """[(register names joined by +, an encoding whose first register operand it is)].  LLVM
    numbers a register once per width, a list of consecutive vector registers and a pair of
    consecutive general registers apart from their first, and every tile of ZA."""
    words = []
    for n in range(32):
        x, w = ('xzr', 'wzr') if n == 31 else ('x%d' % n, 'w%d' % n)
        words += [(x, 0xaa0003e0 | n), (w, 0x2a0003e0 | n),             # orr <r>N, <r>zr, <r>0
                  ('b%d' % n, 0x5e200c00 | n), ('h%d' % n, 0x5e600c00 | n),     # sqadd
                  ('s%d' % n, 0x1e204000 | n), ('d%d' % n, 0x1e604000 | n),     # fmov
                  ('q%d' % n, 0x3dc00000 | n),                                  # ldr qN, [x0]
                  ('z%d' % n, 0x04200000 | n)]                                  # add zN.b
        for count, q, z in ((2, 0x4c40a000, 0xa420e000), (3, 0x4c406000, 0xa440e000),
                            (4, 0x4c402000, 0xa460e000)):
            regs = [(n + k) % 32 for k in range(count)]
            words += [('+'.join('q%d' % r for r in regs), q | n),           # ld1 {vN.16b, ..}
                      ('+'.join('d%d' % r for r in regs), q & ~0x40000000 | n),     # .8b
                      ('+'.join('z%d' % r for r in regs), z | n)]           # ld<count>b
    for n in range(16):
        words += [('p%d' % n, 0x2518e3e0 | n)]                              # ptrue pN.b
    for n in range(8, 16):
        words += [('pn%d' % n, 0x25207810 | n - 8)]                         # ptrue pnN.b
    for n in range(0, 31, 2):                                               # casp
        words += [('x%d+%s' % (n, 'xzr' if n == 30 else 'x%d' % (n + 1)), 0x48207c00 | n << 16),
                  ('w%d+%s' % (n, 'wzr' if n == 30 else 'w%d' % (n + 1)), 0x08207c00 | n << 16)]
    words += [('sp', 0x9100001f), ('wsp', 0x1100001f)]                      # add sp, x0, #0
    words += [('za', 0xe1000000), ('za', 0xe0000000)]           # ldr za[w12, 0]; ld1b za0h.b
    words += [('za', 0xc0d00000 | n) for n in range(8)]         # addha za<n>.d
    words += [('za', 0xc0900000 | n) for n in range(4)]         # addha za<n>.s
    words += [('za', 0xe0400000 | n << 3) for n in range(2)]    # ld1h za<n>h.h
    words += [('za', 0xe1c00000 | n) for n in range(16)]        # ld1q za<n>h.q
    return [(name, word.to_bytes(4, 'little').hex()) for name, word in words]


# The registers no operand names: the flags, the FP control register, the first-fault register.
A64_IMPLICIT = [('ADDSXri', 'defs', ['nzcv']), ('FADDDrr', 'uses', ['fpcr']),
                ('SETFFR', 'defs', ['ffr'])]


# PLAN 03 §P1: "bits index src[], then load positions, then imm"
def a64_operand(cs, op):
    """The registers a Capstone operand carries beside its own register or address: the
    register it is shifted by, a predicate with the register that selects its element, a ZA
    tile with the register that selects its slice.  Its numbers: a constant in its place, or
    the constant a register is shifted by.  ([(register, access; None: the operand's)], [n])"""
    k = cs.aarch64_const
    shift = op.shift
    regs, numbers = [], []
    if k.AARCH64_SFT_LSL_REG <= shift.type <= k.AARCH64_SFT_ROR_REG:
        regs.append((shift.value, 'r'))
    elif op.type == k.AARCH64_OP_REG and shift.type != k.AARCH64_SFT_INVALID:
        numbers.append(shift.value)
    if op.type in (k.AARCH64_OP_IMM, k.AARCH64_OP_FP):
        ones = (1 << shift.value) - 1 if shift.type == k.AARCH64_SFT_MSL else 0
        place = shift.value if shift.type in (k.AARCH64_SFT_LSL, k.AARCH64_SFT_MSL) else 0
        numbers.append(op.fp if op.type == k.AARCH64_OP_FP else (op.imm << place) + ones)
    if op.type == k.AARCH64_OP_PRED:
        regs += [(op.value.pred.reg, None), (op.value.pred.vec_select, 'r')]
    elif op.type == k.AARCH64_OP_SME:
        regs += [(op.sme.tile, None), (op.sme.slice_reg, 'r')]
    return [(reg, access) for reg, access in regs if reg], numbers


# --- aarch64: mnemonics, classes, kinds ----------------------------------------------------------

# HINT's numbers (Arm ARM C6.2, HINT): llvm-mc prints the number, Capstone the name.
A64_HINTS = {0: 'nop', 1: 'yield', 2: 'wfe', 3: 'wfi', 4: 'sev', 5: 'sevl', 6: 'dgh',
             16: 'esb', 17: 'psb', 18: 'tsb', 20: 'csdb', 22: 'clrbhb',
             32: 'bti', 34: 'bti', 36: 'bti', 38: 'bti'}
A64_LLVM_ALIASED = ('UBFM', 'SBFM', 'BFM', 'MOVZ', 'MOVN')     # printed by an alias regardless
A64_OPERATIONS = ('dc', 'ic', 'at', 'tlbi', 'cfp', 'dvp', 'cpp', 'cosp')    # of the SYS space
A64_CONDITIONAL = r'ccm[pn]|cs(el|inc|inv|neg)|fcsel|fccmpe?'
A64_FORMS = [(re.compile(pattern), form) for pattern, form in [
    (r'\b(z\d+|pn?\d+|za\w*|zt0)\b', '.z'), (r'\bv\d+\b', '.v'), (r'\b[bhsdq]\d+\b', '.s')]]
# The address is the last operand and its base is written back: `[x1, #8]!` (pre-index), or
# `[x1], #8` and `[sp], x2` (post-index: the base alone, then what is added to it).
A64_WRITEBACK = re.compile(r'\[(x\d+|sp)[^\]]*\]!$|\[(x\d+|sp)\],\s*[#x]\S*$')


def a64_mnemonic(who, name, text):
    """The instruction's own name, not an alias of it, as the rows below are written:
    `dc.zva` for an operation of the SYS space, `b.cond` for a conditional branch, `.al` after
    an instruction whose condition is always, and last the registers it works on: `.z` scalable
    registers, `.v` AdvSIMD vectors, `.s` scalar FP and SIMD registers; then `.wb` where a
    load or a store writes its base back.

    llvm-mc is run without aliases and still prints the bit-field moves, the wide moves and
    the SYS operations by an alias and a hint by its number; LLVM's opcode name tells the
    first two.  Capstone prints the alias and names the instruction beside it, except a hint
    and a SYS operation, which the alias alone names."""
    words = text.replace('\t', ' ').split(None, 1)
    word, operands = words[0].lower(), (words[1].lower() if len(words) > 1 else '')
    if who == 'llvm':
        real = word
        for prefix in A64_LLVM_ALIASED:
            if re.fullmatch(prefix + r'[WX]r?i', name):
                real = prefix.lower()
        if word == 'hint':
            number = re.match(r'#(\d+)', operands)
            real = (name.lower() if name != 'HINT' else
                    A64_HINTS.get(int(number.group(1)), 'hint') if number else 'hint')
    else:
        real = word if name in ('hint', 'sys') else name
    if real in A64_OPERATIONS:
        return real + '.' + operands.split(',')[0].strip()
    if real in ('sys', 'sysl', 'mrs', 'msr'):
        return real
    always = re.search(r'\b(al|nv)$', operands) or word in ('b.al', 'b.nv', 'bc.al', 'bc.nv')
    if word.startswith('b.') or word.startswith('bc.'):
        return word.split('.')[0] + ('.al' if always else '.cond')
    # scalable registers anywhere; else what the first operand is, where it is an FP or SIMD
    # register (a scalar multiplied by an element of a vector is a scalar operation); else
    # what any operand is
    first = operands.split(',')[0]
    form = next((form for pattern, form in A64_FORMS[:1] if pattern.search(operands)), None)
    form = form or next((form for pattern, form in A64_FORMS if pattern.search(first)), None)
    form = form or next((form for pattern, form in A64_FORMS if pattern.search(operands)), '')
    if A64_WRITEBACK.search(operands.strip()):
        form += '.wb'
    return real + form + ('.al' if always and re.fullmatch(A64_CONDITIONAL, real) else '')


def a64_base(name):
    """The mnemonic without the mark of an always condition."""
    return name[:-3] if name.endswith('.al') else name


A64_LSE = r'(a|l|al)?[bh]?'
# reference.rst (Generic opcodes), by the instruction's own name.  The class is the
# instruction's: an alias (cmp, mov, mul, lsl #n) is what its operands make of it, and the
# trace records the operands, the zero register among them.  A name the reference gives no
# class by name or by plain definition has none here.
# PLAN 04 §4.2: "scoring opcode class, register sets and access rows against the trace (01
# §3.11)"
A64_CLASSES = [(re.compile(pattern), opcode) for pattern, opcode in [
    (r'adds?|adcs?', 'GEN_OP_INT_ADD'), (r'subs?|sbcs?', 'GEN_OP_INT_SUB'),
    (r'[su]mulh', 'GEN_OP_INT_MUL'), (r'[su]div', 'GEN_OP_INT_DIV'),
    (r'madd|[su]maddl', 'GEN_OP_INT_MADD'), (r'msub|[su]msubl', 'GEN_OP_INT_MSUB'),
    (r'ands?|bics?', 'GEN_OP_AND'), (r'orr|orn', 'GEN_OP_OR'), (r'eor|eon', 'GEN_OP_XOR'),
    (r'lsl', 'GEN_OP_SHL'), (r'lsr|asr', 'GEN_OP_SHR'), (r'ror', 'GEN_OP_ROR'),
    (r'[us]?bfm|cl[sz]|rbit|rev(16|32)?', 'GEN_OP_BITMANIP'),
    (r'movz|movn|movk|mrs|msr', 'GEN_OP_MOV'), (r'adrp?', 'GEN_OP_LEA'),
    (r'csel|csinc|csinv|csneg|fcsel\.s', 'GEN_OP_CMOV'), (r'ccmp|ccmn', 'GEN_OP_CMP'),
    (r'b|bl|br|blr|b\.cond|b\.al|bc\.cond|bc\.al|cbn?z|tbn?z|bl?ra[ab]z?', 'GEN_OP_BRANCH'),
    (r'ret|reta[ab]', 'GEN_OP_RET'), (r'svc|hvc|smc|brk|hlt', 'GEN_OP_SYSCALL'),
    (r'dmb|dsb|isb|clrex|csdb|esb', 'GEN_OP_FENCE'), (r'prfu?m', 'GEN_OP_PREFETCH'),
    (r'nop', 'GEN_OP_NOP'),
    # reference.rst (LOAD / STORE as fall-through classifications): a load or a store that
    # also adds to its base is the add, as x86's string instructions are
    (r'(ldr(s?[bhw])?|ldpsw|ldp|str[bh]?|stp)(\.s)?\.wb|(ld[1234]r?|st[1234])\.v\.wb',
     'GEN_OP_INT_ADD'),
    (r'(ldu?r(s?[bhw])?|ldpsw|ldn?p|lda?xr[bh]?|lda?xp|ldap?r[bh]?|ldlar[bh]?|ldapur(s?[bhw])?|'
     r'ldtr(s?[bhw])?)(\.s)?', 'GEN_OP_LOAD'),
    (r'(stu?r[bh]?|stn?p|stl?xr[bh]?|stl?xp|stll?r[bh]?|stlur[bh]?|sttr[bh]?)(\.s)?',
     'GEN_OP_STORE'),
    # DC ZVA writes a block of zeros and DC GVA and GZVA its tags: stores, not maintenance
    (r'dc\.gz?va|dc\.zva', 'GEN_OP_STORE'),
    (r'(dc|ic)\.\w+', 'GEN_OP_CACHE_FLUSH'), (r'tlbi\.\w+', 'GEN_OP_TLB_FLUSH'),
    (r'casp?' + A64_LSE + r'|swp' + A64_LSE + r'|ld[su](max|min)' + A64_LSE, 'GEN_OP_XCHG'),
    (r'ldadd' + A64_LSE, 'GEN_OP_INT_ADD'), (r'ldclr' + A64_LSE, 'GEN_OP_AND'),
    (r'ldeor' + A64_LSE, 'GEN_OP_XOR'), (r'ldset' + A64_LSE, 'GEN_OP_OR'),
    # FP on one scalar is an FP operation, whichever encoding space it is in
    (r'faddp?\.s', 'GEN_OP_FP_ADD'), (r'(fsub|fabd)\.s', 'GEN_OP_FP_SUB'),
    (r'(fn?mul|fmulx)\.s', 'GEN_OP_FP_MUL'),
    (r'fdiv\.s', 'GEN_OP_FP_DIV'), (r'fsqrt\.s', 'GEN_OP_FP_SQRT'),
    (r'fn?madd\.s', 'GEN_OP_FP_MADD'), (r'fn?msub\.s', 'GEN_OP_FP_MSUB'),
    (r'(fc?cmpe?|f(cm|ac)(eq|ge|gt|le|lt))\.s', 'GEN_OP_FP_CMP'), (r'fmov\.s', 'GEN_OP_FP_MOV'),
    (r'(b?fcvt\w*|[su]cvtf|fjcvtzs)\.s', 'GEN_OP_FP_CVT'),
    # a SIMD-width load or store with no compute (reference.rst, GEN_OP_VEC_LOAD)
    (r'ld[1234]r?\.v|ld(nt|ff|nf)?[1234]r?[oq]?s?[bhwdq]\.z|ldr\.z', 'GEN_OP_VEC_LOAD'),
    (r'st[1234]\.v|st(nt)?[1234][bhwdq]\.z|str\.z', 'GEN_OP_VEC_STORE'),
    (r'\w*add\w*\.[svz]', 'GEN_OP_VEC_ADD'), (r'\w*sub\w*\.[svz]', 'GEN_OP_VEC_SUB'),
    (r'\w*mul\w*\.[svz]', 'GEN_OP_VEC_MUL'),
    # divide and reciprocal approximation; square root and reciprocal-sqrt approximation
    (r'(fdivr?|[su]divr?|[fu]recpe)\.[vz]', 'GEN_OP_VEC_DIV'),
    (r'(fsqrt|[fu]rsqrte)\.[vz]', 'GEN_OP_VEC_SQRT'),
    (r'(fn?mla|fn?mad)\.[vz]', 'GEN_OP_VEC_MADD'), (r'(fn?mls|fn?msb)\.[vz]', 'GEN_OP_VEC_MSUB'),
    (r'(ands?|orrs?|eors?|bics?|orns?|nands?|nors?|nots?|eor3|bcax|bsl|bit|bif|bsl[12]n|nbsl)'
     r'\.[vz]', 'GEN_OP_VEC_LOGIC'),
    # permute, and the insert or the extract of an element
    (r'(zip[12q]*|uzp[12q]*|trn[12q]*|tb[lx]q?|ext|sel|splice|compact|insr|last[ab]|clast[ab])'
     r'\.[vz]|(ins|[su]mov)\.v|mov\.s', 'GEN_OP_VEC_SHUF'),
    (r'(movi|mvni)\.v|movprfx\.z', 'GEN_OP_VEC_MOV'),
    (r'prf[bhwd]\.z', 'GEN_OP_VEC_PREFETCH'),
]]


def a64_opcode(name):
    for pattern, opcode in A64_CLASSES:
        if pattern.fullmatch(a64_base(name)):
            return opcode
    return None


# The exclusive pairs and every atomic read-modify-write.
# PLAN 02 §1.5: "a load- or store-exclusive is a load or a store, each flagged atomic"
A64_ATOMIC = re.compile(r'(casp?|swp|ld(add|clr|eor|set|[su]max|[su]min))' + A64_LSE +
                        r'|lda?xr[bh]?|lda?xp|stl?xr[bh]?|stl?xp')


def a64_atomic(name):
    return bool(A64_ATOMIC.fullmatch(name))


A64_MOPS = r'cpyf?[pme]\w*|setg?[pme]\w*'


# PLAN 04 §2.1: "`B`, `B.cond`, `CBZ/CBNZ`, `TBZ/TBNZ` | `BL` | `BR`, `BRAA*` | `BLR`, `BLRAA*`"
# PLAN 02 §2: "`syscall`, `sysenter`, `svc`, `ecall`, `int n`, and every **unconditional trap**"
def a64_kind(what):
    """(branch type, flags) of 02 §2 for what a decoder says the instruction is."""
    name = what.name
    if re.fullmatch(r'b\.cond|bc\.cond|cbn?z|tbn?z', name):
        return 'BRANCH_DIRECT', {'CST_INSN_FLAG_BRANCH_COND'}
    if name in ('b', 'bl', 'b.al', 'bc.al'):        # condition 111x is always (Arm ARM C1.2.4)
        return 'BRANCH_DIRECT', ({'CST_INSN_FLAG_CALL'} if name == 'bl' else set())
    if re.fullmatch(r'br|bra[ab]z?', name):
        return 'BRANCH_INDIRECT', set()
    if re.fullmatch(r'blr|blra[ab]z?', name):
        return 'BRANCH_INDIRECT', {'CST_INSN_FLAG_CALL'}
    if re.fullmatch(r'ret|reta[ab]', name):
        return 'BRANCH_INDIRECT', {'CST_INSN_FLAG_RETURN'}
    # HLT traps wherever it is no debug or semihosting request: an unconditional trap
    if name in ('svc', 'hvc', 'smc', 'brk', 'hlt'):
        return 'BRANCH_SYSCALL', set()
    if re.fullmatch(r'eret|ereta[ab]', name):
        return 'BRANCH_ERET', set()
    if re.fullmatch(A64_MOPS, name):
        return 'BRANCH_REP', set()
    return 'BRANCH_NONE', set()


# --- aarch64: what the architecture adds to a decoder's statement --------------------------------

def a64_sys(op0, op1, crn, crm, op2):
    return op0 << 14 | op1 << 11 | crn << 7 | crm << 3 | op2


# A system register is named by its encoding, which the decoders carry as a number.
# PLAN 04 §3.2: "The rule deciding a new register's home is 01 §3.4 (shared id exactly when
# ordering one against the other"
A64_SYSREGS = {
    a64_sys(3, 3, 4, 2, 0): 'REG_FLAGS',                                    # NZCV
    a64_sys(3, 3, 4, 4, 0): 'REG_FCSR', a64_sys(3, 3, 4, 4, 1): 'REG_FCSR',     # FPCR, FPSR
    a64_sys(3, 3, 13, 0, 2): 'REG_TLS', a64_sys(3, 3, 13, 0, 3): 'REG_TLS',     # TPIDR(RO)_EL0
    a64_sys(3, 0, 1, 0, 0): 'REG_CTRL', a64_sys(3, 4, 1, 0, 0): 'REG_CTRL',     # SCTLR_ELx
    a64_sys(3, 6, 1, 0, 0): 'REG_CTRL', a64_sys(3, 5, 1, 0, 0): 'REG_CTRL',
    a64_sys(2, 0, 0, 2, 2): 'REG_DEBUG',                                    # MDSCR_EL1
}


# A register no software write reaches has no last writer to depend on: the identification
# registers (of the encodings with op0 3 and CRn 0, those with op1 0, 1 and 3 are nothing
# else), the counters, the random numbers and CurrentEL.
# PLAN 02 §1.1: "a rounding-mode register is; a read-only identification register such as"
A64_NO_WRITER = frozenset(
    [a64_sys(3, 3, 14, 0, op2) for op2 in (1, 2, 5, 6)] +   # CNTPCT_EL0, CNTVCT_EL0, their SS
    [a64_sys(3, 3, 2, 4, 0), a64_sys(3, 3, 2, 4, 1),       # RNDR, RNDRRS
     a64_sys(3, 0, 4, 2, 2)])                              # CurrentEL


def a64_no_writer(system):
    """Whether no software write reaches the system register of this encoding."""
    identification = (system >> 14 == 3 and system >> 7 & 15 == 0 and
                      system >> 11 & 7 in (0, 1, 3))
    return identification or system in A64_NO_WRITER


A64_FP_BITS = {16: '<e', 32: '<f', 64: '<d'}


def a64_constant(word, number):
    """A constant as the architecture expands it: an FP one is its bits, a modified immediate
    (Arm ARM, AdvSIMDExpandImm) is in every element of the register, and that of a move is
    the value moved, which MOVN and MVNI invert."""
    modified = word & 0x9ff80400 == 0x0f000400
    cmode, op, half = word >> 12 & 15, word >> 29 & 1, word >> 11 & 1
    if modified:
        bits = (64 if op and cmode >= 14 else 8 if cmode == 14 else
                16 if half or 8 <= cmode < 12 else 32)
    else:
        sve = word >> 25 & 15 == 2
        bits = ({1: 16, 2: 32, 3: 64} if sve else {0: 32, 1: 64, 3: 16}).get(word >> 22 & 3, 64)
    if isinstance(number, float):
        number = int.from_bytes(struct.pack(A64_FP_BITS[bits], number), 'little')
    if modified:
        number = sum(number % (1 << bits) << at for at in range(0, 64, bits))
    if word & 0x7f800000 == 0x12800000:
        number = ~number % (1 << (64 if word >> 31 else 32))
    elif modified and op and (cmode < 12 and cmode % 2 == 0 or cmode in (12, 13)):
        number = ~number
    return number


def a64_stated(raw, what):
    """A register list is its registers; MRS reads and MSR writes the register its encoding
    names, and a register with no writer is no source."""
    word = int.from_bytes(bytes.fromhex(raw), 'little')
    what = counted(what, lambda n: a64_constant(word, n))
    reads, writes = expand(what.reads), expand(what.writes)
    system = A64_SYSREGS.get(word >> 5 & 0xffff, 'REG_SYS')
    if word & 0xfff00000 == 0xd5300000 and not a64_no_writer(word >> 5 & 0xffff):
        reads |= {system}
    elif word & 0xfff00000 == 0xd5100000:
        writes |= {system}
    if word & 0xfffe0000 == 0x9eae0000:
        # FMOV between a general register and the upper half, an element by another name
        what = what._replace(numbers=())
    return what._replace(reads=reads, writes=writes,
                         base=None if what.base is None else expand(what.base))


# --- aarch64: the two tables ---------------------------------------------------------------------

A64_GPRS = frozenset(['REG_GPR%d' % n for n in range(29)] + ['REG_FP_REG', 'REG_LR', 'REG_ZERO'])
A64_VECS = frozenset('REG_VEC%d' % n for n in range(32))
A64_PREDS = frozenset('REG_PRED%d' % n for n in range(16))
A64_SVE_SCALAR = (r'add[ps]?[vp]l|rds?vl|cnt[bhwd]|(inc|dec)[bhwd]|[su]q(inc|dec)[bhwd]|'
                  r'setffr|msr|zero')
A64_BY_ADDRESS = r'dc\.(c|i)\w*va\w*|dc\.gva|ic\.ivau|tlbi\.r?va\w+|prfu?m|rprfm|prf[bhwd]\.z'
A64_TAG_STORES = r'(stg|st2g)(\.wb)?|stgm'
A64_PAC = r'(pac|aut)\w+|bl?ra[ab]z?|reta[ab]|ereta[ab]|ldra[ab](\.wb)?'
# An encoding of the SYS space: a move to or from a system register, an operation
A64_SYS_SPACE = r'mrs|msr|sysl?|(' + '|'.join(A64_OPERATIONS) + r')\.\w+'
A64_FP = (r'(b?f(?!mov|abs|neg|csel)\w+|[su]cvtf)(\.[svz])?(\.al)?')
# The scalar FP forms whose result FPCR.NEP merges into their destination: no operand of
# theirs is the register merged into.
# PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge) names the old
# value as a read"
A64_MERGED = (r'(f(abs|neg|sqrt|rint\w+|recpe|rsqrte|recpx|cvt(xn|[nmpaz][su])?)|bfcvt|'
              r'[su]cvtf)\.s')
# The forms that take one element of a vector, whose number LLVM gives as an operand.
A64_BY_ELEMENT = (r'(ins|[us]?mov|dup|b?f(mulx?|ml[as]l?2?|dot)|bfmlal[bt]|'
                  r'sqr?dml[as][hl]2?|sqr?dmulh|sqdmull2?|[us]?ml[as]l?2?|[us]?mull?2?|'
                  r'(us|su|[us])dot|sm3tt[12][ab])\.[sv]|'
                  r'(dup|mul|ml[as]|b?fml[as]l?[bt]?|fmul|bfdot|(us|su|[us])dot|sqr?dmulh|'
                  r'sqrdml[as]h|sqdmull[bt]|sqdml[as]l[bt]|[us]mull[bt]|[us]ml[as]l[bt])\.z')
A64_EXCLUSIVE_LOAD, A64_EXCLUSIVE_STORE = r'lda?xr[bh]?|lda?xp', r'stl?xr[bh]?|stl?xp'
A64_SIDE_EFFECTS = r'clrex|dmb|dsb|isb|hint|' + '|'.join(sorted(set(A64_HINTS.values())))
A64_ZERO_IN_EVERY_ROW = (
    'an instruction that states the zero register as a source names it in every row of the map '
    'it writes: which rows it feeds is not told apart, and naming it is always right '
    '(maintainer, 2026-11-25)')
A64_MOPS_ADDRESS = ('a memory copy or set forms each address from its address register and its '
                    'count register (Arm ARM, the CPY and SET algorithms)')
A64_ZA = 'the ZA array is not stated: the SME accumulator is a stated modelling bound (01 §3.10)'
# PLAN validation §3: "each such difference is written down once (the adjudication list below)
# and then expected"
A64_CHOICES = [
    Row('*', 'immediate', r'adr\.z', only('a number'), only('none', 'another number'),
        'the shift of the index of an SVE ADR is a number of the encoding; LLVM has it in the '
        'opcode, and Capstone in the operand it shifts'),
    Row('*', 'immediate', r'ptrues?\.z|prf[bhwd]\.z', only('none'), only('a number'),
        'the pattern of a predicate and the operation of a prefetch are named by their field, '
        'which is no immediate'),
    Row('llvm', 'immediate',
        r'mrs|msr|cs(el|inc|inv|neg)(\.al)?|fcsel\.s(\.al)?', only('none'),
        only('a number'), 'a system register, a condition and the pattern of a predicate are '
        'named by their field, which is no immediate'),
    Row('llvm', 'immediate', r'(ld|st)r(s?[bhw])?(\.s)?|prfm', only('none'), only('a number'),
        'how an index register is extended, and whether it is scaled by the size of the access, '
        'are choices of the address and no immediate'),
    Row('llvm', 'immediate', A64_BY_ELEMENT + r'|(ld|st)[1-4]\.v(\.wb)?', only('none'),
        only('a number'), 'the number of an element is in the lane masks, not an immediate'),
    Row('capstone', 'immediate', r'(ld|st)[1-4]r?\.v\.wb', only('none'), only('a number'),
        'a write-back by the size of the access is implied: its encoding holds no number'),
    Row('*', 'immediate', A64_SYS_SPACE + '|nop|' + '|'.join(sorted(set(A64_HINTS.values()))),
        only('none'), only('a number'),
        'the fields of a hint and of a system operation name the operation'),
    Row('capstone', 'immediate', r'dmb|dsb|isb', only('a number'), only('none'),
        'Capstone gives the option of a barrier by its name'),
    Row('capstone', 'immediate', r'f(addr?|subr?|mul|maxn?m?|minn?m?)\.z|psel\.z',
        only('a number'), only('none'), 'Capstone gives the constant of an SVE FP operation, '
        'and the index of PSEL, as operands that are no number'),
    # PLAN 02 §1.3: "A vector instruction reads the vector configuration (`vl`/`vtype`,
    # `ZCR`/`FFR`) that decides how many elements it processes"
    Row('*', 'reads', r'.*\.z|' + A64_SVE_SCALAR, only('REG_VCTRL'), only(),
        'an instruction on the scalable registers reads the vector length, which decides how '
        'much of them it works on; the decoders name encoded operands'),
    Row('*', 'writes', r'msr', only('REG_VCTRL'), only(),
        'SMSTART and SMSTOP change the streaming mode, and with it the vector length'),
    # PLAN 02 §1.1: "Every architectural write is a destination."
    Row('*', 'writes', r'msr', A64_VECS | A64_PREDS | only('REG_FCSR'), only(),
        'a change of the streaming mode zeroes every Z and P register and the FFR and sets '
        'the FPSR (Arm ARM, PSTATE.SM); the decoders name encoded operands'),
    # PLAN 02 §1.3: "every AArch64 FP form, x86 MXCSR.RC, MIPS FCSR.RM) reads the FP control
    # register as a source"
    Row('*', 'reads', A64_FP, only('REG_FCSR'), only(),
        'FP arithmetic reads the FP control register for its rounding mode, flush-to-zero and '
        'default-NaN controls (02 §1.3); the decoders list it on part of the FP instructions'),
    Row('*', 'reads', r'f(abs|neg|tssel)\.[svz]', only('REG_FCSR'), only(),
        'FABS, FNEG and FTSSEL leave the sign of a NaN where FPCR.AH is set: a processor with '
        'FEAT_AFP reads it; the decoders name encoded operands'),
    Row('*', 'reads', A64_MERGED, A64_VECS, only(),
        'a scalar FP result keeps the lanes above it of the register it is merged into where '
        'FPCR.NEP is set when the instruction executes: on a processor with FEAT_AFP that '
        'register, the destination of these forms, is a read whatever the bit is at '
        'translation (02a §1); the decoders name encoded operands'),
    Row('*', 'reads', A64_PAC + r'|addg|subg|irg|gmi|msr', only('REG_SYS'), only(),
        'an instruction that signs or authenticates reads its key, the tag arithmetic reads '
        'GCR_EL1, and an MSR that sets part of a PSTATE field keeps the rest: system registers '
        'no operand names'),
    Row('*', 'writes', r'at\.\w+|irg|msr', only('REG_SYS'), only(),
        'an address translation writes PAR_EL1, IRG its seed RGSR_EL1, and an MSR of an '
        'immediate the PSTATE field its encoding names'),
    # PLAN 02 §1.1: "Every architectural write is a destination."
    Row('*', 'reads', r'svc|eret', only('REG_FLAGS', 'REG_PC', 'REG_SP', 'REG_SYS'), only(),
        'with a kernel traced, SVC saves PSTATE and the return address and moves to the stack '
        'pointer of EL1, and ERET goes back by what is saved; the decoders name none of it'),
    Row('*', 'writes', r'svc|eret', only('REG_FLAGS', 'REG_SP', 'REG_SYS'), only(),
        'the same for what they leave: the syndrome, the saved state and return address of an '
        'exception, the flags and the stack pointer of the level returned to'),
    # PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote)
    # are recorded as the syscall's destinations"
    Row('*', 'writes', r'svc', only('REG_GPR0'), only(),
        'in user mode the register the OS answers a system call in is the call\'s '
        'destination; the decoders name encoded operands'),
    Row('*', 'reads', r'adrp?|bl|blr|blra[ab]z?|(ldr|ldrsw|prfm)(\.s)?', only('REG_PC'), only(),
        'an instruction that computes from its own address reads the PC (ADR, the link value '
        'of a call, the address of a literal); the decoders name encoded operands only'),
    Row('*', 'load_addr', r'(ldr|ldrsw|prfm)(\.s)?', only('REG_PC'), only(),
        'the address of a literal is the PC\'s'),
    Row('*', 'load_addr', r'ldra[ab](\.wb)?', only('REG_SYS'), only(),
        'LDRAA and LDRAB authenticate their address with a key'),
    # PLAN 02 §1.6: "Bytes the CPU cannot execute raise an illegal-instruction exception at
    # execute."
    Row('*', 'decode', A64_SYS_SPACE, only('undecoded'), only('decoded'),
        'an encoding of the SYS space is an instruction where the machine has the register or '
        'the operation it names and the exception level it is executed at may use it, and '
        'undefined otherwise; the decoders decode the space whatever it names'),
    Row('capstone', 'load_addr', r'rprfm', A64_GPRS, only(),
        'the addresses a range prefetch names are formed from its range register too'),
    # PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register the
    # architecture names, so a read or write of it is recorded"
    Row('*', 'load_addr', r'.*', only('REG_ZERO'), only(), A64_ZERO_IN_EVERY_ROW),
    Row('*', 'store_addr', r'.*', only('REG_ZERO'), only(), A64_ZERO_IN_EVERY_ROW),
    Row('*', 'store_addr', A64_MOPS, A64_GPRS, only(), A64_MOPS_ADDRESS),
    Row('*', 'load_addr', A64_MOPS, A64_GPRS, only(), A64_MOPS_ADDRESS),
    Row('*', 'reads', r'.*\.z|ldr|str', only(), only('ZA'), A64_ZA),
    Row('*', 'writes', r'.*\.z|ldr|str', only(), only('ZA'), A64_ZA),
    # PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB maintenance
    # operation by address carry a synthesized effective address"
    Row('*', 'load', A64_BY_ADDRESS, only(True), only(False),
        'an operation by address names the address it acts on as a position that moves no '
        'datum (02 §1.2)'),
    # PLAN 02a §1: "an address-only operation (prefetch, cache or TLB maintenance by address) has
    # an address dependency and no data"
    Row('*', 'load', A64_TAG_STORES, only(True), only(False),
        'an instruction that writes tags and no data names the address whose tags it writes as '
        'a position that moves no datum, which the format counts with the loads'),
    Row('*', 'store', A64_TAG_STORES, only(False), only(True),
        'a tag store moves no datum to memory: it has the position by address and no store; '
        'the decoders mark its memory operand written'),
    # PLAN 02 §1.2: "A block zero (DC ZVA, CBO.ZERO) is one block-sized store."
    Row('*', 'store', r'dc\.g?zva', only(True), only(False),
        'DC ZVA and DC GZVA write a block of zeros: a store'),
    Row('*', 'reads', r'.*\.al', only(), only('REG_FLAGS'),
        'condition 111x is always: the instruction reads no flag (Arm ARM C1.2.4)'),
    Row('*', 'reads', r'rmif', only(), only('REG_FLAGS'),
        'RMIF with a full mask replaces every flag and reads none'),
    Row('*', 'reads', r'cterm(eq|ne)', only('REG_FLAGS'), only(),
        'CTERM forms V from the carry flag: a read of the flags'),
    Row('*', 'reads', r'fmov\.v', A64_VECS, only(),
        'FMOV to the upper half of a vector keeps the lower: a read of the register'),
]

# PLAN validation §1: "in the referee's workaround table for a Capstone or LLVM defect"
A64_WORKAROUNDS = [
    Row('capstone', 'load', r'ldr\w*(\.s)?|swp' + A64_LSE, only(True), only(False),
        'Capstone gives no access for the memory operand of a load by a register offset and '
        'of a swap'),
    Row('capstone', 'store', r'str\w*(\.s)?|swp' + A64_LSE, only(True), only(False),
        'Capstone gives no access for the memory operand of a store by a register offset and '
        'of a swap'),
    Row('capstone', 'load', r'setg?[pme]\w*', only(False), only(True),
        'Capstone marks the memory a SET writes as read too'),
    Row('*', 'load', A64_EXCLUSIVE_STORE, only(False), only(True),
        'both decoders mark a store-exclusive as reading memory; it writes memory '
        'conditionally and reads none'),
    Row('*', 'store', A64_EXCLUSIVE_LOAD, only(False), only(True),
        'both decoders mark a load-exclusive as storing; it stores nothing'),
    Row('llvm', 'load', A64_SIDE_EFFECTS, only(False), only(True),
        'LLVM describes a barrier and a hint as loading; they access no memory'),
    Row('llvm', 'store', A64_SIDE_EFFECTS, only(False), only(True),
        'LLVM describes a barrier and a hint as storing; they access no memory'),
    Row('llvm', 'load', r'ldapurs[bhw]', only(True), only(False),
        'LLVM does not describe LDAPURSB, LDAPURSH and LDAPURSW as loading'),
    Row('llvm', 'load', r'mova\.z|st1[bhwdq]\.z', only(False), only(True),
        'LLVM describes a move from ZA and a store of a ZA slice as loading'),
    Row('llvm', 'store', r'mova\.z|prf[bhwd]\.z|setffr|wrffr\.z', only(False), only(True),
        'LLVM describes a move of ZA, an SVE prefetch and a write of FFR as storing'),
    Row('capstone', 'load_addr', A64_MOPS, only(), A64_GPRS,
        'Capstone gives a memory copy one memory operand, of its destination and its source'),
    Row('capstone', 'store_addr', A64_MOPS, only(), A64_GPRS,
        'Capstone gives a memory copy one memory operand, of its destination and its source'),
    Row('capstone', 'store_addr', r'stgp(\.wb)?|stlur[bh]?', only(), A64_GPRS,
        'Capstone gives the data registers of STGP and STLUR as parts of the address'),
    Row('capstone', 'writes', r'cas' + A64_LSE, A64_GPRS, A64_GPRS | only('REG_SP'),
        'Capstone marks the register a compare-and-swap loads into as read only, and its base '
        'as written'),
    Row('capstone', 'reads', r'fcmpe?\.s', only(), only('REG_ZERO'),
        'Capstone lists the zero register as read by a compare with #0.0, which names none'),
    Row('*', 'reads', r'sysl', only(), A64_GPRS,
        'both decoders mark the register SYSL writes as read'),
    Row('*', 'writes', r'sysl', A64_GPRS, only(),
        'both decoders mark the register SYSL writes as read'),
    Row('llvm', 'reads', r'(ld|st)[1234]r?\.v\.wb', only(), only('REG_ZERO'),
        'LLVM gives the zero register as the offset of a post-index by an immediate'),
    Row('llvm', 'reads', r'bl|blr|blra[ab]z?', only(), only('REG_SP'),
        'LLVM lists the stack pointer as used by a call, for its calling convention'),
    Row('llvm', 'writes', r'mrs|msr', only(), only('REG_FLAGS'),
        'LLVM describes MRS and an MSR of an immediate as defining NZCV, whatever register '
        'they name'),
    Row('*', 'reads', r'sqr?dmulh\.[sv]', only(), only('REG_FCSR'),
        'both decoders list FPCR as read by the forms of SQDMULH and SQRDMULH that take an '
        'element; they are integer operations'),
]

# PLAN validation §0: "They are run after a trace exists, over the bytes the trace recorded"
A64 = Isa(
    llvm=('AArch64', 'aarch64', ['-mattr=+all', '-M', 'no-aliases']), mnemonic=a64_mnemonic,
    registers=a64_witnesses(), implicit=A64_IMPLICIT, prefixes=(),
    capstone=('CS_ARCH_AARCH64', ('CS_MODE_ARM',), None), operand=a64_operand, address=None,
    generic=a64_generic, stated=a64_stated, opcode=a64_opcode, atomic=a64_atomic,
    kind=a64_kind, choices=A64_CHOICES, workarounds=A64_WORKAROUNDS)


# --- mipsel: registers ---------------------------------------------------------------------------

# The rows are those of a MIPS32 Release 2 processor with the DSP ASE and an FPU of 64-bit
# registers.  The general registers go by the names Capstone prints, in register-number order;
# the witnesses give LLVM's the same.  $30 is the frame pointer, as x8 is RISC-V's.
# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`; the
# architected `SP`, `LR`, frame pointer → their singletons)"
MIPS_ABI = ('zero at v0 v1 a0 a1 a2 a3 t0 t1 t2 t3 t4 t5 t6 t7 s0 s1 s2 s3 s4 s5 s6 s7 t8 t9 '
            'k0 k1 gp sp fp ra').split()
MIPS_NAMED = {'zero': 'REG_ZERO', 'sp': 'REG_SP', 'fp': 'REG_FP_REG', 'ra': 'REG_LR'}

# A control register of the FPU and a hardware register are carried by both decoders as a
# number alone: which register that is, the encoding says (mips_stated).
MIPS_BY_NUMBER = 'a register named by its number'

# An FP register is the low half of the MSA register of its number, so the two are one; a
# condition code of the FCSR is a predicate; an accumulator is its two halves; a field of
# DSPControl is DSPControl.
# PLAN 04 §3.2: "The rule deciding a new register's home is 01 §3.4 (shared id exactly when
# ordering one against the other"
# PLAN 04 §3.2: "x86 segments → `REG_SEG{n}`, MIPS `HI/LO n → REG_ACCHI{n}/REG_ACC{n}`"
MIPS_BANKS = [(re.compile(pattern), bank) for pattern, bank in [
    (r'f(\d+)', 'REG_VEC{0}'), (r'fcc(\d)', 'REG_PRED{0}'), (r'hi(\d)', 'REG_ACCHI{0}'),
    (r'lo(\d)', 'REG_ACC{0}'), (r'ac(\d)', 'REG_ACC{0}+REG_ACCHI{0}'),
    (r'w(\d+)', 'REG_VEC{0}'), (r'DSP\w+', 'REG_DSPCTRL'), (r'[cp]?\d+', MIPS_BY_NUMBER)]]


def mips_generic(name):
    """The generic register of a name such as a0, f12, fcc1, ac2, hi0 or DSPPos."""
    if name in MIPS_ABI:
        return MIPS_NAMED.get(name, 'REG_GPR%d' % MIPS_ABI.index(name))
    if re.fullmatch(r'd\d+', name):     # a double of FR=0: an even register and the one after
        return 'REG_VEC%d+REG_VEC%d' % (int(name[1:]), int(name[1:]) + 1)
    for pattern, bank in MIPS_BANKS:
        match = pattern.fullmatch(name)
        if match:
            return bank.format(*match.groups())
    raise Failure('the referee has no generic register for `%s`' % name)


def mips_witnesses():
    """[(register name, an encoding, the operand that is the register where it is not the
    first)].  LLVM numbers an FP register once as a single and once as a double, and an
    accumulator once whole and once for each half."""
    words = [('29', 0x7c00e83b, 1)]                             # rdhwr $zero, $29
    for n in range(32):
        words += [(MIPS_ABI[n], 0x24000000 | n << 16),          # addiu $n, $zero, 0
                  ('f%d' % n, 0x46000006 | n << 6),             # mov.s $fn, $f0
                  ('f%d' % n, 0x46200006 | n << 6),             # mov.d $fn, $f0
                  ('%d' % n, 0x44c00000 | n << 11)]             # ctc1 $zero, $n
        words += [('f%d' % n, 0x78be0019 | n << 6),             # move.v $wn, $w0
                  ('p%d' % n, 0x40000000 | n << 11, 1)]         # mfc0 $zero, $n
    for n in range(8):
        words += [('fcc%d' % n, 0x46200032 | n << 8),           # c.eq.d $fccn, $f0, $f0
                  ('c%d' % n, 0x787e0019 | n << 11, 1)]         # cfcmsa $zero, $n
    for n in range(1, 4):       # accumulator 0 has encodings of its own, with no operand for it
        words += [('ac%d' % n, 0x00000018 | n << 11),           # mult $acn, $zero, $zero
                  ('hi%d' % n, 0x00000011 | n << 11),           # mthi $zero, $acn
                  ('lo%d' % n, 0x00000013 | n << 11)]           # mtlo $zero, $acn
    return [(name, word.to_bytes(4, 'little').hex(), *at) for name, word, *at in words]


# The registers no operand names: accumulator 0 and its halves, and the fields of DSPControl.
MIPS_IMPLICIT = [('MFHI', 'uses', ['ac0']), ('MULT', 'defs', ['hi0', 'lo0']),
                 ('PICK_PH', 'uses', ['DSPCCond']), ('ADDWC', 'uses', ['DSPCarry']),
                 ('EXTP', 'uses', ['DSPPos']), ('EXTP', 'defs', ['DSPEFI']),
                 ('INSV', 'uses', ['DSPSCount']), ('ADDQ_PH', 'defs', ['DSPOutFlag20']),
                 ('MULQ_RS_PH', 'defs', ['DSPOutFlag21']), ('SHLL_QB', 'defs', ['DSPOutFlag22']),
                 ('EXTR_W', 'defs', ['DSPOutFlag23']),
                 ('DPAQ_S_W_PH', 'defs', ['DSPOutFlag16_19'])]


# --- mipsel: classes, kinds ----------------------------------------------------------------------

MIPS_LLVM_NAMES = {'sdiv': 'div', 'udiv': 'divu'}


# PLAN validation §1: "instruction descriptions, implicit uses and defs, `mayLoad`/`mayStore`,
# operand classes"
def mips_mnemonic(who, name, text):
    """Capstone's own name of the instruction, which no alias hides; of LLVM's opcode name,
    what is left without the marks of its instruction set and of its operands' register
    classes (FADD_D64 is add_d, LDC164 ldc1, MOVN_I_D64 movn_d, MADD_DSP madd, FMOV_D_MMR6
    mov_d where FMOV_D is the MSA's): llvm-mc prints MIPS with its aliases."""
    if who == 'capstone':
        return name
    name, micro = re.subn(r'_mm(r[26])?$', '', name.lower())
    name = re.sub(r'(?<=c1)(_d32|_d64|64)$|_dsp$|(?<=^mov[nzft])(_i)+', '', name)
    name = re.sub(r'^f(?=(add|sub|mul|div|sqrt|abs|neg|mov)_(s|(d|ps)\d\d%s)$)|'
                  r'(?<=_d)(32|64)|(?<=_ps)64' % ('|d' if micro else ''), '', name)
    return MIPS_LLVM_NAMES.get(name, name)


# The branches, release 6's compact ones and then microMIPS's own after the others; those to a
# register; those that link; and those whose number is no offset from the branch.
MIPS_INDIRECT = r'jr(_hb)?|jalr(_hb)?|jic|jialc|jrc?16|jrc|jalrs?(16)?|jalrc(16|_hb)?|jrc?addiusp'
MIPS_BRANCHES = (r'j|jal|b(eq|ne)l?|b[gl][et]zl?|b(ge|lt)zall?|bc1[ft]l?|bposge32|bal|'
                 r'bc|balc|b(eq|ne|[gl][et])zc|b(eq|ne|[gl][et]u?|ov|nv)c|b(eq|ne|[gl][et])zalc|'
                 r'bc[12](eq|ne)zc?|bn?z_[bhwdv]|jal[sx]|b(ge|lt)zals|bc?16|b(eq|ne)zc?16|'
                 + MIPS_INDIRECT)
MIPS_LINKS = r'jal[sx]?|b(ge|lt)zal(l|s)?|bal|balc|b(eq|ne|[gl][et])zalc'
MIPS_ABSOLUTE = ('j', 'jal', 'jals', 'jalx', 'jic', 'jialc', 'jraddiusp', 'jrcaddiusp')
MIPS_TRAPS = r't(eq|ne|lt|ge)(i|u|iu)?'

# The opcode class of a mnemonic, where reference.rst (Generic opcodes) states one.  A trap on
# a condition is there "a ``GEN_OP_CMP`` that may except", and a jump through $ra a branch as
# any other; a NOP is the shift it is encoded as.
# PLAN 04 §4.2: "scoring opcode class, register sets and access rows against the trace (01
# §3.11)"
MIPS_CLASSES = [(re.compile(pattern), opcode) for pattern, opcode in [
    (r'addi?u?', 'GEN_OP_INT_ADD'), (r'subu?', 'GEN_OP_INT_SUB'),
    (r'mul|multu?', 'GEN_OP_INT_MUL'), (r'divu?', 'GEN_OP_INT_DIV'),
    (r'andi?', 'GEN_OP_AND'), (r'ori?', 'GEN_OP_OR'), (r'xori?', 'GEN_OP_XOR'),
    (r'sllv?', 'GEN_OP_SHL'), (r'sr[la]v?', 'GEN_OP_SHR'), (r'rotrv?', 'GEN_OP_ROR'),
    (r'cl[oz]|ext|ins', 'GEN_OP_BITMANIP'), (r'se[bh]', 'GEN_OP_MOVSX'),
    (r'l[bh]u?|lw|lw[lr]|ll|l[wd]c1|l[wdu]xc1|lbux|lhx|lwx', 'GEN_OP_LOAD'),
    (r's[bhw]|sw[lr]|sc|s[wd]c1|s[wdu]xc1', 'GEN_OP_STORE'),
    (MIPS_BRANCHES, 'GEN_OP_BRANCH'), (r'syscall|break', 'GEN_OP_SYSCALL'),
    (MIPS_TRAPS, 'GEN_OP_CMP'), (r'sync|ehb', 'GEN_OP_FENCE'), (r'pause', 'GEN_OP_NOP'),
    (r'pref', 'GEN_OP_PREFETCH'),
    (r'slt(i|u|iu)?', 'GEN_OP_SETCC'), (r'mov[nzft](_[sd])?', 'GEN_OP_CMOV'),
    (r'maddu?', 'GEN_OP_INT_MADD'), (r'msubu?', 'GEN_OP_INT_MSUB'),
    (r'add_[sd]', 'GEN_OP_FP_ADD'), (r'sub_[sd]', 'GEN_OP_FP_SUB'),
    (r'mul_[sd]', 'GEN_OP_FP_MUL'), (r'div_[sd]', 'GEN_OP_FP_DIV'),
    (r'sqrt_[sd]', 'GEN_OP_FP_SQRT'), (r'madd_[sd]', 'GEN_OP_FP_MADD'),
    (r'msub_[sd]', 'GEN_OP_FP_MSUB'), (r'mov_[sd]', 'GEN_OP_FP_MOV'),
    (r'(cvt|trunc|round|ceil|floor)_[sdwl]_[sdwl]', 'GEN_OP_FP_CVT'),
    (r'c_[a-z]+_[sd]', 'GEN_OP_FP_CMP'),
]]


def mips_opcode(name):
    """A microMIPS instruction of 16 bits (ADDU16) is of the class of the one of 32."""
    for pattern, opcode in MIPS_CLASSES:
        if pattern.fullmatch(name) or pattern.fullmatch(re.sub(r'16$', '', name)):
            return opcode
    return None


def mips_atomic(name):
    """The exclusive-monitor pair (reference.rst, the atomic flag)."""
    return name in ('ll', 'sc')


# PLAN 04 §2.1: "`J`, `B*` (incl. likely) | `JAL`, `BAL`, `B*AL` | `JR rs≠$31`, `JALR rd=$0` |
# `JALR rd≠$0` | `JR $31`"
# PLAN 02 §2: "its family) ends its block like a conditional branch: taken when it fires"
def mips_kind(what):
    """(branch type, flags) of 02 §2 for what a decoder says the instruction is."""
    name = what.name
    read = [reg for reg, access in what.regs if 'r' in access]
    written = [reg for reg, access in what.regs if 'w' in access]
    if re.fullmatch(MIPS_INDIRECT, name):
        # JIC and release 6's only JR, the JALR of $zero, return as JR does; JRADDIUSP goes
        # through $ra, which it has no field for.
        links = name == 'jialc' or name.startswith('jalr') and 'REG_ZERO' not in written
        back = {'CST_INSN_FLAG_RETURN'} if read == ['REG_LR'] or 'addiusp' in name else set()
        return 'BRANCH_INDIRECT', {'CST_INSN_FLAG_CALL'} if links else back
    if re.fullmatch(MIPS_BRANCHES, name):
        # The architecture names two unconditional forms: B, the BEQ of $zero and $zero, and
        # BAL, the BGEZAL of $zero; microMIPS names BC and BALS so too, the BEQZC and the BGEZALS
        # of it, and release 6 adds BC and BALC.  Any other branch is one on a condition,
        # whatever its own operands decide of it.
        always = name in ('j', 'jal', 'jals', 'jalx', 'bal', 'bc', 'balc', 'b16', 'bc16') or (
            name in ('beq', 'beqzc', 'bgezal', 'bgezals') and set(read) == {'REG_ZERO'})
        flags = set() if always else {'CST_INSN_FLAG_BRANCH_COND'}
        return 'BRANCH_DIRECT', flags | (
            {'CST_INSN_FLAG_CALL'} if re.fullmatch(MIPS_LINKS, name) else set())
    if re.fullmatch(r'syscall|(break|sdbbp)(16)?', name):
        return 'BRANCH_SYSCALL', set()
    if re.fullmatch(MIPS_TRAPS, name):
        return 'BRANCH_SYSCALL', {'CST_INSN_FLAG_BRANCH_COND'}
    if name in ('eret', 'deret'):
        return 'BRANCH_ERET', set()
    return 'BRANCH_NONE', set()


# --- mipsel: what the architecture adds to a decoder's statement ---------------------------------

# The FCSR and its three views (FCCR, FEXR, FENR) are the FP control register, and hardware
# register 29 is UserLocal, the thread pointer.  FIR identifies the FPU and is no source.
# PLAN 02 §1.1: "a rounding-mode register is; a read-only identification register such as"
MIPS_FCRS = {25: 'REG_FCSR', 26: 'REG_FCSR', 28: 'REG_FCSR', 31: 'REG_FCSR'}
# A CFC1 of a number no FPU has is unpredictable, and the emulated one answers with the FCSR.
# The MSA's control register 1 is the MSACSR; 0 identifies the unit.
MIPS_NUMBERED = {'cfc1': {n: 'REG_FCSR' for n in range(2, 32) if n != 5}, 'ctc1': MIPS_FCRS,
                 'cfcmsa': {1: 'REG_VCSR'}, 'ctcmsa': {1: 'REG_VCSR'},
                 'rdhwr': {29: 'REG_TLS'}}


def mips_stated(raw, what):
    word = int.from_bytes(bytes.fromhex(raw), 'little')
    return mips_meaning(what, 4, word >> (6 if what.name == 'ctcmsa' else 11) & 31)


def mips_meaning(what, size, number):
    """An accumulator is its two halves, and a register the decoders carry as a number is the
    one the encoding's field names, `number`.  The immediate of LUI is the 16 bits in their
    place, and a branch's its offset from the instruction after it; Capstone gives the target,
    of the branch at address zero.  Whatever writes DSPControl writes some of its fields and
    keeps the others (PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
    names the old value as a read")."""
    if what.name in ('lui', 'aui', 'auipc', 'aluipc'):
        what = counted(what, lambda n: n << 16)
    elif re.fullmatch(r'ldi_[bhwd]', what.name):    # signed, and Capstone gives its field
        what = counted(what, lambda n: (n & 1023 ^ 512) - 512)
    elif re.fullmatch(MIPS_BRANCHES, what.name) and what.name not in MIPS_ABSOLUTE:
        # of a 16-bit one both decoders give the offset itself
        what = counted(what, lambda n: n - 4) if size == 4 else what
    named = MIPS_NUMBERED.get(what.name, {}).get(number)

    def registers(regs):
        regs = expand(regs)
        return regs - {MIPS_BY_NUMBER} | ({named} if named and MIPS_BY_NUMBER in regs else set())
    # A JALR links the register it names, where the decoders list $ra beside it.
    writes = registers([reg for reg, access in what.regs if 'w' in access]
                       if what.name in ('jalr', 'jalr_hb') else what.writes)
    return what._replace(reads=registers(what.reads) | only('REG_DSPCTRL') & writes,
                         writes=writes)


def micromips_branch(what, word):
    """A 32-bit branch of microMIPS, as the opcode table of MIPS's own binutils has it
    (mips_rel/2_25/r6-micromips): a target is a number of halfwords from the instruction after
    the branch.  Of release 6's compact branches LLVM and Capstone count words for those of two
    operands or of one, nothing from the next instruction for BC and BALC, and have JIC and
    JIALC one for the other."""
    if what.name in ('jic', 'jialc'):
        links = what.name == 'jic'
        return what._replace(name='jialc' if links else 'jic',
                             writes=only('REG_LR') if links else only())
    if what.name in ('bc', 'balc'):
        return counted(what, lambda n: n + 4)
    if re.fullmatch(r'b(eqz?|nez?|[gl][et](u|z)?)c', what.name) and word >> 26 != 0x10:
        # BGEUC's and BLTUC's Capstone gives as a number with no sign
        return counted(what, lambda n: ((n & 0xffffffff ^ 1 << 31) - (1 << 31) - 4) // 2 + 4)
    return what


def micromips_stated(raw, what):
    """microMIPS has its major half first and its fields elsewhere.  LWP, SWP, LWM and SWM move
    the registers of a list, which the decoders name before the address: LLVM and Capstone give
    the first alone as what a load writes, and of a pair, which is a register and the next,
    Capstone names the first and LLVM the one that follows it in its own numbers."""
    code = bytes.fromhex(raw)
    word = int.from_bytes(code[1::-1] + code[:1:-1], 'big')
    if re.fullmatch(r'[ls]w(p|m16|m32)', what.name):
        listed, loads = [reg for reg, _ in what.regs], what.name[0] == 'l'
        address = set()
        if what.base != frozenset():        # Capstone has lost it: the row on LWM says where
            address = {listed.pop()}
        if what.name[-1] == 'p':
            every = [mips_generic(name) for name in MIPS_ABI]
            listed = [listed[0], every[(every.index(listed[0]) + 1) % 32]]
        what = what._replace(
            reads=frozenset(address if loads else address | set(listed)),
            writes=frozenset(listed if loads else ()), load=loads, store=not loads,
            base=what.base or None, numbers=what.numbers if address else ())
    elif len(code) == 2 and code[1] >> 2 == 0x19:
        what = what._replace(name='lwgp')   # which Capstone calls LW, as it does two more
    elif what.name == 'lui' and word >> 26 == 4:        # release 6's: AUI with $zero
        what = what._replace(reads=what.reads | only('REG_ZERO'))
    elif len(code) == 4:
        what = micromips_branch(what, word)
    return mips_meaning(what, len(code), word >> 16 & 31)


def mips_pairs(cs, op):
    """The `operand` of an FPU with FR=0, whose doubles are a register and the one after it:
    Capstone, which has no mode for it, names the first."""
    beside, more = plain_operand(cs, op)
    at = op.reg - cs.mips.MIPS_REG_D0_64 if op.type == cs.CS_OP_REG else -1
    if at in range(0, 32, 2):
        beside = [(cs.mips.MIPS_REG_F0 + at + 1, None)]
    return beside, more


def paired_stated(raw, what):
    """With FR=0 an LDC1 or SDC1 moves a register and the one after it.  LLVM has one number
    for the register of these and of an LWC1, so the pair is the instruction's to say."""
    if what.name in ('ldc1', 'sdc1'):
        pair = only('REG_VEC%d' % (int.from_bytes(bytes.fromhex(raw), 'little') >> 16 & 31 | 1))
        loads = what.name == 'ldc1'
        what = what._replace(reads=what.reads if loads else what.reads | pair,
                             writes=what.writes | pair if loads else what.writes)
    return mips_stated(raw, what)


# --- mipsel: the two tables ----------------------------------------------------------------------

# The registers and the mnemonics the rows are over, and the reasons several of them share.
# PLAN validation §1: "in the referee's workaround table for a Capstone or LLVM defect"
MIPS_GPRS = frozenset(mips_generic(name) for name in MIPS_ABI)
MIPS_VECS = frozenset('REG_VEC%d' % n for n in range(32))
MIPS_PREDS = frozenset('REG_PRED%d' % n for n in range(8))
MIPS_HIS = frozenset('REG_ACCHI%d' % n for n in range(4))
MIPS_LOS = frozenset('REG_ACC%d' % n for n in range(4))
MIPS_FP_ROUNDS = (r'(addr?|sub|mulr?|div|r?sqrt|recip|n?maddf?|n?msubf?|rint)_([sd]|ps)|'
                  r'cvt_([swl]_[sdwl]|d_l|pw_ps|ps_pw)')
MIPS_MSA_ROUNDS = (r'f(m?add|m?sub|mul|div|r?sqrt|rcp|exp2|log2|rint|exdo|tq|tint_[su]|'
                   r'fint_[su])_[hwd]')
# The instructions that add to an accumulator, shift it, or move one half of it over the other
MIPS_ACCUMULATES = r'm(add|sub)u?|dp[a-z]+_\w+|maq_\w+|mulsaq?_\w+|shilov?|mthlip'
MIPS_TIED = (r'ins|insv|append|prepend|balign|precr_sra(_r)?_ph_w|mov[nzft](_[sd])?|mthc1|'
             r'(sel|m(add|sub)f)_[sd]|(bins[lr]i?|f?m(add|sub)v?|sldi?|vshf|insert|insve)_[bhwd]|'
             r'm(add|sub)r?_q_[hw]|b(mn?z|sel)i?_[bv]|dp(add|sub)_[su]_[hwd]|'
             + MIPS_ACCUMULATES)
MIPS_DSP_INTRINSICS = (r'absq_s_\w+|cmp(g?d?u)?_\w+_(qb|ph)|(add|sub)(q_s_w|u(_s)?_ph)|add[sw]c|'
                       r'mul(e[qu]_s_\w+|(_s)?_ph|q_r?s_(ph|w))|precr(_qb_ph|qu_s_qb_ph|q_rs_ph_w)|'
                       r'shllv?(_s)?_(qb|ph|w)|pick_\w+|insv|rddsp|wrdsp')
MIPS_WHOLE = ('the decoder names the accumulator whole where the instruction moves one half of '
              'it: the other half is no operand')
MIPS_NO_SP = 'the decoders do not list the stack pointer, which the instruction has no field for'
MIPS_SRLV = ('LLVM and Capstone decode microMIPS release 6\'s SRLV as CLZ, whose minor opcode '
             'they have from the classic encoding')
MIPS_SHORT_LIST = ('Capstone takes the address of a list of two registers from the wrong '
                   'operands, and names neither the base nor the offset')
MICROMIPS_RDHWR = r'[13579bdf]d0[0-3]3c6b'                          # rdhwr $rt, $29
MIPS_NO_MEMORY = ('LLVM describes a DSP instruction it selects from an intrinsic with the memory '
                  'effects it assumes of the intrinsic; the instruction accesses no memory')

# PLAN validation §3: "each such difference is written down once (the adjudication list below)
# and then expected"
MIPS_CHOICES = [
    Row('llvm', 'immediate', r'rdhwr', only('none'), only('a number'),
        'the field that names the hardware register is no immediate'),
    Row('*', 'reads', MIPS_LINKS + r'|jalr|jialc|(add|al|a)uipc|addiupc|lwu?pc', only('REG_PC'),
        only(), 'a call computes its link value, and an address relative to the PC is computed, '
        'from the instruction\'s own address, a read of the PC; the decoders name encoded '
        'operands only'),
    # PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register the
    # architecture names, so a read or write of it is recorded"
    Row('*', 'store_addr', r'.*', only('REG_ZERO'), only(),
        'an instruction that states the zero register as a source names it in every row of '
        'the map it writes, the address of a store of $zero among them: which rows it feeds is '
        'not told apart, and naming it is always right (maintainer, 2026-11-25)'),
    Row('*', 'writes', r'syscall', only('REG_GPR2', 'REG_GPR7'), only(),
        'in user mode the registers the OS changed are the syscall\'s destinations (02 §3.2): '
        'the result in $v0 and the error flag in $a3'),
    # PLAN 02 §1.1: "Every architectural write is a destination."
    Row('*', 'reads', r'syscall|break|' + MIPS_TRAPS, only('REG_PC', 'REG_SYS'), only(),
        'with a kernel traced, an exception saves its own address and keeps part of Status and '
        'Cause; the decoders name no register of CP0'),
    Row('*', 'writes', r'syscall|break|' + MIPS_TRAPS, only('REG_SYS'), only(),
        'the same for what the exception leaves in Status, Cause and EPC'),
    Row('*', 'reads', r'mfc0|d?eret|[de]i|tlb(p|w[ir])', only('REG_SYS', 'REG_TLS'), only(),
        'the register of CP0 a move names is stated as one, and so are those DI, EI, an '
        'exception return and the TLB instructions act on, which no field names'),
    Row('*', 'writes', r'mtc0|d?eret|[de]i|tlb[pr]', only('REG_SYS', 'REG_TLS'), only(),
        'the same for those of them that write one'),
    Row('*', 'immediate', r'm[ft]c0', only('none'), only('a number'),
        'the select field names the register with the other, and is no immediate'),
    # PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB maintenance
    # operation by address carry a synthesized effective address"
    Row('*', 'load', r'cachee?', only(True), only(False),
        'an operation by address names the address it acts on as a position that moves no '
        'datum (02 §1.2)'),
    # PLAN 02 §1.3: "every AArch64 FP form, x86 MXCSR.RC, MIPS FCSR.RM) reads the FP control
    # register as a source"
    Row('*', 'reads', MIPS_FP_ROUNDS, only('REG_FCSR'), only(),
        'FP arithmetic that rounds by the FCSR\'s rounding mode reads the FP control register '
        '(02 §1.3)'),
    Row('*', 'reads', MIPS_MSA_ROUNDS, only('REG_VCSR'), only(),
        'MSA arithmetic rounds by the MSA\'s own control register, and reads it (02 §1.3)'),
    Row('*', 'reads', r'cfc1', MIPS_PREDS, only(),
        'the FCSR holds the eight condition codes, which are registers of their own that a '
        'compare writes and a branch reads: a move from it reads them'),
    Row('*', 'writes', r'ctc1', MIPS_PREDS, only(),
        'the FCSR holds the eight condition codes, which are registers of their own that a '
        'compare writes and a branch reads: a move to it writes them'),
    Row('*', 'reads', r'lw[lr]', MIPS_GPRS, only(),
        'an unaligned load keeps the bytes of its register that it does not load, a read of '
        'that register; the decoders list it as written alone'),
    Row('*', 'load', r'pref', only(True), only(False),
        'an operation by address names the address it acts on as a position that moves no '
        'datum (02 §1.2)'),
    Row('*', 'writes', r'mul', only(), only('REG_ACC0', 'REG_ACCHI0'),
        'MUL leaves HI and LO unpredictable (MIPS32, MUL), so nothing may depend on them '
        'through it: the one register it defines is its destination; the decoders list both'),
    Row('*', 'reads', r'mthlip', only('REG_DSPCTRL'), MIPS_HIS,
        'MTHLIP adds 32 to DSPControl.pos, which it reads, and moves LO over HI, whose old '
        'value it does not read; the decoders list the accumulator whole and no pos'),
]

# PLAN validation §1: "in the referee's workaround table for a Capstone or LLVM defect"
MIPS_WORKAROUNDS = [
    Row('*', 'writes', MIPS_BRANCHES, only(), only('REG_GPR1'),
        'both decoders list $at as defined by a branch, the register the assembler may use '
        'where it expands one; the instruction writes no register'),
    Row('*', 'reads', r'mfhi(16)?', only(), MIPS_LOS, MIPS_WHOLE),
    Row('*', 'reads', r'mflo(16)?', only(), MIPS_HIS, MIPS_WHOLE),
    Row('*', 'reads', r'addiusp|addiur1sp', only('REG_SP'), only(), MIPS_NO_SP),
    Row('*', 'writes', r'addiusp', only('REG_SP'), only(), MIPS_NO_SP),
    Row('*', 'writes', r'lwgp', only('REG_GPR16', 'REG_GPR17'), only('REG_ZERO', 'REG_GPR1'),
        'the three bits of LWGP\'s register name $16 and $17 by 0 and 1, as those of every '
        '16-bit instruction do; both decoders take them for the register\'s number'),
    Row('llvm', 'writes', r'cl[oz]', MIPS_GPRS, MIPS_GPRS,
        'software puts CLZ\'s destination in both rt and rd before release 6; where the two '
        'differ the result is UNPREDICTABLE: LLVM names rt, and the machine writes rd'),
    Row('*', 'opcode', r'clz', only('GEN_OP_SHR'), only('GEN_OP_BITMANIP'), MIPS_SRLV),
    Row('*', 'reads', r'clz', MIPS_GPRS, only(), MIPS_SRLV),
    Row('*', 'reads', r'rddsp|wrdsp|bposge32', only('REG_DSPCTRL'), only(),
        'RDDSP reads DSPControl, WRDSP the fields its mask leaves and BPOSGE32 the pos field; '
        'neither decoder lists it'),
    Row('*', 'writes', r'wrdsp', only('REG_DSPCTRL'), only(),
        'WRDSP writes DSPControl; neither decoder lists it'),
    Row('llvm', 'store', r'suxc1', only(True), only(False), 'LLVM marks no store on SUXC1'),
    Row('llvm', 'load', r'luxc1|lwxs', only(True), only(False),
        'LLVM marks no load on microMIPS\'s LUXC1 and LWXS'),
    Row('llvm', 'load', MIPS_DSP_INTRINSICS, only(False), only(True), MIPS_NO_MEMORY),
    Row('llvm', 'store', MIPS_DSP_INTRINSICS, only(False), only(True), MIPS_NO_MEMORY),
    Row('capstone', 'reads', MIPS_TIED, MIPS_GPRS | MIPS_VECS | MIPS_LOS | MIPS_HIS, only(),
        'Capstone marks a destination that is tied to a source as written only'),
    Row('capstone', 'writes', r'sce?', MIPS_GPRS, only(),
        'Capstone marks the register a store-conditional writes its status to as read only'),
    Row('capstone', 'writes', r'lwc1', only(), MIPS_VECS,
        'Capstone gives LWC1 the register of a double, a pair with FR=0'),
    Row('capstone', 'reads', r'swc1', only(), MIPS_VECS,
        'Capstone gives SWC1 the register of a double, a pair with FR=0'),
    Row('*', 'reads', r'ctcmsa', only(), only('REG_VCSR'),
        'the decoders give the operands of CTCMSA each other\'s access'),
    Row('*', 'writes', r'ctcmsa', only('REG_VCSR'), only(),
        'the decoders give the operands of CTCMSA each other\'s access'),
    Row('*', 'reads', r'fork', MIPS_GPRS, only(),
        'the decoders mark the address FORK starts the thread at as written'),
    Row('*', 'writes', r'fork', only(), MIPS_GPRS,
        'the decoders mark the address FORK starts the thread at as written, and the register '
        'FORK writes is the new thread\'s'),
    Row('capstone', 'writes', r'cl[oz]', MIPS_GPRS, MIPS_GPRS,
        'the two fields that name the destination of CLO or CLZ must hold one number; where they '
        'do not, Capstone names the one and the emulated processor writes the other'),
    Row('capstone', 'writes', r'mthi', only(), MIPS_LOS, MIPS_WHOLE),
    Row('capstone', 'writes', r'mtlo', only(), MIPS_HIS, MIPS_WHOLE),
    Row('capstone', 'writes', r'divu?', only(), only('REG_ZERO'),
        'Capstone decodes the three-operand form the assembler expands, whose first operand '
        'is no operand of the instruction'),
    Row('capstone', 'reads', r'[ls]wm(16|32)', MIPS_GPRS, only(), MIPS_SHORT_LIST),
    Row('capstone', 'immediate', r'[ls]wm(16|32)', only('a number'), only('none'),
        MIPS_SHORT_LIST),
    Row('capstone', 'writes', r'(and|or|xor)16|addius5', MIPS_GPRS, only(),
        'Capstone marks the one register of a 16-bit operation that is both as read only'),
    Row('capstone', 'load', r'lw[lr]|l(bu|h|w)xs?|l[wdu]xc1|ld_[bhwd]', only(True), only(False),
        'Capstone gives an unaligned load or an MSA one a memory operand it does not mark as '
        'read, and an indexed load none'),
    Row('capstone', 'store', r'sw[lr]|s[wdu]xc1|st_[bhwd]', only(True), only(False),
        'Capstone gives an unaligned store or an MSA one a memory operand it does not mark as '
        'written, and an indexed store none'),
    Row('capstone', 'reads', r'[ls][wdu]xc1|lwxs', MIPS_GPRS, only(),
        'Capstone gives the base and the index of an indexed FP access or of LWXS no access'),
    Row('capstone', 'decode', r'GEN_OP_\w+ ' + MICROMIPS_RDHWR, only('decoded'),
        only('undecoded'), 'Capstone has no name for hardware register 29 in microMIPS, and '
        'writing the instruction down ends its process'),
]

# The releases, and the sets that give an encoding another length or meaning.  FR=0 has its
# doubles in pairs of registers, which mov.d $dn, $d0 names.  LLVM does not decode nanoMIPS.
# MIPS16 and the MXU are not here: LLVM decodes neither, and Capstone has no MXU, none of
# MIPS16's extended encodings, and wrong registers in some of its short ones.
MIPS_R5 = '+dsp,+dspr2,+msa,+fp64,+mt,+virt,+eva,+crc,+ginv'
MIPS_LE = 'CS_MODE_LITTLE_ENDIAN'
MIPS_VARIANTS = {
    'fr0': (['-mattr=+mips32r2,+dsp,+dspr2'], ('CS_MODE_MIPS32R2', MIPS_LE),
            [('d%d' % n, (0x46200006 | n << 6).to_bytes(4, 'little').hex())
             for n in range(0, 32, 2)], {'operand': mips_pairs, 'stated': paired_stated}),
    'r5': (['-mattr=+mips32r5,' + MIPS_R5], ('CS_MODE_MIPS32R5', MIPS_LE)),
    'r6': (['-mattr=+mips32r6,+dspr3,' + MIPS_R5], ('CS_MODE_MIPS32R6', MIPS_LE)),
    'mm': (['-mattr=+micromips,+mips32r5,' + MIPS_R5],
           ('CS_MODE_MIPS32R5', 'CS_MODE_MICRO', MIPS_LE), [],
           {'stated': micromips_stated, 'fatal': MICROMIPS_RDHWR}),
    # LLVM has FR=0's pairs for the doubles of some of release 6's conversions, which the source
    # of floor.w.d $f0, $fn witnesses: FR is 1 there, and the register the one the field names.
    'mm6': (['-mattr=+micromips,+mips32r6,+dspr3,' + MIPS_R5],
            ('CS_MODE_MIPS32R6', 'CS_MODE_MICRO', MIPS_LE),
            [('f%d' % n, '%02x543b4b' % n, 1) for n in range(0, 32, 2)],
            {'stated': micromips_stated}),
    'nm': (None, ('CS_MODE_NANOMIPS', MIPS_LE)),
}

# PLAN 04 §4.2: "LLVM MC and Capstone, through their Python bindings, over a trace's recorded
# bytes"
MIPS = Isa(
    llvm=('Mips', 'mipsel', ['-mattr=+mips32r2,+dsp,+dspr2,+fp64,+msa']), mnemonic=mips_mnemonic,
    registers=mips_witnesses(), implicit=MIPS_IMPLICIT, prefixes=(),
    capstone=('CS_ARCH_MIPS', ('CS_MODE_MIPS32R2', 'CS_MODE_LITTLE_ENDIAN'), None),
    operand=plain_operand, address=None, generic=mips_generic, stated=mips_stated,
    opcode=mips_opcode, atomic=mips_atomic, kind=mips_kind, choices=MIPS_CHOICES,
    workarounds=MIPS_WORKAROUNDS, variants=MIPS_VARIANTS)

RULES = {'riscv64': RISCV, 'x86_64': X86, 'aarch64': A64, 'mipsel': MIPS}


# --- LLVM ----------------------------------------------------------------------------------------

# PLAN validation §1: "instruction descriptions, implicit uses and defs, `mayLoad`/`mayStore`,
# operand classes"
class Desc(ctypes.Structure):
    """llvm::MCInstrDesc of LLVM 18 (llvm/MC/MCInstrDesc.h)."""
    _fields_ = [('Opcode', ctypes.c_uint16), ('NumOperands', ctypes.c_uint16),
                ('NumDefs', ctypes.c_uint8), ('Size', ctypes.c_uint8),
                ('SchedClass', ctypes.c_uint16), ('NumImplicitUses', ctypes.c_uint8),
                ('NumImplicitDefs', ctypes.c_uint8), ('ImplicitOffset', ctypes.c_uint16),
                ('OpInfoOffset', ctypes.c_uint16), ('Flags', ctypes.c_uint64),
                ('TSFlags', ctypes.c_uint64)]


class InstrInfo(ctypes.Structure):
    """llvm::MCInstrInfo of LLVM 18: the descriptions lie backwards from LastDesc."""
    _fields_ = [('LastDesc', ctypes.POINTER(Desc)), ('NameIndices', ctypes.POINTER(ctypes.c_uint)),
                ('NameData', ctypes.c_void_p), ('Deprecated', ctypes.c_void_p),
                ('Complex', ctypes.c_void_p), ('NumOpcodes', ctypes.c_uint)]


MAY_LOAD, MAY_STORE = 1 << 19, 1 << 20      # MCID::MayLoad, MCID::MayStore
INSTR_INFO_CTOR = 8                         # llvm::Target's ninth word: MCInstrInfoCtorFn
# One instruction as llvm-mc --show-inst prints it: the assembly text, then the MCInst in
# comments, which the target marks with `#` or with `//`.
# PLAN validation §1: "instruction descriptions, implicit uses and defs, `mayLoad`/`mayStore`,
# operand classes"
MC_INST = re.compile(r'^\t(.*?)\s*(?:#|//) <MCInst #(\d+) (\w+)'
                     r'((?:\s*(?:#|//)\s*<MCOperand \w+:-?\w+>)*)>', re.M)


class Llvm:
    """LLVM's MC layer: llvm-mc for the MCInst of some bytes, libLLVM for its description."""

    who = 'llvm'

    def __init__(self, isa, args):
        # The registers are named with the usual instruction set's options: a variant may have
        # none of the instructions that witness some of them, and others of its own.
        backend, self.triple, options, usual, own = (*isa.llvm, isa.llvm[2], ())[:5]
        self.options = usual
        self.isa, self.mc, self.jobs = isa, args.llvm_mc, args.jobs
        lib = ctypes.CDLL(args.libllvm)
        for part in ('TargetInfo', 'TargetMC'):
            getattr(lib, 'LLVMInitialize%s%s' % (backend, part))()
        target, error = ctypes.c_void_p(), ctypes.c_char_p()
        lib.LLVMGetTargetFromTriple.argtypes = [
            ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_char_p)]
        if lib.LLVMGetTargetFromTriple(self.triple.encode(), ctypes.byref(target),
                                       ctypes.byref(error)):
            raise Failure('libLLVM has no target for %s' % self.triple)
        words = (ctypes.c_void_p * (INSTR_INFO_CTOR + 1)).from_address(target.value)
        if ctypes.string_at(words[4]).decode() != backend:
            raise Failure('libLLVM is not the LLVM this referee reads: llvm::Target differs')
        self.info = InstrInfo.from_address(ctypes.CFUNCTYPE(ctypes.c_void_p)(
            words[INSTR_INFO_CTOR])())
        self.table_end = ctypes.addressof(self.info.LastDesc.contents) + ctypes.sizeof(Desc)
        self.by_name = {self.name_of(op): op for op in range(self.info.NumOpcodes)}
        self.regs = {}
        self.witness(isa.registers)
        self.options = options
        self.witness(own)

    def name_of(self, opcode):
        return ctypes.string_at(self.info.NameData + self.info.NameIndices[opcode]).decode()

    def desc(self, opcode, name):
        """The description of an opcode, checked against the name llvm-mc gave it."""
        if opcode >= self.info.NumOpcodes:
            raise Failure('llvm-mc opcode %d is past libLLVM\'s table' % opcode)
        d = self.info.LastDesc[-opcode]
        if d.Opcode != opcode or self.name_of(opcode) != name:
            raise Failure('llvm-mc and libLLVM disagree: opcode %d is %s to one and %s to the '
                          'other' % (opcode, name, self.name_of(opcode)))
        return d

    def implicit(self, d):
        """(implicit uses, implicit defs) of a description, as register numbers."""
        n = d.NumImplicitUses + d.NumImplicitDefs
        regs = list((ctypes.c_uint16 * n).from_address(self.table_end + 2 * d.ImplicitOffset))
        return regs[:d.NumImplicitUses], regs[d.NumImplicitUses:]

    # Each hex string goes through a run of llvm-mc of its own, so that every MCInst the run
    # prints belongs to it: llvm-mc does not say where an input line ends, and LLVM describes
    # no instruction size for x86.
    # PLAN 04 §4.2: "LLVM MC and Capstone, through their Python bindings, over a trace's
    # recorded bytes"
    def run_mc(self, raw):
        """The one instruction llvm-mc decodes from a hex string, behind the prefixes the ISA
        names: [(opcode, name, operands, text)]; [] where the bytes are not one instruction."""
        line = ' '.join('0x' + raw[i:i + 2] for i in range(0, len(raw), 2)) + '\n'
        run = subprocess.run([self.mc, '--disassemble', '--show-inst', '-triple=' + self.triple]
                             + self.options, input=line, capture_output=True, text=True)
        if run.returncode != 0:
            raise Failure('llvm-mc exited %d: %s' % (run.returncode, run.stderr.strip()[:300]))
        found = [(int(op), name, re.findall(r'<MCOperand (\w+):(-?\w+)>', operands), text)
                 for text, op, name, operands in MC_INST.findall(run.stdout)]
        if len(found) != run.stdout.count('<MCInst #'):
            raise Failure('llvm-mc printed an MCInst the referee cannot read')
        names = [name for _, name, _, _ in found]
        one = (names and 'invalid instruction encoding' not in run.stderr and
               names[-1] not in self.isa.prefixes and
               all(name in self.isa.prefixes for name in names[:-1]))
        return found if one else []

    def mcinsts(self, raws):
        """For each hex string, what run_mc says of it."""
        with concurrent.futures.ThreadPoolExecutor(self.jobs) as pool:
            return list(pool.map(self.run_mc, raws))

    # The numbers LLVM gives the registers are found from encodings whose registers are known,
    # through the same door every instruction goes through; the registers no operand names,
    # from the descriptions of the instructions known to use or define them.
    def witness(self, registers):
        encodings = [entry[1] for entry in registers]
        for (name, _, *at), insts in zip(registers, self.mcinsts(encodings)):
            operands = insts[-1][2][at[0] if at else 0:] if insts else []
            if not operands or operands[0][0] != 'Reg':
                raise Failure('llvm-mc does not decode the witness encoding of %s' % name)
            self.regs[int(operands[0][1])] = name
        if registers is not self.isa.registers:
            return
        for opcode_name, which, expected in self.isa.implicit:
            if opcode_name not in self.by_name:
                raise Failure('libLLVM has no opcode %s to witness %s' % (opcode_name, expected))
            d = self.info.LastDesc[-self.by_name[opcode_name]]
            regs = [r for r in self.implicit(d)[which == 'defs'] if r not in self.regs]
            if len(regs) != len(expected):
                raise Failure('libLLVM\'s %s does not witness %s' % (opcode_name, expected))
            self.regs.update(zip(regs, expected))

    def generic(self, number, opcode_name):
        if number not in self.regs:
            raise Failure('LLVM register %d of %s has no witness' % (number, opcode_name))
        return self.isa.generic(self.regs[number])

    def say(self, raws):
        """What LLVM says of each hex string; None where it decodes no one instruction."""
        out = []
        for insts in self.mcinsts(raws):
            if not insts:
                out.append(None)
                continue
            # The instruction is the last MCInst of its line; the text of them all names it.
            # PLAN validation §1: "instruction descriptions, implicit uses and defs,
            # `mayLoad`/`mayStore`, operand classes"
            opcode, name, operands, _ = insts[-1]
            d = self.desc(opcode, name)
            regs = [(self.generic(int(v), name), 'w' if at < d.NumDefs else 'r')
                    for at, (kind, v) in enumerate(operands) if kind == 'Reg' and int(v)]
            uses, defs = self.implicit(d)
            text = ' '.join(text for _, _, _, text in insts)
            kinds = ' '.join(kind for kind, _ in operands)
            if self.isa.address:
                kinds = re.sub(self.isa.address, 'Address', kinds)
            out.append(said(self.isa.mnemonic(self.who, name, text), regs,
                            [self.generic(r, name) for r in uses],
                            [self.generic(r, name) for r in defs],
                            bool(d.Flags & MAY_LOAD), bool(d.Flags & MAY_STORE), None,
                            [FIELD] * kinds.split().count('Imm')))
        return out


# --- Capstone ------------------------------------------------------------------------------------

# PLAN validation §1: "`regs_read`/`regs_write`, operand access, memory operands, branch
# classification; a second decoder beside LLVM"
class Capstone:
    """Capstone, through its Python module, in the ISA's syntax and with the real operands on."""

    who = 'capstone'

    def __init__(self, isa):
        import capstone
        self.cs, self.isa, self.generic = capstone, isa, isa.generic
        arch, modes, syntax = isa.capstone
        mode = 0
        for name in modes:
            mode |= getattr(capstone, name)
        self.md = capstone.Cs(getattr(capstone, arch), mode)
        self.md.detail = True
        if syntax:
            self.md.syntax = getattr(capstone, syntax)
        self.md.option(capstone.CS_OPT_DETAIL, capstone.CS_OPT_DETAIL_REAL | capstone.CS_OPT_ON)

    def one(self, raw):
        if self.isa.fatal and re.fullmatch(self.isa.fatal, raw):
            return None
        decoded = list(self.md.disasm(bytes.fromhex(raw), 0))
        if len(decoded) != 1 or decoded[0].size != len(raw) // 2:
            return None
        insn = decoded[0]
        regs, load, store, base, numbers = [], False, False, None, []
        for op in insn.operands:
            access = ('r' if op.access & 1 else '') + ('w' if op.access & 2 else '')
            if op.type == self.cs.CS_OP_MEM:
                # an address is a base and, where the ISA has them, an index and a segment
                address = [self.generic(insn.reg_name(reg)) for reg in
                           (getattr(op.mem, part, 0) for part in ('base', 'index', 'segment'))
                           if reg]
                base = (base or frozenset()) | frozenset(address)
                regs += [(reg, 'r') for reg in address]
                load, store = load or bool(op.access & 1), store or bool(op.access & 2)
                numbers += [] if self.isa.address else [op.mem.disp]
            elif op.type == self.cs.CS_OP_REG and op.reg != 0:    # register 0: no register
                regs.append((self.generic(insn.reg_name(op.reg)), access))
            # PLAN validation §1: "`regs_read`/`regs_write`, operand access, memory operands,
            # branch classification; a second decoder beside LLVM"
            beside, more = self.isa.operand(self.cs, op)
            regs += [(self.generic(insn.reg_name(reg)), how or access) for reg, how in beside]
            numbers += more
        text = '%s %s' % (insn.mnemonic, insn.op_str)
        return said(self.isa.mnemonic(self.who, self.md.insn_name(insn.id), text), regs,
                    [self.generic(insn.reg_name(r)) for r in insn.regs_read],
                    [self.generic(insn.reg_name(r)) for r in insn.regs_write], load, store, base,
                    numbers)

    def say(self, raws):
        return [self.one(raw) for raw in raws]


# --- the comparison ------------------------------------------------------------------------------

# reference.rst: an exchange, a fence and a cache or TLB operation by address always carry the
# atomic flag, beside the ISA's own atomic memory operations.
ALWAYS_ATOMIC = ('GEN_OP_XCHG', 'GEN_OP_FENCE', 'GEN_OP_CACHE_FLUSH', 'GEN_OP_TLB_FLUSH')
BRANCH_FLAGS = {'CST_INSN_FLAG_BRANCH_COND', 'CST_INSN_FLAG_CALL', 'CST_INSN_FLAG_RETURN'}


def set_diff(who, field, what, trace, ref):
    trace, ref = frozenset(trace), frozenset(ref)
    return [] if trace == ref else [Diff(who, field, what.name, trace - ref, ref - trace)]


def value_diff(who, field, what, trace, ref):
    return set_diff(who, field, what, [trace], [ref])


def address_registers(insn, family):
    """The registers the trace says position 0's address depends on, and the vector registers
    any position's does, for an index group is spread over them; None with no block."""
    masks = insn.deps.get(family)
    if not masks:
        return None
    every = 0
    for mask in masks.values():
        every |= mask
    return frozenset(reg for bit, reg in enumerate(insn.srcs)
                     if (every if reg.startswith('REG_VEC') else masks[0]) >> bit & 1)


def same_number(imm, number):
    """Whether a decoder's number is the trace's immediate: at one of the widths a constant is
    written in they are the same bits, for a decoder may print one without its sign."""
    return number == FIELD or any(
        (number - imm) % (1 << bits) == 0 and
        all(-(1 << bits - 1) <= n < 1 << bits for n in (imm, number)) for bits in (8, 16, 32, 64))


# PLAN validation §1: "`regs_read`/`regs_write`, operand access, memory operands, branch
# classification; a second decoder beside LLVM"
def immediate_diff(who, what, imm):
    """The instruction's immediate, a number its encoding holds: whether there is one, and, from
    a decoder that counts as the architecture does, which.  A zero is no difference: a decoder
    leaves a shift by zero unsaid and gives an address with no offset the offset zero."""
    if not imm and not any(what.numbers):
        return []
    trace = 'none' if imm is None else 'a number'
    ref = ('none' if not what.numbers else 'a number' if imm is None or
           any(same_number(imm, n) for n in what.numbers) else 'another number')
    return value_diff(who, 'immediate', what, trace, ref)


# PLAN validation §2: "the dependency map's positions are the most the instruction may perform;
# the dep bits agree with LLVM's and Capstone's operand roles where they state them"
def compare(isa, insn, what, who):
    """Every field on which the trace's instruction differs from what a decoder says."""
    if what is None:
        return [] if insn.opcode == 'GEN_OP_UNKNOWN' else [
            # by its bytes too: nothing else says which encoding of the class it is
            Diff(who, 'decode', insn.opcode + ' ' + insn.raw, only('decoded'),
                 only('undecoded'))]
    if insn.opcode == 'GEN_OP_UNKNOWN':
        return [Diff(who, 'decode', what.name, only('undecoded'), only('decoded'))]
    out = []
    what = isa.stated(insn.raw, what)
    opcode = isa.opcode(what.name)
    if opcode is not None:
        out += value_diff(who, 'opcode', what, insn.opcode, opcode)
        out += value_diff(who, 'atomic', what, 'CST_INSN_FLAG_ATOMIC' in insn.flags,
                          opcode in ALWAYS_ATOMIC or isa.atomic(what.name))
    kind, flags = isa.kind(what)
    out += value_diff(who, 'kind', what, insn.kind, kind)
    out += set_diff(who, 'flags', what, insn.flags & BRANCH_FLAGS, flags)
    out += set_diff(who, 'reads', what, insn.srcs, what.reads)
    out += set_diff(who, 'writes', what, insn.dsts, what.writes)
    out += value_diff(who, 'load', what, insn.loads > 0, what.load)
    out += value_diff(who, 'store', what, insn.stores > 0, what.store)
    out += immediate_diff(who, what, insn.imm)
    if what.base is not None:
        for family, moves in (('load_addr', what.load), ('store_addr', what.store)):
            address = address_registers(insn, family)
            if moves and address is not None:
                out += set_diff(who, family, what, address, what.base)
    return out


# --- the run -------------------------------------------------------------------------------------

def score(isa, insns, decoders):
    """(recorded differences by row, disagreements, mnemonics with no stated opcode class)."""
    by_row, open_diffs, unscored = collections.Counter(), [], set()
    for decoder in decoders:
        answers = decoder.say([insn.raw for insn in insns])
        if not any(answers):
            raise Failure('%s decodes none of the %d instructions' % (decoder.who, len(insns)))
        for insn, what in zip(insns, answers):
            if what is not None and isa.opcode(what.name) is None:
                unscored.add(what.name)
            for diff in compare(isa, insn, what, decoder.who):
                rows = recorded(diff, isa.choices + isa.workarounds)
                by_row.update(rows)
                if not rows:
                    open_diffs.append((insn, diff))
    return by_row, open_diffs, unscored


def report(isa, insns, by_row, open_diffs, unscored, limit):
    print('%d distinct instructions scored' % len(insns))
    for table, rows in (('choice', isa.choices), ('workaround', isa.workarounds)):
        for row in rows:
            if row in by_row:
                print('%-10s %6d  %s %s %s: %s' % (table, by_row[row], row.who, row.field,
                                                   row.pattern, row.why))
    print('%d mnemonics with no opcode class stated in reference.rst: %s'
          % (len(unscored), ' '.join(sorted(unscored))))
    classes = collections.Counter((d.who, d.field, d.name, d.trace, d.ref) for _, d in open_diffs)
    print('%d disagreements in %d classes' % (len(open_diffs), len(classes)))
    shown = set()
    for insn, d in open_diffs:
        key = (d.who, d.field, d.name, d.trace, d.ref)
        if key in shown or len(shown) >= limit:
            continue
        shown.add(key)
        print('DISAGREE %-8s %-10s %-14s x%-5d trace-only {%s} reference-only {%s}  first at '
              '0x%x %s (template %s insn %s)'
              % (d.who, d.field, d.name, classes[key], ','.join(sorted(map(str, d.trace))),
                 ','.join(sorted(map(str, d.ref))), insn.pc, insn.raw, insn.where[0],
                 insn.where[1]))


def main():
    parser = argparse.ArgumentParser(description='Score a trace\'s templates against LLVM and '
                                     'Capstone.')
    parser.add_argument('trace', nargs='?', help='TRACE.cst (needs --cst-decode)')
    parser.add_argument('--cst-decode', help='the cst_decode of the build under test')
    parser.add_argument('--tsv', help='cst_decode --format=tsv --templates-only output, as a file')
    parser.add_argument('--libllvm', default='/usr/lib/llvm-18/lib/libLLVM-18.so')
    parser.add_argument('--llvm-mc', default='/usr/lib/llvm-18/bin/llvm-mc')
    parser.add_argument('--limit', type=int, default=60, help='disagreement classes to print')
    # PLAN validation §0: "They are run after a trace exists, over the bytes the trace recorded"
    parser.add_argument('--jobs', type=int, default=12, help='llvm-mc runs at one time')
    parser.add_argument('--variant', help='the instruction set the traced CPU had, where its '
                        'encodings are not the usual ones (%s)' % '; '.join(
                            '%s: %s' % (name, ', '.join(isa.variants))
                            for name, isa in RULES.items() if isa.variants))
    args = parser.parse_args()
    try:
        name, insns = read_trace(trace_rows(args))
        if name not in RULES:
            raise Failure('the referee holds no rows for %s' % name)
        isa = varied(RULES[name], args.variant)
        decoders = [Llvm(isa, args)] if isa.llvm else []
        by_row, open_diffs, unscored = score(isa, insns, decoders + [Capstone(isa)])
    except Failure as failure:
        print('cst_referee: cannot score: %s' % failure, file=sys.stderr)
        return 2
    report(isa, insns, by_row, open_diffs, unscored, args.limit)
    return 1 if open_diffs else 0


if __name__ == '__main__':
    sys.exit(main())
