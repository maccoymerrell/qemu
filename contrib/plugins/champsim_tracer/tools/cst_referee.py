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
# PLAN validation §1: "`regs_read`/`regs_write`, operand access, memory operands, branch
# classification; a second decoder beside LLVM"
Isa = collections.namedtuple('Isa', 'llvm mnemonic registers implicit prefixes capstone '
                             'operand address generic stated opcode atomic kind choices '
                             'workarounds variants', defaults=({},))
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


RULES = {'riscv64': RISCV, 'x86_64': X86}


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
