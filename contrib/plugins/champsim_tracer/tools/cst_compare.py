#!/usr/bin/env python3
#
# ChampSim Tracer: the comparison harness
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# PLAN validation §4: "one comparison harness with a reader per source: correct path and
# wrong-path content from each tool's own trace format; templates, entries and chains against a
# `champsim-trace` trace of the same corpus"
#
# The harness reads the trace under test through cst_decode and a reference through the reader
# of its source, brings both to one record, and compares them 1-to-1 on the content both hold.
# This file holds the dictionary's comparison: an instruction both dictionaries hold (the same
# bytes at the same PC) is compared field by field, and a block both hold by its extent.  A
# difference is covered by the rows recorded for the source and the ISA (a correct choice of
# the tracer, a defect of the reference) or it is a disagreement, and a disagreement fails the
# run.
# PLAN validation §3: "a run passes when every difference is a recorded choice and fails on any
# other"
#
# The golden tracer is the one source read here.  It is a flawed reference: nothing below
# resolves a difference toward it.  Its trace is read through its own decoder's raw view, which
# names every field of the wire by the trace's own maps.
# PLAN validation §1: "a difference from the golden is adjudicated on correctness, never
# resolved toward the golden"
#
# Exit status: 0 every difference is recorded; 1 a disagreement; 2 the harness could not
# compare (a decoder that fails, a view it cannot read, no content in common).

import argparse
import bisect
import collections
import re
import subprocess
import sys
import tempfile


class Failure(Exception):
    """The harness cannot compare: a subject is missing or an instrument does not answer."""


# One instruction of a dictionary, in the trace's terms whatever its source: the opcode and
# branch type names, the instruction flags, the registers, the memory positions, the immediate
# (None: none), and the dependency map by name: {(family, key): inputs}, where a destination's
# key is its register, a memory position's key is its index, and an input is a register, a
# load position (`load<k>`) or `imm`.
Insn = collections.namedtuple('Insn', 'pc raw opcode kind flags srcs dsts loads stores imm deps')

# One block: its start, how many instructions it holds and the PC after it.
Block = collections.namedtuple('Block', 'start insns fall_through')

# A dictionary: the ISA where the source states it, the instructions by (pc, bytes), and by
# start every block the source holds from it: the code of two programs at one address, a block
# a source holds both whole and cut.
Dictionary = collections.namedtuple('Dictionary', 'isa insns blocks')

# One field on which the trace and the reference differ, on an instruction of the opcode
# `name` (or on a block): the values only the trace holds and the values only the reference
# holds.  A dependency's field names what depends: `dst_dep:<register>`,
# `load_addr_dep:<position>`.
Diff = collections.namedtuple('Diff', 'field name trace ref')

# A row records part of a difference: on the fields and for the opcodes its patterns match, the
# values the trace may hold beyond the reference and the values the reference may hold beyond
# the trace, each as a pattern a value matches whole.  `what` says whose the difference is: a
# `choice` of the tracer or a `defect` of the reference.  A difference is recorded when rows
# cover every value of it; a row never makes a difference required.
# PLAN validation §3: "each such difference is written down once (the adjudication list below)
# and then expected"
Row = collections.namedtuple('Row', 'what field opcodes trace ref why')

NOTHING = r'(?!)'       # a pattern no value matches
TRACE_ISAS = {1: 'x86_64', 2: 'aarch64', 3: 'riscv64', 4: 'mipsel'}


# --- the dependency map, by name -----------------------------------------------------------------

REGISTER_HALF = ('dst', 'store_data')       # CST_DEP_BLOCK_HAS_REG
ADDRESS_HALF = ('load_addr', 'store_addr')  # CST_DEP_BLOCK_HAS_ADDR


# PLAN format §3: "Address masks omit the load-data bits because addresses are computed"
def inputs_of(mask, srcs, loads, address):
    """The inputs a mask names: the sources, then the load positions, then the immediate."""
    positions = [] if address else ['load%d' % k for k in range(loads)]
    named = list(srcs) + positions + ['imm']
    if mask >> len(named):
        raise Failure('a dependency mask 0x%x names an input past the immediate' % mask)
    return frozenset(name for bit, name in enumerate(named) if mask >> bit & 1)


# A half the instruction does not carry is the wire's over-approximation.
# PLAN format §3: "Absence of ``CST_INSN_FLAG_HAS_DEP_BLOCK`` is the implicit all-to-all"
def dependencies(srcs, dsts, loads, stores, masks, halves):
    """{(family, key): inputs} of one instruction.  `masks` is {(family, index): mask} as its
    dependency block gives them and `halves` the families the block carries."""
    sizes = {'dst': len(dsts), 'store_data': stores, 'load_addr': loads, 'store_addr': stores}
    out = {}
    for family, count in sizes.items():
        address = family in ADDRESS_HALF
        everything = frozenset(srcs) | (frozenset() if address else
                                        frozenset('load%d' % k for k in range(loads)))
        for index in range(count):
            inputs = everything
            if family in halves:
                inputs = inputs_of(masks.get((family, index), 0), srcs, loads, address)
            key = dsts[index] if family == 'dst' else index
            out[(family, key)] = out.get((family, key), frozenset()) | inputs
    return out


# --- the trace under test ------------------------------------------------------------------------

# A trace's text is as large as its run is long, and none of it is held: a source of text is
# its lines, one at a time, whether a decoder writes them or a file holds them.
def lines_of(command):
    """The lines `command` writes, as it writes them."""
    with tempfile.TemporaryFile(mode='w+', errors='replace') as said, \
            subprocess.Popen(command, stdout=subprocess.PIPE, stderr=said, text=True,
                             errors='replace') as child:
        for line in child.stdout:
            yield line.rstrip('\n')
        if child.wait() != 0:
            said.seek(0)
            raise Failure('%s exited %d: %s' % (command[0], child.returncode,
                                                said.read(300).strip()))


def lines_in(path):
    """The lines of the text file at `path`."""
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            yield line.rstrip('\n')


def names(column):
    return [n for n in column.split(',') if n]


# PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator"
def read_trace(lines):
    """The dictionary of cst_decode's tsv rows."""
    isa, rows, masks = None, collections.OrderedDict(), collections.defaultdict(dict)
    blocks = collections.defaultdict(set)
    for line in lines:
        c = line.split('\t')
        if c[:2] == ['header', 'isa']:
            isa = TRACE_ISAS.get(int(c[2]))
        elif c[0] == 'template':
            blocks[int(c[2], 16)].add(Block(int(c[2], 16), int(c[3]), int(c[4], 16)))
        elif c[0] == 'insn':
            rows[(c[1], c[2])] = c
        elif c[0] == 'dep':
            masks[(c[1], c[2])][(c[3], int(c[4]))] = int(c[5], 16)
    if isa is None:
        raise Failure('the rows carry no header: is this cst_decode --format=tsv output?')
    insns = {}
    for where, c in rows.items():
        srcs, dsts, loads, stores = names(c[8]), names(c[9]), int(c[10]), int(c[11])
        halves = int(c[15], 16) if c[15] else 0
        carried = (REGISTER_HALF if halves & 1 else ()) + (ADDRESS_HALF if halves & 2 else ())
        insn = Insn(pc=int(c[3], 16), raw=c[14], opcode=c[4], kind=c[5],
                    flags=frozenset(names(c[7])) - {'CST_INSN_FLAG_HAS_DEP_BLOCK'},
                    srcs=srcs, dsts=dsts, loads=loads, stores=stores,
                    imm=int(c[12]) if c[12] else None,
                    deps=dependencies(srcs, dsts, loads, stores, masks[where], carried))
        insns.setdefault((insn.pc, insn.raw), insn)
    return Dictionary(isa, insns, blocks)


# --- the golden tracer's trace -------------------------------------------------------------------

# The golden's branch type is one flavour; the trace's is the kind, with call, return and
# conditional as flags.
# PLAN format §g: "A reader wanting the old flavours derives them from kind and flags."
GOLDEN_FLAVOURS = {
    'BRANCH_NONE': ('BRANCH_NONE', ()),
    'BRANCH_DIRECT_JUMP': ('BRANCH_DIRECT', ()),
    'BRANCH_COND_DIRECT': ('BRANCH_DIRECT', ('CST_INSN_FLAG_BRANCH_COND',)),
    'BRANCH_DIRECT_CALL': ('BRANCH_DIRECT', ('CST_INSN_FLAG_CALL',)),
    'BRANCH_INDIRECT_JUMP': ('BRANCH_INDIRECT', ()),
    'BRANCH_INDIRECT_CALL': ('BRANCH_INDIRECT', ('CST_INSN_FLAG_CALL',)),
    'BRANCH_RETURN': ('BRANCH_INDIRECT', ('CST_INSN_FLAG_RETURN',)),
    'BRANCH_SYSCALL_TYPE': ('BRANCH_SYSCALL', ()),
    'BRANCH_REP': ('BRANCH_REP', ()),
}

# The lines of one instruction in the golden decoder's raw view, in the order it prints them;
# the lines of its dependency block follow where it has one.
GOLDEN_LINES = [re.compile(pattern) for pattern in (
    r'insn\[\d+\] pc=(?P<pc>\w+)\s+pc_delta=\d+\s+opcode=\d+ \((?P<opcode>\w+)\)\s+'
    r'branch_type=\d+ \((?P<flavour>\w+)\)',
    r'flags=0x\w+(?: \((?P<flags>[\w|]+)\))?\s+n_src=(?P<n_src>\d+)\s+n_dst=(?P<n_dst>\d+)',
    r'src=\[(?P<srcs>.*?)\]\s+dst=\[(?P<dsts>.*?)\]',
    r'max_dep_loads=(?P<loads>\d+)\s+max_dep_stores=(?P<stores>\d+)(?:\s+imm=(?P<imm>-?\d+))?\s+'
    r'insn_size=\d+\s+bytes=(?P<raw>\w*)',
)]
GOLDEN_MASKS = re.compile(r'(dst|store_data|load_addr|store_addr)_dep=\[(.*?)\]')
GOLDEN_BLOCK = re.compile(r'template_id=\d+\s+start_pc=(\w+)\s+num_insns=(\d+)\s+'
                          r'fall_through_pc=(\w+)')


def golden_insn(fields, masks, halves):
    """One instruction of the golden's dictionary as the common record."""
    if fields['flavour'] not in GOLDEN_FLAVOURS:
        raise Failure('the golden view names a branch type the reader does not know: %s'
                      % fields['flavour'])
    kind, branch = GOLDEN_FLAVOURS[fields['flavour']]
    flags = {f for f in (fields['flags'] or '').split('|') if f.startswith('CST_INSN_FLAG_')}
    srcs = re.findall(r'\((\w+)\)', fields['srcs'])
    dsts = re.findall(r'\((\w+)\)', fields['dsts'])
    if (len(srcs), len(dsts)) != (int(fields['n_src']), int(fields['n_dst'])):
        raise Failure('the golden view names %d sources and %d destinations where it counts '
                      '%s and %s' % (len(srcs), len(dsts), fields['n_src'], fields['n_dst']))
    loads, stores = int(fields['loads']), int(fields['stores'])
    return Insn(pc=int(fields['pc'], 16), raw=fields['raw'], opcode=fields['opcode'], kind=kind,
                flags=frozenset(flags | set(branch)) - {'CST_INSN_FLAG_HAS_DEP_BLOCK'},
                srcs=srcs, dsts=dsts, loads=loads, stores=stores,
                imm=int(fields['imm']) if fields['imm'] else None,
                deps=dependencies(srcs, dsts, loads, stores, masks, halves))


def read_golden(lines):
    """The dictionary of the golden decoder's raw view (its TEMPLATES section)."""
    insns, fields, masks, halves, expect, inside = {}, None, {}, set(), 0, False
    blocks = collections.defaultdict(set)

    def close():
        if fields is not None and expect == len(GOLDEN_LINES):
            insn = golden_insn(fields, masks, halves)
            insns.setdefault((insn.pc, insn.raw), insn)
        elif fields is not None:
            raise Failure('the golden view breaks off inside the instruction at %s' % fields['pc'])

    for line in lines:
        if line.startswith('==='):
            close()
            fields, inside = None, line.startswith('=== TEMPLATES section')
            continue
        if not inside:
            continue
        block = GOLDEN_BLOCK.search(line)
        if block:
            start = int(block.group(1), 16)
            blocks[start].add(Block(start, int(block.group(2)), int(block.group(3), 16)))
        elif GOLDEN_LINES[0].search(line):
            close()
            fields, masks, halves, expect = GOLDEN_LINES[0].search(line).groupdict(), {}, set(), 1
        elif fields is not None and expect < len(GOLDEN_LINES) and \
                GOLDEN_LINES[expect].search(line):
            fields.update(GOLDEN_LINES[expect].search(line).groupdict())
            expect += 1
        elif fields is not None and GOLDEN_MASKS.search(line):
            family, values = GOLDEN_MASKS.search(line).groups()
            halves.add(family)                      # carried, even when it holds no mask
            masks.update(((family, at), int(value, 16))
                         for at, value in enumerate(v for v in values.split(', ') if v))
    close()
    return Dictionary(None, insns, blocks)


def golden_text(args):
    # one body entry is enough: the dictionary is printed before the body
    return lines_of([args.reference_decode, '--format=raw', '--max', '1', args.reference])


# The recorded differences from the golden tracer, per ISA, each adjudicated from the plan and
# the architecture.
GPR = r'REG_(GPR\d+|LR|SP|FP_REG)'
ANY = r'.*'

# What differs from the golden tracer on every ISA: each ISA's list begins with these.
# PLAN 03 §1: "A block runs from its start to and including the first instruction with"
GOLDEN_COMMON = [
    Row('defect', 'block', 'block', NOTHING, 'pieces',
        'a block runs from its start to its terminator (03 §1); the golden ends one wherever '
        'its emulator ended a translation at no branch (a write of an address-space root, a '
        'device access under the counted clock, a fault) and mints the rest as a block of '
        'its own'),
    Row('defect', 'block', 'block', NOTHING, 'prefix',
        'where its emulator ended a translation at an instruction that changes what the next '
        'is translated under (a write of the address-space root, a MIPS ctc1) the golden '
        'holds the block up to there and nothing of what follows, neither a block nor an '
        'instruction'),
]

GOLDEN_RISCV = GOLDEN_COMMON + [
    Row('choice', 'opcode', 'GEN_OP_INT_ADD', 'GEN_OP_INT_ADD', 'GEN_OP_MOV|GEN_OP_NOP',
        'the opcode is the word of the decode rule: mv, li and nop are the add they are '
        'encoded as, and an idiom is not treated specially (02 §1.1, 04 §2.1)'),
    Row('choice', 'opcode', 'GEN_OP_BRANCH', 'GEN_OP_BRANCH', 'GEN_OP_RET',
        'a RISC-V return is a jalr the link-register hint names, a branch carrying the return '
        'flag; the golden took the class from a decoder\'s `ret` alias (02 §2, 04 §2.1)'),
    Row('defect', 'opcode', 'GEN_OP_MOV', 'GEN_OP_MOV', 'GEN_OP_VEC_LOGIC',
        'vsetvli writes the vector configuration and computes nothing on a vector'),
    Row('choice', 'dsts', ANY, NOTHING, 'REG_PC',
        'a branch\'s write of the PC is its resolved target and a trap\'s redirect is the '
        'trap\'s; the golden names REG_PC where the emulator redirects inside the '
        'instruction (02 §1.1; limitations.rst, Architectural PC destinations)'),
    Row('choice', 'dsts', 'GEN_OP_SYSCALL', 'REG_GPR10', NOTHING,
        'in user mode the registers the OS changed are the syscall\'s destinations (02 §3.2)'),
    Row('choice', 'dsts', ANY, 'REG_FLAGS', NOTHING,
        'an instruction that changes FP or vector state sets mstatus.FS or VS to Dirty, a CSR '
        'instruction that names sstatus and sret write it themselves, and every architectural '
        'write is a destination (02 §1.1)'),
    Row('choice', 'dsts', 'GEN_OP_FP_.*', NOTHING, 'REG_FCSR',
        'the accumulated exception flags are the bound of 01 §3.10, not a write of every FP '
        'instruction (02 §1.3)'),
    Row('choice', 'srcs', 'GEN_OP_FP_.*', NOTHING, 'REG_FCSR',
        'the FP control register is a source where the rounding mode is dynamic, and only '
        'there (02 §1.3)'),
    Row('choice', 'srcs|dsts', ANY, 'REG_ZERO', NOTHING,
        'the zero register is a real register: a read or a write of it is recorded (02 §1.1)'),
    # PLAN 04 §3.10: "`HAS_DEP_BLOCK` when any dep bit is set, `SYSTEM` from `t.system`"
    Row('choice', r'dst_dep:REG_ZERO', ANY, ANY, NOTHING,
        'a destination that is x0 depends on nothing, here as in the golden; where it is the '
        'only row of its instruction (a jump, a return, a nop) no bit is set and no block is '
        'written, which reads as every source, and the golden writes the empty row'),
    Row('defect', r'dst_dep:.*', ANY, 'REG_ZERO', NOTHING,
        'the golden leaves x0 out of what a result depends on, though it lists it as a source'),
    # PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register the
    # architecture names, so a read or write of it is recorded"
    Row('choice', r'(store_data|load_addr|store_addr)_dep:.*', ANY, 'REG_ZERO', NOTHING,
        'an instruction that states the zero register as a source names it in every row of '
        'the map it writes: the datum of a store of x0, which the golden leaves out, and the '
        'store\'s address with it, since which rows it feeds is not told apart and naming it '
        'is always right (maintainer, 2026-11-25)'),
    Row('defect', r'\w+_dep:.*', ANY, 'imm', NOTHING,
        'the wire gives the immediate a bit in every mask (format §3); the golden does not '
        'set it'),
    Row('defect', r'dst_dep:' + GPR, 'GEN_OP_BRANCH', 'REG_PC', GPR,
        'the link value is the address after the instruction: it depends on the PC and not on '
        'the register the target comes from'),
    Row('defect', 'flags', 'GEN_OP_BRANCH', 'CST_INSN_FLAG_RETURN', NOTHING,
        'G7 (lessons.md): the golden\'s one flavour cannot state the pop-then-push jalr, a '
        'return and a call (02 §2)'),
    Row('defect', 'flags', ANY, 'CST_INSN_FLAG_HAS_IMM', NOTHING,
        'the golden carries no immediate for the compressed FP loads and stores, the CSR '
        'immediates and vsetvli; the encoding holds one'),
    Row('defect', 'flags', 'GEN_OP_FENCE', 'CST_INSN_FLAG_ATOMIC', NOTHING,
        'reference.rst gives every fence the atomic flag; the golden\'s trace leaves it off '
        'the RISC-V fence'),
    Row('choice', 'loads', 'GEN_OP_STORE', '0', '1',
        'a store-conditional reads no memory; the golden states the load of the emulator\'s '
        'compare-and-swap (02 §1.1: nothing the emulator does to implement an instruction is '
        'an operand)'),
    Row('choice', r'dst_dep:.*|store_data_dep:\d+', 'GEN_OP_STORE', GPR, 'load0',
        'a store-conditional\'s status follows from the reservation on its address and its '
        'data from rs2, not from a load it does not perform (02 §1.1)'),
    Row('defect', r'dst_dep:.*', 'GEN_OP_MOV', 'REG_FCSR|REG_SYS|REG_FLAGS', GPR,
        'a CSR instruction\'s rd is the old value of the CSR and the CSR\'s new value comes '
        'from rs1 or the immediate; the golden states rd from rs1, or nothing'),
    Row('defect', 'srcs|dsts', 'GEN_OP_MOV', 'REG_SYS|REG_FLAGS', NOTHING,
        'a CSR instruction reads and writes the CSR it names, sstatus under the flags\' id; '
        'the golden names REG_PC as written, or nothing'),
    # PLAN 02 §2: "**Exception return:** `eret`, `sret`, `mret`, `iret`, `sysret`, `sysexit`."
    Row('choice', 'kind', 'GEN_OP_RET', 'BRANCH_ERET', 'BRANCH_INDIRECT',
        'an exception return is its own kind (02 §2); the golden has no flavour for it'),
    Row('choice', 'flags', 'GEN_OP_RET', NOTHING, 'CST_INSN_FLAG_RETURN',
        'sret returns from no call: the return flag is the architected hint of a function '
        'return (02 §2), and the golden\'s one flavour gives it to both'),
    Row('defect', 'srcs', 'GEN_OP_RET', 'REG_FLAGS|REG_SYS', NOTHING,
        'sret reads sstatus and sepc; the golden lists no source'),
    Row('defect', 'dsts', 'GEN_OP_RET', 'REG_SYS', NOTHING,
        'on a hart with the hypervisor extension sret clears hstatus.SPV, a write of its '
        'own; the golden names REG_PC alone'),
    # PLAN 02 §3.2: "its own architectural writes (x86 `SYSCALL` writes RCX and R11) are its
    # destinations in either mode"
    Row('defect', 'srcs', 'GEN_OP_SYSCALL', 'REG_FLAGS|REG_PC|REG_SYS', NOTHING,
        'ecall and ebreak read their own address, which goes to the trap\'s epc, and the '
        'status they stack, and of the two modes\' trap registers the one the trap is not '
        'taken to keeps its value; the golden lists no source'),
    Row('defect', 'dsts', 'GEN_OP_SYSCALL', 'REG_FLAGS|REG_SYS', NOTHING,
        'ecall and ebreak leave their address, their cause and its value in the trap '
        'registers of the mode they are taken to and stack the status (02 §3.2); the golden '
        'names REG_PC alone'),
    Row('defect', 'stores', 'GEN_OP_STORE', '1', '64',
        'a block zero is one block-sized store (02 §1.2); the golden states a position for '
        'each byte of cbo.zero\'s block'),
    Row('defect', 'srcs', 'GEN_OP_TLB_FLUSH', GPR, NOTHING,
        'sfence.vma reads the address in rs1 and the address-space id in rs2; the golden '
        'lists no operand'),
    Row('defect', 'loads', 'GEN_OP_TLB_FLUSH', '1', '0',
        'a TLB maintenance operation by address carries a synthesized effective address '
        '(02 §1.2), the position reference.rst gives the opcode; the golden\'s trace holds '
        'none'),
    Row('defect', 'flags', 'GEN_OP_TLB_FLUSH', 'CST_INSN_FLAG_ATOMIC', NOTHING,
        'reference.rst gives a TLB flush the atomic flag always; the golden\'s trace leaves '
        'it off'),
    Row('defect', r'dst_dep:.*', 'GEN_OP_FP_.*', 'REG_FCSR', NOTHING,
        'a result rounded by the dynamic mode depends on the FP control register it reads; '
        'the golden lists the source and leaves it out of the map (02 §1.3)'),
    Row('defect', ANY, 'GEN_OP_VEC_.*', ANY, ANY,
        'the golden\'s RVV statements are no reference: a group is stated by its base '
        'register and several families state no accesses (limitations.rst), a count reads no '
        'source, a result does not depend on its vector operand, and no instruction carries '
        'the vector flag.  Vector operand sets are scored by the referee instead'),
]

GOLDEN_ROWS = {'riscv64': GOLDEN_RISCV}

# A source: how its trace is brought to text, how the text is read, and its recorded rows by
# ISA.
Source = collections.namedtuple('Source', 'text read rows')
SOURCES = {'golden': Source(golden_text, read_golden, GOLDEN_ROWS)}


# --- the comparison ------------------------------------------------------------------------------

def differ(field, name, trace, ref):
    trace, ref = frozenset(map(str, trace)), frozenset(map(str, ref))
    return [] if trace == ref else [Diff(field, name, trace - ref, ref - trace)]


# A source that mints a block for each translation of its emulator holds a block in pieces
# wherever a translation ended at no branch, each piece a block of its own from where the one
# before it ends.
# PLAN 03 §1: "A block runs from its start to and including the first instruction with"
def cut(start, insns, end, theirs, pcs, branches):
    """How blocks of the reference hold the `insns` instructions from `start` to `end`, each
    begun where the one before it ends and none but the last holding a branch: in `pieces`
    that reach the end, as a `prefix` after which the reference holds neither a block nor an
    instruction, or not at all (None).  `pcs` has the PCs of the reference's instructions and
    `branches` those of its branches, in order."""
    if start not in theirs:
        return None if start in pcs else 'prefix'
    found = set()
    for piece in theirs[start]:
        if (piece.insns, piece.fall_through) == (insns, end):
            return 'pieces'
        at = bisect.bisect_left(branches, start)
        plain = at == len(branches) or branches[at] >= piece.fall_through
        if plain and 0 < piece.insns < insns:
            found.add(cut(piece.fall_through, insns - piece.insns, end, theirs, pcs, branches))
    return 'pieces' if 'pieces' in found else 'prefix' if 'prefix' in found else None


def block_diff(block, theirs):
    """What differs of a block of the trace that the reference holds none like from its start:
    how the reference's blocks hold it where they do in a cut(), and the length and the end
    of each side's otherwise."""
    pcs = frozenset(i.pc for i in theirs.insns.values())
    branches = sorted(i.pc for i in theirs.insns.values() if i.kind != 'BRANCH_NONE')
    how = cut(block.start, block.insns, block.fall_through, theirs.blocks, pcs, branches)
    if how:
        return Diff('block', 'block', frozenset(), frozenset([how]))
    return differ('block', 'block', [block[1:]], [b[1:] for b in theirs.blocks[block.start]])[0]


def compare(ours, theirs):
    """Every field on which one instruction differs between the trace and the reference.  An
    immediate is compared where both carry one, a dependency where both hold what depends."""
    out = []
    for field in ('opcode', 'kind', 'loads', 'stores'):
        out += differ(field, ours.opcode, [getattr(ours, field)], [getattr(theirs, field)])
    if ours.imm is not None and theirs.imm is not None:
        out += differ('imm', ours.opcode, [ours.imm], [theirs.imm])
    for field in ('flags', 'srcs', 'dsts'):
        out += differ(field, ours.opcode, getattr(ours, field), getattr(theirs, field))
    for key in sorted(set(ours.deps) & set(theirs.deps), key=str):
        out += differ('%s_dep:%s' % key, ours.opcode, ours.deps[key], theirs.deps[key])
    return out


def covered(diff, rows):
    """The rows that together cover the difference; [] when they do not."""
    rows = [r for r in rows if re.fullmatch(r.field, diff.field) and
            re.fullmatch(r.opcodes, diff.name)]
    used = []
    for values, side in ((diff.trace, 'trace'), (diff.ref, 'ref')):
        for value in values:
            mine = [r for r in rows if re.fullmatch(getattr(r, side), value)]
            if not mine:
                return []
            used += mine
    return [r for r in rows if r in used]


def score(trace, reference, rows):
    """(recorded differences by row, disagreements) over the content both dictionaries hold."""
    by_row, open_diffs = collections.Counter(), []
    pairs = [(insn, compare(insn, reference.insns[key])) for key, insn in trace.insns.items()
             if key in reference.insns]
    pairs += [(block, [block_diff(block, reference)])
              for start in trace.blocks if start in reference.blocks
              for block in sorted(trace.blocks[start] - reference.blocks[start])]
    for subject, diffs in pairs:
        for diff in diffs:
            mine = covered(diff, rows)
            by_row.update(mine)
            if not mine:
                open_diffs.append((subject, diff))
    return by_row, open_diffs


def report(trace, reference, rows, by_row, open_diffs, limit):
    for what, mine, theirs in (('instructions', trace.insns, reference.insns),
                               ('blocks', set().union(*trace.blocks.values()),
                                set().union(*reference.blocks.values()))):
        both = sum(key in theirs for key in mine)
        print('%s: %d in the trace, %d in the reference, %d in both'
              % (what, len(mine), len(theirs), both))
    for row in rows:
        if row in by_row:
            print('%-7s %6d  %s on %s: %s' % (row.what, by_row[row], row.field, row.opcodes,
                                              row.why))
    classes = collections.Counter(d for _, d in open_diffs)
    print('%d disagreements in %d classes' % (len(open_diffs), len(classes)))
    shown = set()
    for subject, d in open_diffs:
        if d in shown or len(shown) >= limit:
            continue
        shown.add(d)
        where = '0x%x %s' % (subject.pc, subject.raw) if isinstance(subject, Insn) else \
            'the block at 0x%x' % subject.start
        print('DISAGREE %-16s %-18s x%-5d trace-only {%s} reference-only {%s}  first at %s'
              % (d.field, d.name, classes[d], ','.join(sorted(d.trace)),
                 ','.join(sorted(d.ref)), where))


def read_both(args, source):
    """(the trace's dictionary, the reference's) from the files or the decoders given."""
    if args.tsv:
        trace = read_trace(lines_in(args.tsv))
    elif args.trace and args.cst_decode:
        trace = read_trace(lines_of([args.cst_decode, '--format=tsv', '--templates-only',
                                     args.trace]))
    else:
        raise Failure('give TRACE.cst with --cst-decode, or --tsv FILE')
    if args.reference_text:
        reference = source.read(lines_in(args.reference_text))
    elif args.reference and args.reference_decode:
        reference = source.read(source.text(args))
    else:
        raise Failure('give REFERENCE with --reference-decode, or --reference-text FILE')
    if not any(key in reference.insns for key in trace.insns):
        raise Failure('the trace and the reference hold no instruction in common: there is '
                      'nothing to compare')
    return trace, reference


def main():
    parser = argparse.ArgumentParser(description='Compare a trace with a reference source.')
    parser.add_argument('trace', nargs='?', help='TRACE.cst (needs --cst-decode)')
    parser.add_argument('reference', nargs='?', help='the source\'s trace of the same program')
    parser.add_argument('--against', required=True, choices=sorted(SOURCES))
    parser.add_argument('--cst-decode', help='the cst_decode of the build under test')
    parser.add_argument('--reference-decode', help='the source\'s own decoder')
    parser.add_argument('--tsv', help='the trace already decoded (--format=tsv), as a file')
    parser.add_argument('--reference-text', help='the reference already brought to text')
    parser.add_argument('--limit', type=int, default=60, help='disagreement classes to print')
    parser.add_argument('--scratch', help='the directory for the files the reference\'s steps '
                        'are kept in while the trace is read (default: the system\'s for '
                        'temporary files)')
    args = parser.parse_args()
    source = SOURCES[args.against]
    if args.scratch:
        tempfile.tempdir = args.scratch
    try:
        trace, reference = read_both(args, source)
    except Failure as failure:
        print('cst_compare: cannot compare: %s' % failure, file=sys.stderr)
        return 2
    rows = source.rows.get(trace.isa, [])
    by_row, open_diffs = score(trace, reference, rows)
    report(trace, reference, rows, by_row, open_diffs, args.limit)
    return 1 if open_diffs else 0


if __name__ == '__main__':
    sys.exit(main())
