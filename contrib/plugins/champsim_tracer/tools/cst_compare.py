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
# Of the dictionary: an instruction both dictionaries hold (the same bytes at the same PC) is
# compared field by field, and a block both hold by its extent.  Of the body: the instructions
# a thread executed, in order, each with the registers it wrote, the memory it read and wrote
# and where control went.  A difference is covered by the rows recorded for the source and the
# ISA (a correct choice of the tracer, a defect of the reference, a matter the reference's
# trace is silent on) or it is a disagreement, and a disagreement fails the run.
# PLAN validation §3: "a run passes when every difference is a recorded choice and fails on any
# other"
#
# Four sources are read here.  The golden tracer is a flawed reference: nothing below resolves a
# difference toward it.  Its trace is read through its own decoder's raw view, which names
# every field of the wire by the trace's own maps, for its dictionary.
# PLAN validation §1: "a difference from the golden is adjudicated on correctness, never
# resolved toward the golden"
# Spike's commit log is the correct path of a RISC-V program as another emulator ran it: the
# user-mode lines of its one hart are one stream, and it holds no dictionary.
# PLAN validation §1: "correct path: the committed instruction stream with register writes,
# memory accesses and CSR reads"
# gem5's execution trace of a program it ran in syscall-emulation mode is the correct path as a
# third machine ran it: one stream.  Of a RISC-V program each instruction has the one result
# and the one memory address its line gives.  Of an x86-64 program the lines are micro-ops, and
# the result of a micro-op that sets flags is one of gem5's flag registers: what an instruction
# wrote is read from the register lines gem5 prints beside the trace, and each pass of the
# micro-ops of a repeated string instruction is an execution of its own.  Of an AArch64 or a
# MIPS program, too, what an instruction wrote is read from the register lines; of a MIPS
# program, control goes where a branch or jump sent it after the delay slot that follows it.
# PLAN validation §1: "correct path on all four; **the only arbiter of wrong-path content**"
# A trace that holds instructions of the kernel is of a whole system, and what is compared of
# it is its program: the instructions each of the program's threads ran in user mode, in
# order.  The kernel's on another machine are another execution (its devices, its time, its
# memory).  gem5's trace of the system it booted from the same kernel and RAM disk is read for
# the program alone: which task ran each stretch of it, by the kernel's own word for the
# running task; where the kernel was entered from it, and by what; and its system calls, for
# which gem5 has a trap and no line.  The trace is one taken with interrupts=0: a handler it
# records is a return of the kernel to the program that the reference's program did not see.
# PLAN validation §3: "gem5 full-system where it boots the guest; the golden"
# PIN runs an x86-64 program on the processor itself, and tools/cst_pin.cc under it writes a
# line for every execution of an instruction: the correct path as the hardware ran it, a
# stream a thread, each execution with the registers it left, the memory it read and wrote
# and the PC that executed next.
# PLAN validation §1: "correct path: the retired instruction stream, memory addresses and
# sizes, register values after each instruction, branch outcomes"
#
# Exit status: 0 every difference is recorded; 1 a disagreement; 2 the harness could not
# compare (a decoder that fails, a view it cannot read, no content in common).

import argparse
import bisect
import collections
import functools
import itertools
import pickle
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

# One instruction a thread executed: its PC, its bytes as the instruction word and their
# number, its opcode and branch type by name where the source names them, the registers it
# wrote as (name, value), value None where the source carries none and a Part where it carries
# the value in part, its loads as (address, size), size None where the source gives none and
# the address a Part where the source gives the line it is in, its
# stores as (address, size, value), the PC control went to after it and whether it was taken
# (each None where the source does not say), and the PC its block falls through to, past the
# delay slot where one follows (the trace's: a reference's steps have none).  The registers
# written, the loads or the stores are None as a whole where the source does not state them
# for the instruction, which is not the empty list of an instruction it states to have none.
# `traps` is how many times the kernel returned to the program between the instruction and the
# one before it in its thread, once for a system call and once for each fault the instruction
# raised before it ran: of a whole system's program, and None of a thread's first instruction
# there and of every instruction of another source.
# PLAN validation §3: "aligns the two streams instruction by instruction (by PC and order
# within a thread)"
# PLAN 03 §1: "of a template is the PC after the terminator, after the delay slot where
# there is one"
# PLAN 02 §3.1: "The instruction does not retire. The handler runs on behalf of the faulting
# thread"
Step = collections.namedtuple('Step', 'pc word size opcode kind writes loads stores went taken '
                              'fall traps', defaults=(None, None))

# A value a source carries in part: `known` has the bits it states.
Part = collections.namedtuple('Part', 'value known')

# What a reader brings a source to: its dictionary (None: the source holds none) and its
# steps (None: the source holds no stream).  The steps are (thread, Step) as the source's text
# comes, a thread's in order, and none of them is held: a trace is as long as its run.  A
# source that knows only at its end which thread each stretch of its text was of gives its
# steps under keys of its own, and `threads`, called once they are all read, maps each key to
# its thread, or to None where the steps under it are no thread's of the program.
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."
Content = collections.namedtuple('Content', 'dictionary steps threads', defaults=(None,))

# One field on which the trace and the reference differ, on an instruction of the opcode
# `name` (or on a block): the values only the trace holds and the values only the reference
# holds.  A dependency's field names what depends: `dst_dep:<register>`,
# `load_addr_dep:<position>`.
Diff = collections.namedtuple('Diff', 'field name trace ref')

# A row records part of a difference: on the fields and for the opcodes its patterns match, the
# values the trace may hold beyond the reference and the values the reference may hold beyond
# the trace, each as a pattern a value matches whole.  `what` says whose the difference is: a
# `choice` of the tracer, a `defect` of the reference, or a matter the reference's trace is
# `silent` on.  A difference is recorded when rows cover every value of it; a row never makes a
# difference required.
# PLAN validation §3: "each such difference is written down once (the adjudication list below)
# and then expected"
Row = collections.namedtuple('Row', 'what field opcodes trace ref why')

NOTHING = r'(?!)'       # a pattern no value matches
TRACE_ISAS = {1: 'x86_64', 2: 'aarch64', 3: 'riscv64', 4: 'mipsel'}
MASK = (1 << 64) - 1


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
def read_dictionary(rows):
    """(the dictionary of cst_decode's tsv rows, each instruction and the fall-through of its
    template by (template, index), the body's first entry row where the rows reach one): the
    rows are read up to that entry and no further."""
    isa, held, masks = None, collections.OrderedDict(), collections.defaultdict(dict)
    blocks, falls, first = collections.defaultdict(set), {}, []
    for row in rows:
        c = row.split('\t')
        if c[:2] == ['header', 'isa']:
            isa = TRACE_ISAS.get(int(c[2]))
        elif c[0] == 'template':
            blocks[int(c[2], 16)].add(Block(int(c[2], 16), int(c[3]), int(c[4], 16)))
            falls[c[1]] = int(c[4], 16)
        elif c[0] == 'insn':
            held[(c[1], c[2])] = c
        elif c[0] == 'dep':
            masks[(c[1], c[2])][(c[3], int(c[4]))] = int(c[5], 16)
        elif c[0] == 'entry':
            first.append(row)
            break
    if isa is None:
        raise Failure('the rows carry no header: is this cst_decode --format=tsv output?')
    insns, placed = {}, {}
    for where, c in held.items():
        srcs, dsts, loads, stores = names(c[8]), names(c[9]), int(c[10]), int(c[11])
        halves = int(c[15], 16) if c[15] else 0
        carried = (REGISTER_HALF if halves & 1 else ()) + (ADDRESS_HALF if halves & 2 else ())
        insn = Insn(pc=int(c[3], 16), raw=c[14], opcode=c[4], kind=c[5],
                    flags=frozenset(names(c[7])) - {'CST_INSN_FLAG_HAS_DEP_BLOCK'},
                    srcs=srcs, dsts=dsts, loads=loads, stores=stores,
                    imm=int(c[12]) if c[12] else None,
                    deps=dependencies(srcs, dsts, loads, stores, masks[where], carried))
        insns.setdefault((insn.pc, insn.raw), insn)
        placed[where] = (insn, falls[where[0]])
    return Dictionary(isa, insns, blocks), placed, first


# PLAN format §f: "A decoder reads the header (maps, trailer), then the templates member,
# joining by ``template_id``"
def read_trace(rows, body):
    """The content of cst_decode's tsv rows, read once as they come: the dictionary, which the
    decoder prints whole before the body, and the correct path's steps where `body` asks
    for them, of a whole system those of its program.  The steps are read as they are asked
    for, and the rows are at their end when the steps are: whoever takes the content takes
    its steps to their end, where `body` asks for none too."""
    rows = iter(rows)
    dictionary, placed, first = read_dictionary(rows)
    steps = trace_steps(itertools.chain(first, rows), placed, body)
    if whole_system(dictionary):
        steps = program_steps(steps, frozenset(insn.pc for insn in dictionary.insns.values()
                                               if SYSTEM not in insn.flags))
    return Content(dictionary, steps)


SYSTEM = 'CST_INSN_FLAG_SYSTEM'


# PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
def whole_system(dictionary):
    """Whether a trace is of a whole system: its dictionary holds an instruction of the
    kernel."""
    return any(SYSTEM in insn.flags for insn in dictionary.insns.values())


# The kernel's instructions are dropped as they come, so what is held of a trace of a whole
# system is as long as its program ran.  A thread's id is a label there, and the threads are
# numbered in the order each first runs an instruction of the program; a thread that runs none
# is the kernel's own.  A kernel instruction that went to an instruction of the program is a
# return to it, whichever thread's work the kernel did since it was entered.
# PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
# taking over a thread never changes its id"
def program_steps(steps, program):
    """(thread, Step) of the instructions the program itself ran, from the (thread, Step) of
    everything a trace of a whole system holds; `program` has the PCs of the program's
    instructions.  Each but a thread's first states its `traps`."""
    names, returns = {}, collections.Counter()
    for thread, step in steps:
        if step.pc not in program:
            returns[thread] += step.went in program
            continue
        known, count = thread in names, returns.pop(thread, 0)
        yield names.setdefault(thread, len(names)), step._replace(traps=count if known else None)


# PLAN 03 §T9: "`BRANCH_TAKEN`, `BRANCH_TARGET` (target − terminator pc) on the terminator's
# position"
# PLAN 03 §T9: "`DST_REG_WIDTH{k}` (the wire carries the static width per entry)"
# PLAN 02 §0: "A fact the tracer could not see is recorded as absent or unresolved, never
# guessed and never a placeholder"
def trace_step(insn, cells, fall):
    """One executed instruction of the trace, from its dictionary row, its cells
    {(family, slot): value} and the fall-through of its template.  A destination whose width
    reads 0 has no value in the entry, and none is read for it: the zero in its value cell is
    the decoder's."""
    def accesses(side):
        return [(cells.get((side + '_ADDR', k)), cells.get((side + '_SIZE', k)),
                 cells.get((side + '_DATA', k)))
                for k in range(cells.get(('N_%sS' % side, 0), 0))]

    def value(k):
        return cells.get(('DST_REG', k)) if cells.get(('DST_REG_WIDTH', k)) else None
    went, taken = cells.get(('BRANCH_TARGET', 0)), cells.get(('BRANCH_TAKEN', 0))
    return Step(pc=insn.pc, word=int.from_bytes(bytes.fromhex(insn.raw), 'little'),
                size=len(insn.raw) // 2, opcode=insn.opcode, kind=insn.kind,
                writes=[(name, value(k)) for k, name in enumerate(insn.dsts)],
                loads=[(address, size) for address, size, _ in accesses('LOAD')],
                stores=accesses('STORE'),
                went=None if went is None else (insn.pc + went) & MASK,
                taken=None if taken is None else bool(taken), fall=fall)


# PLAN format §4.2a: "The instruction count an entry contributes to the trace is
# ``bb_stop - bb_start``, not ``num_insns``."
def entry_steps(entry, cells, placed):
    """(thread, Step) of each instruction an entry runs: `entry` is its row's (seq, template,
    thread, start, stop), `cells` its correct-path cells by instruction."""
    seq, template, thread, start, stop = entry
    for index in range(start, stop):
        if (template, str(index)) not in placed:
            raise Failure('entry %d runs instruction %d of template %s, which the '
                          'dictionary does not hold' % (seq, index, template))
        insn, fall = placed[(template, str(index))]
        yield thread, trace_step(insn, cells[index], fall)


def trace_steps(rows, placed, body):
    """(thread, Step) of cst_decode's entry and cell rows, the correct path's, an entry's as
    its rows end; `placed` is the dictionary's instructions by (template, index).  Nothing
    where `body` asks for none: the rows are passed over then, and read to their end all the
    same, since a dictionary row among them is one the dictionary read lacks."""
    entry, cells = None, None
    for row in rows:
        kind = row.partition('\t')[0]
        if kind in ('template', 'insn', 'dep'):
            raise Failure('a %s row follows the first entry: the rows are not in the order '
                          'cst_decode prints them' % kind)
        if not body or kind not in ('entry', 'cell'):
            continue
        c = row.split('\t')
        if kind == 'cell':
            if c[2] == '-1':
                cells[int(c[3])][(c[5], int(c[6]))] = int(c[7], 16)
            continue
        if entry:
            yield from entry_steps(entry, cells, placed)
        entry = (int(c[1]), c[2], int(c[3]), int(c[5]), int(c[6]))
        cells = collections.defaultdict(dict)
    if entry:
        yield from entry_steps(entry, cells, placed)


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
GOLDEN_ISA = re.compile(r'\bisa=(\d+) \(')

# The registers the golden numbers otherwise than the trace, by ISA.  On x86 it numbers the
# general registers in its decoder's order without rsp and rbp, so its REG_GPR4..13 are rsi,
# rdi and r8..r15: the trace's REG_GPR6..15, each register under its architectural number.
# A MIPS FP register it names REG_FPRn; the trace names the vector register of its number,
# whose low element the FP register is.
# PLAN 04 §3.2: "per ISA, by `role`: `GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS"
GOLDEN_REGISTERS = {
    'x86_64': {'REG_GPR%d' % n: 'REG_GPR%d' % (n + 2) for n in range(4, 14)},
    'mipsel': {'REG_FPR%d' % n: 'REG_VEC%d' % n for n in range(32)},
}


def golden_insn(fields, masks, halves, names):
    """One instruction of the golden's dictionary as the common record, its registers under
    the trace's names (`names`: the golden's name to the trace's, where the two differ)."""
    if fields['flavour'] not in GOLDEN_FLAVOURS:
        raise Failure('the golden view names a branch type the reader does not know: %s'
                      % fields['flavour'])
    kind, branch = GOLDEN_FLAVOURS[fields['flavour']]
    flags = {f for f in (fields['flags'] or '').split('|') if f.startswith('CST_INSN_FLAG_')}
    srcs = [names.get(r, r) for r in re.findall(r'\((\w+)\)', fields['srcs'])]
    dsts = [names.get(r, r) for r in re.findall(r'\((\w+)\)', fields['dsts'])]
    if (len(srcs), len(dsts)) != (int(fields['n_src']), int(fields['n_dst'])):
        raise Failure('the golden view names %d sources and %d destinations where it counts '
                      '%s and %s' % (len(srcs), len(dsts), fields['n_src'], fields['n_dst']))
    loads, stores = int(fields['loads']), int(fields['stores'])
    return Insn(pc=int(fields['pc'], 16), raw=fields['raw'], opcode=fields['opcode'], kind=kind,
                flags=frozenset(flags | set(branch)) - {'CST_INSN_FLAG_HAS_DEP_BLOCK'},
                srcs=srcs, dsts=dsts, loads=loads, stores=stores,
                imm=int(fields['imm']) if fields['imm'] else None,
                deps=dependencies(srcs, dsts, loads, stores, masks, halves))


# PLAN 02 §0: "Its header records
# the ISA, one of the four targets: x86-64, AArch64, RV64 and 32-bit little-endian MIPS."
def read_golden(lines):
    """The dictionary of the golden decoder's raw view (its TEMPLATES section), of the ISA
    its header names."""
    insns, fields, masks, halves, expect, inside = {}, None, {}, set(), 0, False
    blocks = collections.defaultdict(set)
    isa = None

    def close():
        if fields is not None and expect == len(GOLDEN_LINES):
            insn = golden_insn(fields, masks, halves, GOLDEN_REGISTERS.get(isa, {}))
            insns.setdefault((insn.pc, insn.raw), insn)
        elif fields is not None:
            raise Failure('the golden view breaks off inside the instruction at %s' % fields['pc'])

    for line in lines:
        if line.startswith('==='):
            close()
            fields, inside = None, line.startswith('=== TEMPLATES section')
            continue
        if not inside:
            named = isa is None and GOLDEN_ISA.search(line)
            isa = TRACE_ISAS.get(int(named.group(1))) if named else isa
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
    # PLAN validation §1: "a flawed reference for the whole shape: templates, entries, wrong
    # paths, context records, options"
    return Content(Dictionary(isa, insns, blocks), None)


def golden_text(args):
    if not args.reference_decode:
        raise Failure('the golden tracer\'s trace needs --reference-decode, its own decoder')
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

X86_VEC = r'REG_VEC\d+'
X86_FPR = r'REG_FPR\d'
X86_STRING = 'GEN_OP_CMP|GEN_OP_INT_ADD'
X86_STATE = 'GEN_OP_LOAD|GEN_OP_STORE'
DEPENDS = r'dst_dep:.*|store_data_dep:\d+'

# PLAN validation §3: "each such difference is written down once (the adjudication list below)
# and then expected"
GOLDEN_X86 = GOLDEN_COMMON + [
    # the opcode class
    Row('defect', 'opcode', 'GEN_OP_VEC_(ADD|DIV|MADD)', 'GEN_OP_VEC_(ADD|DIV|MADD)',
        'GEN_OP_FP_(ADD|DIV|MADD)',
        'a packed operation is the vector class of what it does (reference.rst: VEC_DIV is '
        'the packed divide); the golden gives addps, divpd and a packed FMA the scalar class'),
    Row('choice', 'opcode', 'GEN_OP_VEC_ADD', 'GEN_OP_VEC_ADD', 'GEN_OP_FP_CVT',
        'a packed conversion is a vector word with no class of its own and takes the nearest '
        'vector class (T1); the golden gives it the scalar conversion\'s'),
    Row('choice', 'opcode', 'GEN_OP_VEC_SUB', 'GEN_OP_VEC_SUB', 'GEN_OP_VEC_LOGIC|GEN_OP_TEST',
        'a vector compare or test is a vector word with no class of its own and takes the '
        'subtract a compare is (T1)'),
    Row('choice', 'opcode', 'GEN_OP_VEC_MOV', 'GEN_OP_VEC_MOV', 'GEN_OP_FP_MOV',
        'movss and movsd move an element of a vector register: a vector move'),
    Row('choice', 'opcode', 'GEN_OP_VEC_LOAD|GEN_OP_VEC_STORE',
        'GEN_OP_VEC_LOAD|GEN_OP_VEC_STORE', 'GEN_OP_VEC_MOV',
        'a masked vector load or store accesses memory element by element as a gather does: '
        'the vector load and store classes'),
    Row('defect', 'opcode', 'GEN_OP_STORE', 'GEN_OP_STORE', 'GEN_OP_VEC_STORE',
        'reference.rst: maskmov* stays STORE'),
    Row('defect', 'opcode', 'GEN_OP_TEST|GEN_OP_MOV|GEN_OP_XOR',
        'GEN_OP_TEST|GEN_OP_MOV|GEN_OP_XOR', 'GEN_OP_BITMANIP',
        'reference.rst: the bit tests are TEST; cld, std, clc and stc move a constant into a '
        'flag and cmc complements one; none counts or extracts bits'),
    Row('defect', 'opcode', 'GEN_OP_INT_ADD', 'GEN_OP_INT_ADD',
        'GEN_OP_STORE|GEN_OP_LOAD|GEN_OP_MOV',
        'reference.rst: a string instruction is the add of its pointer, more specific than '
        'the data it moves; the golden gives stos STORE, lods LOAD and movs MOV'),
    Row('choice', 'opcode', 'GEN_OP_FP_(MOV|CVT|DIV)', 'GEN_OP_FP_(MOV|CVT|DIV)',
        'GEN_OP_(MOV|LOAD|STORE|NOP|XCHG|FP_ALU_SHORT|FP_ALU_LONG)',
        'an x87 instruction is the FP class of what it does on the register stack (a load, a '
        'store, an exchange and a sign change are FP moves, an integer load or store an FP '
        'conversion, an elementary function the long-latency class); reference.rst reserves '
        'the FP_ALU fallbacks for foreign traces'),
    Row('defect', 'opcode', 'GEN_OP_MOV|GEN_OP_VEC_ADD', 'GEN_OP_MOV|GEN_OP_VEC_ADD',
        'GEN_OP_UNKNOWN',
        'the golden\'s decoder has no class for xgetbv and the 3DNow! instructions; every '
        'instruction the emulator executes is classified (01 §0)'),
    Row('choice', 'opcode|dsts', 'GEN_OP_NOP', 'GEN_OP_NOP', 'GEN_OP_MOV|REG_GPR0',
        'rdssp is a NOP on a machine without shadow stacks, which the emulated one is'),
    # the instruction flags and the immediate
    Row('choice', 'flags', ANY, NOTHING, 'CST_INSN_FLAG_HAS_IMM',
        'a displacement is part of the address and the byte that ends a 3DNow! instruction '
        'is its opcode: neither is an immediate operand; the golden states both as one'),
    Row('defect', 'flags', ANY, 'CST_INSN_FLAG_VEC|CST_INSN_FLAG_LANE_PARALLEL', NOTHING,
        'the vector flag is on every instruction with a vector register operand and the '
        'lane-parallel one where each lane of the result is of the same lane of the sources '
        '(03 P1); the golden leaves them off scalar SSE and several packed forms'),
    Row('choice', 'flags', ANY, NOTHING, 'CST_INSN_FLAG_VEC|CST_INSN_FLAG_LANE_PARALLEL',
        'an MMX operand is an x87 register and has no lanes, an instruction whose vector '
        'registers are all implicit has no lane geometry (the bounds P1/x86_64 states), and '
        'a move or conversion from a general register is not lane-parallel'),
    Row('choice', 'flags', X86_STRING, NOTHING, 'CST_INSN_FLAG_BRANCH_COND',
        'a repeated string instruction has the self-loop kind, which carries no conditional '
        'flag (02 §2)'),
    Row('defect', 'flags', 'GEN_OP_FENCE|GEN_OP_INT_ADD|GEN_OP_XCHG|GEN_OP_CACHE_FLUSH',
        'CST_INSN_FLAG_ATOMIC', NOTHING,
        'reference.rst: every fence, exchange and cache-line flush and xadd carry the atomic '
        'flag; the golden\'s trace leaves it off the fences, the register forms and clflush'),
    Row('choice', 'imm', ANY, r'-\d+', r'\d+',
        'an immediate is the emulator\'s own decoded value, sign-extended from its encoded '
        'width; the golden zero-extends it to the operand size'),
    # the memory positions
    Row('choice', 'loads|stores', X86_STRING, '1|2', '2|4',
        'a repeated string instruction states the positions of one iteration (02 §1.4); the '
        'golden states two iterations\''),
    Row('defect', 'loads|stores', 'GEN_OP_VEC_.*', '1', '2',
        'one position per architectural access (02 §1.2); the golden states a wide vector '
        'access as two'),
    Row('defect', 'loads|stores', 'GEN_OP_FP_MOV|' + X86_STATE, '1', '0',
        'an 80-bit load or store and fldenv/fnstenv access memory; the golden states no '
        'position for them'),
    Row('defect', 'loads|stores', 'GEN_OP_VEC_LOAD|GEN_OP_VEC_STORE|GEN_OP_STORE', '8|16',
        '0|2',
        'a gather and a masked load or store access memory element by element, and the '
        'positions are the most they may perform (02a §1); the golden states none, or two'),
    Row('choice', 'loads|stores', X86_STATE, '1', r'\d\d',
        'a state save or restore is one access of its area (the bound P1/x86_64 states); the '
        'golden states a position per field'),
    # the registers
    Row('choice', 'dsts', ANY, NOTHING, 'REG_PC',
        'a branch\'s write of the PC is its resolved target and a trap\'s redirect is the '
        'trap\'s; the golden names REG_PC where the emulator ends a block (02 §1.1)'),
    Row('defect', 'dsts', 'GEN_OP_BRANCH|GEN_OP_CMOV|GEN_OP_SETCC|GEN_OP_INT_ADD', NOTHING,
        'REG_FLAGS',
        'a conditional jump, move or set reads the flags and writes none, and a string move '
        'or store writes none; the golden states them written'),
    Row('choice', 'srcs|dsts|dst_dep:.*', 'GEN_OP_SYSCALL',
        'REG_FLAGS|REG_SYS|REG_PC|REG_GPR0|REG_SEG0|REG_SEG5', NOTHING,
        'SYSCALL saves the return address in rcx and the flags in r11, the direction flag '
        'among them, leaves of both what IA32_FMASK does not clear and loads CS and SS, '
        'and in user mode the registers the OS changed are its destinations (02 §3.2)'),
    Row('choice', r'srcs|dsts|\w+_dep:.*', X86_STRING + '|GEN_OP_MOV|GEN_OP_PUSH|GEN_OP_POP',
        'REG_SYS', 'REG_FLAGS',
        'the direction flag is a system register of its own, so a string instruction is not '
        'ordered behind every ALU instruction (01 §3.4); the golden has it in the flags'),
    Row('defect', r'srcs|dsts|' + DEPENDS, 'GEN_OP_PUSH|GEN_OP_POP', 'REG_FLAGS|REG_SYS',
        NOTHING,
        'pushf stores the flags and popf writes them, reading the bits it keeps; the golden '
        'states neither'),
    Row('choice', 'srcs|dst_dep:REG_FLAGS', 'GEN_OP_TEST', 'REG_FLAGS', NOTHING,
        'a bit test writes CF and keeps the other flags: the old flags are read (02a §1)'),
    Row('choice', r'srcs|load_addr_dep:\d+|' + DEPENDS,
        'GEN_OP_MOV|GEN_OP_SETCC|GEN_OP_NOP|GEN_OP_INT_ADD|GEN_OP_FP_MOV', NOTHING,
        GPR + '|REG_SEG0',
        'a narrow write names the register with its extent and reads nothing (02 §1.1), a '
        'NOP uses nothing of its operand, and in 64-bit mode a CS override names no segment; '
        'the golden lists the register written, the operand and the segment as sources'),
    Row('defect', 'srcs|dst_dep:.*', 'GEN_OP_MOV', r'REG_SEG\d', NOTHING,
        'a move from a segment register reads it; the golden states no source'),
    Row('defect', 'srcs|dsts|dst_dep:.*', 'GEN_OP_INC', 'REG_GPR1', 'REG_GPR9',
        'a REX prefix that a legacy prefix follows is ignored: 41 26 ff c1 increments ecx.  '
        'The golden\'s emulator and decoder took r9d (a defect of the base QEMU, fixed on '
        'the fork)'),
    Row('defect', 'dsts', 'GEN_OP_FP_CMP|GEN_OP_VEC_SUB|GEN_OP_VEC_LOAD|GEN_OP_MOV',
        'REG_FLAGS|REG_GPR[012]|' + X86_VEC, NOTHING,
        'comiss and ucomiss, ptest and the string compares write the flags, pcmpistri writes '
        'ecx, a gather clears its mask register and rdtsc writes edx:eax; the golden states '
        'none of these destinations'),
    Row('defect', 'srcs|' + DEPENDS, 'GEN_OP_(FP|VEC)_.*|' + X86_STATE, 'REG_FCSR', NOTHING,
        'FP arithmetic that rounds by MXCSR or the x87 control word reads the FP control '
        'register, and its result depends on it (02 §1.3); the golden\'s trace leaves it out'),
    # PLAN 02 §1.3: "the opcode kind only says where to read them"
    Row('choice', 'srcs|dsts|' + DEPENDS, 'GEN_OP_FP_.*', X86_FPR + '|REG_SYS',
        'REG_FCSR|REG_SYS',
        'an x87 operand is a place below a stack top known only at execution: the '
        'instruction names all eight registers, of which the lane masks of each execution '
        'say the ones it uses, and the status word, a system register of its own; the golden '
        'states the operand it decodes and the status under the FP control\'s id'),
    # PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge) names the old
    # value as a read"
    Row('choice', 'srcs|dsts', 'GEN_OP_VEC_.*', 'REG_SYS', NOTHING,
        'an MMX instruction resets the x87 stack top and tags and keeps the rest of the '
        'status word: it writes the word and reads its old value'),
    Row('defect', 'srcs|dsts|' + DEPENDS, X86_STATE, r'REG_\w+|load0', r'REG_\w+|load\d+',
        'a state save or restore moves all the state its mask selects as one datum of one '
        'access, the x87 registers, status and tag words among it, and ldmxcsr, fldenv and '
        'fnstenv write the control registers; the golden states a position per field and '
        'leaves the x87 state and those writes out'),
    Row('choice', 'srcs|dst_dep:' + X86_VEC, 'GEN_OP_VEC_.*', X86_VEC, NOTHING,
        'a write that keeps part of a register reads its old value (02a §1: vzeroupper, a '
        'lane insert, a gather under its mask), and an idiom is not treated specially: the '
        'xor of a register with itself still reads it (02 §1.1).  The golden gives such a '
        'destination no input'),
    Row('defect', 'srcs|dst_dep:.*', 'GEN_OP_FP_CVT|GEN_OP_VEC_.*', NOTHING,
        X86_VEC + '|REG_FPR0',
        'the golden lists the destination of a VEX scalar conversion, of cvtdq2pd, pmovzx, '
        'pshufd and pf2id as a source: each writes it whole from its other operands'),
    # the dependency map
    Row('defect', r'\w+_dep:.*', ANY, 'imm', NOTHING,
        'the wire gives the immediate a bit in every mask (format §3); the golden does not '
        'set it'),
    Row('choice', r'\w+_addr_dep:\d+', ANY, NOTHING, 'imm',
        'a displacement is part of the address, no immediate; the golden sets the '
        'immediate\'s bit on the address of an operand with a displacement'),
    Row('defect', DEPENDS, ANY, NOTHING, GPR + r'|REG_PC|REG_SEG\d',
        'the golden\'s map gives a result registers it does not depend on: those its '
        'address is formed from (the segment among them), the register a narrow write lands '
        'in, the value a compare-and-exchange would store, the destination a bit scan keeps'),
    Row('defect', DEPENDS, ANY, r'load\d+', NOTHING,
        'a result depends on the datum its instruction loads; the golden leaves the load out '
        '(a divide by a memory operand, vector operations and conversions from memory, the '
        'x87 loads, the gathers)'),
    Row('defect', DEPENDS, ANY, NOTHING, r'load\d+',
        'positions the trace does not have: the second half of a wide access and the second '
        'iteration of a repeat'),
    # the system instructions
    # PLAN 02 §2: "**Exception return:** `eret`, `sret`, `mret`, `iret`, `sysret`, `sysexit`."
    Row('choice', 'kind', 'GEN_OP_RET', 'BRANCH_ERET', 'BRANCH_INDIRECT',
        'an exception return is its own kind (02 §2); the golden has no flavour for it'),
    Row('choice', 'flags', 'GEN_OP_RET', NOTHING, 'CST_INSN_FLAG_RETURN',
        'sysret and iretq return from no call: the return flag is the architected hint of a '
        'function return (02 §2), and the golden\'s one flavour gives it to both'),
    Row('defect', 'srcs|dsts', 'GEN_OP_RET', GPR + r'|REG_FLAGS|REG_SYS|REG_SEG[0-5]', NOTHING,
        'sysret takes the PC from rcx and the flags from r11 and loads CS and SS from the '
        'STAR register; iretq pops the PC, CS, the flags, the stack pointer and SS, and '
        'leaving an inner ring clears or keeps the other segments; the golden lists no '
        'operand for either'),
    Row('defect', 'loads', 'GEN_OP_RET', '7', '0',
        'iretq pops five quadwords and reads the descriptors the two selectors among them '
        'name; the golden states no load'),
    Row('defect', 'loads|stores', 'GEN_OP_MOV', '1', '0',
        'a move to a segment register reads the descriptor its selector names and sets the '
        'descriptor\'s accessed bit where it is clear: the instruction\'s own load and '
        'store; the golden states no position'),
    Row('defect', 'srcs|dsts|dst_dep:.*', 'GEN_OP_MOV', 'REG_CTRL', NOTHING,
        'a move from or to a control register reads or writes it; the golden states neither '
        'the register nor the dependency'),
    Row('defect', r'srcs|(load|store)_addr_dep:\d+', ANY, NOTHING, r'REG_SEG[0125]',
        'in 64-bit mode a CS, DS, ES or SS override names no segment and the address is '
        'formed without one; the golden states the prefix\'s segment (the kernel writes 3e '
        'where a lock prefix is patched out)'),
    Row('defect', 'dst_dep:REG_FLAGS', 'GEN_OP_INC|GEN_OP_DEC', 'REG_FLAGS', NOTHING,
        'INC and DEC keep the carry: the flags they write depend on the flags before.  The '
        'golden, reading the emulator\'s lazy flag operations, leaves the dependency out '
        'where the translation knew where the carry was'),
    # PLAN 02 §9.4: "wherever its registers change with no instruction to show it"
    Row('defect', 'srcs|dsts', 'GEN_OP_RET|GEN_OP_BRANCH', NOTHING, 'REG_FLAGS',
        'the emulator clears the resume flag where a translation entered with it set ends, '
        'and the golden gives that translation\'s last instruction a read and a write of the '
        'flags; the resume flag is none of the flags\' recorded value, which no instruction '
        'could state the clearing of'),
]

A64_VEC = r'REG_VEC\d+'
A64_PRED = r'REG_PRED\d+'
A64_ALIAS = 'GEN_OP_AND|GEN_OP_INT_SUB|GEN_OP_INT_ADD|GEN_OP_OR'
A64_ATOMIC = 'GEN_OP_INT_ADD|GEN_OP_AND|GEN_OP_OR|GEN_OP_XOR|GEN_OP_XCHG'
A64_SVE = 'GEN_OP_VEC_.*|GEN_OP_INT_ADD|GEN_OP_MOV'
A64_MAP = r'\w+_dep:.*'

# PLAN validation §3: "each such difference is written down once (the adjudication list below)
# and then expected"
GOLDEN_A64 = GOLDEN_COMMON + [
    # the opcode class
    Row('choice', 'opcode', A64_ALIAS, A64_ALIAS, 'GEN_OP_TEST|GEN_OP_CMP|GEN_OP_MOV|GEN_OP_NOT',
        'the opcode is the word of the decode rule: tst, cmp, cmn, the register mov and mvn '
        'are the ands, subs, adds, orr, add and orn they are encoded as, and an alias is not '
        'treated specially (02 §1.1, 04 §2.1)'),
    Row('choice', 'opcode', 'GEN_OP_BITMANIP', 'GEN_OP_BITMANIP',
        'GEN_OP_SHL|GEN_OP_SHR|GEN_OP_MOVSX|GEN_OP_MOVZX',
        'a shift by an immediate and a sign or zero extension are the bit-field moves ubfm and '
        'sbfm they are encoded as; the golden takes the class from a decoder\'s alias'),
    Row('choice', 'opcode', 'GEN_OP_BITMANIP', 'GEN_OP_BITMANIP', 'GEN_OP_MOV',
        'a pointer authentication code is computed from the pointer, its modifier and a key '
        'and inserted into the pointer\'s upper bits: a bit-field manipulation, no move'),
    Row('defect', 'opcode', 'GEN_OP_BITMANIP', 'GEN_OP_BITMANIP',
        'GEN_OP_VEC_LOGIC|GEN_OP_VEC_SHUF',
        'reference.rst: counting and rearranging the bits of a general register is BITMANIP; '
        'the golden gives clz, rbit and rev vector classes'),
    Row('choice', 'opcode', 'GEN_OP_XOR', 'GEN_OP_XOR', 'GEN_OP_BITMANIP',
        'cfinv inverts the carry flag, the exclusive-or of the flags with a constant; '
        'reference.rst keeps BITMANIP for counting and rearranging the bits of a register'),
    Row('choice', 'opcode', 'GEN_OP_SHR', 'GEN_OP_SHR', 'GEN_OP_BITMANIP',
        'extr shifts a pair of registers right as x86 shrd does, and a word is stated with the '
        'same rule on every ISA (04 §2.1)'),
    Row('defect', 'opcode', 'GEN_OP_INT_ADD', 'GEN_OP_INT_ADD',
        'GEN_OP_LOAD|GEN_OP_STORE|GEN_OP_VEC_LOAD|GEN_OP_VEC_STORE',
        'reference.rst: a load or store that writes its base back is the add of the base, and '
        'a memory set advances its pointer and its count as x86 stos does; the golden\'s '
        'dictionary keeps the class of the data motion'),
    Row('choice', 'opcode', 'GEN_OP_LOAD|GEN_OP_STORE', 'GEN_OP_LOAD|GEN_OP_STORE',
        'GEN_OP_VEC_LOAD|GEN_OP_VEC_STORE',
        'a load or store of an FP/SIMD register moves one datum at one word of its decode '
        'rule, as RISC-V fld is a LOAD (reference.rst); the vector classes are the '
        'element-wise accesses'),
    Row('defect', 'opcode', 'GEN_OP_MOV|GEN_OP_STORE|GEN_OP_INT_ADD',
        'GEN_OP_MOV|GEN_OP_STORE|GEN_OP_INT_ADD', 'GEN_OP_UNKNOWN',
        'the golden\'s decoder has no class for mrs and msr, the memory copies and dc zva; '
        'every instruction the emulator executes is classified (01 §0)'),
    Row('defect', 'opcode', 'GEN_OP_INT_ADD|GEN_OP_MOV', 'GEN_OP_INT_ADD|GEN_OP_MOV',
        'GEN_OP_VEC_LOGIC',
        'incw adds a multiple of the vector length to a general register, cntd moves one into '
        'it, and rdffr and setffr move the first-fault register: none is a bitwise operation '
        'on vector registers'),
    Row('defect', 'opcode', 'GEN_OP_VEC_(ADD|MUL|LOGIC)', 'GEN_OP_VEC_(ADD|MUL|LOGIC)',
        'GEN_OP_INT_ADD|GEN_OP_INT_MUL|GEN_OP_AND|GEN_OP_OR|GEN_OP_XOR|GEN_OP_FP_ADD',
        'an operation on vector registers is the vector class of what it does; the golden '
        'gives the vector add, mul, bic, orr of an immediate, eorbt and fadda the scalar '
        'class of their mnemonic'),
    Row('choice', 'opcode', 'GEN_OP_VEC_ADD', 'GEN_OP_VEC_ADD', 'GEN_OP_VEC_SHUF',
        'a saturating narrow computes each element and is a vector word with no class of its '
        'own: the nearest vector class (T1), no permute'),
    Row('choice', 'opcode', 'GEN_OP_VEC_SUB', 'GEN_OP_VEC_SUB', 'GEN_OP_VEC_LOGIC',
        'a vector compare is a vector word with no class of its own and takes the subtract a '
        'compare is (T1)'),
    Row('defect', 'opcode', 'GEN_OP_VEC_MOV', 'GEN_OP_VEC_MOV',
        'GEN_OP_VEC_LOGIC|GEN_OP_VEC_SHUF',
        'ptrue writes a constant pattern into a predicate and index a series into a vector: '
        'moves of a constant, neither a bitwise operation nor a permute'),
    Row('defect', 'opcode', 'GEN_OP_VEC_SHUF', 'GEN_OP_VEC_SHUF',
        'GEN_OP_VEC_MOV|GEN_OP_VEC_LOGIC',
        'reference.rst: an element insert or extract and a blend are VEC_SHUF; the golden '
        'gives umov, ins and sel the move or logic class'),
    Row('choice', 'opcode', 'GEN_OP_VEC_PREFETCH', 'GEN_OP_VEC_PREFETCH', 'GEN_OP_PREFETCH',
        'an SVE prefetch is governed by a predicate, element by element: the vector class'),
    # the instruction flags and the immediate
    Row('defect', 'flags', ANY, 'CST_INSN_FLAG_HAS_IMM', NOTHING,
        'the golden carries no immediate for the amount of a shifted or extended register, a '
        'conditional compare\'s flags, svc\'s number, an FP or vector constant and the SVE '
        'counts and offsets; the encoding holds one'),
    Row('defect', 'flags', 'GEN_OP_FENCE|GEN_OP_CACHE_FLUSH', 'CST_INSN_FLAG_ATOMIC', NOTHING,
        'reference.rst gives every fence and cache-line flush the atomic flag; the golden\'s '
        'trace leaves it off dmb, dsb, isb, dc cvau and ic ivau'),
    Row('defect', 'flags', ANY, 'CST_INSN_FLAG_VEC|CST_INSN_FLAG_LANE_PARALLEL', NOTHING,
        'the vector flag is on every instruction with a vector or predicate register operand '
        'and the lane-parallel one where each lane of the result is of the same lane of the '
        'sources (03 P1); the golden leaves them off FP-register forms and several vector '
        'ones'),
    Row('choice', 'flags', ANY, NOTHING, 'CST_INSN_FLAG_LANE_PARALLEL',
        'lane j of the result is of lane j of every source only where the operation works '
        'element by element on operands of one layout and writes a vector register (format '
        '§3): a reduction, a table lookup, a permute and a load or store of structures are '
        'not; the golden sets the flag on them'),
    Row('choice', 'flags', 'GEN_OP_INT_ADD|GEN_OP_STORE', NOTHING, 'CST_INSN_FLAG_BRANCH_COND',
        'a memory copy or set has the self-loop kind, which carries no conditional flag '
        '(02 §2)'),
    Row('choice', 'imm', 'GEN_OP_BITMANIP', r'\d+', r'\d+',
        'a bit-field move states immr, the rotate its encoding holds; the golden states the '
        'shift amount of the alias its decoder prints'),
    # PLAN 03 §P1: "bits index src[], then load positions, then imm"
    Row('choice', 'imm', 'GEN_OP_MOV', ANY, r'\d+',
        'the immediate of movk is its sixteen bits in their place; the golden states the '
        'field'),
    Row('choice', 'imm', 'GEN_OP_BRANCH', r'\d+', r'-?\d+',
        'a test-and-branch\'s immediate is the number of the bit it tests, and its offset is '
        'in the static target the branch carries; the golden states the offset'),
    # the memory positions
    Row('defect', 'loads|stores', A64_ATOMIC, '1', '0',
        'an atomic read-modify-write, a swap and a compare-and-swap load and store one datum '
        '(02 §1.5); the golden states no position for them'),
    Row('choice', 'loads', 'GEN_OP_STORE', '0', '1',
        'a store-exclusive reads no memory; the golden states the load of the emulator\'s '
        'compare-and-swap (02 §1.1: nothing the emulator does to implement an instruction is '
        'an operand)'),
    Row('defect', 'loads|stores', 'GEN_OP_VEC_LOAD|GEN_OP_VEC_STORE|GEN_OP_VEC_PREFETCH',
        r'\d+', '0',
        'an SVE load, store or prefetch accesses memory element by element, and the positions '
        'are the most it may perform, up to the wire\'s room (02a §1); the golden states none'),
    Row('choice', 'loads', 'GEN_OP_LOAD|GEN_OP_STORE', '1', '0',
        'MTE tag storage is no data memory, and a tag load or store reaches it at an '
        'address: ldg, stg, st2g and dc gva state one position there, which moves no datum, '
        'as an operation by address does (02a §1); the golden states none'),
    Row('defect', 'stores', 'GEN_OP_STORE', '1', '32|64',
        'a block zero is one block-sized store (02 §1.2); the golden states the positions '
        'its emulator stored the block in, 32 or 64'),
    # the registers
    Row('choice', 'dsts', ANY, NOTHING, 'REG_PC',
        'a branch\'s write of the PC is its resolved target and a trap\'s redirect is the '
        'trap\'s; the golden names REG_PC where the emulator ends a block (02 §1.1)'),
    # PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote)
    # are recorded as the syscall's destinations"
    Row('choice', 'dsts', 'GEN_OP_SYSCALL', 'REG_GPR0', NOTHING,
        'in user mode the register the OS answers a system call in is the call\'s '
        'destination; the golden names none'),
    Row('choice', 'srcs', 'GEN_OP_BRANCH', NOTHING, 'REG_PC',
        'a direct branch\'s target is the static target its template carries, and the PC is a '
        'source only of the link value a call writes; the golden lists it on every '
        'PC-relative branch'),
    Row('choice', 'dsts', 'GEN_OP_FP_.*|GEN_OP_VEC_.*', NOTHING, 'REG_FCSR',
        'the accumulated exception flags are the bound of 01 §3.10, not a write of every FP '
        'instruction (02 §1.3)'),
    Row('choice', 'srcs|dsts', ANY, 'REG_ZERO', NOTHING,
        'the zero register is a real register: a read or a write of it is recorded (02 §1.1)'),
    Row('defect', r'dst_dep:.*', ANY, 'REG_ZERO', NOTHING,
        'the golden leaves xzr out of what a result depends on'),
    # PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register the
    # architecture names, so a read or write of it is recorded"
    Row('choice', r'(store_data|load_addr|store_addr)_dep:.*', ANY, 'REG_ZERO', NOTHING,
        'an instruction that states the zero register as a source names it in every row of '
        'the map it writes (maintainer, 2026-11-25)'),
    Row('choice', 'srcs|dsts|' + A64_MAP, ANY, 'REG_SYS', NOTHING,
        'a pointer authentication reads its key, and irg and the tag instructions read the '
        'tag-generation controls and irg writes its seed: system registers software writes '
        'at any time, so a dependency on the last writer is real (02 §1.1)'),
    Row('defect', 'srcs|dsts|' + A64_MAP, 'GEN_OP_MOV',
        'REG_FCSR|REG_TLS|REG_VCTRL|REG_CTRL|' + GPR, NOTHING,
        'mrs and msr move between a general register and a system register: FPCR and FPSR '
        'under the FP control\'s id, TPIDR_EL0 the thread pointer, the registers that '
        'configure the system under the control id; the golden states neither the register '
        'nor the dependency'),
    # PLAN 02 §2: "**Exception return:** `eret`, `sret`, `mret`, `iret`, `sysret`, `sysexit`."
    Row('choice', 'kind', 'GEN_OP_RET', 'BRANCH_ERET', 'BRANCH_INDIRECT',
        'an exception return is its own kind (02 §2); the golden has no flavour for it'),
    Row('choice', 'flags', 'GEN_OP_RET', NOTHING, 'CST_INSN_FLAG_RETURN',
        'eret returns from no call: the return flag is the architected hint of a function '
        'return (02 §2), and the golden\'s one flavour gives it to both'),
    Row('defect', 'dsts', 'GEN_OP_RET', 'REG_FLAGS|REG_SP', NOTHING,
        'eret restores the flags from the saved status and leaves the handler\'s stack '
        'pointer for that of the level it returns to; the golden lists no destination'),
    Row('defect', 'srcs', 'GEN_OP_RET', 'REG_SP|REG_SYS', NOTHING,
        'eret takes the PC from ELR and the state from SPSR, and the handler\'s stack '
        'pointer it leaves is kept for the next entry; the golden lists no source'),
    # PLAN 02 §3.2: "its own architectural writes (x86 `SYSCALL` writes RCX and R11) are its
    # destinations in either mode"
    Row('defect', 'srcs', 'GEN_OP_SYSCALL', 'REG_FLAGS|REG_PC|REG_SP|REG_SYS', NOTHING,
        'an exception the instruction takes saves its address in ELR and the flags with the '
        'rest of the state in SPSR, and keeps the stack pointer of the level it leaves; the '
        'golden lists no source'),
    Row('defect', 'dsts', 'GEN_OP_SYSCALL', 'REG_SP|REG_SYS', NOTHING,
        'svc writes ELR, SPSR and ESR of the level it is taken to and takes that level\'s '
        'stack pointer (02 §3.2); the golden names REG_PC alone'),
    Row('defect', 'opcode', 'GEN_OP_FENCE', 'GEN_OP_FENCE', 'GEN_OP_NOP',
        'csdb is the barrier that consumption of speculative data ends at, a fence; the '
        'golden reads the hint space as no operation'),
    Row('defect', 'srcs|dsts', 'GEN_OP_BITMANIP', 'REG_LR|REG_SP', NOTHING,
        'the pointer authentications of the hint space name their registers by the encoding: '
        'paciasp and autiasp sign and check the link register with the stack pointer as the '
        'modifier, and xpaclri strips the link register; the golden states no operand for '
        'them'),
    Row('defect', r'dst_dep:.*', 'GEN_OP_FP_MOV|GEN_OP_FP_CVT', A64_VEC + '|' + GPR, NOTHING,
        'a move or conversion between a general and an FP register depends on its source; '
        'the golden lists the source and leaves it out of the map'),
    # PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge) names the old
    # value as a read"
    Row('choice', 'srcs|dst_dep:' + A64_VEC, 'GEN_OP_FP_.*', A64_VEC, NOTHING,
        'a scalar FP result keeps the lanes above it of the register it is merged into where '
        'FPCR.NEP is set when the instruction executes: on a processor with FEAT_AFP that '
        'register is a source the result depends on, whatever the bit is at translation '
        '(02a §1); the golden states the merge under neither value of the bit'),
    Row('defect', 'srcs|dst_dep:' + A64_VEC, 'GEN_OP_FP_MOV', 'REG_FCSR', NOTHING,
        'fabs and fneg read the FP control on such a processor: FPCR.NEP says whether the '
        'result is merged and FPCR.AH whether a NaN\'s sign changes; the golden states it '
        'for arithmetic alone'),
    Row('choice', 'srcs|dsts|' + A64_MAP, 'GEN_OP_INT_ADD|GEN_OP_STORE', 'REG_FLAGS', NOTHING,
        'a memory copy or set writes NZCV in its prologue and reads it after: the flags say '
        'which of the two algorithms the registers are in'),
    Row('defect', r'dst_dep:' + GPR, 'GEN_OP_BRANCH', NOTHING, GPR,
        'the link value is the address after the instruction and does not depend on the '
        'register the target comes from'),
    Row('choice', 'srcs|dsts|' + A64_MAP, A64_SVE, 'REG_VCTRL|' + A64_PRED, NOTHING,
        'an SVE instruction reads the vector length and the first-fault register that decide '
        'how many elements it processes (02 §1.3) and the predicate that governs it, and a '
        'first-fault load and setffr write the first-fault register; the golden states none'),
    Row('defect', 'srcs|dsts|' + A64_MAP, 'GEN_OP_VEC_.*', A64_VEC + '|' + GPR, NOTHING,
        'a write that keeps part of a register reads its old value (02a §1: an element '
        'insert, a merging form), a table lookup reads its table, and an SVE load, store or '
        'prefetch names its registers; the golden states none of these'),
    Row('defect', 'srcs|dst_dep:.*', 'GEN_OP_VEC_.*', NOTHING, A64_VEC,
        'the golden lists the destination of a vector instruction that writes it whole (add, '
        'mul, a compare, tbl, sel) as a source'),
    # the dependency map
    Row('defect', A64_MAP, ANY, 'imm', NOTHING,
        'the wire gives the immediate a bit in every mask (format §3); the golden does not '
        'set it'),
    Row('defect', DEPENDS, A64_ATOMIC, 'load0', GPR,
        'an atomic read-modify-write, a swap and a compare-and-swap return the datum they '
        'load and store what they compute from it; the golden states the register from the '
        'operands and no load'),
    Row('choice', r'dst_dep:' + GPR, 'GEN_OP_LOAD', 'load0', GPR,
        'the register a tag load fills depends on the tag at the position it states, whose '
        'address is formed from the base; the golden names the base and no position'),
    Row('choice', DEPENDS, 'GEN_OP_STORE', GPR, 'load0',
        'a store-exclusive\'s status follows from the reservation on its address and its data '
        'from its register, not from a load it does not perform (02 §1.1)'),
    Row('defect', r'store_data_dep:\d+', 'GEN_OP_INT_ADD|GEN_OP_STORE', 'load0', NOTHING,
        'a memory copy stores the datum it loads; the golden leaves the load out'),
    Row('defect', r'(load_addr|store_addr)_dep:\d+', 'GEN_OP_INT_ADD|GEN_OP_STORE', GPR,
        NOTHING,
        'a memory copy or set forms its addresses from the pointer and the count; the golden '
        'leaves the count out'),
    Row('defect', r'dst_dep:' + GPR, 'GEN_OP_INT_ADD|GEN_OP_STORE', NOTHING, GPR,
        'the golden\'s map gives each register a memory copy writes all of its operands; the '
        'source pointer does not feed the destination pointer'),
]

MIPS_CC = r'REG_PRED\d'
MIPS_OPERAND = GPR + r'|REG_VEC\d+|' + MIPS_CC

GOLDEN_MIPS = GOLDEN_COMMON + [
    # the opcode class
    Row('choice', 'opcode', 'GEN_OP_SHL', 'GEN_OP_SHL', 'GEN_OP_NOP',
        'the opcode is the word of the decode rule: nop is the sll of $zero it is encoded as, '
        'and an idiom is not treated specially (02 §1.1, 04 §2.1)'),
    Row('choice', 'opcode', 'GEN_OP_BRANCH', 'GEN_OP_BRANCH', 'GEN_OP_RET',
        'a MIPS return is the jr of $ra the architected hint names, a branch carrying the '
        'return flag; the golden gives it a class of its own (02 §2, 04 §2.1)'),
    Row('choice', 'opcode', 'GEN_OP_CMP', 'GEN_OP_CMP', 'GEN_OP_SYSCALL',
        'a conditional trap is the comparison it computes; that it traps is its kind, the '
        'syscall kind with the conditional flag (02 §2)'),
    Row('choice', 'opcode', 'GEN_OP_OR', 'GEN_OP_OR', 'GEN_OP_NOT',
        'nor is the or its decode rule names, complemented; `not` is a decoder\'s alias of '
        'the nor with $zero'),
    # the registers
    Row('choice', 'dsts', ANY, NOTHING, 'REG_PC',
        'a branch\'s write of the PC is its resolved target and a trap\'s redirect is the '
        'trap\'s; the golden names REG_PC where the emulator ends a block (02 §1.1)'),
    # PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote)
    # are recorded as the syscall's destinations"
    Row('choice', 'dsts', 'GEN_OP_SYSCALL', 'REG_GPR(2|7)', NOTHING,
        'in user mode the registers the OS changed are the syscall\'s destinations: $v0, its '
        'result, and $a3, its error flag'),
    Row('choice', 'srcs', 'GEN_OP_BRANCH', NOTHING, 'REG_PC',
        'a direct branch\'s target is the static target its template carries, and the PC is a '
        'source only of the link value a call writes; the golden lists it on every '
        'PC-relative branch'),
    Row('defect', 'srcs', 'GEN_OP_BRANCH', GPR, NOTHING,
        'a branch that compares a register with itself reads it all the same; the golden '
        'lists no register for it'),
    Row('choice', 'srcs|dsts', 'GEN_OP_FP_CMP|GEN_OP_BRANCH|GEN_OP_CMOV', MIPS_CC, 'REG_FCSR',
        'an FP condition code is a predicate register of its number, which a compare writes '
        'and a branch or a conditional move reads; the golden names the whole control '
        'register (04 §3.2)'),
    Row('defect', 'srcs', 'GEN_OP_CMOV', GPR + r'|REG_VEC\d+', NOTHING,
        'a conditional move that does not move keeps its destination: the old value is a '
        'source, as both sources of a conditional move are (04 §2.1); the golden leaves it '
        'out'),
    Row('defect', r'dst_dep:.*', 'GEN_OP_CMOV', MIPS_OPERAND, NOTHING,
        'what a conditional move leaves in its destination depends on the operand it moves, '
        'on the value it keeps where it does not, and on what its condition is taken of '
        '(04 §2.1); the golden\'s map names one operand'),
    Row('defect', 'srcs|dsts|dst_dep:.*', 'GEN_OP_MOV', 'REG_FCSR|' + MIPS_CC, NOTHING,
        'cfc1 reads and ctc1 writes the FP control register and, with it, the condition '
        'codes it holds; the golden states neither'),
    Row('defect', 'srcs|dst_dep:.*', 'GEN_OP_MOV', 'REG_TLS', NOTHING,
        'rdhwr $29 reads the thread pointer; the golden states no source for it'),
    # the system instructions
    Row('defect', 'srcs|dsts|dst_dep:.*', 'GEN_OP_MOV', 'REG_SYS', NOTHING,
        'mfc0 reads and mtc0 writes the coprocessor 0 register it names, and di and ei the '
        'status register; the golden names REG_PC as written, or nothing'),
    Row('defect', 'dsts', 'GEN_OP_MOV', 'REG_TLS', NOTHING,
        'mtc0 to UserLocal writes the thread pointer; the golden names REG_PC'),
    Row('defect', 'opcode', 'GEN_OP_MOV|GEN_OP_TLB_FLUSH', 'GEN_OP_MOV|GEN_OP_TLB_FLUSH',
        'GEN_OP_UNKNOWN',
        'di and ei move the status register to rt and change its interrupt enable, and tlbp, '
        'tlbr, tlbwi and tlbwr maintain the TLB; the golden has no class for them'),
    Row('defect', 'srcs|dsts', 'GEN_OP_TLB_FLUSH|GEN_OP_RET', 'REG_SYS', NOTHING,
        'the TLB instructions read and write EntryHi, EntryLo, Index and their kin, and eret '
        'reads EPC and Status and clears the exception level; the golden lists no operand'),
    # PLAN 02 §3.2: "its own architectural writes (x86 `SYSCALL` writes RCX and R11) are its
    # destinations in either mode"
    Row('defect', 'srcs', 'GEN_OP_SYSCALL|GEN_OP_CMP', 'REG_PC|REG_SYS', NOTHING,
        'a system call, a break and a trap that is taken read their own address, which goes '
        'to EPC, and the Status whose exception level they set; the golden lists neither'),
    Row('defect', 'dsts', 'GEN_OP_SYSCALL|GEN_OP_CMP', 'REG_SYS', NOTHING,
        'a system call, a break and a trap that is taken write EPC, Cause and Status '
        '(02 §3.2); the golden names REG_PC alone'),
    Row('defect', 'opcode', 'GEN_OP_FENCE', 'GEN_OP_FENCE', 'GEN_OP_NOP',
        'ehb is the barrier execution hazards are cleared at, a fence; the golden reads the '
        'shift of $zero its encoding is taken from'),
    Row('defect', 'flags', 'GEN_OP_FENCE', NOTHING, 'CST_INSN_FLAG_HAS_IMM',
        'ehb holds no immediate: the 3 in the shift amount\'s field is what names it; the '
        'golden, reading a shift, carries it'),
    Row('defect', 'srcs|dsts', 'GEN_OP_FENCE', NOTHING, 'REG_ZERO',
        'ehb names no register: the fields the golden reads $zero from are zero by the '
        'encoding'),
    Row('defect', 'dst_dep:REG_ACC0', 'GEN_OP_INT_MADD', NOTHING, 'REG_ACCHI0',
        'the low word of a multiply-accumulate takes no carry from the high one: LO is of '
        'LO and the two operands; the golden names HI in it'),
    # PLAN 02 §2: "**Exception return:** `eret`, `sret`, `mret`, `iret`, `sysret`, `sysexit`."
    Row('choice', 'kind', 'GEN_OP_RET', 'BRANCH_ERET', 'BRANCH_INDIRECT',
        'an exception return is its own kind (02 §2); the golden has no flavour for it'),
    Row('choice', 'flags', 'GEN_OP_RET', NOTHING, 'CST_INSN_FLAG_RETURN',
        'eret returns from no call: the return flag is the architected hint of a function '
        'return (02 §2), and the golden\'s one flavour gives it to both'),
    Row('defect', 'flags', 'GEN_OP_TLB_FLUSH|GEN_OP_CACHE_FLUSH',
        'CST_INSN_FLAG_ATOMIC|CST_INSN_FLAG_HAS_IMM', NOTHING,
        'reference.rst gives a TLB flush and a cache flush the atomic flag always, and cache '
        'holds its operation in the encoding; the golden\'s trace states neither'),
    Row('defect', 'srcs|dst_dep:.*', 'GEN_OP_MOV', NOTHING, 'REG_ZERO',
        'lui has no source register: the field the golden reads $zero from is zero by the '
        'encoding'),
    Row('defect', 'srcs', 'GEN_OP_FP_.*', 'REG_FCSR', NOTHING,
        'FP arithmetic that rounds by the dynamic mode reads the FP control register, MIPS '
        'FCSR.RM (02 §1.3); the golden lists it on no FP instruction'),
    Row('defect', r'dst_dep:.*', 'GEN_OP_FP_.*', 'REG_FCSR', NOTHING,
        'a result rounded by the dynamic mode depends on the FP control register it reads '
        '(02 §1.3)'),
    # the zero register
    Row('choice', 'srcs|dsts', ANY, 'REG_ZERO', NOTHING,
        'the zero register is a real register: a read or a write of it is recorded (02 §1.1)'),
    # PLAN 04 §3.10: "`HAS_DEP_BLOCK` when any dep bit is set, `SYSTEM` from `t.system`"
    Row('choice', r'dst_dep:REG_ZERO', ANY, ANY, NOTHING,
        'a destination that is $zero depends on nothing, here as in the golden; where it is '
        'the only row of its instruction (a nop) no bit is set and no block is written, which '
        'reads as every source, and the golden writes the empty row'),
    Row('defect', r'dst_dep:.*', ANY, 'REG_ZERO', NOTHING,
        'the golden leaves $zero out of what a result depends on, where it lists it as a '
        'source and where, on a branch, it does not'),
    # PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register the
    # architecture names, so a read or write of it is recorded"
    Row('choice', r'(store_data|load_addr|store_addr)_dep:.*', ANY, 'REG_ZERO', NOTHING,
        'an instruction that states the zero register as a source names it in every row of '
        'the map it writes: the datum of a store of $zero, which the golden leaves out, and '
        'the store\'s address with it, since which rows it feeds is not told apart and '
        'naming it is always right (maintainer, 2026-11-25)'),
    # immediates and the link value
    Row('defect', r'\w+_dep:.*', ANY, 'imm', NOTHING,
        'the wire gives the immediate a bit in every mask (format §3); the golden does not '
        'set it'),
    Row('choice', 'imm', 'GEN_OP_MOV', ANY, ANY,
        'lui\'s immediate is the value it moves, its field shifted left by sixteen; the '
        'golden carries the field'),
    Row('defect', r'dst_dep:' + GPR, 'GEN_OP_BRANCH', NOTHING, GPR,
        'the link value is the address after the delay slot: it does not depend on the '
        'register the target comes from'),
    # the flags
    Row('choice', 'flags', 'GEN_OP_BRANCH', NOTHING, 'CST_INSN_FLAG_BRANCH_COND',
        'b and bal are the unconditional branch and call the architecture names, the beq of '
        '$zero and $zero and the bgezal of $zero: neither is conditional; the golden flags '
        'each'),
    Row('defect', 'flags', 'GEN_OP_BRANCH|GEN_OP_PREFETCH', 'CST_INSN_FLAG_HAS_IMM',
        'CST_INSN_FLAG_HAS_IMM',
        'the golden carries no immediate for bc1t, bc1f and pref, whose encodings hold one, '
        'and flags one on jr and jalr, whose encodings hold none'),
    Row('defect', 'flags', 'GEN_OP_CMP|GEN_OP_SYSCALL|GEN_OP_FENCE|GEN_OP_BITMANIP',
        'CST_INSN_FLAG_HAS_IMM', NOTHING,
        'the golden carries no immediate for the code of a trap, a break and a system call, '
        'the type of a sync and the constant of a DSP replicate or extract; the encoding '
        'holds one'),
    Row('defect', 'flags', ANY, 'CST_INSN_FLAG_VEC|CST_INSN_FLAG_LANE_PARALLEL', NOTHING,
        'the vector flag is on every instruction with a vector or predicate register operand '
        'and the lane-parallel one where each lane of the result is of the same lane of the '
        'sources (03 P1): an FP register is the low element of the vector register of its '
        'number and an FP condition code a predicate; the golden sets neither flag'),
    Row('choice', 'flags', 'GEN_OP_CMP', 'CST_INSN_FLAG_BRANCH_COND', NOTHING,
        'a conditional trap carries the conditional flag on its syscall kind (02 §2); the '
        'golden\'s kind has no flag'),
    Row('defect', 'flags', 'GEN_OP_FENCE', 'CST_INSN_FLAG_ATOMIC', NOTHING,
        'reference.rst gives every fence the atomic flag; the golden\'s trace leaves it off '
        'sync'),
    # the memory positions
    Row('choice', 'loads', 'GEN_OP_STORE', '0', '1',
        'a store-conditional reads no memory; the golden states the load of the emulator\'s '
        'compare-and-swap (02 §1.1: nothing the emulator does to implement an instruction is '
        'an operand)'),
    Row('choice', DEPENDS, 'GEN_OP_STORE', GPR, 'load0',
        'a store-conditional\'s status follows from the reservation on its address and its '
        'data from rt, not from a load it does not perform (02 §1.1)'),
    Row('defect', r'dst_dep:' + GPR, 'GEN_OP_LOAD', 'load0', GPR,
        'the register a load-linked fills takes the datum it loads; the golden names the base '
        'its address is formed from'),
    Row('defect', 'loads', 'GEN_OP_LOAD', '1', '2',
        'lwl and lwr are one access each, of the bytes of the word their address selects; '
        'the golden states two loads'),
    Row('defect', r'dst_dep:.*', 'GEN_OP_LOAD', 'load0', 'load1',
        'the register a lwl or lwr merges into takes the bytes of its one load; the golden '
        'names the second of its two'),
    Row('defect', 'stores', 'GEN_OP_STORE', '1', '4',
        'swl and swr are one store each, of the bytes of the word their address selects; '
        'the golden states a store for each byte the emulator writes'),
]

GOLDEN_ROWS = {'riscv64': GOLDEN_RISCV, 'x86_64': GOLDEN_X86, 'aarch64': GOLDEN_A64,
               'mipsel': GOLDEN_MIPS}


# --- Spike's commit log --------------------------------------------------------------------------

# A commit line: the hart, the privilege the instruction ran at, its PC, its word, and what it
# wrote and touched.
SPIKE_LINE = re.compile(r'core\s+(\d+): (\d) 0x([0-9a-f]+) \(0x([0-9a-f]+)\)(.*)')
# The vector configuration an instruction ran under, which Spike puts before what it wrote:
# e<element width> m<group multiplier> l<vl>.
SPIKE_SHAPE = re.compile(r'e\d+|mf?\d+|l\d+')
SPIKE_REGISTER = re.compile(r'[xfv]\d+|c\d+_\w+')

# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`;
# the architected `SP`, `LR`, frame pointer → their singletons)"
# RISC-V's registers in the trace's names, whichever source prints them: the integer registers
# by number, and the CSRs the tracer's register map gives an id of their own, by CSR number.
RISCV_GPR = {0: 'REG_ZERO', 1: 'REG_LR', 2: 'REG_SP', 8: 'REG_FP_REG'}
# PLAN 04 §3.2: "RISC-V `vstart → REG_VSTART`, `vcsr`/MSACSR → `REG_VCSR`, every other `SYS →
# REG_SYS`."
SPIKE_CSR = {0x001: 'REG_FCSR', 0x002: 'REG_FCSR', 0x003: 'REG_FCSR', 0x008: 'REG_VSTART',
             0x009: 'REG_VCSR', 0x00a: 'REG_VCSR', 0x00f: 'REG_VCSR', 0x100: 'REG_FLAGS',
             0x300: 'REG_FLAGS', 0xc20: 'REG_VCTRL', 0xc21: 'REG_VCTRL'}


def spike_register(token):
    if token[0] == 'c':
        return SPIKE_CSR.get(int(token[1:].split('_')[0]), 'REG_SYS')
    number = int(token[1:])
    if token[0] == 'x':
        return RISCV_GPR.get(number, 'REG_GPR%d' % number)
    return ('REG_FPR%d' if token[0] == 'f' else 'REG_VEC%d') % number


# PLAN validation §1: "correct path: the committed instruction stream with register writes,
# memory accesses and CSR reads"
def spike_step(pc, word, tokens):
    """One commit line as a step.  A register is followed by its value; `mem` by an address,
    and for a store by the datum, printed as wide as the access."""
    writes, loads, stores, at = [], [], [], 0
    while at < len(tokens):
        token = tokens[at]
        if token == 'mem' and at + 2 < len(tokens) and tokens[at + 2].startswith('0x'):
            datum = tokens[at + 2]
            stores.append((int(tokens[at + 1], 16), (len(datum) - 2) // 2, int(datum, 16)))
            at += 3
        elif token == 'mem' and at + 1 < len(tokens):
            loads.append((int(tokens[at + 1], 16), None))
            at += 2
        elif SPIKE_REGISTER.fullmatch(token) and at + 1 < len(tokens):
            writes.append((spike_register(token), int(tokens[at + 1], 16)))
            at += 2
        elif SPIKE_SHAPE.fullmatch(token):
            at += 1
        else:
            raise Failure('Spike\'s log has a token the reader does not know at 0x%x: %s'
                          % (pc, token))
    return Step(pc=pc, word=word, size=4 if word & 3 == 3 else 2, opcode=None, kind=None,
                writes=writes, loads=loads, stores=stores, went=None, taken=None)


def spike_steps(lines):
    """(0, Step) of each user-mode line of Spike's commit log, a line behind the text: where
    control went after an instruction is the PC of the next one."""
    harts, before = set(), None
    for line in lines:
        found = SPIKE_LINE.match(line)
        if found and found.group(2) == '0':
            harts.add(found.group(1))
            step = spike_step(int(found.group(3), 16), int(found.group(4), 16),
                              found.group(5).split())
            if before is not None:
                yield 0, before._replace(went=step.pc)
            before = step
    if len(harts) != 1:
        raise Failure('the log holds the user-mode commits of %d harts: is this spike '
                      '--log-commits output of one hart?' % len(harts))
    yield 0, before


def read_spike(lines):
    """The one stream of Spike's commit log (spike -l --log-commits): its user-mode lines, in
    order.  The lines of other privileges are the proxy kernel's own."""
    return Content(None, spike_steps(lines))


# The recorded differences from Spike's commit log, each adjudicated from the plan and the
# architecture.
SPIKE_RISCV = [
    Row('silent', 'stream', 'GEN_OP_SYSCALL', 'present', NOTHING,
        'Spike\'s commit log lists the instructions that committed, and an environment call '
        'traps; the trace records it as the instruction that retired, with the registers the '
        'OS changed (02 §3.2)'),
    Row('choice', 'writes', ANY, 'REG_ZERO=0x0', NOTHING,
        'the zero register is a real register: a write of it is recorded (02 §1.1)'),
    Row('choice', 'writes', ANY, 'REG_FLAGS', NOTHING,
        'an instruction that changes FP or vector state sets mstatus.FS or VS to Dirty, and '
        'every architectural write is a destination (02 §1.1); Spike logs no write of mstatus '
        'for it'),
    Row('choice', 'writes', 'GEN_OP_VEC_.*', r'REG_VEC\d+=0x[0-9a-f]+', NOTHING,
        'the destinations are every register the instruction may write, each with its value '
        'after the instruction: the whole of a group under any vtype, and a register whose '
        'elements were all masked off (02 §1.1); Spike logs a register where it wrote an '
        'element'),
    Row('choice', 'writes', 'GEN_OP_MOV', r'REG_VCTRL=0x[0-9a-f]+', NOTHING,
        'vsetvli and its kin write vl and vtype, and every architectural write is a '
        'destination (02 §1.1); Spike logs the one whose value changed'),
    Row('choice', 'writes', ANY, NOTHING, 'REG_VSTART=0x0',
        'the reset of vstart by a vector instruction is the bound of 01 §3.10 (02 §1.3)'),
    Row('choice', 'writes', 'GEN_OP_FP_.*|GEN_OP_VEC_.*', NOTHING, 'REG_FCSR',
        'the accumulated exception flags are the bound of 01 §3.10, not a write of every FP '
        'instruction (02 §1.3)'),
    Row('choice', 'loads', 'GEN_OP_PREFETCH', r'\d+:0x[0-9a-f]+', NOTHING,
        'a software prefetch carries a synthesized effective address (02 §1.2); it reads no '
        'memory, and Spike logs none'),
    # PLAN 02 §1.2: "A block zero (DC ZVA, CBO.ZERO) is one block-sized store."
    Row('choice', 'stores', 'GEN_OP_STORE', r'\d+:0x[0-9a-f]+/64=0x0', NOTHING,
        'a block zero is one block-sized store (02 §1.2); Spike clears cbo.zero\'s block in '
        'its own memory and logs no write for it'),
]

# --- gem5's execution trace ----------------------------------------------------------------------

# PLAN validation §1: "the micro-op view of what a real out-of-order core reads and writes"
# A line of the trace (--debug-flags=ExecAll): the tick, the CPU and the thread, the PC, and
# after it `[@symbol][.micro-op] : disassembly : class : D=<result> A=<address> flags=(...)`,
# the disassembly of an x86 micro-op behind the name of its instruction.  The line that only
# heads the micro-ops of an instruction ends at its disassembly.
GEM5_LINE = re.compile(r'\s*(\d+): (\S+: A\d+ T\d+) : 0x([0-9a-f]+)(.*\s:\s.*)')
# A register write, which gem5 prints beside the trace where the flag of the register's class
# is on (--debug-flags=ExecAll,IntRegs,CCRegs): the tick, the class, the register as the
# instruction names it, its number in its class once the machine's mode has chosen among the
# registers of that name, and the value.
# PLAN validation §3: "PIN, Spike and gem5 need their own setup (a reader per source's trace
# format, the same binary and inputs, the pins of 01 §3.9)"
GEM5_SET = re.compile(r'\s*(\d+): \S+: Setting (\w+) register (\S+) \((\d+)\) to (\w+)\.')
GEM5_X = ('zero ra sp gp tp t0 t1 t2 s0 s1 a0 a1 a2 a3 a4 a5 a6 a7 s2 s3 s4 s5 s6 s7 s8 s9 s10 '
          's11 t3 t4 t5 t6').split()
GEM5_F = ('ft0 ft1 ft2 ft3 ft4 ft5 ft6 ft7 fs0 fs1 fa0 fa1 fa2 fa3 fa4 fa5 fa6 fa7 fs2 fs3 fs4 '
          'fs5 fs6 fs7 fs8 fs9 fs10 fs11 ft8 ft9 ft10 ft11').split()
# The register a line's result is of, where the disassembly does not print it first: a
# compressed indirect call prints the register it jumps through, and links ra.
GEM5_UNPRINTED = {'c_jalr': 'ra'}


# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`;
# the architected `SP`, `LR`, frame pointer → their singletons)"
def gem5_register(name):
    """The trace's name of a scalar register as gem5 prints it; None for anything else."""
    if name in GEM5_X:
        return RISCV_GPR.get(GEM5_X.index(name), 'REG_GPR%d' % GEM5_X.index(name))
    return 'REG_FPR%d' % GEM5_F.index(name) if name in GEM5_F else None


# PLAN validation §3: "access addresses and sizes, values where both carry them, branch
# direction and target"
def gem5_stated(pc, results):
    """(the flags, the result, the address) of one line, read off its last field; None for
    what the line does not give."""
    flags = re.search(r'flags=\((.*?)\)', results)
    if not flags:
        raise Failure('gem5\'s trace has a line without its flags at 0x%x: is this '
                      '--debug-flags=ExecAll output?' % pc)
    result, address = (int(found.group(1), 16) if found else None for found in
                       (re.search(r'D=(0x[0-9a-f]+)', results),
                        re.search(r'A=(0x[0-9a-f]+)', results)))
    return set(flags.group(1).split('|')), result, address


# What a RISC-V line states is read by its flags.  Its result is the value of the register
# printed first, the destination; a write of the zero register is not taken from it: its result
# there is the value computed and not the register's.  A store-conditional has its line
# whether it stored or not, and its result says which.  An atomic read-modify-write's line
# gives its load and not its store, and the line of a vector instruction or of one of its
# micro-ops gives whole registers and temporaries: what a line does not give is left unstated.
# gem5 adds a prefetch's offset unsigned, as it prints it, where the architecture's is the
# sign-extended imm[11:5] << 5: the address is normalised to the offset gem5 printed, read
# signed.
# PLAN validation §1: "the referee's workaround table for a Capstone or LLVM defect, in the
# validator's cell for a PIN, Spike or gem5 normalisation"
def gem5_riscv_fold(step, texts, written):
    """One line's facts into the step of its instruction; the fields it leaves unstated.  The
    register lines are not read for RISC-V, and `written` is empty."""
    assert not written
    flags, result, address = gem5_stated(step.pc, texts[-1])
    mnemonic, _, operands = texts[0].partition(' ')
    register = gem5_register(GEM5_UNPRINTED.get(mnemonic, operands.split(',')[0].strip()))
    if 'IsVector' in flags and register is None:
        return {'writes', 'loads', 'stores'}
    if flags & {'IsDataPrefetch', 'IsInstPrefetch'}:
        offset = int(operands.split('(')[0])
        step.loads.append((address - (4096 if offset >= 2048 else 0), None))
        return set()
    if 'IsStoreConditional' in flags:
        step.stores.extend([(address, None, None)] if result == 0 else [])
    elif 'IsStore' in flags:
        step.stores.append((address, None, result))
        return set()
    elif address is not None:
        step.loads.append((address, None))
    if result is not None and register not in (None, 'REG_ZERO'):
        step.writes.append((register, result))
    return {'stores'} if 'IsAtomic' in flags else set()


# x86-64's general registers in the trace's names, by number.
# PLAN 04 §3.2: "the architected `SP`, `LR`, frame pointer → their singletons"
X86_GPR = {4: 'REG_SP', 5: 'REG_FP_REG'}
# gem5 keeps x86's flags in five registers of a class of their own: the status flags in the
# first two, DF in the third, and two that are its microcode's.  The trace has the status
# flags as REG_FLAGS and DF, which no status flag is ordered against, among the system
# registers.
# PLAN 04 §3.2: "`vcsr`/MSACSR → `REG_VCSR`, every other `SYS → REG_SYS`"
GEM5_X86_FLAGS = {0: 'REG_FLAGS', 1: 'REG_FLAGS', 2: 'REG_SYS'}
# A string instruction under a repeat prefix, as gem5 names it: its micro-ops loop.
# PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path alike"
GEM5_X86_REPEATED = re.compile(r'(MOVS|STOS|LODS|CMPS|SCAS|INS|OUTS)_[EN]_')


# What an x86 line states is read by its flags and by the register lines of its tick.  A
# load's line gives its address, and a store's its address and its datum; `cda` only checks
# the address a later micro-op stores to.  A register line is of a general register (those
# past the sixteenth are the microcode's own), whole as the micro-op left it, so the last one
# of an instruction is the register after it; or of a flag register, whose value is a piece of
# the flags and is not read.  CMPS reads two elements in an order the architecture does not
# fix: gem5's micro-ops read the one at rsi first, the trace has the one at rdi first, and the
# two are put in the trace's order.
# PLAN validation §1: "the referee's workaround table for a Capstone or LLVM defect, in the
# validator's cell for a PIN, Spike or gem5 normalisation"
def gem5_x86_fold(step, texts, written):
    """One line's facts into the step of its instruction: `texts` are its fields behind the
    PC (of a micro-op: the instruction's name, the disassembly, the class, the results) and
    `written` the registers logged at its tick, as (class, name, number, value)."""
    flags, result, address = gem5_stated(step.pc, texts[-1])
    if address is not None and 'IsLoad' in flags:
        step.loads.insert(0 if texts[0].startswith('CMPS') else len(step.loads), (address, None))
    elif address is not None and 'IsStore' in flags and texts[-3].split()[0] != 'cda':
        step.stores.append((address, None, result))
    for kind, _, number, value in written:
        name = None
        if kind == 'integer' and number < 16:
            name = X86_GPR.get(number, 'REG_GPR%d' % number)
        elif kind == 'condition_code':
            name, value = GEM5_X86_FLAGS.get(number), None
        if name:
            step.writes[:] = [w for w in step.writes if w[0] != name] + [(name, value)]
    return set()


# AArch64's general registers in the trace's names, by number.
# PLAN 04 §3.2: "the architected `SP`, `LR`, frame pointer → their singletons"
A64_GPR = {29: 'REG_FP_REG', 30: 'REG_LR'}
# gem5 names an AArch64 integer register by a number: x0 to x30 by their own, the stack pointer
# of EL0 and the one the current exception level selects by two more, and the zero register
# and its microcode's temporaries by others.
GEM5_A64_SP = ('integer[38]', 'integer[42]')
GEM5_A64_X = re.compile(r'integer\[(\d|[12]\d|30)\]')
# gem5 keeps N and Z in one register of the flags' class, C in the next and V in the third.
GEM5_A64_NZCV = {0: 30, 1: 29, 2: 28}


# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`;
# the architected `SP`, `LR`, frame pointer → their singletons)"
def gem5_a64_register(name):
    """The trace's name of an AArch64 integer register as a register line names it; None for
    one that is the microcode's own."""
    found = GEM5_A64_X.fullmatch(name)
    if found:
        return A64_GPR.get(int(found.group(1)), 'REG_GPR' + found.group(1))
    return 'REG_SP' if name in GEM5_A64_SP else None


# The micro-ops whose store is not a datum of eight bytes or fewer at an address of its own: a
# pair of X registers is one store of sixteen bytes, of which the line gives the low eight; a
# 128-bit register is stored by two micro-ops, its low half and then its high half, which are
# one access at the address of the first.
GEM5_A64_WIDE = re.compile(r'stp_uop\s+x|strqb')
GEM5_A64_HIGH = re.compile(r'strqt')
# The cache operations by address.  gem5 runs one as a write that moves no data, of the line
# of its cache the address is in, 64 bytes of a system as it comes: the line's address is what
# its trace gives, and the operand's own is known of it above the line's bits.
# PLAN 02a §2: "its effective address as an access with no datum, computed by the emulator from
# the operand it"
GEM5_A64_LINE = re.compile(r'(dc\s+(cvau|cvac|cvap|cvadp|civac|ivac)|ic\s+ivau)\b')
GEM5_A64_IN_LINE = MASK & ~63
# The instruction cache's by address gem5 runs as the write of a system register, with no
# access of its own: the datum of that write is the operand, the address whole.
GEM5_A64_IC = re.compile(r'msr\s+ic_ivau_xt, ')


# What an AArch64 line states is read by its flags and by the register lines of its tick.  A
# load's line gives its address, and a store's its address and its datum; a cache operation
# by address is the access with no datum the trace has among the loads.  An atomic
# read-modify-write has one line, which gives the address it loads from and stores to; of a
# compare-and-swap the line does not say whether it stored, and its stores are left unstated.
# A store-exclusive has its line whether it stored or not, and the status it wrote, the one
# integer register of its tick, says which.  A register line is of a general register or the
# stack pointer, whole as the instruction left it, or of a piece of the flags: an instruction
# that writes the flags writes all three pieces, and they are put together as NZCV has them.
# PLAN validation §1: "the referee's workaround table for a Capstone or LLVM defect, in the
# validator's cell for a PIN, Spike or gem5 normalisation"
def gem5_a64_fold(step, texts, written):
    """One line's facts into the step of its instruction: `texts` are its fields behind the
    PC (the disassembly, the class, the results) and `written` the registers logged at its
    tick, as (class, name, number, value).  The fields it leaves unstated."""
    flags, result, address = gem5_stated(step.pc, texts[-1])
    status = [value for kind, _, _, value in written if kind == 'integer']
    if 'IsAtomic' in flags:
        step.loads.append((address, None))
        step.stores.append((address, None, None))
    elif 'IsStoreConditional' in flags:
        step.stores.extend([(address, None, None)] if status == [0] else [])
    elif 'IsStore' in flags and GEM5_A64_LINE.match(texts[0]):
        step.loads.append((Part(address, GEM5_A64_IN_LINE), None))
    elif GEM5_A64_IC.match(texts[0]):
        step.loads.append((result, None))
    elif 'IsStore' in flags and not GEM5_A64_HIGH.match(texts[0]):
        step.stores.append((address, None, None if GEM5_A64_WIDE.match(texts[0]) else result))
    elif 'IsLoad' in flags:
        step.loads.append((address, None))
    for kind, name, _, value in written:
        name = gem5_a64_register(name) if kind == 'integer' else None
        if name:
            step.writes[:] = [w for w in step.writes if w[0] != name] + [(name, value)]
    pieces = {number: value for kind, _, number, value in written if kind == 'condition_code'}
    if pieces.keys() & GEM5_A64_NZCV.keys():
        if not pieces.keys() >= GEM5_A64_NZCV.keys():
            raise Failure('gem5\'s trace writes a part of the flags at 0x%x' % step.pc)
        nzcv = sum(pieces[number] << at for number, at in GEM5_A64_NZCV.items())
        step.writes[:] = [w for w in step.writes if w[0] != 'REG_FLAGS'] + [('REG_FLAGS', nzcv)]
    return {'stores'} if 'IsAtomic' in flags and texts[0].startswith('cas') else set()


# MIPS's general registers in the trace's names, by number.
# PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`;
# the architected `SP`, `LR`, frame pointer → their singletons)"
MIPS_GPR = {0: 'REG_ZERO', 29: 'REG_SP', 30: 'REG_FP_REG', 31: 'REG_LR'}
# gem5 numbers the accumulators after the 32 general registers, LO before HI; the first is
# MIPS32's own HI and LO.
# PLAN 04 §3.2: "MIPS `HI/LO n → REG_ACCHI{n}/REG_ACC{n}`, `DSPControl → REG_DSPCTRL`"
GEM5_MIPS_HILO = {32: 'REG_ACC0', 33: 'REG_ACCHI0'}
# The loads and stores of the bytes from an address to the edge of its word.
GEM5_MIPS_PARTIAL = ('lwl', 'lwr', 'swl', 'swr')


# What a MIPS line states is read by its flags and by the register lines of its tick.  A
# load's line gives its address, and a store's its address and its datum, the bytes stored.
# Of a load or a store of the bytes from its address to the edge of its word (LWL, LWR, SWL,
# SWR) the line gives the aligned word, its address and of a store the word as the store left
# it: what it accessed is not told from them, and is left unstated.  A store-conditional has
# its line whether it stored or not, and the status it wrote, the one register of its tick,
# says which.  A register line is of a general register or of HI or LO, whole as the
# instruction left it; gem5 logs no write of $zero.
# PLAN validation §1: "the referee's workaround table for a Capstone or LLVM defect, in the
# validator's cell for a PIN, Spike or gem5 normalisation"
def gem5_mips_fold(step, texts, written):
    """One line's facts into the step of its instruction: `texts` are its fields behind the
    PC (the disassembly, the class, the results) and `written` the registers logged at its
    tick, as (class, name, number, value).  The fields it leaves unstated."""
    flags, result, address = gem5_stated(step.pc, texts[-1])
    for kind, _, number, value in written:
        name = None
        if kind == 'integer':
            name = (MIPS_GPR.get(number, 'REG_GPR%d' % number) if number < 32
                    else GEM5_MIPS_HILO.get(number))
        if name:
            step.writes.append((name, value))
    if texts[0].partition(' ')[0] in GEM5_MIPS_PARTIAL:
        return {'loads' if 'IsLoad' in flags else 'stores'}
    if 'IsStoreConditional' in flags:
        step.stores.extend([(address, None, None)] if [v for _, v in step.writes] == [1]
                           else [])
    elif 'IsStore' in flags:
        step.stores.append((address, None, result))
    elif 'IsLoad' in flags:
        step.loads.append((address, None))
    return set()


# gem5's trace of one ISA: how a line's facts are folded into the step of its instruction;
# the instructions whose micro-ops loop, each pass an execution of its own (None: none);
# whether what an instruction wrote is read from the register lines; and whether a delay slot
# follows every control instruction.  The loader sets registers at the tick of the first
# instruction, whose own are then not told from its.
# PLAN validation §3: "PIN, Spike and gem5 need their own setup (a reader per source's trace
# format, the same binary and inputs, the pins of 01 §3.9)"
Dialect = collections.namedtuple('Dialect', 'fold repeated logged slotted')
GEM5_OF_RISCV = Dialect(gem5_riscv_fold, None, False, False)
GEM5_OF_X86 = Dialect(gem5_x86_fold, GEM5_X86_REPEATED, True, False)
GEM5_OF_A64 = Dialect(gem5_a64_fold, None, True, False)
GEM5_OF_MIPS = Dialect(gem5_mips_fold, None, True, True)


# PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path alike"
def gem5_begun(dialect, lines):
    """(step, the fields its lines leave unstated, whether a delay slot follows it) of gem5's
    execution trace of one thread, each as the instruction after it begins and the last at
    the text's end: an instruction for every line that is not of a micro-op, with what its
    line and the lines of its micro-ops state, and one more for every further pass of the
    micro-ops of an instruction that repeats."""
    held, threads, written, last = None, set(), [], -1
    for line in lines:
        found = GEM5_SET.match(line)
        if found and dialect.logged:
            tick, kind, name, number, value = found.groups()
            written.append((tick, kind, name, int(number), int(value, 16)))
        found = GEM5_LINE.match(line)
        if not found:
            continue
        threads.add(found.group(2))
        pc = int(found.group(3), 16)
        where, *texts = re.split(r'\s+:\s+', found.group(4))
        micro = len(texts) > 2 and 'IsMicroop' in texts[-1]
        index = int(where.rpartition('.')[2]) if micro and dialect.repeated else -1
        again = micro and dialect.repeated and index <= last and dialect.repeated.match(texts[0])
        if not micro or again:
            if held:
                yield held
            # what a register log leaves unstated of the first instruction: its writes
            held = (Step(pc=pc, word=None, size=None, opcode=None, kind=None, writes=[],
                         loads=[], stores=[], went=None, taken=None),
                    {'writes'} if dialect.logged and not held else set(),
                    dialect.slotted and 'IsControl' in gem5_stated(pc, texts[-1])[0])
        elif not held or held[0].pc != pc:
            raise Failure('gem5\'s trace has a micro-op at 0x%x and no instruction before it'
                          % pc)
        last = index
        if len(texts) > 2:
            # a register set at another tick is no micro-op's: a system call's result
            mine = [w[1:] for w in written if w[0] == found.group(1)]
            held[1].update(dialect.fold(held[0], texts, mine))
            written = []
    if len(threads) != 1:
        raise Failure('the text holds the execution trace of %d threads: is this gem5 '
                      '--debug-flags=ExecAll output of one thread?' % len(threads))
    yield held


# Where control went after an instruction is the PC of the next one, and after one its delay
# slot follows, of the one after the slot: gem5 annuls no slot, for it runs no branch-likely
# that is not taken (its MIPS Branch format sends one back to itself).  So a step is given
# when the instruction it went to has begun, and no more than three are held.
# PLAN 02 §2: "The slot is part of the branch's block, recorded in the order [branch,"
def gem5_steps(dialect, lines):
    """(0, Step) of gem5's execution trace of one thread, each with where control went."""
    def given(went):
        step, silent, _ = window.popleft()
        return 0, step._replace(went=went, **dict.fromkeys(silent))
    window = collections.deque()
    for begun in gem5_begun(dialect, lines):
        window.append(begun)
        while len(window) > 1 + window[0][2]:
            yield given(window[1 + window[0][2]][0].pc)
    while window:
        yield given(window[1 + window[0][2]][0].pc if len(window) > 1 + window[0][2] else None)


def read_gem5(dialect, lines):
    """The one stream of gem5's execution trace of a program it ran alone."""
    return Content(None, gem5_steps(dialect, lines))


# The recorded differences from gem5's execution trace of a RISC-V program.
GEM5_RISCV = [
    Row('silent', 'stream', 'GEN_OP_SYSCALL', 'present', NOTHING,
        'gem5\'s execution trace has no line for an environment call of a program whose '
        'system calls it emulates; the trace records it as the instruction that retired '
        '(02 §3.2)'),
    Row('choice', 'writes', ANY, 'REG_ZERO=0x0', NOTHING,
        'the zero register is a real register: a write of it is recorded (02 §1.1)'),
    Row('silent', 'writes', ANY, 'REG_FLAGS', NOTHING,
        'an instruction that changes FP or vector state sets mstatus.FS or VS to Dirty, and '
        'every architectural write is a destination (02 §1.1); gem5\'s line gives one result'),
    Row('silent', 'writes', 'GEN_OP_MOV', r'REG_VCTRL=0x[0-9a-f]+', NOTHING,
        'vsetvli and its kin write vl and vtype (02 §1.1); gem5\'s line gives the result in '
        'rd'),
    Row('silent', 'writes', 'GEN_OP_MOV', 'REG_FCSR', NOTHING,
        'a CSR instruction writes its CSR (02 §1.1); gem5\'s line gives the result in rd'),
]

# The recorded differences from gem5's execution trace of an x86-64 program.
# PLAN validation §3: "A difference not on this list is a defect in the tracer until shown
# otherwise and recorded here."
GEM5_X86 = [
    Row('silent', 'stream', 'GEN_OP_SYSCALL', 'present', NOTHING,
        'gem5\'s execution trace has no line for a SYSCALL of a program whose system calls it '
        'emulates; the trace records it as the instruction that retired (02 §3.2)'),
    Row('choice', 'writes', X86_STRING, r'REG_GPR[0167]=0x[0-9a-f]+|REG_FLAGS', NOTHING,
        'the destinations of a string instruction are every register it may write, each with '
        'its value after the instruction, and under a repeat prefix with a count of zero it '
        'writes none (02 §1.1, §1.4); gem5 logs a register where a micro-op wrote it'),
    Row('defect', 'writes', 'GEN_OP_MOV|GEN_OP_XOR', NOTHING, 'REG_FLAGS|REG_SYS',
        'STC, CLC, SAHF and CMC (an exclusive-or of the carry) write status flags and STD and '
        'CLD the direction flag, none of them the other; gem5\'s microcode writes every flag '
        'register back as it read it'),
    Row('defect', 'loads', 'GEN_OP_PREFETCH', r'\d+:0x[0-9a-f]+', NOTHING,
        'a software prefetch carries a synthesized effective address (02 §1.2); gem5 has '
        'PREFETCHNTA unimplemented and runs nothing for it'),
    Row('silent', 'writes', 'GEN_OP_VEC_.*', r'REG_VEC\d+=0x[0-9a-f]+', NOTHING,
        'the register lines read are of gem5\'s integer and flag classes, and a vector '
        'register is of neither'),
    Row('choice', 'loads|stores', 'GEN_OP_VEC_.*', r'\d+:0x[0-9a-f]+(=0x[0-9a-f]+)?',
        r'\d+:0x[0-9a-f]+(=0x[0-9a-f]+)?',
        'one access per architectural access (02 §1.2); gem5 moves a 128-bit operand as two '
        'micro-ops of 64 bits, in an order of its own'),
]

# The recorded differences from gem5's execution trace of an AArch64 program.
# PLAN validation §3: "A difference not on this list is a defect in the tracer until shown
# otherwise and recorded here."
GEM5_A64 = [
    Row('silent', 'stream', 'GEN_OP_SYSCALL', 'present', NOTHING,
        'gem5\'s execution trace has no line for an SVC of a program whose system calls it '
        'emulates; the trace records it as the instruction that retired (02 §3.2)'),
    Row('choice', 'writes', ANY, 'REG_ZERO=0x0', NOTHING,
        'the zero register is a real register: a write of it is recorded (02 §1.1)'),
    Row('silent', 'writes', ANY, r'REG_VEC\d+=0x[0-9a-f]+', NOTHING,
        'the register lines read are of gem5\'s integer and flag classes, and a vector '
        'register is of neither'),
]

# The recorded differences from gem5's execution trace of a MIPS program.
# PLAN validation §3: "A difference not on this list is a defect in the tracer until shown
# otherwise and recorded here."
GEM5_MIPS = [
    Row('silent', 'stream', 'GEN_OP_SYSCALL', 'present', NOTHING,
        'gem5\'s execution trace has no line for a SYSCALL of a program whose system calls it '
        'emulates; the trace records it as the instruction that retired (02 §3.2)'),
    Row('choice', 'writes', ANY, 'REG_ZERO=0x0', NOTHING,
        'the zero register is a real register: a write of it is recorded (02 §1.1)'),
    Row('defect', 'loads', 'GEN_OP_PREFETCH', r'\d+:0x[0-9a-f]+', NOTHING,
        'a software prefetch carries a synthesized effective address (02 §1.2); gem5 has PREF '
        'unimplemented for MIPS and runs nothing for it'),
    Row('defect', 'loads', 'GEN_OP_CACHE_FLUSH', r'\d+:0x[0-9a-f]+', NOTHING,
        'a cache operation by address carries a synthesized effective address (02 §1.2); gem5 '
        'has SYNCI unimplemented and runs nothing for it'),
]

# --- gem5's execution trace of a whole system ----------------------------------------------------

# A trap as gem5 prints it beside the trace (--debug-flags=ExecAll,Faults), of a RISC-V
# machine and of an AArch64 one: its name and the PC it was taken at.
# PLAN validation §3: "PIN, Spike and gem5 need their own setup (a reader per source's trace
# format, the same binary and inputs, the pins of 01 §3.9)"
GEM5_TRAP_RISCV = re.compile(r'\s*\d+: \S+: Fault \((.+), \d+\) at PC: \(0x([0-9a-f]+)=>')
GEM5_TRAP_A64 = re.compile(r'\s*\d+: ([^:]+): Invoking Fault \(AArch64 target EL\):.* '
                           r'PC:0x([0-9a-f]+) ')

# gem5's trace of a whole system of one ISA under Linux: how gem5 prints a trap; how a line's
# facts are folded into the step of its instruction; whether a PC is in the kernel's half of
# the address space; the first instruction the kernel runs, once entered from a program,
# whose result is the task it was entered from; the instruction the firmware returns by;
# gem5's names of a system call and of an interrupt; and the instructions that write the
# register the address space is rooted in.  Linux on RISC-V keeps the pointer to the running
# task in sscratch while the program runs, and exchanges it with tp where the kernel is
# entered; on AArch64 it loads the pointer into SP_EL0, which was the program's stack pointer.
# The tracer names a thread by none of it, and the reference by nothing else.
# PLAN 02 §5.2: "the per-thread pointer register an OS reloads when
# it switches threads inside the kernel"
Whole = collections.namedtuple('Whole', 'trap fold kernel entry leaves call interrupt root')


def upper_half(pc):
    """Whether an address is in the half of a 64-bit address space Linux keeps to itself."""
    return pc >> 63 == 1


GEM5_WHOLE_RISCV = Whole(GEM5_TRAP_RISCV, gem5_riscv_fold, upper_half,
                         re.compile(r'csrrw tp, sscratch, tp$'), 'mret', 'System call',
                         'interrupt', re.compile(r'csrr[wsc]i? \w+, satp, (?!zero$)'))
GEM5_WHOLE_A64 = Whole(GEM5_TRAP_A64, gem5_a64_fold, upper_half,
                       re.compile(r'msr\s+sp_el0, \w+$'), 'eret', 'Supervisor Call', 'IRQ',
                       re.compile(r'msr\s+ttbr0_el1, '))


def gem5_task(pc, texts):
    """The task the kernel was entered from, by the result of the line that tells of it."""
    result = gem5_stated(pc, texts[-1])[1] if len(texts) > 2 else None
    if result is None:
        raise Failure('gem5\'s trace has no result of the kernel\'s `%s` at 0x%x: a task is '
                      'read from it' % (texts[0], pc))
    return result


def gem5_told(whole, entered):
    """Fails where the program runs or is trapped from and the trap before (`entered`: its
    name, its PC) is one the kernel told no task of."""
    if entered:
        raise Failure('the kernel was entered from the program by `%s` at 0x%x and ran no '
                      '`%s` before the program ran again: a task is read from its result'
                      % (entered[0], entered[1], whole.entry.pattern))


# A program runs on for as long as it makes no call and takes no trap, and its stretch is as
# long: what is in hand of one is its last instruction and no more.
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."
class Stretch:
    """The instructions a program ran between two entries of the kernel, in order, each a
    (Step, the fields its lines leave unstated): the last in hand, for the lines of its
    micro-ops are yet to come and a trap may take it back, and those before it in a file."""

    def __init__(self):
        self.file, self.before, self.last = tempfile.TemporaryFile(), 0, None

    def __bool__(self):
        return self.last is not None or self.before > 0

    def append(self, item):
        if self.last is not None:
            pickle.dump(self.last, self.file, pickle.HIGHEST_PROTOCOL)
            self.before += 1
        self.last = item

    def steps(self):
        """The (Step, unstated) of the stretch, from its first."""
        self.file.seek(0)
        for _ in range(self.before):
            yield pickle.load(self.file)
        if self.last is not None:
            yield self.last

    def clear(self):
        self.file.seek(0)
        self.file.truncate()
        self.before, self.last = 0, None


def gem5_line(stretch, fold, pc, texts, written):
    """One line of the program into the stretch it is of: an instruction of its own, or a
    micro-op of the instruction before it.  `written` has the registers logged at its tick.
    Whether the instruction has micro-ops yet to run."""
    stated = len(texts) > 2
    micro = stated and 'IsMicroop' in texts[-1]
    if not micro:
        stretch.append((Step(pc=pc, word=None, size=None, opcode=None, kind=None, writes=[],
                             loads=[], stores=[], went=None, taken=None), set()))
    elif stretch.last is None or stretch.last[0].pc != pc:
        raise Failure('gem5\'s trace has a micro-op at 0x%x and no instruction before it' % pc)
    if stated:
        stretch.last[1].update(fold(stretch.last[0], texts, written))
    return not stated or micro and 'IsLastMicroop' not in texts[-1]


# PLAN validation §3: "PIN, Spike and gem5 need their own setup (a reader per source's trace
# format, the same binary and inputs, the pins of 01 §3.9)"
def gem5_lines(whole, lines):
    """What gem5's text of a whole system holds, in order: (its name, its PC, None, None) for
    a trap, and (None, pc, texts, written) for a line of the trace, with its fields behind the
    PC and the registers logged at its tick."""
    written = []
    for line in lines:
        found = whole.trap.match(line)
        if found:
            yield found.group(1), int(found.group(2), 16), None, None
            continue
        found = GEM5_SET.match(line)
        if found:
            tick, kind, register, number, value = found.groups()
            written.append((tick, kind, register, int(number), int(value, 16)))
            continue
        found = GEM5_LINE.match(line)
        if found:
            texts = re.split(r'\s+:\s+', found.group(4))[1:]
            mine = [w[1:] for w in written if w[0] == found.group(1)]
            # the line that heads an instruction's micro-ops is at the tick of the first
            written = [] if len(texts) > 2 else written
            yield None, int(found.group(3), 16), texts, mine


# A trap's handler runs from the line after it.  A trap the firmware handles is the firmware's
# from there to the instruction it returns by, with every trap taken inside it, and is no
# business of the program or of the kernel: it comes between any two lines, a trap and its
# handler's first line too, and that handler begins when the firmware has returned.  The
# kernel tells of the task it was entered from before the program runs again.  An instruction
# a trap cut off between two of its micro-ops did not run: it runs whole if the kernel returns
# to it, and the micro-ops before the trap are no instruction of the stretch.
# PLAN 02 §4: "The handler and everything it runs are excluded, from
# delivery to the return to the interrupted PC"
def gem5_stretches(whole, lines):
    """(stretch, name, pc, task, span) for every trap by which the kernel is entered from user
    mode: the Stretch of the instructions run there since the one before, gem5's name of the
    trap, the PC it was taken at, the task it was taken from, and how many times the address
    space's root had been written by then.  The stretch is the taker's until it asks for the
    next.  The kernel's lines and the firmware's are passed over."""
    stretch, awaiting, due, firmware, span, entered, cut = Stretch(), [], False, 0, 0, None, False
    for trap, pc, texts, written in gem5_lines(whole, lines):
        if trap:
            if cut:
                stretch.last = None
            awaiting.append((trap, pc))
            due, cut = True, False
            continue
        if due:
            (name, at), due = awaiting.pop(), False
            if firmware or not whole.kernel(pc):
                firmware += 1
            elif not whole.kernel(at):
                gem5_told(whole, entered)
                entered = name, at, span
        if firmware:
            if texts[0] == whole.leaves:
                firmware, due = firmware - 1, bool(awaiting)
        elif not whole.kernel(pc):
            gem5_told(whole, entered)
            cut = gem5_line(stretch, whole.fold, pc, texts, written)
        elif entered and whole.entry.match(texts[0]):
            yield stretch, entered[0], entered[1], gem5_task(pc, texts), entered[2]
            stretch.clear()
            entered = None
        span += bool(whole.root.match(texts[0]))
    if stretch or awaiting or entered:
        raise Failure('gem5\'s trace ends in the program, at a trap, or in the kernel before '
                      'it told of the task it was entered from, and the instructions since '
                      'the entry before are no task\'s: it is to run on to that line')


# PLAN 02 §3.2: "The instruction retires and the handler runs one level deeper; control
# returns after the instruction."
def gem5_stretch(stretch, at, call):
    """The steps of one stretch of the program, which a trap taken at `at` ends, as the
    stretch gives them: each went where the next is, and the last to `at`.  A system call
    (`call`) is itself the last of them: an instruction gem5 has a trap for and no line, and
    states nothing of but its PC."""
    def given(went):
        return before[0]._replace(went=went, traps=0, **dict.fromkeys(before[1]))
    before = None
    for step, silent in stretch.steps():
        if before is not None:
            yield given(step.pc)
        before = step, silent
    if before is not None:
        yield given(at)
    if call:
        yield Step(pc=at, word=None, size=None, opcode=None, kind=None, writes=None,
                   loads=None, stores=None, went=None, taken=None, traps=0)


# The text holds the user-mode instructions of every program the kernel ran, and no marker
# to tell the traced one by.  It begins in the traced program; a task runs in one address
# space; and the address space changes only where its root is written.  So a task is the
# program's where it ran before the first such write, or between two of them with a task of
# the program's.
# PLAN 02 §5.1: "At every committed change of the address space governing execution"
def gem5_program(ran):
    """The tasks of the program, of the spans each task ran in: a span is the text between
    two writes of the address space's root, and span 0 is the program's."""
    spans, mine = {0}, set()
    while True:
        more = {task for task, where in ran.items() if where & spans} - mine
        if not more:
            return mine
        mine |= more
        spans.update(*(ran[task] for task in more))


# A stretch is its task's from the trap that ends it, and the tasks are numbered in the order
# each first runs an instruction of the program.  An interrupt is no trap of the program's:
# the trace compared has none of its handler.
# PLAN 02 §5.2: "Program order is strict within a
# thread; no order across threads is claimed"
def gem5_system_steps(whole, lines, ran, begun):
    """(task, Step) of the instructions every task ran in user mode, a stretch at a time, each
    but a task's first with its `traps`.  Into `ran` go the spans each task ran in, and into
    `begun` the tasks in the order each first ran an instruction."""
    trapped = collections.Counter()
    for stretch, name, at, task, span in gem5_stretches(whole, lines):
        ran.setdefault(task, set()).add(span)
        first = True
        for step in gem5_stretch(stretch, at, name == whole.call):
            if first:
                step = step._replace(traps=trapped[task] if task in begun else None)
                begun.setdefault(task)
                trapped[task], first = 0, False
            yield task, step
        trapped[task] += name != whole.interrupt
    if not begun:
        raise Failure('the text holds no instruction of a program before a trap into the '
                      'kernel: is this gem5 --debug-flags=ExecAll,Faults output of a whole '
                      'system?')


def read_gem5_system(whole, lines):
    """The streams of gem5's execution trace of a whole system: the instructions each task of
    the program ran in user mode, in order.  Which tasks are the program's is known when the
    text has been read: its steps come under their tasks, and `threads` numbers the
    program's in the order each first ran, and has None for every other task."""
    ran, begun = {}, {}

    def threads():
        mine = gem5_program(ran)
        numbered = {task: thread for thread, task in
                    enumerate(task for task in begun if task in mine)}
        return {task: numbered.get(task) for task in begun}
    return Content(None, gem5_system_steps(whole, lines, ran, begun), threads)


# The recorded differences from gem5's execution trace of a system's program: those of a
# program it runs alone, but for the system call, which is a step of the reference here.
# PLAN validation §3: "A difference not on this list is a defect in the tracer until shown
# otherwise and recorded here."
GEM5_SYSTEM_RISCV = [row for row in GEM5_RISCV if row.field != 'stream']
GEM5_SYSTEM_A64 = [row for row in GEM5_A64 if row.field != 'stream']

# --- the PIN tool's lines ------------------------------------------------------------------------

# A line of tools/cst_pin.cc: the thread, the PC, the instruction's bytes and XED's name of
# it, then what the execution did, a field a fact.
# PLAN validation §3: "PIN, Spike and gem5 need their own setup (a reader per source's trace
# format, the same binary and inputs, the pins of 01 §3.9)"
PIN_LINE = re.compile(r't=(\d+) pc=([0-9a-f]+) b=((?:[0-9a-f]{2})+) i=(\S+)((?: \S+)*)')
# A field: a general or a vector register, MXCSR, the direction flag or the next PC with its
# value; the flags with the status flags the instruction wrote a defined value to; a read
# with its size; a write with its size and, up to 64 bytes, the datum it left; `x`: the
# instruction writes a register the tool does not state; `a`: it accesses memory the tool
# does not state.
PIN_FIELD = re.compile(r'(g\d+|v\d+|m|df|n)=[0-9a-f]+|f=[0-9a-f]+/[0-9a-f]+|l=[0-9a-f]+/\d+|'
                       r's=[0-9a-f]+/\d+(=[0-9a-f]+)?|x|a')


# The registers are in the trace's names: the general and the vector ones by number, MXCSR as
# the FP control register, and DF, which no status flag is ordered against, among the system
# registers.  The flags are RFLAGS whole with the status flags the instruction wrote a defined
# value to: every other bit is as another instruction left it, or as the processor liked.
# PLAN 04 §3.2: "`FLAGS → REG_FLAGS`, `FPCTRL → REG_FCSR`, `VECCTRL → REG_VCTRL`"
def pin_register(key, value):
    """(the trace's name, the value) of a register field."""
    if key == 'f':
        flags, known = value.split('/')
        return 'REG_FLAGS', Part(int(flags, 16), int(known, 16))
    if key[0] == 'g':
        return X86_GPR.get(int(key[1:]), 'REG_GPR' + key[1:]), int(value, 16)
    if key[0] == 'v':
        return 'REG_VEC' + key[1:], int(value, 16)
    return {'df': 'REG_SYS', 'm': 'REG_FCSR'}[key], int(value, 16)


# PIN presents a repeated string instruction an iteration at a time, and one whose count is
# zero once with no access: the accounting of 02 §1.4 as it stands.  CMPS reads two elements
# in an order the architecture does not fix: PIN has the one at rsi first, the trace the one
# at rdi, and the two are put in the trace's order.  Of a thread's last instruction the tool
# read nothing back, and its line has no next PC: what it wrote is unstated.
# PLAN validation §1: "x86 only; its REP accounting is normalised to 02 §1.4 before comparison"
def pin_step(found):
    """One line of the tool as a step."""
    step = Step(pc=int(found.group(2), 16),
                word=int.from_bytes(bytes.fromhex(found.group(3)), 'little'),
                size=len(found.group(3)) // 2, opcode=None, kind=None, writes=[], loads=[],
                stores=[], went=None, taken=None)
    unstated = set()
    for field in found.group(5).split():
        if not PIN_FIELD.fullmatch(field):
            raise Failure('the tool\'s line at 0x%x has a field the reader does not know: %s'
                          % (step.pc, field))
        key, _, value = field.partition('=')
        if key == 'x':
            unstated.add('writes')
        elif key == 'a':
            unstated |= {'loads', 'stores'}
        elif key == 'n':
            step = step._replace(went=int(value, 16))
        elif key == 'l':
            address, size = value.split('/')
            step.loads.append((int(address, 16), int(size)))
        elif key == 's':
            where, _, datum = value.partition('=')
            address, size = where.split('/')
            step.stores.append((int(address, 16), int(size), int(datum, 16) if datum else None))
        else:
            step.writes.append(pin_register(key, value))
    if step.went is None:
        unstated |= {'writes', 'stores'}
    if 'CMPS' in found.group(4):
        step.loads.reverse()
    return step._replace(**dict.fromkeys(unstated))


def pin_steps(lines):
    """(thread, Step) of each of the tool's lines, as they come."""
    held = False
    for line in lines:
        found = PIN_LINE.fullmatch(line)
        if not found:
            raise Failure('the text has a line that is not cst_pin\'s: %s' % line[:80])
        held = True
        yield int(found.group(1)), pin_step(found)
    if not held:
        raise Failure('the text holds no line: is this the output of cst_pin?')


def read_pin(lines):
    """The streams of the tool's lines, a thread each, in order."""
    return Content(None, pin_steps(lines))


# The recorded differences from PIN's run of an x86-64 program.
# PLAN validation §3: "A difference not on this list is a defect in the tracer until shown
# otherwise and recorded here."
PIN_X86 = [
    Row('silent', 'writes', 'GEN_OP_SYSCALL', r'REG_SEG[05]=0x[0-9a-f]+', NOTHING,
        'SYSCALL loads CS and SS, and every architectural write is a destination (02 §1.1, '
        '§3.2); the operand list PIN has for it names rcx, r11 and the flags'),
    Row('choice', 'writes', 'GEN_OP_INT_DIV', NOTHING, 'REG_FLAGS=0x0',
        'the flags are undefined after a division and the emulated machine leaves them, as '
        'the referee records; PIN has them written, none with a defined value'),
    Row('silent', 'writes', 'GEN_OP_FP_.*', r'REG_SYS=0x[0-9a-f]+', NOTHING,
        'an x87 store that pops moves the top of the register stack, which the status word '
        'holds: the instruction writes it (02 §1.1); the operand list PIN has for it names no '
        'register'),
    Row('choice', 'loads', 'GEN_OP_PREFETCH|GEN_OP_CACHE_FLUSH', r'\d+:/0', r'\d+:/64',
        'an operation by address moves no datum and its access has the size 0 (03 P2); PIN '
        'gives its operand the size of a cache line'),
    Row('choice', 'loads|stores', 'GEN_OP_VEC_LOAD|GEN_OP_VEC_STORE|GEN_OP_STORE',
        r'\d+:(0x[0-9a-f]+(/[14]=0x[0-9a-f]+)?|/4)', r'0:(/32|0x[0-9a-f]+/(16|32)=0x[0-9a-f]+)',
        'a masked load or store accesses memory element by element (02a §1); PIN gives the '
        'operand as one access'),
]


# Spike's log, gem5's execution trace and the PIN tool's lines are text as they stand.
# PLAN validation §4: "one comparison harness with a reader per source: correct path and
# wrong-path content from each tool's own trace format"
def plain_text(args):
    return lines_in(args.reference)


# A register whose generic id gathers several architectural registers is compared by name
# where the value a source gives under the name is of any one of them.  The PIN tool gives
# under such a name the one register the trace has under it on the instruction (the status
# flags, DF, MXCSR), and its values are compared.
# PLAN 01 §3.4: "two architectural registers share one generic ID **exactly when a consumer
# ordering one against the other is right, and get separate IDs when it is not**"
BY_NAME = ('REG_FCSR', 'REG_VCSR', 'REG_FLAGS', 'REG_SYS')
# AArch64's flags are one register, NZCV, and gem5 gives its value.
GATHERED = ('REG_FCSR', 'REG_VCSR', 'REG_SYS')

# A source: how its trace is brought to text, whether what it holds is of the body (the trace
# is then decoded whole), and its reading of each ISA it is read of: the reader of the text,
# the rows recorded, and the registers its values are not compared of.  A source whose trace
# is of the body is read otherwise of a whole system, and has a reading for it or none.
# PLAN validation §3: "each such difference is written down once (the adjudication list below)
# and then expected"
Reading = collections.namedtuple('Reading', 'read rows by_name')
Source = collections.namedtuple('Source', 'text body isas systems')
SOURCES = {
    'golden': Source(golden_text, False, {isa: Reading(read_golden, rows, ())
                                          for isa, rows in GOLDEN_ROWS.items()}, {}),
    'spike': Source(plain_text, True, {'riscv64': Reading(read_spike, SPIKE_RISCV, BY_NAME)},
                    {}),
    'gem5': Source(plain_text, True, {
        'riscv64': Reading(lambda text: read_gem5(GEM5_OF_RISCV, text), GEM5_RISCV, BY_NAME),
        'x86_64': Reading(lambda text: read_gem5(GEM5_OF_X86, text), GEM5_X86, BY_NAME),
        'aarch64': Reading(lambda text: read_gem5(GEM5_OF_A64, text), GEM5_A64, GATHERED),
        'mipsel': Reading(lambda text: read_gem5(GEM5_OF_MIPS, text), GEM5_MIPS, BY_NAME)}, {
        'riscv64': Reading(lambda text: read_gem5_system(GEM5_WHOLE_RISCV, text),
                           GEM5_SYSTEM_RISCV, BY_NAME),
        'aarch64': Reading(lambda text: read_gem5_system(GEM5_WHOLE_A64, text),
                           GEM5_SYSTEM_A64, GATHERED)}),
    'pin': Source(plain_text, True, {'x86_64': Reading(read_pin, PIN_X86, ())}, {}),
}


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


# What two steps state of one field, each side as the values the comparison holds against the
# other's: the registers written (`NAME=0x<value>`, both values under the bits a Part states),
# the loads (`<k>:0x<address>`, both addresses under the bits a Part states, and
# `<k>:/<size>`), the stores
# (`<k>:0x<address>/<size>=0x<value>`).  A value, and an access's size, is there where both
# sides carry it; the sizes of loads are carried by a side that has loads, each with its size,
# so a load one side alone has is a difference of its address and of nothing else.
# PLAN validation §3: "opcode class, operand sets, access addresses and sizes, values where
# both carry them, branch direction and target"
def written(by_name, mine, other):
    known = {name: value.known for name, value in mine + other if isinstance(value, Part)}
    bare = set(by_name) | {name for name, value in mine + other if value is None}

    def held(name, value):
        whole = value.value if isinstance(value, Part) else value
        return name if name in bare else '%s=0x%x' % (name, whole & known.get(name, -1))
    return [[held(name, value) for name, value in side] for side in (mine, other)]


def loaded(mine, other):
    sized = all(side and all(size is not None for _, size in side) for side in (mine, other))
    known = {k: address.known for side in (mine, other) for k, (address, _) in enumerate(side)
             if isinstance(address, Part)}

    def held(k, address):
        whole = address.value if isinstance(address, Part) else address
        return '%d:0x%x' % (k, whole & known.get(k, -1))
    return [[held(k, address) for k, (address, _) in enumerate(side)] +
            ['%d:/%d' % (k, size) for k, (_, size) in enumerate(side) if sized]
            for side in (mine, other)]


def stored(mine, other):
    sized = all(size is not None for _, size, _ in mine + other)
    valued = all(datum is not None for _, _, datum in mine + other)
    return [['%d:0x%x' % (k, address) + ('/%d' % size if sized else '') +
             ('=0x%x' % datum if valued else '')
             for k, (address, size, datum) in enumerate(side)] for side in (mine, other)]


def compare_steps(ours, theirs, by_name):
    """Every field on which one executed instruction differs between the trace and the
    reference: the registers written, the loads and the stores, each where both state it,
    where control went, the direction where the next PC shows one (a branch to its own
    fall-through has a direction it does not show), and the kernel's returns before it."""
    out = []
    if ours.traps is not None and theirs.traps is not None:
        out += differ('traps', ours.opcode, [ours.traps], [theirs.traps])
    for field, held in (('writes', functools.partial(written, by_name)), ('loads', loaded),
                        ('stores', stored)):
        mine, other = getattr(ours, field), getattr(theirs, field)
        if mine is not None and other is not None:
            out += differ(field, ours.opcode, *held(mine, other))
    if ours.went is not None and theirs.went is not None:
        out += differ('went', ours.opcode, [hex(ours.went)], [hex(theirs.went)])
        if ours.taken is not None and ours.went != ours.fall:
            out += differ('taken', ours.opcode, [ours.taken], [theirs.went != ours.fall])
    return out


# The two sources run their threads in orders of their own, and a thread's steps are paired
# in the thread's own order.  So the reference's steps are put into files as its text is read,
# a file a thread, and the trace's are held against them as they come: neither text is held,
# and of a thread no more than the one step the walk has reached.
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."
class Kept:
    """The steps of a reference, a file a thread: `count` has the number of each thread's
    steps and `first` the first of them."""

    def __init__(self, content):
        files, counts, firsts = {}, collections.Counter(), {}
        for key, step in content.steps:
            if key not in files:
                files[key], firsts[key] = tempfile.TemporaryFile(), step
            pickle.dump(step, files[key], pickle.HIGHEST_PROTOCOL)
            counts[key] += 1
        named = content.threads() if content.threads else {key: key for key in files}
        mine = [key for key in files if named[key] is not None]
        self.files = {named[key]: files[key] for key in mine}
        self.count = {named[key]: counts[key] for key in mine}
        self.first = {named[key]: firsts[key] for key in mine}

    def steps(self, thread):
        """The thread's steps, in order."""
        self.files[thread].seek(0)
        for _ in range(self.count[thread]):
            yield pickle.load(self.files[thread])


# PLAN validation §3: "aligns the two streams instruction by instruction (by PC and order
# within a thread)"
class Walk:
    """One thread's two streams, walked together: `head` is the step the reference's has
    reached (None at its end), `mine` the steps the trace's has given and `both` those of
    them that were paired.  A step only the trace holds is passed over, so the walk goes on
    wherever a row records why the reference has none; past a step only the reference holds
    there is no going on.  Two steps pair on their PC, and on the instruction word where the
    reference gives one."""

    def __init__(self, theirs):
        self.theirs, self.head, self.mine, self.both = theirs, next(theirs, None), 0, 0

    def pair(self, step):
        """The reference's step the trace's `step` pairs with, or None."""
        self.mine += 1
        head = self.head
        if head is None or step.pc != head.pc or head.word not in (None, step.word):
            return None
        self.head, self.both = next(self.theirs, None), self.both + 1
        return head


# PLAN validation §3: "a run passes when every difference is a recorded choice and fails on any
# other"
def dictionary_diffs(ours, theirs):
    """[(subject, difference)] over the instructions both dictionaries hold and the blocks of
    the trace from a start the reference holds a block from."""
    if not any(key in theirs.insns for key in ours.insns):
        raise Failure('the trace and the reference hold no instruction in common: there is '
                      'nothing to compare')
    found = [(insn, diff) for key, insn in ours.insns.items() if key in theirs.insns
             for diff in compare(insn, theirs.insns[key])]
    found += [(block, block_diff(block, theirs))
              for start in ours.blocks if start in theirs.blocks
              for block in sorted(ours.blocks[start] - theirs.blocks[start])]
    for what, mine, other in (('instructions', ours.insns, theirs.insns),
                              ('blocks', set().union(*ours.blocks.values()),
                               set().union(*theirs.blocks.values()))):
        print('%s: %d in the trace, %d in the reference, %d in both'
              % (what, len(mine), len(other), sum(key in other for key in mine)))
    return found


# PLAN validation §3: "aligns the two streams instruction by instruction (by PC and order
# within a thread)"
def stream_diffs(ours, kept, by_name):
    """(subject, difference) over the threads both hold a stream of, as the trace's steps
    (`ours`: (thread, Step)) come against the reference's kept ones, and what stream_ends()
    finds when they are at their end.  A step the trace alone holds is a difference of the
    field `stream`."""
    walks, alone = {}, {}
    for thread, step in ours:
        if thread not in kept.count:
            alone.setdefault(thread, step)
            continue
        if thread not in walks:
            walks[thread] = Walk(kept.steps(thread))
        other = walks[thread].pair(step)
        if other is None:
            yield step, Diff('stream', step.opcode, frozenset(['present']), frozenset())
        else:
            for diff in compare_steps(step, other, by_name):
                yield step, diff
    yield from stream_ends(walks, alone, kept)


def stream_ends(walks, alone, kept):
    """(subject, difference) of what is left when the trace's steps are at their end: the
    steps of the reference from where a thread's walk stopped, one difference, and each
    thread one of the two holds alone (`alone`: the trace's, with its first step), one."""
    if not walks:
        raise Failure('the reference holds a stream of thread %s and the trace of %s: there '
                      'is nothing to compare (was the trace decoded with its body?)'
                      % (sorted(kept.count), sorted(alone)))
    for thread in sorted(walks):
        walk = walks[thread]
        print('thread %d: %d executed in the trace, %d in the reference, %d in both'
              % (thread, walk.mine, kept.count[thread], walk.both))
        if not walk.both:
            raise Failure('the trace\'s stream and the reference\'s hold no instruction in '
                          'common')
        if walk.head is not None:
            left = frozenset(['%d left from here' % (kept.count[thread] - walk.both)])
            yield walk.head, Diff('stream', 'reference', frozenset(), left)
    for thread in sorted(set(alone) | set(kept.count) - set(walks)):
        mine, held = thread in alone, frozenset(['thread %d' % thread])
        yield ((alone if mine else kept.first)[thread],
               Diff('stream', 'thread', held if mine else frozenset(),
                    frozenset() if mine else held))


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


# PLAN validation §3: "each such difference is written down once (the adjudication list below)
# and then expected"
CLASSES = 20000     # the classes of disagreement told apart; one past them is counted alone


class Tally:
    """The differences found, scored as they come and none of them kept: how many each row
    recorded (`by_row`), and of the disagreements their number and their `classes`, each
    with how many it has and the first subject it was found on.  A class past the first
    CLASSES has its disagreements counted (`unnamed`) and no more."""

    def __init__(self, rows):
        self.rows, self.by_row = rows, collections.Counter()
        self.classes, self.disagreements, self.unnamed = {}, 0, 0

    def add(self, subject, diff):
        mine = covered(diff, self.rows)
        self.by_row.update(mine)
        if mine:
            return
        self.disagreements += 1
        if diff in self.classes:
            self.classes[diff][0] += 1
        elif len(self.classes) < CLASSES:
            self.classes[diff] = [1, subject]
        else:
            self.unnamed += 1


def score(trace, reference, reading):
    """The Tally of every difference over the content both hold.  The trace's steps are
    taken to their end, which is where its rows are read to theirs."""
    tally = Tally(reading.rows)
    if reference.dictionary is not None:
        for subject, diff in dictionary_diffs(trace.dictionary, reference.dictionary):
            tally.add(subject, diff)
    if reference.steps is None:
        collections.deque(trace.steps, maxlen=0)
        return tally
    for subject, diff in stream_diffs(trace.steps, Kept(reference), reading.by_name):
        tally.add(subject, diff)
    return tally


# PLAN validation §3: "a run passes when every difference is a recorded choice and fails on any
# other"
def report(tally, limit):
    for row in tally.rows:
        if row in tally.by_row:
            print('%-7s %6d  %s on %s: %s' % (row.what, tally.by_row[row], row.field,
                                              row.opcodes, row.why))
    more = ', and %d more of classes past these' % tally.unnamed if tally.unnamed else ''
    print('%d disagreements in %d classes%s'
          % (tally.disagreements - tally.unnamed, len(tally.classes), more))
    for d, (count, subject) in itertools.islice(tally.classes.items(), limit):
        where = 'the block at 0x%x' % subject.start if isinstance(subject, Block) else \
            '0x%x %s' % (subject.pc, getattr(subject, 'raw', None) or
                         ('' if subject.word is None else '%x' % subject.word))
        print('DISAGREE %-16s %-18s x%-5d trace-only {%s} reference-only {%s}  first at %s'
              % (d.field, d.name, count, ','.join(sorted(d.trace)),
                 ','.join(sorted(d.ref)), where))


# PLAN validation §4: "one comparison harness with a reader per source: correct path and
# wrong-path content from each tool's own trace format"
def read_both(args, source):
    """(the trace's content, the reference's, the source's reading of the trace's ISA) from
    the files or the decoders given."""
    if args.tsv:
        trace = read_trace(lines_in(args.tsv), source.body)
    elif args.trace and args.cst_decode:
        whole = [] if source.body else ['--templates-only']
        trace = read_trace(lines_of([args.cst_decode, '--format=tsv'] + whole + [args.trace]),
                           source.body)
    else:
        raise Failure('give TRACE.cst with --cst-decode, or --tsv FILE')
    whole = source.body and whole_system(trace.dictionary)
    reading = (source.systems if whole else source.isas).get(trace.dictionary.isa)
    if reading is None:
        raise Failure('the trace is of %s%s, of which the harness has no reader of this source'
                      % (trace.dictionary.isa, ' and of a whole system' if whole else ''))
    if args.reference_text:
        reference = reading.read(lines_in(args.reference_text))
    elif args.reference:
        reference = reading.read(source.text(args))
    else:
        raise Failure('give REFERENCE, or --reference-text FILE')
    return trace, reference, reading


def main():
    parser = argparse.ArgumentParser(description='Compare a trace with a reference source.')
    parser.add_argument('trace', nargs='?', help='TRACE.cst (needs --cst-decode)')
    parser.add_argument('reference', nargs='?', help='the source\'s trace of the same program: '
                        'the golden tracer\'s .cst, Spike\'s log (spike -l --log-commits), '
                        'gem5\'s execution trace (--debug-flags=ExecAll; of an x86-64 or '
                        'AArch64 program, ExecAll,IntRegs,CCRegs; of a MIPS program, '
                        'ExecAll,IntRegs; of a whole system, the ISA\'s flags and Faults, '
                        'from the first instruction the trace holds on to where the kernel, '
                        'entered after the last, has told of its task), or the lines '
                        'tools/cst_pin.cc wrote under PIN')
    parser.add_argument('--against', required=True, choices=sorted(SOURCES))
    parser.add_argument('--cst-decode', help='the cst_decode of the build under test')
    parser.add_argument('--reference-decode', help='the source\'s own decoder (golden)')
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
        trace, reference, reading = read_both(args, source)
        tally = score(trace, reference, reading)
    except (Failure, OSError) as failure:
        print('cst_compare: cannot compare: %s' % failure, file=sys.stderr)
        return 2
    report(tally, args.limit)
    return 1 if tally.disagreements else 0


if __name__ == '__main__':
    sys.exit(main())
