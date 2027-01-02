#
# ChampSim Tracer validator: the cells of the bounds on one instruction's accesses
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.bounds --isa ISA --build-dir DIR -o OUT
#
# A template states the most loads and the most stores each of its instructions may make, a
# byte each, and a record carries 512 accesses of a direction.  A vector load or store moves an
# element at a time, as many as the longest vector the CPU can be given holds, so on a CPU of
# long vectors it may make more than a template can state.  On AArch64, where a program runs
# at a length of its own under the longest, it then states what the lengths in force hold, if
# a template can state that; an instruction that fits neither way states none, the run goes
# on, and the tools name every instruction whose executions made more than its template
# states.  The cells run one program of such instructions on CPUs of several vector lengths and
# hold, of each instruction, what its template states and what its record carries to what the
# lengths give; the tools' verdicts and the instructions they name; the sidecar's count of the
# accesses no record carries; and the lanes of the instructions a template places.  The AArch64
# program also loads and stores the SME array, which its helper does an element at a time
# under the tracer.  OUT must not exist.
# Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not run.
# PLAN format §5.2: "refused at the decode site rather than stated short"
# PLAN format §5.2: "every bounded case at the default configuration fits both it and the
# 512-slot ceiling"
# PLAN 02 §1.2: "carries the first 512, its record states the number it carries and the number
# it made, and the overflow is counted"

import argparse
import collections
import os
import subprocess
import sys

from . import build, cells, markers, run
from .trace import rows
from .window_oracle import stats
from .windows import Setup, emulate

ISAS = ('riscv64', 'aarch64')
SLOTS = 512                             # the accesses of a direction a record carries
MOST = 255                              # the positions of a direction a template states

# One instruction of the program, at its label: a load or a store of elements of `element`
# bytes.  It makes `made` registers' worth of them at the length in force and may make `most`
# registers' worth at the longest; `registers` is how many its accesses fill or drain in turn
# (0: none, the SME array's).
Insn = collections.namedtuple('Insn', 'label store made most element registers')
# One CPU the program runs on: the emulator's name for it, the bytes of the longest vector
# register it can be given, and of the one in force.
Cpu = collections.namedtuple('Cpu', 'name option longest length')
# What a decoded trace says of the instruction at a PC: the template's two bounds, the
# record's two counts, and the lane mask of each slot of each direction.
Seen = collections.namedtuple('Seen', 'stated counted lanes')

# PLAN format §5.2: "the most any ``vtype`` lets the instruction perform, because a template is
# shared by every translation of the same bytes"
RISCV64 = '''    .option arch, +v
    .text
    .globl _start
_start:
    la      a1, buf
    vsetvli t0, x0, e8, m8, ta, ma
group_load:
    vle8.v  v8, (a1)
group_store:
    vse8.v  v8, (a1)
    vsetvli t0, x0, e64, m8, ta, ma
wide_load:
    vle64.v v8, (a1)
wide_store:
    vse64.v v8, (a1)
    vsetvli t0, x0, e8, m1, ta, ma
one_load:
    vle8.v  v8, (a1)
    li      a0, 0
    li      a7, 93
    ecall
    .bss
buf:
    .space  16384
'''

# PLAN 03 §P2: "fires per access as it occurs, with the datum transferred"
AARCH64 = '''    .arch armv9-a+sve2+sme
    .text
    .globl _start
_start:
    adrp    x1, buf
    add     x1, x1, :lo12:buf
    ptrue   p0.b
one_load:
    ld1b    z0.b, p0/z, [x1]
one_store:
    st1b    z0.b, p0, [x1]
two_load:
    ld2b    {z8.b, z9.b}, p0/z, [x1]
four_load:
    ld4b    {z4.b - z7.b}, p0/z, [x1]
four_store:
    st4b    {z4.b - z7.b}, p0, [x1]
half_load:
    ld1h    z10.h, p0/z, [x1]
    smstart
    mov     w12, #0
    ptrue   p0.b
array_load:
    ld1b    {za0h.b[w12, 0]}, p0/z, [x1]
array_store:
    st1b    {za0h.b[w12, 0]}, p0, [x1]
    smstop
    mov     x0, #0
    mov     x8, #93
    svc     #0
    .bss
buf:
    .space  16384
'''

# A RISC-V unit-stride load or store may move the elements of eight registers, whatever
# grouping is in force where it runs.
PROGRAMS = {
    'riscv64': (RISCV64, (
        Insn('group_load', False, 8, 8, 1, 8), Insn('group_store', True, 8, 8, 1, 8),
        Insn('wide_load', False, 8, 8, 8, 8), Insn('wide_store', True, 8, 8, 8, 8),
        Insn('one_load', False, 1, 8, 1, 1))),
    'aarch64': (AARCH64, (
        Insn('one_load', False, 1, 1, 1, 1), Insn('one_store', True, 1, 1, 1, 1),
        Insn('two_load', False, 2, 2, 1, 2), Insn('four_load', False, 4, 4, 1, 4),
        Insn('four_store', True, 4, 4, 1, 4), Insn('half_load', False, 1, 1, 2, 1),
        Insn('array_load', False, 1, 1, 1, 0), Insn('array_store', True, 1, 1, 1, 0))),
}
SME = 'sve-default-vector-length=%d,sme-default-vector-length=%d'
CPUS = {
    'riscv64': (Cpu('short', 'max,vlen=128', 16, 16), Cpu('middle', 'max,vlen=256', 32, 32),
                Cpu('long', 'max,vlen=1024', 128, 128)),
    'aarch64': (
        Cpu('short', 'max,sve-max-vq=2,sme512=off,sme1024=off,sme2048=off,' + SME % (32, 32),
            32, 32),
        Cpu('middle', 'max,sve-max-vq=4,sme1024=off,sme2048=off,' + SME % (64, 64), 64, 64),
        Cpu('default', 'max,' + SME % (64, 64), 256, 64),
        Cpu('long', 'max,' + SME % (256, 256), 256, 256)),
}


def bound(insn, cpu):
    """(What the instruction's template states for its direction on the CPU, what an execution
    makes, what its record carries)."""
    most = insn.most * cpu.longest // insn.element
    here = insn.most * cpu.length // insn.element
    made = insn.made * cpu.length // insn.element
    return (most if most <= MOST else here if here <= MOST else 0), made, min(made, SLOTS)


def read(path, places):
    """{label: Seen} of the instructions at `places`, {pc: label}, in a decoded trace."""
    seen = {label: Seen([0, 0], [0, 0], ({}, {})) for label in places.values()}
    for row in rows(path):
        if row[0] == 'insn' and int(row[3], 16) in places:
            seen[places[int(row[3], 16)]].stated[:] = int(row[10]), int(row[11])
        elif row[0] == 'cell' and int(row[4], 16) in places:
            at, family, value = seen[places[int(row[4], 16)]], row[5], int(row[7], 16)
            if family in ('N_LOADS', 'N_STORES'):
                at.counted[family == 'N_STORES'] = value
            elif family in ('LOAD_DATA_LANE_MASK', 'STORE_DATA_LANE_MASK'):
                at.lanes[family.startswith('STORE')][int(row[6])] = value
    return seen


def named(text):
    """The PCs the oracle's lines name in what a tool printed."""
    return {int(line.split()[2].rstrip(':'), 16) for line in text.splitlines()
            if line.startswith('memop-over-max: pc ')}


# An SVE instruction of several registers moves an element of each in turn, so slot k is of
# lane k / registers; a RISC-V one moves a register's elements and then the next register's, so
# slot k is of the lane k has within its register.
# PLAN 02 §1.3: "Each element access is recorded with the register lane it fills or drains."
# PLAN format §5.1: "Mask width is up to 64 lanes (ULEB on the wire; the common 2/4/8/16-lane
# cases stay one byte)"
def lanes(insn, cpu, stated, masks, turn):
    """Whether the lane masks of an instruction's slots are those of a placed instruction, the
    one lane of each slot among the 64 a mask has, or of one that states no position or moves
    no register, none set.  `turn`: the registers are moved in turn."""
    held = cpu.length // insn.element
    want = {}
    for slot in range(min(insn.made * held, SLOTS)):
        lane = (slot // insn.registers if turn else slot % held) if insn.registers else 0
        want[slot] = 1 << lane if stated and insn.registers and lane < 64 else 0
    return masks == want


def judge_insns(at, cpu, insns, seen):
    """The cells of each instruction's template and record; the labels of those whose
    executions made more than their templates state, and the accesses no record carries."""
    over, lost = set(), 0
    for insn in insns:
        stated, made, carried = bound(insn, cpu)
        got = seen[insn.label]
        at.report.hold('%s: the template' % insn.label, got.stated[insn.store] == stated and
                       got.stated[not insn.store] == 0,
                       'it states %s loads and stores; %d %s are what a template places of '
                       'vectors of %d bytes at the longest and %d in force'
                       % (got.stated, stated, 'stores' if insn.store else 'loads', cpu.longest,
                          cpu.length))
        at.report.hold('%s: the record' % insn.label, got.counted[insn.store] == carried,
                       'it carries %d of the %d it made: %s' % (carried, made, got.counted))
        at.report.hold('%s: the lanes' % insn.label,
                       lanes(insn, cpu, stated, got.lanes[insn.store],
                             at.cfg.isa.NAME == 'aarch64'),
                       '%d slots have a lane mask, %d of them none set'
                       % (len(got.lanes[insn.store]),
                          sum(not mask for mask in got.lanes[insn.store].values())))
        over |= {insn.label} if made > stated else set()
        lost += made - carried
    return over, lost


# PLAN format §5.2: "the executions it then performs are reported by the impossible-attribution
# oracle"
def judge_tools(at, base, over, places):
    """The cells of the two tools' verdicts on a trace whose instructions `over` made more
    accesses than their templates state."""
    cfg, want = at.cfg, {pc for pc, label in places.items() if label in over}
    with open(base + '.strict', 'wb') as err:
        status = run.into(os.devnull, [cfg.decode, '--strict', '--format=tsv', base + '.cst'],
                          cfg, stderr=err)
    said = named(markers.said(base + '.strict', 1 << 16).decode(errors='replace'))
    at.report.hold('the decoder', status == (4 if over else 0) and said == want,
                   'cst_decode --strict exits %s and names %s of %s'
                   % (status, sorted(map(hex, said)), sorted(over)))
    status = run.audit(cfg, base + '.cst', base + '.audit')
    said = named(markers.said(base + '.audit', 1 << 16).decode(errors='replace'))
    at.report.hold('the audit', status == (1 if over else 0) and said == want,
                   'cst_audit exits %s and names %s' % (status, sorted(map(hex, said))))


def judge(at, cpu, elf, insns, places):
    """The cells of the program's run on one CPU."""
    base = os.path.join(at.out, cpu.name)
    option = '%s,outfile=%s,memdata=1,regdata=1,wp=0' % (at.cfg.plugin, base)
    if run.CODECS[at.cfg.compress][0]:
        option += ',compress=' + run.CODECS[at.cfg.compress][0]
    at.report.program = cpu.name
    status, _, _, errors = emulate(at, option, elf, base, ('-cpu', cpu.option))
    at.report.hold('the run', status == 0, 'the program exits %s: %s' % (status, errors[:200]))
    decoded = os.path.exists(base + '.cst') and \
        run.decode(at.cfg, base + '.cst', base + '.tsv') == 0
    at.report.hold('the trace', decoded, 'cst_decode reads it whole')
    if status != 0 or not decoded:
        return
    over, lost = judge_insns(at, cpu, insns, read(base + '.tsv', places))
    judge_tools(at, base, over, places)
    counted = stats(base).get('access_overflows')
    at.report.hold('the count', counted == str(lost) and bool(lost) == ('carries' in errors),
                   'the sidecar counts %s accesses past the slots, of %d; the run says: %s'
                   % (counted, lost, errors.strip()[:160] or 'nothing'))


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.bounds')
    parser.add_argument('--isa', required=True, choices=ISAS)
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=300, help='seconds a run may take')
    args = parser.parse_args()
    report = cells.Report()
    try:
        at = Setup(markers.config(args), args.out, '', report)
        text, insns = PROGRAMS[args.isa]
        os.makedirs(args.out)
        source, elf = os.path.join(args.out, 'bounds.S'), os.path.join(args.out, 'bounds.elf')
        with open(source, 'w') as f:
            f.write(text)
        build.link(at.cfg.isa, source, elf)
        symbols = build.symbols(at.cfg.isa, elf)
        places = {symbols[insn.label]: insn.label for insn in insns}
        for cpu in CPUS[args.isa]:
            judge(at, cpu, elf, insns, places)
    except (build.Failure, OSError, subprocess.SubprocessError) as problem:
        print('[bounds] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[bounds] %s: %d held, %d failed' % (args.isa, report.held, report.failed))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
