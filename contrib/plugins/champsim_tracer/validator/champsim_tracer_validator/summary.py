#
# ChampSim Tracer validator: the cells of the statistics summary and the histogram
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.summary --isa ISA --build-dir DIR -o OUT
#
# A segment's sidecar says what executed in it: the instructions, loads and stores of each
# path, and how often each branch type, opcode and register occurred; under `histogram=N` it
# says the same of each slice of the segment.  The trace says it too, an entry at a time, so
# the cells count the decoded trace and hold the sidecar to the count, line for line and slice
# for slice.  The programs are a seed's own, which load, store and branch on both paths: the one
# of one thread is traced whole, under a window, under one whose last block lies past its last
# slice, and without the option; the one of two threads is traced whole.  OUT must not exist.
# Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not run.
# PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
# PLAN 04 §3.12: "written to `<name>.stats.log` at finalize with the segment's `close`, run time
# and close time reported separately"

import argparse
import collections
import importlib
import os
import subprocess
import sys

from . import build, cells, markers, program, run
from .trace import rows
from .window_oracle import stats
from .windows import Setup, emulate

ISAS = ('riscv64', 'x86_64', 'aarch64', 'mipsel')
SEED = 4242                             # of the programs
SLICES = 8                              # the N of the runs
TRIES = 12                              # the windows tried for one that runs past its slices
MOST = 4096                             # the most slices the tracer takes
PATHS = ('cp', 'wp')
TOTALS = ('insns', 'loads', 'stores')   # the lines a path has whatever executed

# What a decoded trace comes to: the correct-path instructions it holds, those ahead of its
# last entry, and each line's count in each slice.
Counted = collections.namedtuple('Counted', 'total last lines')


def traced(at, elf, name, more):
    """One traced run with the wrong path on; its files lie beside OUT/name."""
    base = os.path.join(at.out, name)
    option = '%s,outfile=%s,memdata=1,regdata=1,wp=1%s' % (at.cfg.plugin, base, more)
    if run.CODECS[at.cfg.compress][0]:
        option += ',compress=' + run.CODECS[at.cfg.compress][0]
    return emulate(at, option, elf, base)


def decoded(at, name):
    """The decoded rows of the trace at OUT/name.cst as a file; none where it does not decode."""
    base = os.path.join(at.out, name)
    if not os.path.exists(base + '.cst') or \
            run.decode(at.cfg, base + '.cst', base + '.tsv') != 0:
        return None
    return base + '.tsv'


# The trace is read a row at a time, twice: the width of a slice follows from where the last
# entry lies, which the first reading finds.
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."
def extent(path):
    """(The correct-path instructions of a decoded trace, those ahead of its last entry)."""
    total = last = 0
    for row in rows(path):
        if row[0] == 'entry':
            last = total
            total += int(row[6]) - int(row[5])
    return total, last


# A window opens with the block its start lies in and closes with the block its stop lies in,
# so one that starts at the last instruction of a long block holds that block ahead of its
# span, and where its span is N slices to the instruction its last entry lies past the Nth
# unless its stop lies deep in a block.  Where a stop lies is the count's to say, which is not
# the trace's on every target (an annulled delay slot is counted and not recorded), so the
# windows are tried in turn.
# PLAN 02 §8.5: "A window opens at the block entry at which the position crosses its start and
# closes on the whole block that completes its budget"
def past(path):
    """Windows of the run decoded at `path`, traced whole, of which one's last entry is to lie
    past its Nth slice: (start, stop), the longest first.  The block they start in is the
    longest that leaves the run a window of slices each longer than it: the block lies in
    the first slice, and what lies past the Nth is less than a slice."""
    position, blocks = 0, []
    for row in rows(path):
        if row[0] == 'entry':
            blocks.append((int(row[6]) - int(row[5]), position))
            position += int(row[6]) - int(row[5])
    fit = [(size, first) for size, first in blocks
           if size > 1 and first + size + SLICES * (size + 2) < position]
    if not fit:
        raise build.Failure('no block of the program leaves a window of %d slices' % SLICES)
    size, first = max(fit)
    start = first + size - 1
    return [(start, start + SLICES * k)
            for k in range((position - start) // SLICES - 1, size, -1)][:TRIES]


def width(span, last):
    """The width of a slice: an Nth of the window's span, or one instruction where it has no
    stop, doubled until the last entry lies within the slices and the one past them."""
    interval = max(1, -(-span // SLICES))
    while last // interval > SLICES:
        interval *= 2
    return interval


# An entry lies in the slice of the correct-path instructions the trace holds ahead of it, and
# its wrong path lies with it.
# PLAN 02 §0: "with each block's wrong path attached to the entry that retired its terminator"
def count(path, interval):
    """{line: [its count in each slice]} of a decoded trace cut into slices of `interval`; with
    no interval, in one slice."""
    insns, lines = {}, collections.defaultdict(lambda: [0] * (SLICES if interval else 1))
    position, slice_ = 0, 0

    def block(stem, template, start, stop):
        lines[stem + 'insns'][slice_] += stop - start
        for index in range(start, stop):
            opcode, branch, srcs, dsts = insns[(template, index)]
            lines[stem + 'opcode_' + opcode][slice_] += 1
            if branch != 'BRANCH_NONE':
                lines[stem + 'branch_' + branch][slice_] += 1
            for name in srcs:
                lines[stem + 'src_' + name][slice_] += 1
            for name in dsts:
                lines[stem + 'dst_' + name][slice_] += 1

    for row in rows(path):
        if row[0] == 'insn':
            insns[(row[1], int(row[2]))] = (row[4], row[5], [n for n in row[8].split(',') if n],
                                            [n for n in row[9].split(',') if n])
        elif row[0] == 'entry':
            slice_ = min(position // interval, SLICES - 1) if interval else 0
            block('cp_', row[2], int(row[5]), int(row[6]))
            position += int(row[6]) - int(row[5])
        elif row[0] == 'wpblock':
            block('wp_', row[3], int(row[4]), int(row[5]))
        elif row[0] == 'cell' and row[5] in ('N_LOADS', 'N_STORES'):
            stem = 'cp_' if row[2] == '-1' else 'wp_'
            lines[stem + row[5][2:].lower()][slice_] += int(row[7], 16)
    for stem in PATHS:
        for name in TOTALS:
            lines['%s_%s' % (stem, name)][0] += 0
    return dict(lines)


def apart(said, counted):
    """The lines two accounts differ in, a few of them, as text; empty where they agree."""
    names = sorted(name for name in set(said) | set(counted)
                   if said.get(name) != counted.get(name))
    return '; '.join('%s: the sidecar %s, the trace %s' % (name, said.get(name), counted.get(name))
                     for name in names[:4]) + (' (%d lines)' % len(names) if names else '')


def summary_of(said):
    """The summary's lines of a sidecar as {line: [count]}."""
    return {name: [int(what)] for name, what in said.items()
            if name.split('_')[0] in PATHS and what.isdigit()}


def histogram_of(said):
    """The histogram's lines of a sidecar as {line: [a count a slice]}."""
    return {name[len('histogram_'):]: [int(n) for n in what.split()]
            for name, what in said.items()
            if name.startswith('histogram_') and name.split('_')[1] in PATHS}


# PLAN 03 §T10: "Written to the stats sidecar with the segment's `close`."
def summary(at, name, path):
    """The summary of a run is the count of its trace, and has a subject of every kind."""
    said, counted = summary_of(stats(os.path.join(at.out, name))), count(path, 0)
    counted = {line: n for line, n in counted.items() if n[0] or line.split('_')[1] in TOTALS}
    differ = apart(said, counted)
    at.report.hold('summary', said == counted and len(said) > 0,
                   '%d lines of the sidecar, %d of the trace%s'
                   % (len(said), len(counted), ': ' + differ if differ else ''))
    kinds = ['%s_%s' % (stem, kind) for stem in PATHS
             for kind in TOTALS + ('branch', 'opcode', 'src', 'dst')]
    missing = [kind for kind in kinds
               if not any(line.startswith(kind) and n[0] for line, n in said.items())]
    at.report.hold('summary has a subject', not missing,
                   'the kinds of line with no count: %s' % (missing or 'none'))
    return said


# PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
def histogram(at, name, path, span, folds):
    """The histogram of a run is the count of its trace slice by slice: the slices of one
    width, an Nth of the window's span or a doubling that holds the run, no more than N.
    `folds` says whether the slices are to have been joined."""
    told = stats(os.path.join(at.out, name))
    said, whole = histogram_of(told), summary_of(told)
    total, last = extent(path)
    interval = width(span, last)
    counted = count(path, interval)
    used = max([k + 1 for k in range(SLICES) if counted['cp_insns'][k]] or [0])
    counted = {line: n[:used] for line, n in counted.items()
               if any(n) or line.split('_')[1] in TOTALS}
    at.report.hold('slices', (told.get('histogram_interval'), told.get('histogram_slices')) ==
                   (str(interval), str(used)) and 2 <= used <= SLICES,
                   'the sidecar has %s slices of %s instructions; the trace, of %d instructions '
                   'with its last entry at %d, has %d of %d'
                   % (told.get('histogram_slices'), told.get('histogram_interval'), total, last,
                      used, interval))
    at.report.hold('width', (interval > max(1, -(-span // SLICES))) == folds,
                   'a slice is %d instructions wide, the window\'s span is %d; the slices are '
                   'to have been joined: %s' % (interval, span, folds))
    differ = apart(said, counted)
    at.report.hold('histogram', said == counted and len(said) > 0,
                   '%d lines of the sidecar, %d of the trace%s'
                   % (len(said), len(counted), ': ' + differ if differ else ''))
    sums = {line: [sum(n)] for line, n in said.items()}
    differ = apart(whole, sums)
    at.report.hold('slices sum to the summary', whole == sums and len(sums) > 0,
                   '%d lines%s' % (len(sums), ': ' + differ if differ else ''))


def built(at, name, threads):
    """A seed's program of one thread or of two, linked beside OUT/name."""
    base = os.path.join(at.out, name)
    with open(base + '.S', 'w') as f:
        f.write(program.assembly(program.generate(at.cfg.isa, SEED, threads)))
    build.link(at.cfg.isa, base + '.S', base + '.elf')
    return base + '.elf'


def ran(at, title, elf, name, more):
    """One run of a cell's, held to its end; the decoded rows of its trace."""
    at.report.program = title
    got, _, _, wrong = traced(at, elf, name, more)
    at.report.hold('ended', got == 0 and not wrong,
                   'exit %d; the run said %r' % (got, wrong[-300:]))
    path = decoded(at, name)
    if path is None:
        raise build.Failure('%s: the run left no trace that decodes' % title)
    return path


# PLAN 04 §0.4: "Every refusal (install, START) goes through one function that prints the cause
# and exits non-zero."
def refused(at, elf):
    """More slices than the tracer takes are refused at install, by name."""
    at.report.program = 'more slices than are taken'
    status, _, _, wrong = traced(at, elf, 'many', ',histogram=%d' % (MOST + 1))
    at.report.hold('refused', status != 0 and 'histogram' in wrong and
                   not os.path.exists(os.path.join(at.out, 'many.cst')),
                   'exit %d; the run said %r' % (status, wrong[-200:]))
    at.report.program = 'as many slices as are taken'
    status, _, _, wrong = traced(at, elf, 'most', ',histogram=%d' % MOST)
    said = stats(os.path.join(at.out, 'most'))
    at.report.hold('taken', status == 0 and not wrong and
                   0 < int(said.get('histogram_slices', 0)) <= MOST,
                   'exit %d; %s slices; the run said %r'
                   % (status, said.get('histogram_slices'), wrong[-200:]))


# PLAN 04 §7: "Performance (inline tick, arenas), the stats sidecar, docs under `docs/` rewritten"
def bounded(at):
    """The cells of the program of one thread, whole and under a window; (the program, the
    summary of its whole run)."""
    elf = built(at, 'solo', False)
    slices = ',histogram=%d' % SLICES
    path = ran(at, 'the whole run', elf, 'whole', slices)
    whole = summary(at, 'whole', path)
    histogram(at, 'whole', path, 0, True)
    total, _ = extent(path)
    # A window the block that completes it runs past, by less than a slice.
    start, stop = total // 5, total - total // 5
    path = ran(at, 'a window', elf, 'window',
               slices + ',trace_window=icount:start=%d+stop=%d' % (start, stop))
    summary(at, 'window', path)
    histogram(at, 'window', path, stop - start, False)
    return elf, whole


def runs_past(at, elf, whole_rows):
    """What a window holds past its Nth slice is told with the Nth."""
    tried = []
    for k, (start, stop) in enumerate(past(whole_rows)):
        name = 'past%d' % k
        path = ran(at, 'a window whose last block lies past its slices', elf, name,
                   ',histogram=%d,trace_window=icount:start=%d+stop=%d' % (SLICES, start, stop))
        tried.append((stop - start, extent(path)[1]))
        if tried[-1][1] >= stop - start:
            break
    at.report.hold('past the slices', bool(tried) and tried[-1][1] >= tried[-1][0],
                   'the windows tried, as (instructions, where the last entry lies): %s' % tried)
    if tried:
        histogram(at, name, path, tried[-1][0], False)


# PLAN 02 §8.6: "No tracer or QEMU setting reaches the structure of the trace through an unnamed
# or implicit path"
def judge(at):
    """Every cell."""
    elf, whole = bounded(at)
    runs_past(at, elf, os.path.join(at.out, 'whole.tsv'))
    slices = ',histogram=%d' % SLICES
    path = ran(at, 'the option off', elf, 'off', '')
    said = stats(os.path.join(at.out, 'off'))
    at.report.hold('no histogram', not any(name.startswith('histogram') for name in said),
                   'the lines of a histogram: %s'
                   % [name for name in said if name.startswith('histogram')][:4])
    at.report.hold('the same summary', summary(at, 'off', path) == whole,
                   'the summary with the option and without')
    refused(at, elf)
    # The entries of two threads lie in the slices in the order the trace holds them.
    # PLAN 04 §3.9: "the lock serialises the stream; no reordering across vCPUs is attempted"
    path = ran(at, 'two threads', built(at, 'duo', True), 'pair', slices)
    summary(at, 'pair', path)
    histogram(at, 'pair', path, 0, True)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.summary')
    parser.add_argument('--isa', required=True, choices=ISAS)
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=300, help='seconds a run may take')
    args = parser.parse_args()
    report = cells.Report()
    try:
        cfg = markers.config(args)
        cfg = cfg._replace(isa=importlib.import_module('.' + args.isa, __package__))
        os.makedirs(args.out)
        judge(Setup(cfg, args.out, '', report))
    except (build.Failure, OSError, subprocess.SubprocessError) as problem:
        print('[summary] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[summary] %s: %d held, %d failed' % (args.isa, report.held, report.failed))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
