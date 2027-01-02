#
# ChampSim Tracer validator: cst_visualize draws what the trace holds
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The visualizer is run over a trace for every metric the trace's gates open, as charts and as
# tables, and each table is held, bin for bin and bar for bar, to the same metric counted from
# the decoded trace by `visualize_oracle`.  The traces are a seed's program of one thread
# and of two, each with its wrong path, and two regions of a schedule drawn as one aggregate;
# `--trace` holds a trace of another run, a system one among them, to the same counts.
# PLAN 04 §4.2: "**`cst_visualize`** (new): the metrics of the golden's
# `visualizer.rst`."
# PLAN 04 §7: "the validator's cells each fail on a planted defect before they pass"
#
#   python -m champsim_tracer_validator.visualize --isa ISA --build-dir DIR -o OUT

import argparse
import collections
import csv
import importlib
import os
import subprocess
import sys
import xml.etree.ElementTree

from . import build, cells, markers, run, summary, windows
from .visualize_oracle import Book, Oracle, body
from .window_program import assembly, link

ISAS = ('riscv64', 'x86_64', 'aarch64', 'mipsel')
HEAD = ['pane', 'series', 'segment', 'bin', 'ins_start', 'ins_end', 'value']
# Each metric and the gate of the trace that opens it: every trace, one with a wrong path, one
# whose vocabulary has the device records, one with physical pages.
METRICS = dict(
    [(name, '') for name in (
        'branch_dir', 'mem_pat', 'gen_op', 'gen_reg', 'branch_mpki', 'btb_miss', 'cache_miss',
        'dep_depth', 'ilp', 'working_set', 'bb_length', 'indirect_targets', 'branch_entropy',
        'reuse_distance', 'user_kernel', 'fault_rate', 'thread_switch', 'asid_timeline')] +
    [(name, 'CST_FLAG_WP') for name in ('wp_insns', 'wp_memops', 'wp_divergence',
                                        'wp_termination')] +
    [(name, 'BODY_TAG_DEVIO_START') for name in ('devio_queue', 'devio_latency', 'devio_lba')] +
    [(name, 'CST_FLAG_PHYSADDR') for name in ('ws_divergence', 'translation_churn', 'pagemap')])
# A canvas is a picture of positions and has no table.
CANVASES = ('devio_lba', 'pagemap')
# What a seed's program gives every chart of a user-mode trace but these to count; and the
# charts that have something to count in any stretch of any program, a warmed one included.
QUIET = ('fault_rate',)
ALWAYS = ('gen_op', 'gen_reg', 'branch_dir', 'mem_pat', 'user_kernel', 'asid_timeline',
          'bb_length', 'dep_depth', 'ilp', 'thread_switch')
BINS, FEW, DEPTH = 200, 16, 24
TABLED = ['--csv', '--top-k', '1000', '--hist-tail-pct', '0']
# One trace's part of a chart's table: its series as {(pane, series): {bin: value}}, its bars
# as {pane: {category: value}} and the (bin, first instruction, one past its last) of its rows.
Table = collections.namedtuple('Table', 'lines bars edges')


def draw(at, tool, traces, more):
    """cst_visualize over traces with `more` of its options: (its exit status, what it
    said)."""
    command = ['/usr/bin/timeout', str(at.cfg.timeout), tool, *more, *traces]
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env={},
                          preexec_fn=run.capped)
    return done.returncode, done.stdout.decode(errors='replace')


def table(path, segment, layer='count'):
    """The part of a chart's table that is of the segment `segment`, its bars those of the
    series `layer`."""
    lines, bars = collections.defaultdict(dict), collections.defaultdict(dict)
    edges = set()
    with open(path, newline='') as f:
        reader = csv.reader(f)
        if next(reader, None) != HEAD:
            raise build.Failure('%s: not the table\'s heading' % path)
        for pane, series, of, at, low, high, value in reader:
            if low == '' and series == layer:
                bars[pane][at] = float(value)
            elif low != '' and of == segment:
                lines[(pane, series)][int(at)] = float(value)
                edges.add((int(at), int(low), int(high)))
    return Table(lines, bars, edges)


def same(counted, drawn):
    if counted != counted or drawn != drawn:
        return counted != counted and drawn != drawn
    return abs(counted - drawn) <= 1e-9 * max(1.0, abs(counted))


# The classifier of access patterns is the tool's own heuristic; what the trace settles is
# which instructions access memory at all.
# PLAN 01 §3.3: "Every load and store carries its **effective address**; with data capture on,"
def folded(metric, lines):
    if metric != 'mem_pat':
        return lines
    out = collections.defaultdict(dict)
    for (pane, series), values in lines.items():
        into = out[(pane, 'none' if series == 'none' else 'accessing')]
        for at, value in values.items():
            into[at] = into.get(at, 0.0) + value
    return out


def apart(metric, oracle, drawn, bins, weight=None):
    """How a metric's table differs from the count, as text; and whether the count had
    anything to count.  With a weight the bars are the trace's layer of an aggregate: each
    pane's shares, scaled by the weight."""
    wanted = {key[1:]: values for key, values in oracle.lines.items() if key[0] == metric}
    gaps = {key[1:] for key in oracle.gaps if key[0] == metric}
    got, said = folded(metric, drawn.lines), []
    for key in sorted(set(wanted) | set(got)):
        for at in range(bins):
            counted = wanted.get(key, {}).get(at, float('nan') if key in gaps else 0.0)
            there = got.get(key, {}).get(at, counted if key in wanted else 0.0)
            if key not in wanted and there != there:
                continue
            if key in wanted and key not in got and (counted != counted or counted == 0):
                continue
            if not same(counted, there):
                said.append('%s/%s bin %d: drawn %r, counted %r' % (*key, at, there, counted))
    bars = {key[1]: values for key, values in oracle.bars.items() if key[0] == metric}
    for pane in sorted(set(bars) | set(drawn.bars)):
        counted, there = dict(bars.get(pane, {})), drawn.bars.get(pane, {})
        whole = sum(counted.values())
        if weight is not None:
            counted = {name: weight * value / whole for name, value in counted.items() if whole}
        said += ['%s bar %s: drawn %r, counted %r' % (pane, name, there.get(name),
                                                      counted.get(name))
                 for name in sorted(set(counted) | set(there))
                 if not same(counted.get(name, 0.0), there.get(name, 0.0))]
    subject = any(v == v and v != 0 for values in wanted.values()
                  for at, v in values.items() if at >= 0) or \
        any(v for values in bars.values() for v in values.values())
    return said, subject


def pictures(at, tool, traces, into, more):
    """The charts of every metric as pictures: (the names drawn, whether the run was clean and
    each is a well-formed picture, what was wrong)."""
    os.makedirs(into)
    status, said = draw(at, tool, traces, ['-m', 'all', '-o', into, *more])
    names, wrong = sorted(os.listdir(into)), ''
    for name in names:
        try:
            root = xml.etree.ElementTree.parse(os.path.join(into, name)).getroot()
            if not root.tag.endswith('svg') or len(root) == 0:
                wrong = '%s is no picture' % name
        except xml.etree.ElementTree.ParseError as problem:
            wrong = '%s: %s' % (name, problem)
    return [n[:-4] for n in names if n.endswith('.svg')], status == 0 and not wrong, \
        'exit %d; %r %r' % (status, wrong, said[-300:])


# PLAN 02 §8.2: "The position counts correct-path instructions exactly as the BBV plugin
# counts them, never wrong-path ones"
def counted(tsv, drawn, most):
    """The count of a decoded trace on the axis its tables are drawn on, and whether that axis
    is the one the trace is to have: bins that start at the trace's warmup boundary, of the
    narrowest power-of-two width that lays what follows the boundary on at most `most` bins,
    the last one ending with the trace.  (The count or none, the axis as text.)"""
    edges = sorted(set().union(*(t.edges for t in drawn.values())))
    if not edges or edges[0][0] != 0:
        return None, 'no bins'
    origin, width = edges[0][1], edges[0][2] - edges[0][1]
    book = Book()
    oracle = Oracle(max(width, 1), book, origin)
    for kind, what in body(tsv, book):
        if kind == 'entry':
            oracle.entry(what)
        elif kind.startswith('devio'):
            oracle.device(kind, what)
    used, span = 1 + edges[-1][0], oracle.pos - origin
    oracle.finish(used)
    straight = all(low == origin + at * width and high == min(low + width, oracle.pos)
                   for at, low, high in edges)
    fits = width > 0 and width & (width - 1) == 0 and used == -(-span // width) <= most and \
        (width == 1 or span > most * (width // 2))
    said = '%d instructions from %d on %d bins of %d, of %d allowed' % (span, origin, used,
                                                                        width, most)
    return (oracle if straight and fits and len(edges) == used else None), said


def gates(book):
    """The metrics a trace opens: by the flags its header has set, and by the body tags its
    vocabulary has."""
    names = book.header.get('flag_names', '').split(',') + \
        sorted(name for name in book.names if name.startswith('BODY_TAG_'))
    return sorted(name for name, gate in METRICS.items() if not gate or gate in names)


def held(at, metrics, oracle, drawn, needed, weight=None):
    """One cell for each metric with a table."""
    used = 1 + max(at_ for t in drawn.values() for at_, _, _ in t.edges)
    for metric in metrics:
        if metric in CANVASES or metric not in drawn:
            continue
        differs, subject = apart(metric, oracle, drawn[metric], used, weight)
        if not differs and not subject and metric not in needed:
            at.report.none(metric, 'nothing of it in this trace')
            continue
        at.report.hold(metric, not differs and subject,
                       '; '.join(differs[:3]) + (' (%d differences)' % len(differs) if differs
                                                 else 'as counted' if subject else 'no subject'))


def judged(at, tool, title, trace, tsv, needed, bins):
    """The cells of one trace on an axis of at most `bins` bins; its count."""
    report, stem = at.report, '%s.%d' % (trace[:-len('.cst')], bins)
    report.program = title
    drew, clean, wrong = pictures(at, tool, [trace], stem + '.svg.d', ['--bins', str(bins)])
    os.makedirs(stem + '.csv.d')
    status, said = draw(at, tool, [trace], ['-m', 'all', '-o', stem + '.csv.d', '--bins',
                                            str(bins), *TABLED])
    label = os.path.basename(trace)[:-len('.cst')]
    drawn = {name[:-4]: table(os.path.join(stem + '.csv.d', name), label)
             for name in sorted(os.listdir(stem + '.csv.d'))}
    oracle, axis = counted(tsv, drawn, bins)
    report.hold('axis', oracle is not None, axis)
    if oracle is None:
        return None
    open_ = gates(oracle.book)
    report.hold('drawn', clean and drew == open_,
                '%d pictures of %d metrics; %s' % (len(drew), len(open_), wrong))
    notes = sorted(line.split()[1] for line in said.splitlines() if 'is a canvas' in line)
    report.hold('tabled', status == 0 and notes == [n for n in open_ if n in CANVASES] and
                sorted(drawn) == [n for n in open_ if n not in CANVASES],
                'exit %d; %d tables; left out as canvases: %s' % (status, len(drawn), notes))
    held(at, open_, oracle, drawn, needed)
    return oracle


# A chart of many layers keeps the largest by name and draws the rest as one.
def kept(at, tool, trace, oracle):
    """With two layers kept, the opcode mix is two names and `other`, and a bin's layers still
    sum to its instructions."""
    out = trace[:-len('.cst')] + '.top2.csv'
    status, said = draw(at, tool, [trace], ['-m', 'gen_op', '--csv', '-o', out, '--top-k', '2'])
    lines = table(out, os.path.basename(trace)[:-len('.cst')]).lines if status == 0 else {}
    sums = collections.Counter()
    for values in lines.values():
        sums.update(values)
    whole = all(same(float(count), sums[at_]) for at_, count in oracle.tally['n'].items())
    at.report.hold('layers kept', status == 0 and len(lines) == 3 and whole and
                   any(series == 'other' for _, series in lines),
                   'exit %d; series %s; sums whole: %s; %r'
                   % (status, sorted(series for _, series in lines), whole, said[-120:]))


def generated(at, tool):
    """A seed's program of one thread on two axes, and of two threads."""
    more = ',wpdepth=%d' % DEPTH
    needed = set(METRICS) - set(QUIET)
    elf = summary.built(at, 'solo', False)
    tsv = summary.ran(at, 'one thread', elf, 'solo', more)
    trace = os.path.join(at.out, 'solo.cst')
    oracle = judged(at, tool, 'one thread', trace, tsv, needed, BINS)
    if oracle:
        kept(at, tool, trace, oracle)
        for name in ('conditionals', 'wasted', 'completed'):
            at.report.hold('has ' + name, oracle.subjects[name] > 0,
                           '%d' % oracle.subjects[name])
    judged(at, tool, 'one thread, few bins', trace, tsv, needed, FEW)
    elf = summary.built(at, 'duo', True)
    tsv = summary.ran(at, 'two threads', elf, 'duo', more)
    oracle = judged(at, tool, 'two threads', os.path.join(at.out, 'duo.cst'), tsv, needed, BINS)
    if oracle:
        at.report.hold('switched', oracle.subjects['switches'] > 0,
                       '%d thread switches' % oracle.subjects['switches'])


# PLAN 02 §8.3: "One pass over a schedule produces one stand-alone, self-contained trace per
# region"
def aggregated(at, tool):
    """Two regions of a schedule as one aggregate: each is a segment of its own that starts at
    its warmup boundary, on bins in proportion to its weight, and a layer of each bar chart
    scaled by its weight."""
    at.report.program = 'two regions as one'
    elf, base = os.path.join(at.out, 'program'), os.path.join(at.out, 'regions')
    link(at.cfg.isa, at.macros + assembly(at.cfg.isa), elf)
    regions = [windows.Region(6, 900, 1100, '0.25'), windows.Region(20, 900, 1100, '0.75')]
    windows.schedule(base, regions, True)
    status, _, _, wrong = windows.traced(
        at, elf, 'regions', 'simpoint:file=%s.simpoints+interval=%d+warmup=900+simulation=1100'
        % (base, windows.INTERVAL), True, 1)
    names = ['regions' + windows.file_of(region.number) for region in regions]
    traces = [os.path.join(at.out, name + '.cst') for name in names]
    at.report.hold('ended', status == 0 and not wrong and all(map(os.path.exists, traces)),
                   'exit %d; the run said %r' % (status, wrong[-200:]))
    drew, clean, wrong = pictures(at, tool, traces, base + '.svg.d', [])
    os.makedirs(base + '.csv.d')
    status, said = draw(at, tool, traces, ['-m', 'all', '-o', base + '.csv.d', *TABLED])
    at.report.hold('tabled', status == 0 and not said, 'exit %d; %r' % (status, said[-200:]))
    for name, trace, region in zip(names, traces, regions):
        at.report.program = 'two regions as one, weight %s' % region.weight
        if run.decode(at.cfg, trace, base + name + '.tsv') != 0:
            raise build.Failure('%s does not decode' % trace)
        drawn = {found[:-4]: table(os.path.join(base + '.csv.d', found), name, name)
                 for found in sorted(os.listdir(base + '.csv.d'))}
        oracle, axis = counted(base + name + '.tsv', drawn,
                               max(4, round(BINS * float(region.weight))))
        boundary = oracle and int(oracle.book.header['warmup_end_trace_insn_idx'])
        at.report.hold('axis', oracle is not None and boundary == oracle.origin > 0,
                       '%s; the boundary is at %s' % (axis, boundary))
        if oracle:
            at.report.hold('drawn', clean and drew == sorted(drawn) == gates(oracle.book),
                           '%d pictures, %d tables; %s' % (len(drew), len(drawn), wrong))
            held(at, sorted(drawn), oracle, drawn, set(ALWAYS), float(region.weight))


def brought(at, tool, trace, needed):
    """A trace of another run, held to the same counts."""
    name = os.path.splitext(os.path.basename(trace))[0]
    tsv = os.path.join(at.out, name + '.tsv')
    if run.decode(at.cfg, trace, tsv) != 0:
        raise build.Failure('%s does not decode' % trace)
    link_ = os.path.join(at.out, name + '.cst')
    os.symlink(os.path.abspath(trace), link_)
    oracle = judged(at, tool, name, link_, tsv, needed, BINS)
    if oracle:
        print('[visualize] %s: %s' % (name, ', '.join('%s %d' % item
                                                      for item in sorted(oracle.subjects.items()))))


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.visualize')
    parser.add_argument('--isa', required=True, choices=ISAS)
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--cst-visualize', help='the visualizer, where not the build\'s')
    parser.add_argument('--trace', help='a trace of another run to hold, in place of the seed\'s')
    parser.add_argument('--with', dest='needed', nargs='+', default=[], choices=sorted(METRICS),
                        help='the metrics the trace of --trace must give something to count')
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=300, help='seconds a run may take')
    args = parser.parse_args()
    report = cells.Report()
    tool = args.cst_visualize or os.path.join(args.build_dir, 'contrib', 'plugins',
                                              'cst_visualize')
    try:
        cfg = markers.config(args)
        cfg = cfg._replace(isa=importlib.import_module('.' + args.isa, __package__))
        os.makedirs(args.out)
        at = windows.Setup(cfg, args.out, markers.sequences(cfg.isa, args.out)[0], report)
        if args.trace:
            brought(at, tool, args.trace, set(args.needed))
        else:
            generated(at, tool)
            aggregated(at, tool)
    except (build.Failure, OSError, subprocess.SubprocessError) as problem:
        print('[visualize] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[visualize] %s: %d held, %d failed' % (args.isa, report.held, report.failed))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
