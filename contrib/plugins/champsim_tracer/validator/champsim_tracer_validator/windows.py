#
# ChampSim Tracer validator: the window cells of a user-mode run
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.windows --isa ISA --build-dir DIR -o OUT
#
# One program is traced whole and then under every window mode, and what a window's trace must
# hold is a stretch of the whole one, to the value.  Where the stretch lies is not the tracer's to
# say: the BBV plugin of the same build runs the same program with an interval of one instruction,
# so that it writes a line at every block it counts, and the lines are the position (window_oracle).
# A second program of two threads is held to each thread's own count.  OUT must not exist.  Exit
# status: 0 every cell held; 1 a cell failed; 2 the cells could not run.
# PLAN 02 §8.2: "The position counts correct-path instructions exactly as the BBV plugin counts
# them, never wrong-path ones"
# PLAN 04 §7: "SimPoint region identity; every close reason produced by a cell and read back"

import argparse
import collections
import importlib
import os
import subprocess
import sys

from . import build, cells, markers, run
from .program import PID
from .trace import rows
from .window_oracle import Oracle, Read, counts, stats
from .window_program import LINE, OWN_EXIT, assembly, link, pair

ISAS = ('riscv64', 'x86_64', 'aarch64', 'mipsel')
INTERVAL = 700                          # of the schedules: not a multiple of a turn of the program
# How much more of the host's memory a run may come to hold for having closed MANY regions than
# for having closed FEW of the same length, in KiB: about three for each region more.
FEW, MANY, GROWTH = 100, 1400, 4096
# The turns of the program a failing compressor is run under: its body is more than the writer's
# queue holds on every target, so the program cannot reach its end before a failed write is found.
# PLAN 04 §3.11: "a bounded SPSC queue of buffers; `write(member, buf)` blocks when full"
LASTING = 40000
STOPS = '/usr/bin/head -c 4096'         # what a compressor takes that stops reading its member

Setup = collections.namedtuple('Setup', 'cfg out macros report')


# PLAN 02a §10: "Let a plugin setting reach the guest: the environment the guest sees is the
# user's, not the harness's (02 §9.5)."
def emulate(at, plugin, elf, base, ahead=(), under=()):
    """One run of a program under a plugin, the emulator given `ahead` of its own arguments and
    the run made under `under`, a command of the host's that measures what it starts: (qemu's
    exit status, its peak resident size in KiB, what the program and the run printed)."""
    cfg = at.cfg
    # A process starts with the peak size of the one it was forked from, so it is measured under
    # a parent that is small.
    command = [*under, '/usr/bin/time', '-q', '-f', '%M', '-o', base + '.size',
               '/usr/bin/timeout', str(cfg.timeout), cfg.qemu, *ahead, '-seed', '1', '-pid',
               str(PID), '-plugin', plugin, elf]
    try:
        with open(base + '.stdout', 'wb') as out, open(base + '.stderr', 'wb') as err:
            status = subprocess.run(command, stdout=out, stderr=err, env={},
                                    preexec_fn=run.capped).returncode
        with open(base + '.size') as f:
            peak = int(f.read())
    except (OSError, ValueError) as problem:
        raise build.Failure('%s: %s' % (cfg.qemu, problem))
    return status, peak, markers.said(base + '.stdout', 4096).decode(
        errors='replace'), markers.said(base + '.stderr', 4096).decode(errors='replace')


def traced(at, elf, name, window, compress=True, wrong=0):
    """One traced run; its files lie beside OUT/name."""
    base = os.path.join(at.out, name)
    option = '%s,outfile=%s,memdata=1,regdata=1,wp=%d' % (at.cfg.plugin, base, wrong)
    if window:
        option += ',trace_window=' + window
    if compress and run.CODECS[at.cfg.compress][0]:
        option += ',compress=' + run.CODECS[at.cfg.compress][0]
    return emulate(at, option, elf, base)


def read(at, name, counter=None):
    """The trace at OUT/name.cst, decoded; none where there is none or it does not decode."""
    base = os.path.join(at.out, name)
    if not os.path.exists(base + '.cst') or \
            run.decode(at.cfg, base + '.cst', base + '.tsv') != 0 or \
            run.audit(at.cfg, base + '.cst', base + '.audit') != 0:
        return None
    return Read(base + '.tsv', counter)


def speculated(path):
    """How many wrong-path blocks a decoded trace holds."""
    return sum(row[0] == 'wpblock' for row in rows(path))


def counted(at, elf, name):
    """The instructions of each block the BBV plugin counts, in order, one list a thread."""
    base = os.path.join(at.out, name)
    plugin = os.path.join(os.path.dirname(at.cfg.plugin), 'libbbv.so')
    status, _, _, said = emulate(at, '%s,interval=1,outfile=%s' % (plugin, base), elf, base)
    if status != OWN_EXIT:
        raise build.Failure('the BBV plugin\'s run: exit %d; %s' % (status, said[-300:]))
    return [counts('%s.%d.bb' % (base, vcpu)) for vcpu in range(2)
            if os.path.exists('%s.%d.bb' % (base, vcpu))]


# PLAN 03 §T7: "if no window open and `c' > start`: open the segment now; this block is traced
# whole (entries begin at its first instruction)."
# PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
def matches(at, name, oracle, want, close, head):
    """The cells of one window's trace: the stretch `want` of the whole run, to the value; the
    register file it begins with; the reason it closed; and what its header says of it."""
    report, r = at.report, read(at, name)
    whole = oracle.entries[want.first:want.last + 1]
    if r is None or not r.entries or not whole:
        report.hold('trace', False, 'the run left no trace that decodes, audits and has entries, '
                    'or the count puts none there: %s' % (want,))
        return
    same = [entry.key for entry in whole] == [entry.key for entry in r.entries]
    report.hold('position', same,
                'the trace holds %d entries from 0x%x, at the run\'s instruction %s; the count '
                'puts %d there, from 0x%x, at instruction %d'
                % (len(r.entries), r.entries[0].pc, oracle.find(r.entries), len(whole),
                   whole[0].pc, whole[0].at))
    # A window that begins ahead of the first write of the loop's counter finds none to compare.
    now, was = r.regfiles.get(r.entries[0].thread, {}).get(oracle.counter), oracle.held(want.first)
    report.hold('register file', r.filed and (now == was or was is None),
                'ahead of its entries: %s; %s is %s, and was %s there'
                % (r.filed, oracle.counter, now, was))
    report.hold('thread end', r.ends_at == [len(r.entries) - 1],
                'the entries that end the thread: %s of %d' % (r.ends_at, len(r.entries)))
    said = stats(os.path.join(at.out, name))
    report.hold('close', (said.get('close'), said.get('complete')) == (close, 'yes'),
                'closed by %s, complete: %s; the window is to close by %s'
                % (said.get('close'), said.get('complete'), close))
    held = {key: r.header.get(key) for key in head}
    report.hold('header', held == head, '%s; it is to be %s' % (held, head))


def heading(start, stop, warmup=0, boundary=0, weight=None):
    """The header's fields that say which stretch a segment is."""
    out = {'start_insn': str(start), 'warmup_insns': str(warmup),
           'total_target_insns': str(stop - start if stop else 0),
           'warmup_end_trace_insn_idx': str(boundary)}
    if weight is not None:
        out['simpoint_weight'] = weight
    return out


# ---- the count windows ----

def places(oracle):
    """The windows of the count: [start, stop) by what each puts the two at."""
    line = oracle.blocks
    turn = next(k for k, block in enumerate(line) if block.at > oracle.total // 3 and block.long)
    first, second = line[turn], line[turn + 1]
    ahead = line[turn - 1]
    out = [
        ('from the start', 0, ahead.at),
        ('at a block', first.at, first.at + 1),
        # PLAN 03 §T7: "if a window is open and `c' >= stop`: this block is the last"
        ('one short of a block', first.at - 1, ahead.at + ahead.n + INTERVAL),
        # A translation block that goes on a block begins none: the window opens at the next.
        # PLAN 02 §0: "so a window's first entry is a whole block (§8.5)."
        ('inside a block', second.at + 1, second.at + second.n + 1),
        ('to a block\'s inside', second.at - 1, second.at + second.n + INTERVAL + 7),
    ]
    loops = [k for k, block in enumerate(line) if block.loops and block.at > oracle.total // 2]
    if loops:
        # PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path
        # alike"
        middle = line[loops[5]].at
        out += [('to inside a loop of one instruction', middle - 300, middle + 1),
                ('from inside one', middle, middle + 400)]
    return out


# PLAN 02 §8.5: "A window opens at the block entry at which the position crosses its start and
# closes on the whole block that completes its budget, so it lands exactly where a BBV-cut
# schedule put it (§8.2)"
def icount(at, elf, oracle):
    for k, (title, start, stop) in enumerate(places(oracle)):
        at.report.program = 'icount ' + title
        name = 'count%d' % k
        status, _, said, wrong = traced(at, elf, name, 'icount:start=%d+stop=%d' % (start, stop))
        at.report.hold('ended', status == 0 and not said and not wrong,
                       'exit %d; the program printed %r, the run %r' % (status, said, wrong))
        matches(at, name, oracle, oracle.window(start, stop), 'BUDGET', heading(start, stop))
        # PLAN 03 §T6: "the position clock does not advance; a marker match on the wrong path is
        # ignored."
        at.report.program = 'icount %s, the wrong path on' % title
        status, _, said, wrong = traced(at, elf, name + 'w',
                                        'icount:start=%d+stop=%d' % (start, stop), wrong=1)
        at.report.hold('ended', status == 0 and not said and not wrong,
                       'exit %d; the program printed %r, the run %r' % (status, said, wrong))
        matches(at, name + 'w', oracle, oracle.window(start, stop), 'BUDGET',
                heading(start, stop))
        r = read(at, name + 'w')
        blocks, steered = speculated(os.path.join(at.out, name + 'w.tsv')), r.steered if r else 0
        # PLAN 02 §6.2: "A `REP`/MOPS iteration has no wrong path: its loop-back is the
        # sequencer's, not a fetch redirect."
        at.report.hold('wrong path', (blocks > 0) == (steered > 0),
                       '%d wrong-path blocks in the window, of whose entries %d end in a fetch '
                       'decision' % (blocks, steered))


# PLAN 02 §8.5: "A segment closes by exactly one of: its budget; END; program exit (user mode);"
def cut_short(at, elf, oracle):
    """A window the program does not live to fill, one it does not live to see, and one with no
    stop."""
    total = oracle.total
    for name, title, start, stop in (('exit', 'past the exit', total - 900, total + 5000),
                                     ('open', 'with no stop', total - 900, None)):
        at.report.program = 'icount ' + title
        keys = 'icount:start=%d' % start + ('+stop=%d' % stop if stop else '')
        status, _, said, wrong = traced(at, elf, name, keys)
        at.report.hold('ended', status == OWN_EXIT and said == LINE and not wrong,
                       'exit %d, which is the program\'s %d; it printed %r, the run %r'
                       % (status, OWN_EXIT, said, wrong))
        matches(at, name, oracle, oracle.window(start, stop), 'EXIT', heading(start, stop))
    at.report.program = 'icount never reached'
    status, _, said, wrong = traced(at, elf, 'never', 'icount:start=%d' % (total + 1))
    at.report.hold('alarm', status == OWN_EXIT and 'ALARM' in wrong and 'never.cst' in wrong and
                   not os.path.exists(os.path.join(at.out, 'never.cst')),
                   'exit %d, no trace, and the run said %r' % (status, wrong))


# PLAN 03 §T7: "The `symbol` window counts block entries whose template's `symbol` is the named
# one and opens at the Nth."
def symbol(at, elf, oracle):
    inside = oracle.inside('probe')
    for name, nth, budget in (('symbol1', 1, 900), ('symbol5', 5, 2000), ('symbolx', 3, 0)):
        at.report.program = 'symbol occurrence %d' % nth
        start = oracle.entries[inside[nth - 1]].at
        stop = start + budget if budget else None
        status, _, said, wrong = traced(
            at, elf, name, 'symbol:name=probe+occurrence=%d+simulation=%d' % (nth, budget))
        want = (0, '') if budget else (OWN_EXIT, LINE)
        at.report.hold('ended', (status, said) == want and not wrong,
                       'exit %d; the program printed %r, the run %r' % (status, said, wrong))
        matches(at, name, oracle, oracle.window(start, stop), 'BUDGET' if budget else 'EXIT',
                heading(start, stop))
    at.report.program = 'symbol never entered so often'
    status, _, _, wrong = traced(at, elf, 'symboln',
                                 'symbol:name=probe+occurrence=%d' % (len(inside) + 1))
    at.report.hold('alarm', status == OWN_EXIT and 'ALARM' in wrong and
                   not os.path.exists(os.path.join(at.out, 'symboln.cst')),
                   'exit %d, no trace, and the run said %r' % (status, wrong))


# ---- the schedules ----

# A region of a schedule: its interval, and the length of its warmup, which the program's start
# may leave no room for.
Region = collections.namedtuple('Region', 'number warmup simulation weight')


def file_of(number, interval=INTERVAL):
    """The part of a region's name that is its position, in billions."""
    whole, part = divmod(number * interval, 10 ** 9)
    part = ('%09d' % part).rstrip('0')
    return '-%d%sB' % (whole, '_' + part if part else '')


def schedule(path, regions, weights):
    """The SimPoint tool's two files, the regions in no order."""
    with open(path + '.simpoints', 'w') as f:
        f.write('# a schedule\n\n' + ''.join('%d %d\n' % (region.number, k)
                                             for k, region in reversed(list(enumerate(regions)))))
    if weights:
        with open(path + '.weights', 'w') as f:
            f.write(''.join('%s %d\n' % (region.weight, k) for k, region in enumerate(regions)))


def simulate(at, elf, name, regions, warmup, simulation, compress=True):
    """One run of a schedule."""
    base = os.path.join(at.out, name)
    schedule(base, regions, True)
    keys = 'simpoint:file=%s.simpoints+interval=%d+warmup=%d+simulation=%d' % (
        base, INTERVAL, warmup, simulation)
    return traced(at, elf, name, keys, compress)


# PLAN 02 §8.3: "Regions may overlap; each still gets its complete trace, and a region's trace is
# the same whether traced alone or as one of N"
def identical(at, one, many):
    """Whether two containers hold the same body, templates and mappings, and headers that differ
    in the command line and the time alone."""
    a, b = (run.members(at.cfg, os.path.join(at.out, name + '.cst')) for name in (one, many))
    apart = [name for name in ('body', 'templates', 'mappings') if a.get(name) != b.get(name) or
             name not in a]
    heads = [Read(os.path.join(at.out, name + '.tsv')).header for name in (one, many)]
    apart += ['header ' + key for key in sorted(set(heads[0]) | set(heads[1]))
              if key not in ('command', 'datetime') and heads[0].get(key) != heads[1].get(key)]
    at.report.hold('identity', not apart, 'the region alone and as one of several differ in: %s'
                   % (', '.join(apart) or 'nothing'))


# PLAN 02 §8.3: "One pass over a schedule produces one stand-alone, self-contained trace per
# region"
def simpoint(at, elf, oracle):
    """A schedule whose first region has less ahead of it than its warmup, whose next two overlap
    by theirs, and whose fourth is by itself; each region again alone."""
    warmup, simulation = 900, 1100
    regions = [Region(number, min(warmup, number * INTERVAL), simulation, weight)
               for number, weight in ((1, '0.125'), (6, '0.25'), (7, '0.375'), (20, '0.0625'))]
    at.report.program = 'simpoint schedule'
    status, _, said, wrong = simulate(at, elf, 'many', regions, warmup, simulation)
    made = sorted(name for name in os.listdir(at.out)
                  if name.startswith('many') and name.endswith('.cst'))
    named = sorted('many%s.cst' % file_of(region.number) for region in regions)
    at.report.hold('ended', status == 0 and not said and not wrong and made == named,
                   'exit %d; the program printed %r, the run %r; it left %s, and is to leave %s'
                   % (status, said, wrong, made, named))
    for k, region in enumerate(regions):
        position = region.number * INTERVAL
        start, stop = position - region.warmup, position + simulation
        want = oracle.window(start, stop, position)
        at.report.program = 'simpoint region %d' % k
        matches(at, 'many' + file_of(region.number), oracle, want, 'BUDGET',
                heading(start, stop, region.warmup, want.boundary, region.weight))
        # the cluster of a schedule's one line is its number: the weight is the region's
        status = simulate(at, elf, 'one%d' % k, [region], warmup, simulation)[0]
        alone = 'one%d%s' % (k, file_of(region.number))
        if status == 0 and read(at, alone) is not None:
            identical(at, alone, 'many' + file_of(region.number))
        else:
            at.report.hold('identity', False, 'the region alone: exit %d, no trace' % status)


# PLAN format §Step2: "Boundary rule (fan-out atomicity): the boundary never splits one
# architectural instruction's records across the warmup/measure line."
def warm_in_a_loop(at, elf, oracle):
    """A SimPoint that falls between two iterations of one instruction."""
    loops = [block.at for block in oracle.blocks if block.loops and block.at > oracle.total // 2]
    if not loops:
        at.report.program = 'simpoint inside a loop'
        at.report.none('position', 'the ISA has no instruction that loops')
        return
    position, warmup, simulation = loops[5], 300, 700
    base = os.path.join(at.out, 'loop')
    schedule(base, [Region(position, 0, 0, '0.5')], True)
    status = traced(at, elf, 'loop', 'simpoint:file=%s.simpoints+interval=1+warmup=%d+'
                    'simulation=%d' % (base, warmup, simulation))[0]
    want = oracle.window(position - warmup, position + simulation, position)
    at.report.program = 'simpoint inside a loop'
    at.report.hold('ended', status == 0, 'exit %d' % status)
    matches(at, 'loop' + file_of(position, 1), oracle, want, 'BUDGET',
            heading(position - warmup, position + simulation, warmup, want.boundary, '0.5'))


# PLAN 02 §8.3: "If the run ends before the last scheduled region is traced, the tracer alarms
# loudly, naming the regions not traced"
def unopened(at, elf, oracle):
    """A schedule the program ends inside a region of, with another behind its end."""
    last = (oracle.total - 1) // INTERVAL
    regions = [Region(last, 0, INTERVAL * 2, '0.5'), Region(last + 9, 0, INTERVAL * 2, '0.5')]
    at.report.program = 'simpoint past the exit'
    status, _, said, wrong = simulate(at, elf, 'late', regions, 0, INTERVAL * 2)
    gone = 'late%s.cst' % file_of(last + 9)
    at.report.hold('alarm', status == OWN_EXIT and said == LINE and 'ALARM' in wrong and
                   gone in wrong and 'late%s.cst' % file_of(last) not in wrong and
                   not os.path.exists(os.path.join(at.out, gone)),
                   'exit %d; the run said %r of %s' % (status, wrong, gone))
    start = last * INTERVAL
    matches(at, 'late' + file_of(last), oracle, oracle.window(start, start + INTERVAL * 2),
            'EXIT', heading(start, start + INTERVAL * 2, 0, 0, '0.5'))
    left = stats(os.path.join(at.out, 'late' + file_of(last))).get('unopened_regions')
    at.report.hold('counted', left == '1', 'the open segment counts %s regions not opened' % left)


# PLAN 02 §8.3: "own header, own templates, own body, carrying nothing from a prior region, no
# branch history, no dictionary state, no counts"
def closed_and_gone(at, *_):
    """What a run holds does not grow with the regions it has closed: a program of one loop,
    whose every region holds the same code, under two schedules with the same last region, so
    that the two runs execute the same."""
    peak = {}
    at.report.program = 'simpoint'
    elf = os.path.join(at.out, 'single')
    link(at.cfg.isa, pair(at.cfg.isa, False)[0], elf)
    for n in (FEW, MANY):
        regions = [Region(MANY - 1 - k * (MANY // n), 0, 60, '0.1') for k in range(n)]
        base = os.path.join(at.out, 'held%d' % n)
        schedule(base, regions, False)
        status, peak[n], _, wrong = traced(
            at, elf, 'held%d' % n,
            'simpoint:file=%s.simpoints+interval=60+simulation=60' % base, False)
        made = sum(name.startswith('held%d-' % n) and name.endswith('.cst')
                   for name in os.listdir(at.out))
        at.report.hold('%d regions' % n, status == 0 and made == n and not wrong,
                       'exit %d, %d traces; the run said %r' % (status, made, wrong))
    whole = traced(at, elf, 'whole-size', '', False)[1]
    at.report.hold('memory', peak[MANY] - peak[FEW] < GROWTH,
                   'peak resident KiB: %d with %d regions, %d with %d, %d traced whole'
                   % (peak[FEW], FEW, peak[MANY], MANY, whole))


# PLAN 04 §3.11: "a non-zero status or a short write closes the segment with the write error as
# its reason and the run exits non-zero"
# PLAN 02 §8.6: "a write that fails (a full filesystem, a compressor that exits) is reported, and a
# trace that lost bytes never presents as complete"
def failing(out, name, takes):
    """A compressor that fails, in OUT: it reads what `takes` does of a member and exits with a
    status of its own.  The tracer starts no compressor but one of the names it knows, so it is
    the zstd of a directory of its own."""
    os.makedirs(os.path.join(out, name + '.d'))
    tool = os.path.join(out, name + '.d', 'zstd')
    with open(tool, 'w') as f:
        f.write('#!/bin/sh\n%s > /dev/null\nexit 3\n' % takes)
    os.chmod(tool, 0o755)
    return tool


# PLAN 03 §T9: "a write error is reported and closes the segment with that error as its reason"
def lost(at, elf, _):
    """A compressor that fails.  One that stops reading ends the run where the write fails, long
    before the program's end: the program prints nothing.  One that reads every member whole and
    then fails is found at the close, behind the program's end.  Either way the segment is closed
    by the write error and is incomplete, and the run fails and says why."""
    lasting = os.path.join(at.out, 'lasting')
    link(at.cfg.isa, at.macros + assembly(at.cfg.isa, turns=LASTING), lasting)
    for name, takes, program, printed in (('stops', STOPS, lasting, ''),
                                          ('fails', '/usr/bin/cat', elf, LINE)):
        at.report.program = 'a compressor that ' + name
        tool = failing(at.out, name, takes)
        base = os.path.join(at.out, name)
        status, _, said, wrong = emulate(
            at, '%s,outfile=%s,memdata=1,regdata=1,compress=%s' % (at.cfg.plugin, base, tool),
            program, base)
        closed = stats(base)
        at.report.hold('ended', status == 1 and said == printed and 'write error' in wrong,
                       'exit %d; the program printed %r, the run %r' % (status, said, wrong[-300:]))
        at.report.hold('close', (closed.get('close'), closed.get('complete')) ==
                       ('WRITE_ERROR', 'no') and 'write_error' in closed,
                       'closed by %s, complete: %s, write error: %s'
                       % (closed.get('close'), closed.get('complete'), closed.get('write_error')))


# ---- the marker window's budget, and two threads ----

# PLAN 02 §8.4: "START latches the marker's virtual address and opens the window there for the
# process that ran it; the position starts counting there."
def marker(at, elf, oracle):
    """The budget of a marker window is counted from START, whose block is the run's first."""
    base = oracle.entries[1].at
    budget = 3000
    at.report.program = 'marker budget'
    status, _, said, wrong = traced(at, elf, 'marker', 'marker:simulation=%d' % budget)
    at.report.hold('ended', status == 0 and not said and not wrong,
                   'exit %d; the program printed %r, the run %r' % (status, said, wrong))
    matches(at, 'marker', oracle, oracle.window(base, base + budget), 'BUDGET',
            heading(0, budget))
    at.report.program = 'marker END'
    status, _, said, _ = traced(at, elf, 'marked', 'marker:simulation=%d' % (1 << 40))
    closed = stats(os.path.join(at.out, 'marked'))
    at.report.hold('close', status == 0 and not said and
                   (closed.get('close'), closed.get('complete')) == ('END', 'yes'),
                   'exit %d; closed by %s, complete: %s'
                   % (status, closed.get('close'), closed.get('complete')))


# PLAN 02 §8.2: "In user mode the count is kept per thread, as the BBV plugin keeps it, and a
# window opens or closes when a thread's own count crosses the boundary."
def strands(at, name, turning, start, stop, goes_on):
    """The cells of a window two threads ran, each turning in a loop of its own: it opens at the
    turn one of them crosses its start in, by its own count, and closes with the one a thread
    crosses its stop in, which is the one thread it ends where the run `goes_on` behind it.
    `turning` is, by the PC of a loop, the instructions ahead of it, those of a turn, and the
    turns.  A turn is named by the loop's counter, as the thread's register file holds it."""
    counter = 'REG_GPR%d' % at.cfg.isa.COUNTER
    r = read(at, name, counter)
    if r is None or len(turning) != 2:
        at.report.hold('trace', False, 'no trace that decodes, or no count to hold it to: %s'
                       % turning)
        return
    first, last, next_to = {}, {}, {}
    for thread, file in r.regfiles.items():
        mine = [k for k, entry in enumerate(r.entries) if entry.thread == thread]
        if len(mine) > 1 and r.entries[mine[0]].pc in turning:
            pc = r.entries[mine[0]].pc
            ahead, size, turns = turning[pc]
            turn = turns - file[counter]
            first[pc] = turn - (start - ahead) // size
            last[pc] = turn + len(mine) - 1 - ((stop - ahead + size - 1) // size - 1)
            next_to[pc] = file[counter] - r.values[mine[1]]
    at.report.hold('opens', 0 in first.values() and all(gap <= 0 for gap in first.values()),
                   'how many turns each thread\'s first is from the one that crosses the start: %s'
                   % first)
    # The thread whose block is the last ends there; the other runs on until that block is sealed,
    # and at the run's end until the emulator has stopped it.
    # PLAN 03 §T7: "this block is the last; after its terminator seals, close with `BUDGET`"
    ended = {r.entries[k].pc for k in r.ends_at}
    at.report.hold('closes', any(last.get(pc) == 0 for pc in ended) and
                   (len(r.ends_at) == 1 or not goes_on),
                   'how many turns each thread\'s last is from the one that crosses the stop: %s; '
                   'the loops of the threads it ends: %s' % (last, ended))
    # PLAN 02 §0: "so a window's first entry is a whole block (§8.5)."
    at.report.hold('whole blocks', all(r.whole.values()) and r.filed and
                   set(next_to.values()) == {1},
                   'each thread\'s first entry is a whole block: %s; their files are ahead: %s, '
                   'and the first turn counts down from them by: %s'
                   % (r.whole, r.filed, next_to))


# PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
# independently"
def threads(at):
    """Two threads under a window, and under regions of which each opens while both are recorded
    into the ones before: one thread opens them all wherever in a block the other is."""
    elf = os.path.join(at.out, 'pair')
    text, loops = pair(at.cfg.isa)
    link(at.cfg.isa, text, elf)
    where, turning = build.symbols(at.cfg.isa, elf), {}
    for line in counted(at, elf, 'pair-count'):
        for label, (size, turns) in loops.items():
            if size in line:
                turning[where[label]] = (sum(line[:line.index(size)]), size, turns)
    base, numbers, step = os.path.join(at.out, 'pairs'), range(120, 140), 500
    schedule(base, [Region(number, 0, 0, '0.5') for number in numbers], True)
    parts = [(file_of(number, step), number * step, number != numbers[-1]) for number in numbers]
    for title, name, window, regions in (
            ('icount', 'pair', 'icount:start=60000+stop=66000', (('', 60000, False),)),
            ('simpoint', 'pairs',
             'simpoint:file=%s.simpoints+interval=%d+simulation=6000' % (base, step), parts)):
        at.report.program = title + ' of two threads'
        status, _, said, wrong = traced(at, elf, name, window)
        at.report.hold('ended', status == 0 and not said and not wrong,
                       'exit %d; the run said %r' % (status, wrong))
        for part, start, goes_on in regions:
            at.report.program = '%s of two threads, from %d' % (title, start)
            strands(at, name + part, turning, start, start + 6000, goes_on)


def judge(at):
    """Every cell.  The count is the program's own: the BBV plugin's run and the whole trace
    agree on what it executed, or there is nothing to hold a window to."""
    isa = at.cfg.isa
    elf = os.path.join(at.out, 'program')
    link(isa, at.macros + assembly(isa), elf)
    lines = counted(at, elf, 'count')
    traced(at, elf, 'whole', '')
    counter = 'REG_GPR%d' % isa.COUNTER
    whole = read(at, 'whole', counter)
    if whole is None:
        raise build.Failure('the program traced whole leaves no trace that decodes')
    oracle = Oracle(whole, lines[0], build.symbols(isa, elf), counter)
    at.report.program = 'the count'
    at.report.hold('the whole run', oracle.total == sum(lines[0]) and oracle.split > 0,
                   'the trace holds %d instructions and the BBV plugin counts %d, in %d blocks, '
                   '%d of them inside one of the program\'s'
                   % (oracle.total, sum(lines[0]), len(lines[0]), oracle.split))
    for cell in (icount, cut_short, symbol, simpoint, warm_in_a_loop, unopened, closed_and_gone,
                 lost, marker):
        cell(at, elf, oracle)
    threads(at)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.windows')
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
        judge(Setup(cfg, args.out, markers.sequences(cfg.isa, args.out)[0], report))
    except (build.Failure, OSError, subprocess.SubprocessError) as problem:
        print('[windows] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[windows] %s: %d held, %d failed' % (args.isa, report.held, report.failed))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
