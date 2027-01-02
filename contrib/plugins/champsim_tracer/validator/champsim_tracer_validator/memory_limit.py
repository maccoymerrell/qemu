#
# ChampSim Tracer validator: the cells of the code buffer and of the memory limit
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.memory_limit --isa ISA --build-dir DIR -o OUT
#
# What a trace holds is the guest's doing and none of the host's.  One program, of more code
# than the emulator's smallest buffer of translations holds and with a wrong path at every
# branch, is traced three times: under a large buffer, under the smallest, and under the
# smallest with a memory limit of one byte.  The smallest buffer is flushed over and over, some
# of the times under a session, which is then run again; and at each flush the limit frees
# every template a wrong path minted, which the wrong paths of the next turn of the program's
# loop see again.  The three traces are to be the same: member for member, and row for row as
# the decoder reads them.  The sidecars say that the flushes, the frees and the returns
# happened, without which the sameness would show nothing.
#
# The program has the two blocks a session leaves before their end, and the cells hold their
# templates to the bytes: a block longer than a wrong path runs, which the budget stops inside,
# and on MIPS a branch-likely that annuls its slot.
#
# The decodes a template is made of are the run's, and two regions open at once share them.  So
# two regions that overlap are traced under a limit the earlier one's templates pass while the
# later one's have not: what the earlier frees, the later still has, and each region's trace is
# to be the one it has traced alone.
#
# A system call is served outside the emulator's loop of execution, where nothing keeps a flush
# of the translations away.  So the program is traced in a second form too, of two threads: the
# first starts the second and waits for its end in one call, the second runs the loop, and the
# first thread's call lasts through every flush the second one's code forces.  Each thread's
# instructions are to be the same under the smallest buffer as under the large one.
# PLAN 03 §P2: "In user mode a `SYSCALL`'s `after` fires once the host has completed the call"
# OUT must not exist.
# Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not run.
# PLAN 04 §2.5: "small `tb-size`, deep `wpdepth`; no cut, `RERUN` counter > 0, trace identical
# to a large-buffer run"
# PLAN 02 §8.6: "The memory limit on wrong-path-minted templates frees their state rather than
# letting it grow; a block whose state was freed is the same template when seen again, and
# nothing on the correct path changes."

import argparse
import collections
import importlib
import itertools
import os
import random
import subprocess
import sys

from . import build, cells, markers, run
from .markers import Text
from .trace import Trace, rows
from .window_oracle import stats
from .window_program import EXIT, LINE, OWN_EXIT, link
from .windows import Setup, emulate, file_of, identical, schedule

ISAS = ('riscv64', 'x86_64', 'aarch64', 'mipsel')
SEED = 4242                             # of the program's branches
STATIONS = 600                          # the branches of a turn of the program's loop
BETWEEN = 5                             # the instructions a station's branch goes over
TURNS = 8
DEPTH = 24                              # the wpdepth of the runs
FAR = 2 * DEPTH + 40                    # the instructions of a block no wrong path runs out
VALUES = (0, 1, 2, 3)                   # what a station's branch compares
# The runs: (name, the code buffer in MiB, the limit in bytes).  The names and the values are of
# one length each, so that no string the emulator is given differs in length between two runs.
# PLAN 02a §10: "Let a plugin setting reach the guest: the environment the guest sees is the
# user's, not the harness's (02 §9.5)."
ARMS = (('large', '256', '0'), ('small', '001', '0'), ('limit', '001', '1'))
RERUNS = 'rerun_sessions'
HELD, FREED, RESTORED = 'templates_wp_bytes', 'templates_wp_freed', 'templates_wp_restored'
DECODES, GONE = 'decoded_insns', 'decoded_insns_freed'     # of the run's log of decodes
TIMES = ('run_ns', 'close_ns', 'time_shift_ns')
# The rows of a decoded trace that say how its container was written, the command line of the
# run among them.
WRITTEN = ('member', 'budget', 'header')
SLOTTED = ('BRANCH_DIRECT', 'BRANCH_INDIRECT')      # the branches of MIPS that have a delay slot

# A region of a schedule, by its number; and the two regions of the runs, in intervals of a
# quarter of a turn of the program's loop with a warmup of two turns: the first opens with the
# program, the second an interval behind it, and the first closes a turn after that.
Region = collections.namedtuple('Region', 'number')
REGIONS = (Region(4), Region(9))
WARMUP = 8                              # in intervals

# One run: its container's members, its sidecar's lines, and the file of its decoded rows.
Ran = collections.namedtuple('Ran', 'members said rows')
# A decoded trace's templates: where each starts, how many instructions it has, the branch type
# of each instruction, and the blocks of the wrong paths as (template, first, last).
Shape = collections.namedtuple('Shape', 'starts sizes branch blocks')


# A station's branch compares two constants, so it goes one way at every turn: where it is
# taken, the instructions it goes over are code only a wrong path enters, and where it is not,
# its target is the start of a block only a wrong path has.  `far` lies behind a jump and is
# entered by that jump's wrong path alone.
# PLAN 02 §6.2: "direct jump or call, taken | a BTB miss: it did not know a branch was there"
def assembly(isa, waited=False):
    """The program: TURNS turns of a loop through `far`'s jump and STATIONS branches, then the
    line it prints and its exit.  `waited`: a second thread runs the loop, and the first, which
    started it, waits for its end."""
    rng = random.Random(SEED)
    a, b = isa.SCRATCH[1], isa.SCRATCH[2]
    t = Text(isa)
    t.at('_start', '__start')
    if waited:
        # PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
        t.put(isa.spawn('second', 'cv_stack', 'cv_tid'))
        t.at('again')
        t.put(isa.join('cv_tid', 'again'))
        t.end(isa.jump('out'))
        t.at('second')
    t.put(isa.number(isa.COUNTER, TURNS))
    t.end(isa.jump('turn'))
    t.at('turn')
    t.end(isa.jump('past'))
    t.at('far')
    for _ in range(FAR):
        t.small()
    t.end(isa.jump('past'))
    t.at('past')
    for station in range(STATIONS):
        t.put(isa.small(a, rng.choice(VALUES)) + isa.small(b, rng.choice(VALUES)))
        t.end(isa.branch(rng, a, b, 'over%d' % station))
        for _ in range(BETWEEN):
            t.small()
        t.at('over%d' % station)
    # the loop's branch goes to a label beside it: a turn is longer than a branch of every
    # target reaches
    t.end(isa.count_down(isa.COUNTER, 'back'))
    t.end(isa.exit_thread() if waited else isa.jump('out'))
    t.at('back')
    t.end(isa.jump('turn'))
    t.at('out')
    t.put(isa.write_call('said', len(LINE)))
    t.lines += ['    ' + EXIT[isa.NAME] % OWN_EXIT, '    .data', '    .balign 16', 'said:',
                '    .ascii "%s"' % LINE, '    .balign 16']
    if waited:
        t.lines += ['cv_tid:', '    .quad 0', '    .zero 4096', 'cv_stack:', '    .quad 0']
    return '\n'.join(t.lines) + '\n'


def traced(at, elf, name, megabytes, limit):
    """One run of the program, traced whole with the wrong path on; its files lie beside
    OUT/name.  The run, or none where the program did not reach its end or its trace does not
    decode."""
    base = os.path.join(at.out, name)
    option = '%s,outfile=%s,memdata=1,regdata=1,wp=1,wpdepth=%d,wp_template_limit=%s' % (
        at.cfg.plugin, base, DEPTH, limit)
    if run.CODECS[at.cfg.compress][0]:
        option += ',compress=' + run.CODECS[at.cfg.compress][0]
    status, _, said, _ = emulate(at, option, elf, base, ('-tb-size', megabytes))
    if status != OWN_EXIT or LINE not in said or \
            run.decode(at.cfg, base + '.cst', base + '.tsv') != 0:
        return None
    return Ran(run.members(at.cfg, base + '.cst'), stats(base), base + '.tsv')


# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."
def differing(one, other):
    """The first rows at which two decoded traces differ, a row at a time; none where they say
    the same of everything but how their containers were written."""
    def told(path):
        return (row for row in rows(path) if row[0] not in WRITTEN)
    for pair in itertools.zip_longest(told(one), told(other)):
        if pair[0] != pair[1]:
            return pair
    return None


# PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size and host load change
# nothing on the correct path"
def same(at, cell, one, other, but):
    """Two runs hold one trace: every member but the header, which names the run, holds the
    same bytes; the decoder reads the same rows; and the sidecars' lines other than the times
    and `but` say the same."""
    names = sorted((set(one.members) | set(other.members)) - {'header'})
    members = [name for name in names if one.members.get(name) != other.members.get(name)]
    at.report.hold(cell + ', member for member',
                   not members and {'body', 'templates'} <= set(names),
                   'of the members %s, %s differ; the bodies are of %s and %s bytes'
                   % (', '.join(names), ', '.join(members) or 'none',
                      one.members.get('body', ('none',))[0],
                      other.members.get('body', ('none',))[0]))
    rows_ = differing(one.rows, other.rows)
    at.report.hold(cell + ', row for row', rows_ is None,
                   'the decoded traces say the same' if rows_ is None else
                   'the first rows that differ: %s and %s'
                   % tuple('\t'.join(row)[:90] if row else 'none' for row in rows_))
    lines = sorted(key for key in set(one.said) | set(other.said)
                   if key not in TIMES + but and one.said.get(key) != other.said.get(key))
    at.report.hold(cell + ', line for line of the sidecar', not lines and len(one.said) > 8,
                   '%d lines, of which differ: %s' % (len(one.said), ', '.join(lines) or 'none'))


def count(ran, line):
    """What a run's sidecar says on a line of one number; -1 where it has no such line."""
    try:
        return int(ran.said[line])
    except (KeyError, ValueError):
        return -1


def shape(path):
    """The templates and the wrong-path blocks of a decoded trace."""
    out = Shape({}, {}, {}, [])
    for row in rows(path):
        if row[0] == 'template':
            out.starts[row[1]], out.sizes[row[1]] = int(row[2], 16), int(row[3])
        elif row[0] == 'insn':
            out.branch[(row[1], int(row[2]))] = row[5]
        elif row[0] == 'wpblock':
            out.blocks.append((row[3], int(row[4]), int(row[5])))
    return out


# A session executes an instruction at a time and stops where the excursion's instructions are
# spent, a block of more than two budgets inside; the block is the one its bytes make all the
# same.  Its template is as long as the program wrote the block and ends in the jump, and the
# wrong path's own block of it is the first part.
# PLAN format §6: "A block the guest entered and did not finish mints nothing: the entry names
# the whole block and declares the range that ran"
def stopped_inside(at, shape_, far):
    isa = at.cfg.isa
    jump = len(isa.jump('past'))
    ids = [t for t, start in shape_.starts.items() if start == far]
    sizes = [shape_.sizes[t] for t in ids]
    ends = [shape_.branch.get((t, shape_.sizes[t] - jump)) for t in ids]
    ran = sorted({last - first for t, first, last in shape_.blocks if t in ids})
    at.report.hold('a block the budget stops inside',
                   sizes == [FAR + jump] and ends[0] in SLOTTED and ran and
                   0 < ran[0] and ran[-1] < FAR,
                   'the block at 0x%x of %d instructions and its jump has templates of %s '
                   'instructions, ending in %s; wrong paths ran %s of them'
                   % (far, FAR, sizes, ends, ran))


# PLAN 02 §2: "A not-taken branch-likely annuls its slot: the slot is never recorded."
def annulled(at, shape_):
    if not at.cfg.isa.HAS_SLOT:
        at.report.none('a branch that annulled its slot', 'no branch of the ISA has a slot')
        return
    bare = [t for t, size in shape_.sizes.items() if shape_.branch.get((t, size - 1)) in SLOTTED]
    left = sum(1 for t, _, last in shape_.blocks
               if last == shape_.sizes[t] - 1 and shape_.branch.get((t, last - 1)) in SLOTTED)
    at.report.hold('a branch that annulled its slot', not bare and left > 0,
                   '%d templates end in a branch without its slot (the first: %s); %d blocks '
                   'of the wrong paths ran to their branch and not its slot, and their '
                   'templates hold it' % (len(bare), bare[:1], left))


def simulated(at, elf, name, regions, interval, limit):
    """One run of a schedule under the small buffer and a limit; its exit status."""
    base = os.path.join(at.out, name)
    schedule(base, regions, False)
    option = ('%s,outfile=%s,memdata=1,regdata=1,wp=1,wpdepth=%d,wp_template_limit=%d,'
              'trace_window=simpoint:file=%s.simpoints+interval=%d+warmup=%d+simulation=%d'
              % (at.cfg.plugin, base, DEPTH, limit, base, interval, WARMUP * interval, interval))
    if run.CODECS[at.cfg.compress][0]:
        option += ',compress=' + run.CODECS[at.cfg.compress][0]
    return emulate(at, option, elf, base, ('-tb-size', ARMS[1][1]))[0]


# The limit is half of what the wrong paths of the whole program mint, which a region passes
# half a turn after it opens: the first region does so while the second, a quarter of a turn
# younger, has not, and frees at the next flush alone.
# PLAN 02 §8.3: "Regions may overlap; each still gets its complete trace, and a region's trace is
# the same whether traced alone or as one of N"
def overlapping(at, elf, small):
    interval = count(small, 'cp_insns') // TURNS // 4
    limit = count(small, HELD) // 2
    names = ['both'] + ['one%d' % k for k in range(len(REGIONS))]
    ended = [simulated(at, elf, name, which, interval, limit)
             for name, which in zip(names, [REGIONS] + [[region] for region in REGIONS])]
    traces = [name + file_of(region.number, interval) for name, which in
              zip(names, [REGIONS] + [[region] for region in REGIONS]) for region in which]
    decoded = [run.decode(at.cfg, os.path.join(at.out, trace + '.cst'),
                          os.path.join(at.out, trace + '.tsv'))
               if os.path.exists(os.path.join(at.out, trace + '.cst')) else -1 for trace in traces]
    at.report.program = 'two regions under a limit'
    at.report.hold('every region', ended == [0] * len(names) and decoded == [0] * len(traces),
                   'the runs %s ended with %s; the traces %s decode with %s; the interval is '
                   '%d and the limit %d' % (names, ended, traces, decoded, interval, limit))
    if decoded != [0] * len(traces):
        return
    freed = [count(Ran(None, stats(os.path.join(at.out, trace)), None), FREED)
             for trace in traces[:len(REGIONS)]]
    at.report.hold('the first region frees beside the second', min(freed) > 0,
                   'of the two regions traced at once, the templates freed are %s' % freed)
    for k in range(len(REGIONS)):
        at.report.program = 'region %d of two under a limit' % k
        identical(at, traces[len(REGIONS) + k], traces[k])


# What a thread executed is its own.  How the entries of two threads interleave is the host's,
# and so is what the system answers the first thread's wait (it slept, or the second thread
# had ended already): the first thread is held to its instructions, the second to its values
# too.
# PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is claimed."
def strand(path, thread, values):
    """One thread's instructions in a decoded trace, one at a time: the PC and the bytes of
    each, and with `values` its fields."""
    for x in Trace(path).executed():
        if x.entry.thread == thread:
            yield x.pc, x.raw, sorted(x.fields.items()) if values else None


# A system call is served outside the emulator's loop of execution, where nothing keeps a flush
# of the translations away: the first thread's wait lasts through every flush the second
# thread's code forces, and its instruction is delivered behind them all.
# PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote) are
# recorded as the syscall's destinations"
def waiting(at):
    """The program of two threads, under the large buffer and under the smallest."""
    isa = at.cfg.isa
    elf = os.path.join(at.out, 'waiting')
    link(isa, assembly(isa, True), elf)
    large, small = [traced(at, elf, 'wait-' + name, megabytes, limit)
                    for name, megabytes, limit in ARMS[:2]]
    at.report.program = 'a call that lasts through the flushes'
    at.report.hold('both runs', large is not None and small is not None,
                   'the program of two threads ran to its end and its trace decodes under: %s'
                   % ', '.join(name for name, ran in (('large', large), ('small', small)) if ran))
    if large is None or small is None:
        return
    at.report.hold('the buffer is flushed under the call', count(small, RERUNS) > 0,
                   '%d sessions of the second thread ran again while the first waited'
                   % count(small, RERUNS))
    threads = [sorted(Trace(ran.rows).threads) for ran in (large, small)]
    at.report.hold('two threads', threads == [[0, 1], [0, 1]],
                   'the threads of the two traces are %s and %s' % tuple(threads))
    for thread, values, what in ((0, False, 'the thread that waits'),
                                 (1, True, 'the thread that runs')):
        pairs = itertools.zip_longest(strand(large.rows, thread, values),
                                      strand(small.rows, thread, values))
        seen, first = 0, None
        for seen, pair in enumerate(pairs, 1):
            if pair[0] != pair[1]:
                first = pair
                break
        at.report.hold(what + ', instruction for instruction', first is None and seen > 0,
                       '%d instructions the same' % seen if first is None else
                       'instruction %d differs: %s and %s'
                       % (seen, str(first[0])[:80], str(first[1])[:80]))


def judge(at):
    """Every cell."""
    isa = at.cfg.isa
    elf = os.path.join(at.out, 'program')
    link(isa, assembly(isa), elf)
    ran = {name: traced(at, elf, name, megabytes, limit) for name, megabytes, limit in ARMS}
    at.report.program = 'the runs'
    at.report.hold('every run', None not in ran.values(),
                   'the program ran to its end and its trace decodes under: %s'
                   % ', '.join(name for name in ran if ran[name]))
    if None in ran.values():
        return
    large, small, limit = (ran[name] for name, _, _ in ARMS)
    # PLAN 04 §2.5: "| a code-buffer flush unwinds the correct-path block | the reserve and
    # `RERUN` |"
    at.report.program = 'the code buffer'
    at.report.hold('sessions run again', count(large, RERUNS) == 0 and count(small, RERUNS) > 0,
                   '%d sessions ran again under the large buffer and %d under the small'
                   % (count(large, RERUNS), count(small, RERUNS)))
    same(at, 'the trace under a small buffer', large, small, (RERUNS,))
    at.report.program = 'the memory limit'
    at.report.hold('the limit frees', count(limit, FREED) > 0 and
                   0 <= count(limit, HELD) < count(small, HELD),
                   '%d templates freed; at the close %d bytes of wrong-path templates are '
                   'held, and %d with no limit'
                   % (count(limit, FREED), count(limit, HELD), count(small, HELD)))
    # What a template gives up is host memory only where the decodes it was made of go too.
    at.report.hold('the limit frees decodes', count(limit, GONE) > 0 and
                   0 < count(limit, DECODES) < count(small, DECODES),
                   '%d decoded instructions freed; at the close the run holds %d, and %d with '
                   'no limit' % (count(limit, GONE), count(limit, DECODES), count(small, DECODES)))
    at.report.hold('a freed template is seen again', count(limit, RESTORED) > 0,
                   '%d templates had their content back' % count(limit, RESTORED))
    at.report.hold('no limit frees nothing',
                   count(small, FREED) == 0 and count(small, RESTORED) == 0 and
                   count(small, GONE) == 0,
                   '%d templates freed, %d back and %d decoded instructions freed with no limit'
                   % (count(small, FREED), count(small, RESTORED), count(small, GONE)))
    same(at, 'the trace under the limit', small, limit, (HELD, FREED, RESTORED, DECODES, GONE))
    at.report.program = 'the blocks of a wrong path'
    shape_ = shape(limit.rows)
    stopped_inside(at, shape_, build.symbols(isa, elf)['far'])
    annulled(at, shape_)
    overlapping(at, elf, small)
    # PLAN 02 §9.5: "host code size and host load change nothing on the correct path"
    waiting(at)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.memory_limit')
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
        print('[memory_limit] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[memory_limit] %s: %d held, %d failed' % (args.isa, report.held, report.failed))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
