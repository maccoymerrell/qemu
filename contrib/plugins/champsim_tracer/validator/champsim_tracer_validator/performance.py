#
# ChampSim Tracer validator: the cells of what a trace costs
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.performance --isa ISA --build-dir DIR -o OUT
#
# One program is traced for its first twenty million instructions, once with the wrong path off
# and once with it on, values captured on both paths.  The program is a loop: each turn goes
# through some hundreds of stations, a station being two computations, a load or a store, and
# a conditional branch over an instruction; the values compared change from turn to turn, half
# of the accesses lie in a window that stands and half in one that moves a doubleword a turn,
# and every few stations a leaf is called.  It has no bulk-memory instruction, whose every
# iteration is counted an instruction and would be most of the count.
#
# A run ends where its window closes.  For each run the cells hold that the window closed on
# its budget with the instructions in it; that the emulator and the compressor it starts
# executed no more of the host's instructions than one core does in the bound, a count that is
# the same on a host that is busy and on one that is idle; that the emulator's peak size is less
# than the body it wrote, which is to say the body was not held; and that the decoder reads the
# trace through in a bounded size of its own.  The times, the sizes and the rate are in the
# cells' lines, the run and the close apart.  The times are the host's: they are measured on
# whatever else the host is doing, and no cell judges them.  The count is the host's as well
# (`perf stat`), and a host that does not count a process's instructions cannot run the cells.
#
# Two runs more are of the program whole: one under the emulator with no plugin, and one under
# the tracer with a window at a position the program never reaches, so that all of it is run
# ahead of a window and nothing is traced.  The cells hold that the second ends as the program
# ends, with the tracer's alarm that its window did not open and with no trace; and that it
# executed no more than a bounded number of times the host's instructions of the first: a
# window far into a program is reached at a cost that is the emulator's own some times over,
# and not the cost of tracing.
# PLAN 02 §8.5: "Before a window opens nothing is recorded, but the"
# OUT must not exist.  Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not
# run.
# PLAN 02 §10: "the instruction-count form `latch_idle_insns` is the one that is load-invariant"
# PLAN 04 §4.2: "20M instructions in a few minutes per ISA, run and close reported separately"
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."

import argparse
import collections
import importlib
import os
import random
import subprocess
import sys
import time

from . import build, cells, markers, run
from .markers import Text
from .program import PID
from .window_oracle import stats
from .window_program import EXIT, LINE, OWN_EXIT, link
from .windows import Setup, emulate

ISAS = ('riscv64', 'x86_64', 'aarch64', 'mipsel')
SEED = 4242                             # of the program
INSTRUCTIONS = 20000000                 # the window's budget
STATIONS = 300                          # of a turn of the program's loop
TURNS = 24000                           # a station is four instructions at the least
# The position counts a block's instructions where the block is entered, as the BBV plugin
# does, and a branch-likely of MIPS that is not taken annuls its slot: the window's budget is
# of positions, and the trace holds the instructions that ran, which are this share of them at
# the least.
# PLAN 02 §2: "A not-taken branch-likely annuls its slot: the slot is never recorded."
RAN = 0.9
SLOTS = 64                              # doublewords of each window of the program's data
LEAVES = 8
CALL_EVERY = 12                         # stations between two calls
MINUTES = 5                             # the bound on a run and its close: a few minutes
# The instructions of the host's a second at which the bound's minutes are counted: what one
# core gives the emulator with nothing else on it, which measures between 7.6 and 8.9 thousand
# million.  The host's load changes how long a run takes and not what it executes, so the cell
# holds the count against the minutes at this rate: a run holds or fails on a busy host as it
# does on an idle one.
# PLAN 02 §10: "the instruction-count form `latch_idle_insns` is the one that is load-invariant"
RATE = 8 * 10 ** 9
PERF = '/usr/bin/perf'                  # counts them
DECODER = 512 << 10                     # the bound on the decoder's peak size, in KiB
# The runs: (name, wp, what the cells call it).  The names are of one length, so that no string
# the emulator is given differs in length between the two.
ARMS = (('wp0', 0, 'the wrong path off'), ('wp1', 1, 'the wrong path on'))
# The runs ahead of a window.  A position no run of the program reaches; and how many times the
# host's instructions of the emulator alone the tracer may execute on the way to a window.  The
# position is kept by the translated code, which adds a block's instructions as the block is
# entered and calls the tracer at the block that takes the position to a window's; what is left
# is what the emulator does for an instruction it delivers to no one, and it measures between
# 2.8 and 7.3 times on the four targets, MIPS the most.  A tracer called at every block
# measures between 10.2 and 21.5 times.
# PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
# next boundary, in user mode"
NEVER = 10 ** 15
AHEAD = 9
COUNTED = (PERF, 'stat', '-x,', '-e', 'instructions:u', '-o')

# One run: the emulator's peak size in KiB, the instructions of the host's it and what it
# started executed, its sidecar's lines, and its container's members.
Ran = collections.namedtuple('Ran', 'peak work said members')


def station(t, rng, isa, number):
    """One station: two computations, of which one may take the turn's number in; an access;
    and a branch over an instruction."""
    a, b, c = (rng.choice(isa.SCRATCH) for _ in range(3))
    t.put(isa.compute(rng, a, b, c))
    if rng.random() < 0.25:
        t.put(isa.offset(b, isa.COUNTER, rng.randrange(-64, 64)))
    else:
        t.put(isa.compute(rng, b, c, a))
    access = isa.store if rng.random() < 0.4 else isa.load
    base = isa.POINTER if rng.random() < 0.5 else isa.BASE
    t.put(access(rng, c, base, rng.randrange(SLOTS)))
    t.end(isa.branch(rng, a, b, 'over%d' % number))
    t.put(isa.compute(rng, c, a, b))
    t.at('over%d' % number)
    if number % CALL_EVERY == 0:
        t.end(isa.call('leaf%d' % (number // CALL_EVERY % LEAVES)))


# PLAN 02 §9.5: "The tracer must be fast enough to use: 20M instructions traced in a few
# minutes or less"
def assembly(isa):
    """The program: TURNS turns of a loop through STATIONS stations, then the line it prints
    and its exit; its leaves; and its data, a window that stands and one that moves."""
    rng = random.Random(SEED)
    t = Text(isa)
    t.at('_start', '__start')
    t.put(isa.address(isa.BASE, 'stands') + isa.address(isa.POINTER, 'moves') +
          isa.number(isa.COUNTER, TURNS))
    for reg in isa.SCRATCH:
        t.put(isa.number(reg, rng.getrandbits(31)))
    t.end(isa.jump('turn'))
    t.at('turn')
    for number in range(STATIONS):
        station(t, rng, isa, number)
    t.put(isa.offset(isa.POINTER, isa.POINTER, 8))
    # the loop's branch goes to a label beside it: a turn is longer than a branch of every
    # target reaches
    t.end(isa.count_down(isa.COUNTER, 'back'))
    t.end(isa.jump('out'))
    t.at('back')
    t.end(isa.jump('turn'))
    t.at('out')
    t.put(isa.write_call('said', len(LINE)))
    t.lines.append('    ' + EXIT[isa.NAME] % OWN_EXIT)
    for leaf in range(LEAVES):
        t.at('leaf%d' % leaf)
        for _ in range(3):
            t.put(isa.compute(rng, *(rng.choice(isa.SCRATCH) for _ in range(3))))
        t.end(isa.ret())
    t.lines += ['    .data', '    .balign 16', 'said:', '    .ascii "%s"' % LINE,
                '    .balign 16', 'stands:', '    .space %d' % (8 * SLOTS + 16),
                '    .bss', '    .balign 16', 'moves:',
                '    .space %d' % (8 * (TURNS + SLOTS) + 16)]
    return '\n'.join(t.lines) + '\n'


def traced(at, elf, name, wrong):
    """One run of the program, its first INSTRUCTIONS instructions traced; its files lie beside
    OUT/name.  The run, or none where it did not end as a run does whose window closed."""
    base = os.path.join(at.out, name)
    option = '%s,outfile=%s,memdata=1,regdata=1,wp=%d,trace_window=icount:start=0+stop=%d' % (
        at.cfg.plugin, base, wrong, INSTRUCTIONS)
    if run.CODECS[at.cfg.compress][0]:
        option += ',compress=' + run.CODECS[at.cfg.compress][0]
    status, peak, said, wrong = emulate(at, option, elf, base, under=(*COUNTED, base + '.work',
                                                                      '--'))
    if status != 0 or said or wrong or not os.path.exists(base + '.cst'):
        return None
    return Ran(peak, executed(base + '.work'), stats(base), run.members(at.cfg, base + '.cst'))


# PLAN 01 §3.12: "A tracer that takes hours for a meaningful region is unusable"
def executed(path):
    """The instructions the host counted into `path`: those the emulator and every process it
    started executed in user mode.  A host that counted none cannot run the cells."""
    try:
        with open(path) as f:
            return int([line for line in f if 'instructions' in line][0].split(',')[0])
    except (OSError, ValueError, IndexError) as problem:
        raise build.Failure('%s counted no instructions: %s' % (PERF, problem))


def count(ran, line):
    """What a run's sidecar says on a line of one number; -1 where it has no such line."""
    try:
        return int(ran.said[line])
    except (KeyError, ValueError):
        return -1


def decoded(at, name):
    """The build's decoder over a run's trace, its rows thrown away: (its exit status, its
    peak size in KiB, the seconds it took)."""
    base = os.path.join(at.out, name)
    command = ['/usr/bin/time', '-q', '-f', '%M', '-o', base + '.decode.size', at.cfg.decode,
               '--format=tsv', base + '.cst']
    began = time.monotonic()
    status = run.into(os.devnull, command, at.cfg)
    took = time.monotonic() - began
    try:
        with open(base + '.decode.size') as f:
            return status, int(f.read()), took
    except (OSError, ValueError):
        return status, -1, took


# PLAN 02 §9.5: "The body streams to disk as records are produced and is never buffered whole."
def cost(at, name, ran):
    """The cells of one run."""
    insns, both = count(ran, 'cp_insns'), count(ran, 'run_ns') + count(ran, 'close_ns')
    at.report.hold('twenty million instructions',
                   RAN * INSTRUCTIONS <= insns < INSTRUCTIONS + 1000 and
                   (ran.said.get('close'), ran.said.get('complete')) == ('BUDGET', 'yes'),
                   '%d instructions of the correct path and %d of wrong paths under a budget '
                   'of %d; closed by %s, complete: %s'
                   % (insns, count(ran, 'wp_insns'), INSTRUCTIONS, ran.said.get('close'),
                      ran.said.get('complete')))
    # PLAN 04 §4.2: "20M instructions in a few minutes per ISA, run and close reported separately"
    at.report.hold('in a few minutes', 0 < ran.work <= MINUTES * 60 * RATE,
                   'the emulator and its compressor executed %d of the host\'s instructions, '
                   '%.0f to one of the correct path; the bound is %d, %d minutes of a core at %d '
                   'a second.  On the host as it was, the run took %.2f s and the close %.2f s, '
                   'which is %.0f instructions of the correct path a second; the guest\'s clock '
                   'was held %.2f s'
                   % (ran.work, ran.work / max(insns, 1), MINUTES * 60 * RATE, MINUTES, RATE,
                      count(ran, 'run_ns') / 1e9, count(ran, 'close_ns') / 1e9,
                      insns * 1e9 / max(both, 1), count(ran, 'time_shift_ns') / 1e9))
    body = ran.members.get('body', (0,))[0]
    size = os.path.getsize(os.path.join(at.out, name + '.cst'))
    at.report.hold('the body is streamed', 0 < ran.peak * 1024 < body,
                   'the emulator\'s peak size is %d MiB; the body is %d MiB as it was encoded, '
                   'and the file %d MiB, %.2f bytes an instruction of the correct path'
                   % (ran.peak >> 10, body >> 20, size >> 20, size / max(insns, 1)))
    status, peak, took = decoded(at, name)
    at.report.hold('the decoder reads it', status == 0 and 0 < peak <= DECODER,
                   'the decoder ended with %d in %.2f s at a peak size of %d MiB; the bound is '
                   '%d MiB' % (status, took, peak >> 10, DECODER >> 10))


# PLAN 02 §8.5: "Before a window opens nothing is recorded, but the"
def alone(at, elf):
    """The program whole under the emulator with no plugin: (its exit status, what it printed,
    the instructions of the host's the run executed)."""
    base = os.path.join(at.out, 'bare')
    command = [*COUNTED, base + '.work', '--', '/usr/bin/timeout', str(at.cfg.timeout),
               at.cfg.qemu, '-seed', '1', '-pid', str(PID), elf]
    try:
        with open(base + '.stdout', 'wb') as out, open(base + '.stderr', 'wb') as err:
            status = subprocess.run(command, stdout=out, stderr=err, env={},
                                    preexec_fn=run.capped).returncode
    except OSError as problem:
        raise build.Failure('%s: %s' % (at.cfg.qemu, problem))
    return status, markers.said(base + '.stdout', 4096).decode(errors='replace'), executed(
        base + '.work')


# PLAN 01 §3.12: "A tracer that takes hours for a meaningful region is unusable"
def ahead(at, elf):
    """The cells of the program run whole ahead of a window it never reaches."""
    base = os.path.join(at.out, 'far')
    status, said, bare = alone(at, elf)
    at.report.hold('the emulator alone', status == OWN_EXIT and LINE in said,
                   'with no plugin the program ended with %d and the emulator executed %d of '
                   'the host\'s instructions' % (status, bare))
    option = '%s,outfile=%s,memdata=1,regdata=1,wp=1,trace_window=icount:start=%d+stop=%d' % (
        at.cfg.plugin, base, NEVER, NEVER + INSTRUCTIONS)
    status, _, said, alarm = emulate(at, option, elf, base, under=(*COUNTED, base + '.work',
                                                                   '--'))
    work = executed(base + '.work')
    at.report.hold('nothing is traced',
                   status == OWN_EXIT and LINE in said and 'ALARM' in alarm and
                   not os.path.exists(base + '.cst'),
                   'the program ended with %d ahead of a window at %d; the tracer\'s alarm '
                   'that the window did not open: %s; a trace: %s'
                   % (status, NEVER, 'ALARM' in alarm, os.path.exists(base + '.cst')))
    at.report.hold('ahead of a window', 0 < work <= AHEAD * bare,
                   'ahead of its window the emulator executed %d of the host\'s instructions, '
                   '%.2f times what it executes with no plugin; the bound is %d times'
                   % (work, work / max(bare, 1), AHEAD))


def judge(at):
    """Every cell."""
    isa = at.cfg.isa
    elf = os.path.join(at.out, 'program')
    link(isa, assembly(isa), elf)
    for name, wrong, title in ARMS:
        at.report.program = title
        ran = traced(at, elf, name, wrong)
        at.report.hold('the run', ran is not None,
                       'the run ended with its window and left a trace: %s' % (ran is not None))
        if ran is not None:
            cost(at, name, ran)
    at.report.program = 'ahead of a window'
    ahead(at, elf)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.performance')
    parser.add_argument('--isa', required=True, choices=ISAS)
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=1800, help='seconds a run may take')
    args = parser.parse_args()
    report = cells.Report()
    try:
        cfg = markers.config(args)
        cfg = cfg._replace(isa=importlib.import_module('.' + args.isa, __package__))
        os.makedirs(args.out)
        judge(Setup(cfg, args.out, '', report))
    except (build.Failure, OSError, subprocess.SubprocessError) as problem:
        print('[performance] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[performance] %s: %d held, %d failed' % (args.isa, report.held, report.failed))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
