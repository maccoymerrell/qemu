#
# ChampSim Tracer validator: the window cells of a system-mode run
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.windows_system --isa ISA --build-dir DIR
#       --kernel IMAGE --root DIR -o OUT [--only RUN...]
#
# The program of the user-mode window cells (window_program) is the one marked program of a Linux
# guest.  A schedule composed onto its START is to cover the user instructions a user-mode run of
# the program has there, by the BBV plugin's count of that run; so is the budget of a marker
# window.  A second build of the program runs no END: where its guest never shuts down the run
# ends at the stall ceiling or at a dead latch, or it does not end; where its guest powers off
# or boots again, or the host asks the emulator to end, the machine ends with the window open.
# OUT must not exist.  Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not
# run.
# PLAN 02 §8.5: "A close that stops a thread where no block boundary is coming (the ceiling, a
# shutdown or a reset with a window open) is a hard error"
# PLAN 02 §8.2: "so a system-mode region covers the same user instructions a user-mode run of the
# program would `[01 §3.7]`."
# PLAN 04 §7: "SimPoint region identity; every close reason produced by a cell and read back"

import argparse
import collections
import importlib
import os
import shutil
import stat
import subprocess
import sys
import time

from . import build, cells, markers, run
from .system_isa import TARGETS, console
from .system_marks import BOOT_SPACE, must, within, write
from .trace import Trace, accesses
from .window_oracle import Oracle, stats
from .window_program import CALLS, assembly, link
from .windows import (INTERVAL, STOPS, Region, Setup, counted, failing, file_of, read, schedule,
                      speculated, traced)
from .wrongpath import UNJUDGED, astray, behind, unlinked

# The kernel hands a word of its command line it does not know, cst_case=..., to its init.
INIT = ('#!/bin/sh\n/bin/mount -t devtmpfs devtmpfs /dev\n'
        'exec < /dev/console > /dev/console 2>&1\n/window_$cst_case\n'
        'echo "WINDOW_EXIT=$?"\ncase $cst_case in dies) while :; do :; done;;\n'
        'again) /bin/busybox reboot -f;; esac\n/bin/busybox poweroff -f\n')
# The guests that run the build with no END: one never ends, one powers off, one boots again.
# One program has no marker at all.
UNENDED = {'dies': 'dies', 'off': 'dies', 'again': 'dies'}
UNMARKED = '#!/bin/sh\nexit 0\n'
# PLAN 03 §T7: "SHUTDOWN, RESET, CEILING with a window open are the incomplete closes"
# PLAN 02 §8.6: "a trace that lost bytes never presents as complete"
CAUSE = {'CEILING': 'stall_ceiling_any', 'SHUTDOWN': 'shut down', 'RESET': 'was reset',
         'WRITE_ERROR': 'short write'}
WARMUP, SIMULATION, BUDGET = 900, 1100, 3000
ENDLESS = 1 << 40                       # a budget no run here meets
BOUND = 30000000                        # the guest's instructions a stalled run is given
SHORT, LASTING = 1000000, 3300          # and a running one, whose program makes so many turns
IMAGE = range(0x400000, 0x600000)       # where the program's code and data are linked
# the boots traced with wrong paths
WRONG = ('manywp', 'kernelwp', 'sleepwp', 'budgetwp', 'off2wp')
COUNTED = ('manyic', 'budgetic')        # and those whose time is the count of instructions

# One boot: the program it runs, its processors, the regions' intervals (none: no schedule), the
# window's budget, the options beside the window, and how its segments close.
Boot = collections.namedtuple('Boot', 'name program processors regions simulation options close')


def placed(total):
    """The boots whose windows a schedule or a budget places and closes, or an END inside one."""
    last = (total - 1) // INTERVAL
    every = (1, 6, 7, 20)
    return (
        Boot('many', 'ends', 1, every, SIMULATION, '', 'BUDGET'),
        Boot('many2', 'ends', 2, every, SIMULATION, '', 'BUDGET'),
        # The program calls the kernel in every turn of its loop, ahead of each region and
        # inside it.
        # PLAN 03 §T7: "system mode: if `gated && ctx.priv == PRIV_USER`: `clock += n`"
        Boot('kernel', 'calls', 1, every, SIMULATION, '', 'BUDGET'),
        Boot('kernelwp', 'calls', 1, every, SIMULATION, '', 'BUDGET'),
        # The program sleeps in every turn: the kernel switches to a thread of its own and
        # back, and what it runs behind the switch is held, its thread unnamed, with the
        # regions that overlap both open.
        # PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and
        # excursion independently"
        Boot('sleepwp', 'sleeps', 1, every, SIMULATION, '', 'BUDGET'),
        # PLAN 03 §T6: "the position clock does not advance; a marker match on the wrong path is
        # ignored."
        Boot('manywp', 'ends', 1, every, SIMULATION, '', 'BUDGET'),
        Boot('budgetwp', 'ends', 1, (), BUDGET, '', 'BUDGET'),
        # PLAN 02 §7.3: "The host-derived virtual clock and instruction-count time (`-icount`,
        # any shift) are both supported"
        Boot('manyic', 'ends', 1, every, SIMULATION, '', 'BUDGET'),
        Boot('budgetic', 'ends', 1, (), BUDGET, '', 'BUDGET'),
        # PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program
        # ending in user mode would"
        Boot('ended', 'ends', 1, (last, last + 9), 2 * INTERVAL, '', 'END'),
        # an END between two regions, where no segment is open
        Boot('between', 'ends', 1, (1, last + 9), SIMULATION, '', 'BUDGET'),
        Boot('budget', 'ends', 1, (), BUDGET, '', 'BUDGET'),
    )


def boots(total):
    """Every boot; the program has `total` instructions behind START."""
    return placed(total) + (
        # PLAN 03 §T7: "`CEILING`: a sweep at every tick: `insns_any_context_since_clock_advanced
        # > stall_ceiling_any`"
        Boot('ceiling', 'dies', 1, (), ENDLESS, ',stall_ceiling_any=%d' % BOUND, 'CEILING'),
        # PLAN 03 §T7: "`IDLE`: `latch_idle_insns` (any-context instructions since a gated context
        # last executed) or wall-clock `latch_timeout`"
        Boot('idle', 'dies', 1, (), ENDLESS, ',latch_idle_insns=%d' % BOUND, 'IDLE'),
        Boot('timeout', 'dies', 1, (), ENDLESS, ',latch_timeout=3000', 'IDLE'),
        # The program runs twice the bound of either, and keeps both from closing its window.
        # PLAN 02 §8.5: "which closes the segment once no traced context has executed for the
        # threshold"
        Boot('lasts', 'lasts', 1, (), ENDLESS,
             ',stall_ceiling_any=%d,latch_idle_insns=%d' % (SHORT, SHORT), 'END'),
        # Every context is traced, and the guest's init is in a loop of its own once the program
        # has exited: its instructions do not fill the budget.
        # PLAN 02 §8.2: "Under `policy=trace-all` the first marker process's clock positions the
        # capture."
        Boot('all', 'dies', 1, (), 10 * total, ',stall_ceiling_any=%d' % (BOUND // 10),
             'CEILING'),
        # The guest powers off, or boots again, behind a program that ran no END; or the host
        # asks the emulator to end while that guest runs on.
        # PLAN 02 §8.5: "guest shutdown; guest reset (the rebooted world is never recorded into
        # the old window)"
        Boot('off', 'off', 1, (), ENDLESS, '', 'SHUTDOWN'),
        Boot('off2wp', 'off', 2, (), ENDLESS, '', 'SHUTDOWN'),
        Boot('again', 'again', 1, (), ENDLESS, '', 'RESET'),
        Boot('killed', 'dies', 1, (), ENDLESS, '', 'SHUTDOWN'),
        # PLAN 03 §T7: "close; exit non-zero naming the cause. With no window open: nothing."
        Boot('none', 'none', 1, (), ENDLESS, '', None),
        # The compressor stops reading: the run ends where the write fails, long before the
        # program's END.
        # PLAN 03 §T9: "a write error is reported and closes the segment with that error as its
        # reason"
        Boot('lost', 'lasts', 1, (), ENDLESS, '', 'WRITE_ERROR'),
    )


def pack(args, programs):
    """The guest's initial RAM disk: the root directory, the programs and the init."""
    tree = os.path.join(args.out, 'rootfs')
    os.makedirs(tree)
    must(build.tool(['cp', '-a', os.path.join(args.root, '.'), tree]), 'the root directory')
    for name, path in programs.items():
        shutil.copy(path, os.path.join(tree, 'window_' + name))
    write(os.path.join(tree, 'cstinit'), INIT, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    initrd = os.path.join(args.out, 'initrd.gz')
    with open(initrd, 'wb') as f:
        done = subprocess.run(['bash', '-c', 'set -o pipefail; find . | cpio -o -H newc --quiet'
                               ' | gzip -1'], cwd=tree, stdout=f, stderr=subprocess.PIPE)
    must(done, 'the RAM disk')
    return initrd


# PLAN 02 §8.5: "A close that stops a thread where no block boundary is coming (the ceiling, a
# shutdown or a reset with a window open) is a hard error"
def asked(command, base, timeout):
    """A boot the host asks to end, as a batch system's signal does, once the guest has said
    its program exited: the emulator's exit status, or None where it did not end."""
    until = time.monotonic() + timeout
    with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
        child = subprocess.Popen(command, env={}, stdout=out, stderr=err,
                                 stdin=subprocess.DEVNULL, preexec_fn=within(BOOT_SPACE))
        try:
            while child.poll() is None and time.monotonic() < until:
                if any('WINDOW_EXIT' in line for line in console(base + '.out')):
                    child.terminate()
                    break
                time.sleep(1)
            return child.wait(max(1, until - time.monotonic()))
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            return None


# PLAN 01 §3.7: "a SimPoint schedule is *composed onto* a marker (`marker:...+simpoints=...`),
# the marker supplying the anchor"
def started(args, at, target, initrd, case):
    """One boot under the tracer; its exit status, or None where it did not end, and what it
    said."""
    base = os.path.join(args.out, case.name)
    window = 'marker:simulation=%d' % case.simulation
    if case.name == 'all':
        window += '+policy=trace-all'
    if case.regions:
        warmup = WARMUP if case.close == 'BUDGET' else 0
        schedule(base, [Region(number, 0, 0, '0.%d' % (k + 1))
                        for k, number in enumerate(case.regions)], True)
        window += '+simpoints=%s.simpoints+interval=%d+warmup=%d' % (base, INTERVAL, warmup)
    option = '%s,outfile=%s,trace_window=%s,wp=%d,memdata=0,regdata=1%s' % (
        at.cfg.plugin, base, window, case.name in WRONG, case.options)
    if case.close == 'WRITE_ERROR':
        option += ',compress=' + failing(args.out, case.name, STOPS)
    elif run.CODECS[at.cfg.compress][0]:
        option += ',compress=' + run.CODECS[at.cfg.compress][0]
    line = ' '.join(['console=%s rdinit=/cstinit panic=-1' % target.console, target.append,
                     'cst_case=' + case.program])
    command = [os.path.join(args.build_dir, target.qemu)] + target.machine + [
        '-smp', str(case.processors), '-nographic', '-kernel', args.kernel, '-initrd', initrd,
        '-append', line, '-plugin', option]
    if case.name in COUNTED:
        command += ['-icount', 'shift=1,sleep=off']
    try:
        if case.name == 'killed':
            return asked(command, base, args.timeout), \
                markers.said(base + '.err', 2000).decode(errors='replace').strip()
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command, env={}, timeout=args.timeout, stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL,
                                    preexec_fn=within(BOOT_SPACE)).returncode
    except subprocess.TimeoutExpired:
        status = None
    return status, markers.said(base + '.err', 2000).decode(errors='replace').strip()


def did(x):
    """What an instruction did that is the program's in either mode: its PC, the general
    registers it left, where it is no call of the system, and the addresses it accessed of the
    program's own: where its stack lies is each system's to say."""
    # PLAN 02 §3.2: "return value and whatever else it wrote) are recorded as the syscall's
    # destinations"
    return (x.pc, tuple(x.fields.get(('DST_REG', k)) for k, name in enumerate(x.dsts)
                        if name.startswith('REG_GPR') and x.branch != 'BRANCH_SYSCALL'),
            tuple(access[0] for side in ('LOAD', 'STORE') for access in accesses(x, side)
                  if access[0] in IMAGE))


class Program:
    """The program's instructions behind START as a user-mode run has them."""

    def __init__(self, whole, oracle, elf):
        self.oracle, self.base = oracle, oracle.entries[1].at
        self.low, self.high = (oracle.symbols[name] for name in ('_start', 'probe_end'))
        self.elf = elf
        # the two blocks behind END's: the call that prints its line, and its exit
        self.tail = sum(entry.n for entry in oracle.entries[-2:])
        self.steps = [did(x) for x in Trace(whole).executed()][self.base:]

    def window(self, start, stop, position):
        """(the instructions of a window placed behind START, how many are its warmup's)."""
        want = self.oracle.window(self.base + start, None if stop is None else self.base + stop,
                                  self.base + position)
        first, last = (self.oracle.entries[k] for k in (want.first, want.last))
        return self.steps[first.at - self.base:last.at + last.n - self.base], want.boundary


# PLAN format §Step2: "A consumer walking body records and summing range widths enters the
# simulation phase at the first entry whose preceding sum equals this value."
def covered(at, name, program, want, boundary, alone):
    """The cells of one segment: the program's own instructions in it are those of the user-mode
    run, and its warmup ends where the tracer's clock passes it.  The clock passes it where the
    program's first block measured begins to run, and the index is the next entry written: that
    block's own on one processor (`alone`), and on more, that or an entry another processor
    wrote while the block ran, which the trace holds since the program's thread last ran."""
    report = at.report
    if read(at, name) is None:
        report.hold('trace', False, 'the run left no trace that decodes and audits')
        return
    trace = Trace(os.path.join(at.out, name + '.tsv'))
    ran, apart, before, everything, thread, edges, last = 0, None, None, 0, None, [], None
    for x in trace.executed():
        # PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is
        # claimed."
        # The program's thread is the first that runs its code: a tick taken at START hands the
        # processor to a kernel thread ahead of it, and another's code may lie where its is.
        own = program.low <= x.pc < program.high
        thread = x.entry.thread if thread is None and own else thread
        if x.entry.seq != last:
            edges.append(everything)        # an entry begins, behind the thread's last
            last = x.entry.seq
        if own and x.entry.thread == thread:
            if ran == boundary:
                before = [everything] if alone else sorted(set(edges + [everything]))
            if apart is None and (ran >= len(want) or want[ran] != did(x)):
                apart = ran
            ran += 1
        if x.entry.thread == thread and edges:
            edges = []
        everything += 1
    report.hold('position', apart is None and ran == len(want),
                '%d instructions of the program\'s of %d by the count; the first apart: %s; '
                '%d of the trace\'s are others\'' % (ran, len(want), apart, everything - ran))
    said = trace.header.get('warmup_end_trace_insn_idx')
    places = before if boundary else [0]
    report.hold('warmup', places is not None and said in [str(place) for place in places],
                'it ends at %s; the entries it can end at begin behind %s, the last of them '
                'the program\'s first measured' % (said, places))


# PLAN 03 §T7: "SHUTDOWN, RESET, CEILING with a window open are the incomplete closes"
def closed(at, name, close):
    said = stats(os.path.join(at.out, name))
    whole = 'no' if close in CAUSE else 'yes'
    at.report.hold('close', (said.get('close'), said.get('complete')) == (close, whole),
                   'closed by %s, complete: %s; it is to close by %s, complete: %s'
                   % (said.get('close'), said.get('complete'), close, whole))


def speculative(at, names, program, ordered):
    """The cells that a boot traced with its wrong paths has a subject, that each begins where
    its own segment has it begin (`ordered`: the boot has one processor, and a trace's order
    is the order its threads ran in), and that no wrong path lies behind the program's trap that
    does not fire (window_program.NEVER)."""
    paths = [os.path.join(at.out, name + '.tsv') for name in names]
    paths = [path for path in paths if os.path.exists(path)]
    blocks = sum(speculated(path) for path in paths)
    at.report.hold('wrong path', blocks > 0, '%d wrong-path blocks in %s' % (blocks, names))
    # Each segment's wrong paths are of its own store: regions open at once are judged apart.
    # PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
    # independently (their histories differ, so their wrong paths may differ: each gets its own)"
    sided = [astray(path, ordered) for path in paths]
    at.report.hold('wrong path where it is to begin',
                   sum(found for found, _ in sided) > 0 and not any(far for _, far in sided),
                   'behind a branch taken: %s wrong paths judged in %s; begun elsewhere: %s'
                   % ([found for found, _ in sided], names, [far[:3] for _, far in sided if far]))
    # PLAN 02 §6.3: "A branch inside the wrong path follows its own evaluated direction; there
    # are no nested wrong paths."
    linked = [unlinked(path) for path in paths]
    at.report.hold('wrong path in one piece',
                   sum(found for found, _ in linked) > 0 and not any(far for _, far in linked),
                   'blocks behind a branch of the wrong path that resolved: %s in %s; begun '
                   'elsewhere than it went: %s'
                   % ([found for found, _ in linked], names, [far[:3] for _, far in linked if far]))
    never = program.oracle.symbols.get('never')
    if never is not None:
        # PLAN 02 §6.2: "fired: the fall-through; not fired: the handler from kernel code, none
        # from user code"
        began = set().union(*(behind(path, {never: 'never'})['never'] for path in paths))
        at.report.hold('wrong path of a trap not fired', began == {UNJUDGED},
                       'behind the program\'s trap at %#x: %s, of %s'
                       % (never, sorted(map(str, began)), [UNJUDGED]))


def composed(at, case, program, said):
    """The regions of a schedule composed onto START, each its own trace."""
    warmup = WARMUP if case.close == 'BUDGET' else 0
    made = sorted(name for name in os.listdir(at.out)
                  if name.startswith(case.name + '-') and name.endswith('.cst'))
    opened = [number for number in case.regions if number * INTERVAL < len(program.steps)]
    named = sorted(case.name + file_of(number) + '.cst' for number in opened)
    at.report.hold('traces', made == named, 'the run left %s, and is to leave %s' % (made, named))
    for number in opened:
        position = number * INTERVAL
        start = max(0, position - warmup)
        ends = case.close == 'END'
        want, boundary = program.window(start, None if ends else position + case.simulation,
                                        position)
        name = case.name + file_of(number)
        at.report.program = '%s, region at %d' % (case.name, position)
        closed(at, name, case.close)
        # behind an END the user-mode run goes on, and the system-mode one does not
        want = want[:-program.tail] if ends else want
        covered(at, name, program, want, boundary if warmup else 0, case.processors == 1)
    gone = [case.name + file_of(number) + '.cst' for number in case.regions if
            number not in opened]
    at.report.program = case.name
    if case.name in WRONG:
        speculative(at, [case.name + file_of(number) for number in opened], program,
                    case.processors == 1)
    # PLAN 02 §8.3: "the tracer alarms loudly, naming the regions not traced"
    at.report.hold('alarm', all(name in said for name in gone) and
                   ('ALARM' in said) == bool(gone), 'not traced: %s; the run said %r'
                   % (gone, said[:300]))


def judged(at, case, program, status, said):
    """The cells of one boot."""
    at.report.program = case.name
    # PLAN 02 §8.5: "is a hard error: the segment is finalised by the entry rule (§0), marked
    # incomplete, and the run exits with an error naming the cause."
    # A guest that outlives the window's program says how that ended: behind a close at a budget
    # or an END it does not run so far.
    outlived = any('WINDOW_EXIT' in line
                   for line in console(os.path.join(at.out, case.name + '.out')))
    named = all((word in said) == (case.close == close) for close, word in CAUSE.items())
    at.report.hold('ended', status is not None and (status > 0) == (case.close in CAUSE) and
                   named and outlived == (case.program in UNENDED or case.close is None),
                   'exit %s; the guest went on behind the program: %s; the run said %r'
                   % (status, outlived, said[:300]))
    # PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
    # address space enter or leave the kernel at the same stack pointer"
    # The kernel switches its tasks by loading the stack pointer, which tells the window's
    # program from every other: nothing meets an alert's condition.  What the guest's other
    # programs do behind a window still open (a shell that starts another program) is nothing
    # the trace holds, and no alert of the trace's.
    raised = [line.strip() for line in said.splitlines() if 'ALERT' in line]
    at.report.hold('quiet', not raised, '%d alerts %s' % (len(raised), raised[:2]))
    if case.regions:
        composed(at, case, program, said)
        return
    # PLAN 03 §T7: "close; exit non-zero naming the cause. With no window open: nothing."
    if case.close is None:
        left = sorted(name for name in os.listdir(at.out) if name.startswith(case.name + '.c'))
        at.report.hold('no trace', not left and 'incomplete' not in said,
                       'the run left %s and said %r' % (left, said[:300]))
        return
    closed(at, case.name, case.close)
    if program is None:
        return
    budget = case.simulation if case.close == 'BUDGET' else None
    want, _ = program.window(0, budget, 0)
    covered(at, case.name, program, want, 0, True)
    if case.name in WRONG:
        speculative(at, [case.name], program, case.processors == 1)


def measured(args, at, name):
    """A build of the program, run in user mode: under the BBV plugin and traced whole."""
    isa, elf = at.cfg.isa, os.path.join(at.out, 'window_' + name)
    counter = 'REG_GPR%d' % isa.COUNTER
    link(isa, at.macros + assembly(isa, name != 'dies', calls=CALLS.get(name)), elf)
    line = counted(at, elf, name + '-count')[0]
    traced(at, elf, name + '-user', '')
    whole = read(at, name + '-user', counter)
    if whole is None:
        raise build.Failure('the program traced in user mode leaves no trace that decodes')
    return Program(whole.path, Oracle(whole, line, build.symbols(isa, elf), counter), elf)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.windows_system')
    parser.add_argument('--isa', required=True, choices=sorted(TARGETS))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--kernel', required=True)
    parser.add_argument('--root', required=True, help='the root directory the program joins')
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--only', nargs='+', help='these boots alone')
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=1800, help='seconds a run may take')
    args = parser.parse_args()
    report, target = cells.Report(), TARGETS[args.isa]
    try:
        cfg = markers.config(args)
        cfg = cfg._replace(isa=importlib.import_module('.' + args.isa, __package__))
        os.makedirs(args.out)
        at = Setup(cfg, args.out, markers.sequences(cfg.isa, args.out)[0], report)
        programs = {name: measured(args, at, name)
                    for name in ('ends', 'dies', 'calls', 'sleeps')}
        paths = {name: program.elf for name, program in programs.items()}
        paths['lasts'] = os.path.join(args.out, 'window_lasts')
        for name, built in UNENDED.items():
            programs[name], paths[name] = programs[built], paths[built]
        paths['none'] = os.path.join(args.out, 'window_none')
        write(paths['none'], UNMARKED, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
        link(cfg.isa, at.macros + assembly(cfg.isa, True, LASTING), paths['lasts'])
        initrd = pack(args, paths)
        for case in boots(len(programs['ends'].steps)):
            if (args.only and case.name not in args.only) or \
                    case.processors > target.processors:
                continue
            status, said = started(args, at, target, initrd, case)
            judged(at, case, programs.get(case.program), status, said)
    except (build.Failure, OSError, subprocess.SubprocessError) as problem:
        print('[windows_system] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[windows_system] %s: %d held, %d failed' % (args.isa, report.held, report.failed))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
