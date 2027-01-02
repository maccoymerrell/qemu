#
# ChampSim Tracer validator: the timer cells of a system-mode run
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.timer_system --isa ISA --build-dir DIR
#       --kernel IMAGE --root DIR -o OUT [--only BOOT...]
#
# One marked program (timer_guest.cc) is the traced process of a Linux guest with one processor.
# Between START and END it reads its clock and the kernel's count of timer interrupts on either
# side of a region whose every few instructions end a block, and says both differences, and
# how long its clock went from START to its last read.  The guest boots with no tracer, where
# the program first says the rate of the kernel's tick; under the host's clock with no wrong
# path and with one; and under instruction-count time, twice with no wrong path and once with
# one.
#
# What the cells hold a boot to.  The sidecar's `time_shift_ns` is the time the tracer kept
# from the guest's clock while the segment was open, so the time the segment ran less that is
# the time the guest's clock was given: the program's first and last reads lie inside the
# segment and are to span no more, and no less but for what follows the last: the program
# saying what it read, and the emulator's stop at END, which ends the segment's run time.
# A clock that ran on while the tracer worked spans more; a shift that leaves a hold out,
# less.  The region's two reads with a wrong path and without one are to agree within the
# shift reported.
# PLAN 04 §2.6: "requires agreement within the reported shift, and equal counts of timer
# interrupts (`dmesg`)"
# A vCPU reads the clock's deadlines where its slice of the guest's steps ends, and the kernel
# counts its timer interrupts somewhere inside each of the program's two looks at the count.
# So a region holds no more timer interrupts than the untraced tick calls for from before the
# first look to after the second; where the tick is shorter on the guest's clock than a traced
# slice is, one comes a slice, and the region holds as many with a wrong path as without, a
# wrong path's instructions being none of a slice's; and where every tick comes, with a wrong
# path it holds what its own time calls for.  A tick that came late is a tick the kernel does
# not count: it counts the interrupt, and steps over the periods gone by.  Under
# instruction-count time nothing is kept from the clock, the shift is 0, and with the
# emulator's random numbers seeded a boot with a wrong path reads what each of two boots
# without one reads.  The kernel's log is to say of its timers no more than it says with no
# tracer.
# OUT must not exist.  Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not
# run.
# PLAN 04 §2.6: "the validator's timer cell compares a guest's own clock reads across a
# dense-excursion region between `wp=0` and `wp=1` and requires agreement within the reported
# shift, and equal counts of timer interrupts (`dmesg`)."

import argparse
import collections
import os
import re
import shutil
import stat
import subprocess
import sys

from .build import Failure, tool
from .run import CODECS
from .system_isa import TARGETS, console
from .system_marks import BOOT_SPACE, HERE, must, within, write, write_markers
from .window_oracle import stats

TURNS = 400000                          # of the region's loop: three blocks a turn
SPAN_NS = 1000000000                    # the guest time the tick's rate is taken over
ENDLESS = 1 << 40                       # a budget no run here meets: END closes the window
DEPTH = 32
# What the first and last reads may differ by from the time the guest's clock was given: the
# guest keeps its clock by its own measure of the emulator's counter, and the instant of a
# read is not the instant of the sidecar's; and what follows the last read in the segment's
# run time, measured at 48 ms of the program saying what it read and 188 ms of the emulator
# stopping at END, where it empties its translation cache.
SKEW, EDGE_NS, OUTSIDE_NS = 0.02, 1000000, 1000000000
# A guest whose time is the count of instructions takes the time of day from that count too,
# and what the machine gives it for random numbers from a seed, so that one boot is another.
COUNTED = ['-icount', 'shift=1,sleep=off', '-rtc', 'base=2026-01-01T00:00:00,clock=vm',
           '-seed', '4242']
INIT = ('#!/bin/sh\n/bin/mount -t devtmpfs devtmpfs /dev\n'
        'exec < /dev/console > /dev/console 2>&1\n/timer_guest $cst_case\n'
        'echo "TIMER_GUEST_EXIT=$?"\n/bin/busybox poweroff -f\n')
SAID = re.compile(r'TIMER_GUEST: (rate|region) (\d+) (\d+)(?: (\d+))?')
# What a kernel says of a clock that jumped or a tick that did not come.
LOST = re.compile(r'rcu.*stall|hrtimer: interrupt took|clocksource.*(unstable|Long readout|skew)'
                  r'|timekeeping watchdog|soft lockup|NOHZ tick-stop|lost \d+.*tick'
                  r'|sched: RT throttling', re.I)

# One boot: the tracer's options beside the window (None: no tracer), and whether its time is
# the count of instructions.
# PLAN 02 §7.3: "The host-derived virtual clock and instruction-count time (`-icount`, any
# shift) are both supported"
Boot = collections.namedtuple('Boot', 'name options counted')
BOOTS = (
    Boot('bare', None, False),
    Boot('still', 'wp=0', False),
    Boot('wrong', 'wp=1,wpdepth=%d' % DEPTH, False),
    Boot('counted', 'wp=0', True),
    Boot('countedtwin', 'wp=0', True),
    Boot('countedwp', 'wp=1,wpdepth=%d' % DEPTH, True),
)

# What a boot left: its exit status (None: it did not end), the tick's rate where the program
# said it (timer interrupts, nanoseconds) and the region's (timer interrupts, nanoseconds,
# nanoseconds from START to the last read), the kernel's complaints of its timers, and the
# sidecar.
Left = collections.namedtuple('Left', 'status rate region lost sidecar')


def built(args, target):
    """The guest's initial RAM disk, the program in it."""
    write_markers(args.isa, args.out)
    guest = os.path.join(args.out, 'timer_guest')
    must(tool([target.tool + 'g++', '-O1', '-std=c++17', '-static', '-Wall',
               '-Wa,-I' + args.out, '-DMARK_CLOBBER="%s"' % target.clobber,
               '-DTURNS=%d' % TURNS, '-DSPAN_NS=%d' % SPAN_NS,
               os.path.join(HERE, 'timer_guest.cc'), '-o', guest]), 'the guest does not build')
    tree = os.path.join(args.out, 'rootfs')
    os.makedirs(tree)
    must(tool(['cp', '-a', os.path.join(args.root, '.'), tree]), 'the root directory')
    shutil.copy(guest, os.path.join(tree, 'timer_guest'))
    write(os.path.join(tree, 'cstinit'), INIT, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    initrd = os.path.join(args.out, 'initrd.gz')
    with open(initrd, 'wb') as f:
        done = subprocess.run(['bash', '-c', 'set -o pipefail; find . | cpio -o -H newc --quiet'
                               ' | gzip -1'], cwd=tree, stdout=f, stderr=subprocess.PIPE)
    must(done, 'the RAM disk')
    return initrd


def started(args, target, initrd, boot):
    """One boot, and what it left."""
    base = os.path.join(args.out, boot.name)
    # The kernel hands a word of its command line it does not know, cst_case=..., to its init.
    line = ' '.join(['console=%s rdinit=/cstinit panic=-1' % target.console, target.append,
                     'cst_case=' + ('region' if boot.options else 'rate')])
    command = [os.path.join(args.build_dir, target.qemu)] + target.machine + [
        '-smp', '1', '-nographic', '-kernel', args.kernel, '-initrd', initrd, '-append', line]
    if boot.options:
        option = '%s,outfile=%s,trace_window=marker:simulation=%d,memdata=0,regdata=0,%s' % (
            os.path.join(args.build_dir, 'contrib', 'plugins', 'libchampsim_tracer.so'), base,
            ENDLESS, boot.options)
        if CODECS[args.compress][0]:
            option += ',compress=' + CODECS[args.compress][0]
        command += ['-plugin', option]
    if boot.counted:
        command += COUNTED
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command, env={}, timeout=args.timeout, stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL,
                                    preexec_fn=within(BOOT_SPACE)).returncode
    except subprocess.TimeoutExpired:
        status = None
    said = {}
    for found in filter(None, map(SAID.search, console(base + '.out'))):
        said[found.group(1)] = tuple(int(group) for group in found.groups()[1:] if group)
    # What the kernel says of its timers is looked for in every line as it stands: a message of
    # the kernel's may begin where a line of the program's has not ended.
    # PLAN 04 §4.2: "agree with `wp=0` within the measured shift; no lost tick in `dmesg`"
    with open(base + '.out', errors='replace') as lines:
        lost = [found.string[found.start():].strip()[:120]
                for found in filter(None, map(LOST.search, lines))]
    return Left(status, said.get('rate'), said.get('region'), lost, stats(base))


def number(left, name):
    """A number of a boot's sidecar; -1 where it has none."""
    return int(left.sidecar.get(name, -1))


def given(left):
    """The time the guest's clock was given while a boot's segment ran."""
    return number(left, 'run_ns') - number(left, 'time_shift_ns')


# PLAN 04 §2.6: "`time_shift_ns` = the sum of every frozen interval in a run (both freezes),
# reported in the stats sidecar beside run and close time"
def shifted(left):
    """The cells of what the sidecars say was kept from the guest's clock."""
    shift = {name: number(boot, 'time_shift_ns') for name, boot in left.items() if name != 'bare'}
    whole = {name: number(boot, 'run_ns') + number(boot, 'close_ns')
             for name, boot in left.items() if name != 'bare'}
    found = []
    if 'still' in shift and 'wrong' in shift:
        found.append(('shift', 0 < shift['still'] < shift['wrong'] and
                      all(shift[name] <= whole[name] for name in ('still', 'wrong')),
                      'kept from the clock: %d ns of %d with no wrong path, %d ns of %d with one'
                      % (shift['still'], whole['still'], shift['wrong'], whole['wrong'])))
    # PLAN 04 §2.6: "under `-icount` guest time is a function of retired instructions"
    counted = {name: shift[name] for name in ('counted', 'countedwp') if name in shift}
    if counted:
        found.append(('shift, counted', all(value == 0 for value in counted.values()),
                      'kept from a clock that counts instructions: %s' % counted))
    return found


# PLAN 04 §2.6: "the instrumentation's wall time never reaches the guest clock"
def spanned(left):
    """The cells of the program's first and last reads against the time its clock was given,
    and of the region's reads against one another with a wrong path and without."""
    found = []
    for name in ('still', 'wrong'):
        if name in left and left[name].region:
            span, had = left[name].region[2], given(left[name])
            found.append(('clock, %s' % name,
                          span <= had * (1 + SKEW) + EDGE_NS and had - span <= OUTSIDE_NS,
                          'the reads span %d ns; the clock was given %d ns' % (span, had)))
    if all(name in left and left[name].region for name in ('still', 'wrong')):
        spans = [left[name].region[1] for name in ('still', 'wrong')]
        shift = number(left['wrong'], 'time_shift_ns')
        found.append(('agrees', abs(spans[1] - spans[0]) <= shift,
                      'the reads span %d ns with no wrong path and %d ns with one; the shift '
                      'reported is %d ns' % (spans[0], spans[1], shift)))
    # PLAN 04 §2.6: "and (3) for `-icount`; the shift there is zero by construction"
    names = ('counted', 'countedtwin', 'countedwp')
    if all(name in left and left[name].region for name in names):
        regions = [left[name].region for name in names]
        found.append(('counted, twice', regions[0] == regions[1] and regions[0][1] > 0,
                      '(timer interrupts, ns, ns) of two boots with no wrong path: %s, %s'
                      % tuple(regions[:2])))
        found.append(('agrees, counted', regions[0] == regions[2],
                      '(timer interrupts, ns, ns) with no wrong path %s, with one %s'
                      % (regions[0], regions[2])))
    return found


# PLAN 02 §7.1: "no timer interrupt is lost, duplicated, invented or re-phased because the
# excursion ran"
def ticked(left):
    """The cells of the timer interrupts the region held, and of the kernel's log."""
    found = []
    rate = left['bare'].rate if 'bare' in left else None
    if rate and all(name in left and left[name].region for name in ('still', 'wrong')):
        # per boot: the count, and what the untraced tick calls for between the two looks and
        # from end to end
        took = {name: (left[name].region[0],) + tuple(
                    rate[0] * span / rate[1] for span in left[name].region[1:])
                for name in ('still', 'wrong')}
        slack = {name: 2 + took[name][2] / 50 for name in took}
        for name, (ticks, least, most) in took.items():
            found.append(('ticks, %s' % name, 0 < ticks <= most + slack[name],
                          '%d timer interrupts in the region; the tick with no tracer, %d in '
                          '%d ns, calls for %.1f between the two looks and %.1f from end to end'
                          % (ticks, rate[0], rate[1], least, most)))
        # PLAN 04 §2.6: "and equal counts of timer interrupts (`dmesg`)"
        # One a slice, the boot with a wrong path counts a slice or two more: its region is
        # longer on the guest's clock, and the kernel's own work in it that much more.
        every = took['still'][0] >= took['still'][1] - slack['still']
        found.append(('ticks, agree',
                      abs(took['wrong'][0] - took['still'][0]) <= 2 + took['still'][0] / 25
                      if not every else took['wrong'][0] >= took['wrong'][1] - slack['wrong'],
                      '%d timer interrupts with no wrong path, %s, and %d with one'
                      % (took['still'][0], 'every tick of its time' if every else
                         'one a slice', took['wrong'][0])))
    # PLAN 04 §4.2: "agree with `wp=0` within the measured shift; no lost tick in `dmesg`"
    stock = len(left['bare'].lost) if 'bare' in left else 0
    more = {name: boot.lost[:2] for name, boot in left.items() if len(boot.lost) > stock}
    if len(left) > 1 and 'bare' in left:
        found.append(('log', not more, 'boots whose kernel says more of its timers than with '
                      'no tracer (%d lines): %s' % (stock, more or 'none')))
    return found


def judged(left):
    """Every cell of the boots that ran."""
    ended = {name: (boot.status, boot.region, boot.sidecar.get('close'),
                    boot.sidecar.get('complete')) for name, boot in left.items()}
    whole = all(boot.status == 0 and boot.region and
                (name == 'bare' and boot.rate or
                 (boot.sidecar.get('close'), boot.sidecar.get('complete')) == ('END', 'yes'))
                for name, boot in left.items())
    return [('ended', whole, 'status, region and close of each boot: %s' % ended)] + \
        shifted(left) + spanned(left) + ticked(left)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.timer_system')
    parser.add_argument('--isa', required=True, choices=sorted(TARGETS))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--kernel', required=True)
    parser.add_argument('--root', required=True, help='the root directory the program joins')
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--only', nargs='+', choices=[boot.name for boot in BOOTS],
                        help='these boots alone')
    parser.add_argument('--compress', default='zstd', choices=sorted(CODECS))
    parser.add_argument('--timeout', type=int, default=1800, help='seconds a run may take')
    args = parser.parse_args()
    target, held, failed = TARGETS[args.isa], 0, 0
    try:
        os.makedirs(args.out)
        initrd = built(args, target)
        left = {boot.name: started(args, target, initrd, boot) for boot in BOOTS
                if not args.only or boot.name in args.only}
        for name, holds, what in judged(left):
            print('%s %s: %s' % ('HOLD' if holds else 'FAIL', name, what), flush=True)
            held, failed = held + bool(holds), failed + (not holds)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[timer_system] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[timer_system] %s: %d held, %d failed' % (args.isa, held, failed))
    return 1 if failed or not held else 0


if __name__ == '__main__':
    sys.exit(main())
