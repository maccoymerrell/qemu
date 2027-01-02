#
# ChampSim Tracer validator: the cells of a region's budget met with entries held
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.closes_system --isa ISA --build-dir DIR
#       --kernel IMAGE --root DIR -o OUT [--only BOOT...]
#
# One marked program (closes_guest.cc) is the traced process of a Linux guest with two
# processors, under a schedule of regions that overlap.  Its first thread loops on the first
# processor and meets every region's budget; two more threads take turns on the second, so that
# processor seals blocks of its own all the while.  A block's entry is sealed at its terminator
# and written behind the terminator's wrong path, for which the tracer's lock is let go: the
# entry is held meanwhile, and a region whose budget is met on the other processor in between is
# to hold it all the same, so it is finished only once the entry is written.  A region's sidecar
# counts the entries held back from it and those written or left out since, which are to agree.
# With a wrong path some region's budget is to have been met with entries held (a boot in which
# none was has no subject, and fails), and the regions that waited hold entries behind the block
# that met their budgets; an entry sealed ahead of that block may be written behind it in any
# region.  Without one a block's seal and the close it brings are one hold of the tracer's lock:
# no region waits, and each ends with the block that met its budget, what follows it being what
# the close wrote of blocks cut short, the last of each thread marked as that thread's last (the
# run's last region is set aside: the run's end names every thread ahead of its close).  A
# thread has its name where its stack is taken up, so no entry waits for one.  The guest needs
# two processors: a target that has one is refused.  OUT must not exist.  Exit status: 0 every
# cell held; 1 a cell failed; 2 the cells could not run.
# PLAN 03 §4: "duration of a mutation, never across a session. A session runs on its vCPU's thread"
# PLAN 02 §8.3: "its complete trace, and a region's trace is the same whether traced alone or as
# one of N"

import argparse
import collections
import os
import shutil
import stat
import subprocess
import sys

from .build import Failure, tool
from .run import CODECS
from .system_isa import TARGETS, console
from .system_marks import BOOT_SPACE, HERE, READ_SPACE, must, within, write, write_markers
from .trace import rows
from .window_oracle import stats
from .windows import Region, file_of, schedule

# The schedule: the instructions between two regions' starts, a region's own (so each overlaps
# the next), and the regions, many and short: a budget is met with an entry of the other
# processor's behind its wrong path only now and then.  The first thread's loop outlasts the last
# of them: a turn of it is more than one instruction.
INTERVAL, SIMULATION, REGIONS = 2000, 3000, tuple(range(1, 401))
SPINS = (REGIONS[-1] + 3) * INTERVAL
ENDED = 'CST_BB_FLAG_THREAD_END'
INIT = ('#!/bin/sh\n/bin/mount -t devtmpfs devtmpfs /dev\n'
        'exec < /dev/console > /dev/console 2>&1\n/closes_guest\n'
        'echo "CLOSES_GUEST_EXIT=$?"\n/bin/busybox poweroff -f\n')

# One boot: the tracer's options beside the window, and whether a block's seal and the close it
# brings are one hold of the tracer's lock.
Boot = collections.namedtuple('Boot', 'name options atonce')
BOOTS = (
    Boot('plain', 'wp=0', True),
    # An entry waits for its wrong path, and a budget met meanwhile for the entry.
    # PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
    # independently"
    Boot('wrong', 'wp=1,wpdepth=32', False),
)


def built(args, target):
    """The guest's initial RAM disk, the program in it."""
    write_markers(args.isa, args.out)
    guest = os.path.join(args.out, 'closes_guest')
    must(tool([target.tool + 'g++', '-O1', '-std=c++17', '-static', '-pthread', '-Wall',
               '-Wa,-I' + args.out, '-DMARK_CLOBBER="%s"' % target.clobber,
               '-DSPINS=%d' % SPINS, os.path.join(HERE, 'closes_guest.cc'), '-o', guest]),
         'the guest does not build')
    tree = os.path.join(args.out, 'rootfs')
    os.makedirs(tree)
    must(tool(['cp', '-a', os.path.join(args.root, '.'), tree]), 'the root directory')
    shutil.copy(guest, os.path.join(tree, 'closes_guest'))
    write(os.path.join(tree, 'cstinit'), INIT, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    initrd = os.path.join(args.out, 'initrd.gz')
    with open(initrd, 'wb') as f:
        done = subprocess.run(['bash', '-c', 'set -o pipefail; find . | cpio -o -H newc --quiet'
                               ' | gzip -1'], cwd=tree, stdout=f, stderr=subprocess.PIPE)
    must(done, 'the RAM disk')
    return initrd


# PLAN 01 §3.7: "a SimPoint schedule is *composed onto* a marker (`marker:...+simpoints=...`),
# the marker supplying the anchor"
def started(args, target, initrd, boot):
    """One boot under the tracer: its exit status, or None where it did not end, and the
    processors its program said it has, ahead of START."""
    base = os.path.join(args.out, boot.name)
    schedule(base, [Region(number, 0, 0, '0.%d' % (k + 1))
                    for k, number in enumerate(REGIONS)], True)
    window = 'marker:simulation=%d+simpoints=%s.simpoints+interval=%d+warmup=0' % (
        SIMULATION, base, INTERVAL)
    option = '%s,outfile=%s,trace_window=%s,memdata=0,regdata=1,%s' % (
        os.path.join(args.build_dir, 'contrib', 'plugins', 'libchampsim_tracer.so'), base,
        window, boot.options)
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    line = ' '.join(['console=%s rdinit=/cstinit panic=-1' % target.console, target.append])
    command = [os.path.join(args.build_dir, target.qemu)] + target.machine + [
        '-smp', '2', '-nographic', '-kernel', args.kernel, '-initrd', initrd,
        '-append', line.strip(), '-plugin', option]
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command, env={}, timeout=args.timeout, stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL,
                                    preexec_fn=within(BOOT_SPACE)).returncode
    except subprocess.TimeoutExpired:
        status = None
    said = [text.split()[2] for text in console(base + '.out')
            if text.startswith('CLOSES_GUEST: on ')]
    return status, said[0] if said else None


# PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator"
def behind(args, base):
    """A region's trace read a row at a time: what the decoder says was wrong, or the entries it
    holds behind the first that is a thread's last, the block that met its budget (None where no
    entry is a thread's last), and the threads whose last entry there is not marked their last.
    What the decoder wrote is not kept."""
    command = ['timeout', str(args.timeout),
               os.path.join(args.build_dir, 'contrib', 'plugins', 'cst_decode'), '--format=tsv',
               base + '.cst']
    with open(base + '.tsv', 'wb') as out, open(base + '.decode', 'wb') as err:
        status = subprocess.run(command, stdout=out, stderr=err,
                                preexec_fn=within(READ_SPACE)).returncode
    if status:
        with open(base + '.decode', 'rb') as err:
            return 'exit %d %s' % (status, err.read(300)), None, None
    late, marked = None, {}
    for row in rows(base + '.tsv'):
        if row[0] == 'entry':
            ended = ENDED in row[7].split(',')
            if late is not None:
                late, marked[row[3]] = late + 1, ended
            elif ended:
                late = 0
    os.remove(base + '.tsv')
    return None, late, sorted(thread for thread, ended in marked.items() if not ended)


def judged(args, boot, status, said):
    """The cells of one boot."""
    found = [('ended', status == 0 and said == '2',
              'exit %s; the program says its processors are %s' % (status, said))]
    regions = {number: os.path.join(args.out, boot.name + file_of(number, INTERVAL))
               for number in REGIONS}
    wrong, late, loose, closes, counts = [], {}, {}, {}, {}
    for number, base in regions.items():
        problem, late[number], loose[number] = behind(args, base) \
            if os.path.exists(base + '.cst') else ('no trace', None, None)
        if problem is not None:
            wrong.append('%d: %s' % (number, problem))
        sidecar = stats(base)
        closes[number] = (sidecar.get('close'), sidecar.get('complete'))
        counts[number] = tuple(int(sidecar.get(name, -1)) for name in
                               ('entries_held', 'entries_released', 'closes_awaited'))
    found.append(('decodes', not wrong, '; '.join(wrong[:3]) or '%d regions read whole'
                  % len(regions)))
    # PLAN 04 §7: "SimPoint region identity; every close reason produced by a cell and read back"
    other = sorted(n for n in REGIONS if closes[n] != ('BUDGET', 'yes'))
    found.append(('close', not other, 'regions not closed whole by their budgets: %s' % other))
    # PLAN 01 §4: "Real information a microarchitecture needs is never dropped"
    short = sorted(n for n in REGIONS if counts[n][0] <= 0 or counts[n][0] != counts[n][1])
    found.append(('whole', not short, 'of %d entries held back from the regions %d were written '
                  'or left out as a handler\'s; regions that differ: %s'
                  % (sum(c[0] for c in counts.values()), sum(c[1] for c in counts.values()),
                     ['%d: %d of %d' % (n, counts[n][1], counts[n][0]) for n in short[:6]])))
    # A budget is met with entries held where an entry waits behind its wrong path, and only
    # there: with a seal and its close one hold of the lock no region waits.
    # PLAN 03 §4: "duration of a mutation, never across a session. A session runs on its vCPU's"
    waited = sorted(n for n in REGIONS if counts[n][2] > 0)
    found.append(('awaited', bool(waited) is not boot.atonce,
                  '%d of %d regions met their budgets with entries held; a seal and its close '
                  'are one hold of the lock: %s' % (len(waited), len(regions), boot.atonce)))
    # Where the seal of the block that met a budget and the close are one hold of the lock, a
    # region ends with that block: what follows it there is its close's, each thread's last
    # marked so.  Where they are not, the regions that waited hold entries behind it.
    # PLAN 03 §T7: "this block is the last; after its terminator seals, close with `BUDGET`"
    none = sorted(n for n in REGIONS if late[n] is None)
    early = sorted(n for n in REGIONS[:-1] if boot.atonce and n not in waited and loose[n])
    written = sum(late[n] or 0 for n in waited)
    found.append(('behind', not none and not early and (written > 0) is not boot.atonce,
                  '%d entries behind the block that met the budget, in the regions that waited; '
                  'regions with no such block: %s; regions that did not wait and do not end '
                  'with it, with the threads: %s'
                  % (written, none[:6], ['%d: %s' % (n, loose[n]) for n in early[:6]])))
    return found


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.closes_system')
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
        if target.processors < 2:
            raise Failure('a %s guest has one processor, and the cells need two' % args.isa)
        os.makedirs(args.out)
        initrd = built(args, target)
        for boot in BOOTS:
            if args.only and boot.name not in args.only:
                continue
            status, said = started(args, target, initrd, boot)
            for name, holds, what in judged(args, boot, status, said):
                print('%s %s %s: %s' % ('HOLD' if holds else 'FAIL', boot.name, name, what),
                      flush=True)
                held, failed = held + bool(holds), failed + (not holds)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[closes_system] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[closes_system] %s: %d held, %d failed' % (args.isa, held, failed))
    return 1 if failed or not held else 0


if __name__ == '__main__':
    sys.exit(main())
