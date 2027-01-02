#
# ChampSim Tracer validator: the device-request cells of a system-mode run
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.devio_system --isa ISA --build-dir DIR
#       --kernel IMAGE --root DIR -o OUT [--only BOOT...]
#
# One marked program (devio_guest.cc) is the traced process of a Linux guest with a virtio disk:
# three threads, each writing and reading blocks of its own by direct requests, a fourth
# whose one request is made from kernel work that began before the window, and one request a
# worker thread the kernel begins for it makes.  Where the
# guest's store reaches the device in the vCPU (ioeventfd=off) every one of those requests has
# its owner, the thread that made the call, told by the code that thread ran, or the thread whose
# store took it from the ring with a request of its own (a thread the kernel preempts between
# queueing its request and its store); where the store is
# taken off the vCPU (the device's default) no request has an owner; and with devio=0 the trace
# holds no request and its header names none of their tags.  The kernel must have the virtio
# disk's driver.  OUT must not exist.  Exit status: 0 every cell held; 1 a cell failed; 2 the
# cells could not run.
# PLAN 04 §7: "devio owners exact or absent, never positional"
# PLAN 02 §5.5: "A request whose publishing store was not observed (a device path that bypasses
# the vCPU) has an absent owner"

import argparse
import collections
import os
import shutil
import stat
import subprocess
import sys

from .build import Failure, tool
from .run import CODECS
from .system import symbols_of
from .system_isa import TARGETS, console
from .system_marks import BOOT_SPACE, HERE, READ_SPACE, must, within, write, write_markers
from .trace import rows
from .window_oracle import stats

# A thread's requests in each direction, their bytes, the first thread's first block and the
# blocks from one request to the next; the disk's bytes; the most records a trace is read for.
REQUESTS, BYTES, FIRST_BLOCK, STRIDE = 8, 4096, 2048, 16
THREADS, DISK, MOST = 3, 8 << 20, 100000
READ, WRITE, FLUSH = 0, 1, 2
TAGS = ('BODY_TAG_DEVIO_START', 'BODY_TAG_DEVIO_STOP')
# The guest hands each request to the device in the system call that makes it: no scheduler of
# the kernel's holds one back for a worker thread of its own.
INIT = ('#!/bin/sh\n/bin/mount -t devtmpfs devtmpfs /dev\n/bin/busybox mkdir -p /sys\n'
        '/bin/busybox mount -t sysfs sysfs /sys\nexec < /dev/console > /dev/console 2>&1\n'
        'echo none > /sys/block/vda/queue/scheduler\n/devio_guest /dev/vda\n'
        'echo "DEVIO_GUEST_EXIT=$?"\n/bin/busybox poweroff -f\n')

# One boot: the disk's device, the tracer's options beside the window, and whether its requests
# have their owners (None: the trace is to hold no request at all).
Boot = collections.namedtuple('Boot', 'name device options owned')
BOOTS = (
    Boot('exact', 'virtio-blk-pci,drive=d,ioeventfd=off', 'wp=0,devio=1', True),
    # PLAN 02 §6.3: "Nothing the wrong path writes reaches memory, a device, a translation or
    # system register"
    Boot('exactwp', 'virtio-blk-pci,drive=d,ioeventfd=off', 'wp=1,devio=1', True),
    Boot('absent', 'virtio-blk-pci,drive=d', 'wp=0,devio=1', False),
    # PLAN format §4.1b: "tag names appear in the map only when the disk-I/O hook is active (the"
    Boot('off', 'virtio-blk-pci,drive=d,ioeventfd=off', 'wp=0,devio=0', None),
)

# What a trace holds of the cells' subject: its device records in order, each start with how many
# entries its owner had run as it was written; the body tags its header
# names, and for each thread the functions it ran of those that name a thread, and its spaces.
Read = collections.namedtuple('Read', 'records tags who spaces threads')


def built(args, target):
    """The guest and its initial RAM disk; and where the functions that name a thread are."""
    write_markers(args.isa, args.out)
    guest = os.path.join(args.out, 'devio_guest')
    defines = ['-D%s=%d' % pair for pair in (('REQUESTS', REQUESTS), ('BYTES', BYTES),
                                             ('FIRST_BLOCK', FIRST_BLOCK), ('STRIDE', STRIDE))]
    must(tool([target.tool + 'g++', '-O1', '-std=c++17', '-static', '-pthread', '-Wall',
               '-Wa,-I' + args.out, '-DMARK_CLOBBER="%s"' % target.clobber] + defines +
              [os.path.join(HERE, 'devio_guest.cc'), '-o', guest]), 'the guest does not build')
    tree = os.path.join(args.out, 'rootfs')
    os.makedirs(tree)
    must(tool(['cp', '-a', os.path.join(args.root, '.'), tree]), 'the root directory')
    shutil.copy(guest, os.path.join(tree, 'devio_guest'))
    write(os.path.join(tree, 'cstinit'), INIT, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    initrd = os.path.join(args.out, 'initrd.gz')
    with open(initrd, 'wb') as f:
        done = subprocess.run(['bash', '-c', 'set -o pipefail; find . | cpio -o -H newc --quiet'
                               ' | gzip -1'], cwd=tree, stdout=f, stderr=subprocess.PIPE)
    must(done, 'the RAM disk')
    symbols = symbols_of(target, guest)
    return initrd, [symbols['dg_who%d' % k] for k in range(THREADS + 1)]


# PLAN 02a §10: "Let a plugin setting reach the guest: the environment the guest sees is the
# user's, not the harness's (02 §9.5)."
def started(args, target, initrd, boot):
    """One boot under the tracer: its exit status, or None where it did not end, and whether its
    program said it made every request."""
    base = os.path.join(args.out, boot.name)
    with open(base + '.img', 'wb') as disk:
        disk.truncate(DISK)
    option = '%s,outfile=%s,trace_window=marker,memdata=0,regdata=1,%s' % (
        os.path.join(args.build_dir, 'contrib', 'plugins', 'libchampsim_tracer.so'), base,
        boot.options)
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    line = ' '.join(['console=%s rdinit=/cstinit panic=-1' % target.console, target.append])
    command = [os.path.join(args.build_dir, target.qemu)] + target.machine + [
        '-smp', str(min(2, target.processors)), '-nographic', '-kernel', args.kernel,
        '-initrd', initrd, '-append', line.strip(),
        '-drive', 'if=none,id=d,format=raw,file=%s.img' % base, '-device', boot.device,
        '-plugin', option]
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command, env={}, timeout=args.timeout, stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL,
                                    preexec_fn=within(BOOT_SPACE)).returncode
    except subprocess.TimeoutExpired:
        status = None
    return status, any(text.startswith('DEVIO_GUEST: done') for text in console(base + '.out'))


# PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator"
def decoded(args, base):
    """The trace as cst_decode writes its rows, in a file; what the decoder says was wrong."""
    command = ['timeout', str(args.timeout),
               os.path.join(args.build_dir, 'contrib', 'plugins', 'cst_decode'), '--format=tsv',
               base + '.cst']
    with open(base + '.tsv', 'wb') as out, open(base + '.decode', 'wb') as err:
        status = subprocess.run(command, stdout=out, stderr=err,
                                preexec_fn=within(READ_SPACE)).returncode
    with open(base + '.decode', 'rb') as err:
        return 'exit %d %s' % (status, err.read(300)) if status else None


# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."
def read(path, named):
    """What the cells judge of a decoded trace, a row at a time."""
    starts, records, tags, ran = {}, [], set(), collections.Counter()
    who, spaces = collections.defaultdict(set), collections.defaultdict(set)
    for row in rows(path):
        if row[0] == 'map' and row[1] == 'body_tag':
            tags.add(row[3])
        elif row[0] == 'insn' and row[2] == '0':
            starts[row[1]] = int(row[3], 16)
        elif row[0] == 'entry':
            pc, thread = starts.get(row[2], -1), int(row[3])
            ran[thread] += 1
            spaces[thread].add(row[4])
            for k, (low, high) in enumerate(named):
                if low <= pc < high:
                    who[thread].add(k)
        elif row[0] == 'devio_start' and len(records) < MOST:
            records.append(row + [ran[int(row[6])] if row[6] else None])
        elif row[0] == 'devio_stop' and len(records) < MOST:
            records.append(row)
    return Read(records, tags, who, spaces, set(spaces))


# PLAN format §4.1b: "compact monotonic id, per segment (from 1)"
def paired(records):
    """What is wrong with the order of a trace's device records, or nothing."""
    began, live = 0, set()
    for row in records:
        number = int(row[1])
        if row[0] == 'devio_start':
            began += 1
            if number != began:
                return 'the %d-th request is numbered %d' % (began, number)
            live.add(number)
        elif number not in live:
            return 'request %d completes with no start ahead of it' % number
        else:
            live.remove(number)
    return 'requests %s never complete' % sorted(live) if live else None


# PLAN 02a §8: "the vCPU-context doorbell store that published it, so the plugin attributes the
# request to the publishing thread"
def owners(r, starts, owned):
    """What is wrong with the owners of the program's requests, or nothing; and how many of them
    another thread's store published.  A thread's store publishes every request the ring holds:
    a request of another thread's, queued and not yet rung for, starts with the storing
    thread's own, before that thread runs another entry."""
    threads = {k: [t for t, ran in r.who.items() if k in ran] for k in range(THREADS)}
    if owned and any(len(of) != 1 for of in threads.values()):
        return 'the threads that ran each naming function: %s' % threads, 0
    low = [FIRST_BLOCK * (k + 1) for k in range(THREADS)]
    made = [[row for row in starts if low[k] <= int(row[4]) < low[k] + STRIDE * REQUESTS]
            for k in range(THREADS)]
    # Where each thread's store published a request it made itself.
    own = [set(row[8] for row in made[k] if row[6] and int(row[6]) == threads[k][0])
           for k in range(THREADS)] if owned else []
    along = 0
    for k in range(THREADS):
        want = sorted((way, low[k] + STRIDE * i, BYTES)
                      for i in range(REQUESTS) for way in (READ, WRITE))
        if sorted((int(row[2]), int(row[4]), int(row[3])) for row in made[k]) != want:
            return 'thread %d made %s' % (k, [row[2:5] for row in made[k]][:40]), 0
        for row in made[k]:
            if not owned and (row[5], row[6]) != ('0', ''):
                return 'request %s has an owner, %s' % (row[1], row[6]), 0
            by = [j for j in range(THREADS) if owned and row[5] == '1' and
                  int(row[6]) == threads[j][0] and row[7] in r.spaces[threads[j][0]] and
                  (j == k or row[8] in own[j])]
            if owned and not by:
                return 'request %s of thread %d (%s): owner %s in space %s' % (
                    row[1], k, threads[k], row[6] or 'unknown', row[7]), 0
            along += bool(by) and by[0] != k
    return None, along


# PLAN 02 §5.2: "the work after it belongs to the thread the next return to user resumes. Kernel
# work that reaches no return to user is a thread of its own."
def moved(r, starts, owned):
    """What is wrong with the request of the thread that waited in the kernel from before the
    window, or nothing: its store is in kernel work the window never saw begin."""
    block = FIRST_BLOCK * (THREADS + 1)
    mine = [row for row in starts if int(row[4]) == block]
    threads = [t for t, ran in r.who.items() if THREADS in ran]
    if [(int(row[2]), int(row[3])) for row in mine] != [(WRITE, BYTES)] or len(threads) != 1:
        return 'at block %d: %s; the threads that ran its function: %s' % (
            block, [row[1:5] for row in mine], threads)
    row = mine[0]
    if owned and (row[5] != '1' or int(row[6]) != threads[0] or
                  row[7] not in r.spaces[threads[0]]):
        return 'request %s (thread %d): owner %s in space %s' % (
            row[1], threads[0], row[6] or 'unknown', row[7])
    if not owned and (row[5], row[6]) != ('0', ''):
        return 'request %s has an owner, %s' % (row[1], row[6])
    return None


# PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
def worker(r, starts, owned):
    """What is wrong with the request handed to a thread the kernel began for it, or nothing:
    that thread's store is traced before anything has said which thread it is, and it runs
    none of the program's code."""
    block = FIRST_BLOCK * (THREADS + 2)
    mine = [row for row in starts if int(row[4]) == block]
    if [(int(row[2]), int(row[3])) for row in mine] != [(WRITE, BYTES)]:
        return 'at block %d: %s' % (block, [row[1:5] for row in mine])
    row, program = mine[0], set(t for t, ran in r.who.items() if ran)
    if owned and (row[5] != '1' or int(row[6]) not in r.threads - program or
                  row[7] not in r.spaces[int(row[6])]):
        return 'request %s: owner %s in space %s; the program\'s threads: %s' % (
            row[1], row[6] or 'unknown', row[7], sorted(program))
    if not owned and (row[5], row[6]) != ('0', ''):
        return 'request %s has an owner, %s' % (row[1], row[6])
    return None


def judged(args, boot, named, status, done):
    """The cells of one boot."""
    base = os.path.join(args.out, boot.name)
    found = [('ended', status == 0 and done, 'exit %s; the program made its requests: %s'
              % (status, done))]
    problem = decoded(args, base)
    found.append(('decodes', problem is None, problem or 'read whole'))
    if problem is not None:
        return found
    r, said = read(base + '.tsv', named), stats(base)
    starts = [row for row in r.records if row[0] == 'devio_start']
    unowned = sum(row[5] == '0' for row in starts)
    # PLAN format §4.1b: "tag names appear in the map only when the disk-I/O hook is active (the"
    named_tags = sorted(tag for tag in TAGS if tag in r.tags)
    found.append(('tags', named_tags == (sorted(TAGS) if boot.owned is not None else []),
                  'the header names %s' % named_tags))
    found.append(('counted', (said.get('devio_requests'), said.get('devio_unowned')) ==
                  (str(len(starts)), str(unowned)),
                  '%d requests, %d with no owner; the sidecar says %s and %s'
                  % (len(starts), unowned, said.get('devio_requests'), said.get('devio_unowned'))))
    if boot.owned is None:
        found.append(('no request', not r.records, '%d device records' % len(r.records)))
        return found
    wrong = paired(r.records)
    found.append(('paired', wrong is None and len(r.records) < MOST,
                  wrong or '%d records, each completion behind its start' % len(r.records)))
    wrong, along = owners(r, starts, boot.owned)
    found.append(('owners', wrong is None, wrong or 'each thread\'s %d requests are %s'
                  % (2 * REQUESTS, 'its own, %d of them published by another thread\'s store'
                     % along if boot.owned else 'nobody\'s')))
    wrong = moved(r, starts, boot.owned)
    found.append(('moved', wrong is None, wrong or 'the request made from kernel work begun '
                  'before the window is %s' % ('its thread\'s' if boot.owned else 'nobody\'s')))
    wrong = worker(r, starts, boot.owned)
    found.append(('worker', wrong is None, wrong or 'the request a thread the kernel began '
                  'made is %s' % ('that thread\'s' if boot.owned else 'nobody\'s')))
    # A flush has no block to say whose it is, and the kernel hands it to the device from a
    # thread of its own: where stores are seen it has an owner, a thread of the trace that ran
    # none of the program's code.
    # PLAN 02 §5.5: "an owner is never guessed from stream position"
    flushes = [row for row in starts if int(row[2]) == FLUSH]
    program = set(t for t, ran in r.who.items() if ran)
    known = all(row[5] == '1' and int(row[6]) in r.threads - program for row in flushes)
    found.append(('flush', bool(flushes) and (known if boot.owned else
                                              not any(row[5] == '1' for row in flushes)),
                  '%d flushes, owners %s' % (len(flushes), [row[6] for row in flushes])))
    return found


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.devio_system')
    parser.add_argument('--isa', required=True, choices=sorted(TARGETS))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--kernel', required=True, help='a kernel with the virtio disk\'s driver')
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
        initrd, named = built(args, target)
        for boot in BOOTS:
            if args.only and boot.name not in args.only:
                continue
            status, done = started(args, target, initrd, boot)
            for name, holds, what in judged(args, boot, named, status, done):
                print('%s %s %s: %s' % ('HOLD' if holds else 'FAIL', boot.name, name, what),
                      flush=True)
                held, failed = held + bool(holds), failed + (not holds)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[devio_system] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[devio_system] %s: %d held, %d failed' % (args.isa, held, failed))
    return 1 if failed or not held else 0


if __name__ == '__main__':
    sys.exit(main())
