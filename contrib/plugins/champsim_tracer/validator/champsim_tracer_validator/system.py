#
# ChampSim Tracer validator: the system-mode cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# PLAN 01 §3.11: "the seed-driven multi-ISA validator that is the primary regression suite"
#
#   python -m champsim_tracer_validator.system --isa ISA --build-dir DIR --kernel IMAGE \
#          --root DIR --system-map MAP -o OUT [--only RUN ...]
#
# A marked process (system_guest.cc) is the one marked program a Linux guest runs; its init
# starts a program with no marker (system_other.cc) beside it.  The guest boots under the
# build's qemu-system once for each of RUNS: untraced; traced with asynchronous interrupts left
# out, with them recorded, and with every handler left out; traced on two processors, where the
# machine gives a guest two; and traced with the kernel's tables apart from the program's, where
# they can be: each beside a second plugin that only counts (system_witness.cc).  That plugin
# also runs alone, and reads the instrument's events; and on two processors the program runs once
# more for two threads the architecture shows as one.  The build's cst_decode reads each trace, a
# row at a time, and the cells (system_cells.py) judge it.  The cells that need no kernel are the
# markers' (system_marks.py) and those of a machine that changes its own page-table root
# (system_roots.py).  OUT must not exist.  A row that begins NOTE reports a measurement the plan
# gives no bound, and is no cell.  Exit status: 0 every cell held; 1 a cell failed; 2 the cells
# could not run.
# PLAN 04 §7: "system cells: marked process traced whole; fault continuation ranges; thread ids
# stable across a `clone`-heavy guest; `interrupts=0` excludes handlers; PAN read passes"

import argparse
import collections
import os
import resource
import shlex
import shutil
import stat
import subprocess
import sys

from . import system_cells as cells
from .build import Failure, tool
from .run import CODECS
from .system_isa import KEPT, TARGETS, Kernel, console
from .system_marks import (BOOT_SPACE, HERE, PLUGIN_SOURCE, READ_SPACE, marked, must, within,
                           write, write_markers)
from .system_read import KEEPS, Reading, Twins
from .system_roots import rooted

SOURCE = os.path.dirname(os.path.dirname(os.path.dirname(PLUGIN_SOURCE)))
# The bytes the guest's START marker is alone in: a multiple of every target's page size, so
# nothing the guest runs after the marker is on the marker's page.
# PLAN 02 §5.1: "An unreadable marker page gates the context off until the next address-space
# event; residency of the marker page is the user's contract"
MARKER_PAGE = 65536
# Where the program with no marker is linked: no code of the guest's own is there.
OTHER_TEXT = 0x30000000
# The bits of a page-table root that name no other table: a tag's.  With the kernel's tables
# apart from the program's, the bit that tells the two is the target's (system_isa.py).
# PLAN 02 §5.4: "Every record carries its address space, as 01 §3.6 states it: the page-table
# root."
TAG = 0xfff
# The window's budget, one no boot here meets: the program waits for its other threads in
# user mode, how long a wait runs is the host's doing, and the instructions it takes are
# the window's.  END closes the window.
# PLAN 02 §8.5: "A segment closes by exactly one of: its budget; END; program exit (user mode);"
ENDLESS = 1 << 40

# One boot: what it captures, its processors, and whether the witness is beside the tracer.
# Every boot keeps the host-derived clock an untraced one keeps: what the tracer costs the host
# is none of the guest's time, so the guest the cells judge is the guest a user traces.
Run = collections.namedtuple('Run', 'name file traced interrupts faults physaddr processors '
                             'witness apart twins', defaults=(False,))
RUNS = (
    Run('bare', 'bare', False, 0, 0, 0, 1, False, False),
    Run('interrupts=0', 'i0', True, 0, 1, 0, 1, True, False),
    Run('interrupts=1', 'i1', True, 1, 1, 1, 1, True, False),
    Run('faults=0', 'f0', True, 0, 0, 0, 1, True, False),
    Run('two processors', 'p2', True, 0, 1, 0, 2, True, False),
    # PLAN 02 §4: "The handler is recorded under the interrupted thread, one level deeper."
    Run('interrupts=1, two processors', 'i2', True, 1, 1, 0, 2, True, False),
    # PLAN 02 §5.1: "With KPTI on, the kernel's own tables still map the process's user pages, so
    # kernel work is traced"
    Run('KPTI', 'k0', True, 1, 1, 0, 1, True, True),
    Run('events', 'ev', False, 0, 0, 0, 1, True, False),
    # PLAN 02 §5.2: "Splitting one thread in two is the lesser error; two live threads under one
    # id is never acceptable."
    Run('two threads at one stack pointer', 'tw', True, 0, 1, 0, 2, False, False, True),
)

# The kernel hands a word of its command line it does not know, cst_case=..., to its init.
INIT = ('#!/bin/sh\n/bin/mount -t proc proc /proc\n/bin/mount -t devtmpfs devtmpfs /dev\n'
        'exec < /dev/console > /dev/console 2>&1\n/system_other /ask /answer %x &\n'
        '/system_guest /ask /answer $cst_case\n'
        'echo "SYSTEM_GUEST_EXIT=$?"\n/bin/busybox poweroff -f\n')

# What the runs share: the guest's symbols, the addresses its counted instructions and its signal
# handlers are at, the [start, end) of the other program's code, the sequences' bytes, and files.
Guest = collections.namedtuple('Guest', 'symbols marks handlers other start end witness initrd')


def symbols_of(target, program):
    """A program's {symbol: (start, end)}, by its own symbol table: a function by its name before
    its parameter list; an instruction's symbol has no size."""
    symbols = {}
    for line in must(tool([target.tool + 'nm', '-S', '-C', '--defined-only', program]),
                     'nm').split('\n'):
        row = line.split(None, 3)
        if len(row) == 4 and len(row[1]) > 1:
            symbols[row[3].split('(')[0]] = (int(row[0], 16), int(row[0], 16) + int(row[1], 16))
        elif len(row) >= 3:
            symbols.setdefault(row[2], (int(row[0], 16),) * 2)
    return symbols


# PLAN 04 §7: "system cells: marked process traced whole"
def build_witness(out):
    """The second plugin, for the host, against the plugin interface of this tree."""
    flags = shlex.split(must(tool(['pkg-config', '--cflags', 'glib-2.0']), 'no glib-2.0'))
    path = os.path.join(out, 'system_witness.so')
    must(tool(['c++', '-shared', '-fPIC', '-O2', '-std=c++17', '-Wall'] + flags +
              ['-iquote', os.path.join(SOURCE, 'include', 'qemu'), '-o', path,
               os.path.join(HERE, 'system_witness.cc')]), 'the witness does not build')
    return path


def build_guest(isa, target, args):
    """Everything the boots share.  The cells cannot run on a guest whose START marker shares
    its MARKER_PAGE bytes with anything."""
    start, end = write_markers(isa, args.out)
    guest, other = (os.path.join(args.out, n) for n in ('system_guest', 'system_other'))
    defines = ['-D%s=%d' % count for count in cells.COUNT.items()] + \
        ['-DMARKER_PAGE=%d' % MARKER_PAGE, '-DMARK_CLOBBER="%s"' % target.clobber,
         '-DKEPT_VALUE=%dULL' % KEPT]
    cxx = [target.tool + 'g++', '-O1', '-std=c++17', '-static']
    must(tool(cxx + ['-pthread', '-Wa,-I' + args.out] + defines +
              [os.path.join(HERE, 'system_guest.cc'), '-o', guest]), 'the guest does not build')
    must(tool(cxx + ['-Wl,-Ttext-segment=0x%x' % OTHER_TEXT,
                     os.path.join(HERE, 'system_other.cc'), '-o', other]),
         'the program with no marker does not build')
    symbols = symbols_of(target, guest)
    code = [span for span in symbols_of(target, other).values() if span[0] >= OTHER_TEXT]
    if not code or any(OTHER_TEXT <= lo < max(e for _, e in code) for lo, _ in symbols.values()):
        raise Failure('the program with no marker is not apart from the guest')
    at = symbols.get('start_marker', (1, 1))[0]
    if at % MARKER_PAGE or any(at < lo < at + MARKER_PAGE and lo < hi
                               for lo, hi in symbols.values()):
        raise Failure('the START marker is not alone on its page')
    names = ('sg_on_signal', 'sg_leave', 'sg_on_stack', 'sg_on_trap', 'sg_on_fetch')
    counted = list(cells.RETIRES) + list(cells.RETIRES_OF.get(isa, {}))
    return Guest(symbols, {symbols[n][0]: n for n in counted if n in symbols},
                 {symbols[n][0] for n in names}, (min(s for s, _ in code), max(e for _, e in code)),
                 start, end, build_witness(args.out), pack(args, [guest, other], at))


def pack(args, programs, marker):
    """The guest's initial RAM disk: the root directory, the programs and the init that starts
    the program with no marker and runs the guest beside it."""
    tree = os.path.join(args.out, 'rootfs')
    os.makedirs(tree)
    must(tool(['cp', '-a', os.path.join(args.root, '.'), tree]), 'the root directory')
    for program in programs:
        shutil.copy(program, os.path.join(tree, os.path.basename(program)))
    write(os.path.join(tree, 'cstinit'), INIT % marker, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    initrd = os.path.join(args.out, 'initrd.gz')
    with open(initrd, 'wb') as f:
        done = subprocess.run(['bash', '-c', 'set -o pipefail; find . | cpio -o -H newc --quiet'
                               ' | gzip -1'], cwd=tree, stdout=f, stderr=subprocess.PIPE)
    must(done, 'the RAM disk')
    return initrd


# PLAN 02 §8.6: "capture (`memdata`, `regdata`, `faults`, `interrupts`, `devio`, `physaddr`)"
def plugins_of(args, target, guest, run):
    """The run's plugins: the tracer, with options of one length whatever the run, and the
    witness."""
    base, out = os.path.join(args.out, run.file), []
    if run.traced:
        option = ('%s,outfile=%s,trace_window=marker:simulation=%d,wp=0,memdata=0,regdata=1,'
                  'interrupts=%d,faults=%d,physaddr=%d'
                  % (os.path.join(args.build_dir, 'contrib', 'plugins', 'libchampsim_tracer.so'),
                     base, ENDLESS, run.interrupts, run.faults, run.physaddr))
        if CODECS[args.compress][0]:
            option += ',compress=' + CODECS[args.compress][0]
        out += ['-plugin', option]
    if run.witness:
        kernel = Kernel(args.system_map)
        option = ('%s,start=%s,end=%s,marker=%x:%x,epc=%s,text=%x:%x,tag=%x,out=%s.witness'
                  % ((guest.witness, guest.start, guest.end) + guest.symbols['start_marker'] +
                     (target.epc(kernel) if callable(target.epc) else target.epc,
                      kernel.at['_stext'][0], kernel.at['_etext'][0],
                      TAG | (target.apart[1] if run.apart else 0), base)))
        if not run.traced:
            option += ',events=1,taken=' + ':'.join(
                '%x' % at for at in sorted(target.taken(kernel)))
        out += ['-plugin', option + ''.join(',access=' + row for row in target.restrict)]
    return out


# PLAN 02a §10: "Let a plugin setting reach the guest: the environment the guest sees is the
# user's, not the harness's (02 §9.5)."
def boot(args, target, guest, run):
    """One boot of the guest; its exit status, or None where it did not end in the time a run
    may take, and what its program printed."""
    line = ' '.join(['console=%s rdinit=/cstinit panic=-1' % target.console,
                     target.apart[0] if run.apart else target.append,
                     'cst_case=twins' if run.twins else '']).strip()
    command = [os.path.join(args.build_dir, target.qemu)] + target.machine + [
        '-smp', str(run.processors), '-nographic', '-kernel', args.kernel,
        '-initrd', guest.initrd, '-append', line]
    # Under a machine with no timer of the supervisor's own the kernel calls its firmware for
    # one, and the firmware takes the timer's interrupt: a run that leaves interrupts out leaves
    # that out, and none leaves out the calls.
    # PLAN 02 §5.6: "Work entered asynchronously (SMM, a firmware interrupt) is excluded like any
    # interrupt (§4)."
    if target.firmware and run.traced and run.processors == 1:
        command += ['-cpu', 'rv64,sstc=off']
    base = os.path.join(args.out, run.file)
    # What the boot prints goes to its files, and the program's lines are read from there: a
    # console has no bound to hold it under.
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command + plugins_of(args, target, guest, run), env={},
                                    timeout=args.timeout, preexec_fn=within(BOOT_SPACE),
                                    stdin=subprocess.DEVNULL, stdout=out, stderr=err).returncode
    except subprocess.TimeoutExpired:
        status = None
    except OSError as problem:
        raise Failure('%s: %s' % (command[0], problem))
    return status, cells.Said([line.strip() for line in console(base + '.out')
                               if line.startswith('SYSTEM_GUEST')])


# PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator"
def decoded(args, run, reading):
    """`reading` given the run's trace as cst_decode writes its rows; what cst_decode says was
    wrong with the trace, or None."""
    base = os.path.join(args.out, run.file)
    command = ['timeout', str(args.timeout),
               os.path.join(args.build_dir, 'contrib', 'plugins', 'cst_decode'), '--format=tsv',
               base + '.cst']
    with open(base + '.decode', 'wb') as err:
        child = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=err, text=True,
                                 errors='replace', preexec_fn=within(READ_SPACE))
        with child.stdout:
            reading.read(child.stdout)
        status = child.wait()
    with open(base + '.decode', 'rb') as err:
        return 'exit %d %s' % (status, err.read(300)) if status else None


def read(args, target, kernel, guest, run, said):
    """The run's trace, read, and what cst_decode says was wrong with it."""
    reading = Reading(target, kernel, dict(guest.marks), guest.handlers,
                      said.pages if run.physaddr else {}, run.interrupts, run.faults)
    return reading, decoded(args, run, reading)


def traced(args, target, guest, run, status, said, untraced, quiet):
    """The cells of one traced run."""
    base = os.path.join(args.out, run.file)
    found = [cells.did(run.name, args.isa, status, said, True),
             cells.alerts(run.name, base + '.err'),
             cells.on_time(run.name, cells.late(base + '.out'), quiet)]
    r, problem = read(args, target, Kernel(args.system_map), guest, run, said)
    found.append((run.name + ' decodes', problem is None, problem or 'read whole'))
    found += cells.judged(run.name, r, args.isa, target, run, guest.marks)
    found += [cells.crossing(run.name, r, said.cross), cells.mappings(run.name, r, said),
              cells.guest_time(run.name, said, untraced)]
    if run.processors > 1:
        found.append(cells.migrated(run.name, said))
    # A run the emulator did not end has no account of the witness's.
    if os.path.exists(base + '.witness'):
        w = cells.Witness(base + '.witness')
        aside = [guest.symbols['start_marker'], guest.symbols['end_marker']]
        found += [cells.witnessed(run.name, r, w, aside, run), cells.ends(run.name, r, w, run),
                  cells.space(run.name, r, w, target.apart[1] if run.apart else 0)]
        found += cells.gate(run.name, r, w, guest.other, target, run.processors)
        if run.interrupts and (run.processors == 1 or w.away):
            found.append(cells.turned_off(run.name, r, w, run.processors))
    else:
        found.append((run.name + ' witnessed', False, 'the witness wrote nothing'))
    if run.physaddr:
        found.append(cells.frames(run.name, r))
    if target.firmware and run.processors == 1:
        found.append(cells.firmware(run.name, r))
    return found


def run_all(args):
    target = TARGETS[args.isa]
    os.makedirs(args.out)
    guest = build_guest(args.isa, target, args)
    # PLAN 02 §7.1: "the OS relies on every timer interrupt arriving, once, when its comparator
    # is reached"
    # quiet: what the kernel's log says of its timers in the boot with no tracer
    results, untraced, quiet = [], None, []
    for name, judge in (('marks', marked), ('roots', rooted)):
        if not args.only or name in args.only:
            results += told(judge(args, target))
    for run in RUNS:
        if (args.only and run.file not in args.only) or (run.apart and not target.apart) or \
                run.processors > target.processors:
            continue
        status, said = boot(args, target, guest, run)
        base = os.path.join(args.out, run.file)
        if run.twins:
            twins = Twins(guest.symbols['sg_twin_call'], KEEPS[args.isa])
            found = [cells.twins(run.name, base + '.err', status, os.path.exists(base + '.cst')),
                     cells.twins_apart(run.name, twins, decoded(args, run, twins))]
        elif run.traced:
            found = traced(args, target, guest, run, status, said, untraced, quiet)
        else:
            found = [cells.did(run.name, args.isa, status, said, False)]
            if run.witness and not os.path.exists(base + '.witness'):
                found.append((run.name + ' witnessed', False, 'the witness wrote nothing'))
            elif run.witness:
                found.append(cells.interrupted(run.name, cells.Witness(base + '.witness')))
            else:
                # PLAN 04 §4.2: "`wp=0` within the measured shift; no lost tick in `dmesg`"
                untraced, quiet = said.window, cells.late(base + '.out')
        results += told(found)
    return results


# PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target: content gate, thread naming
# across `clone`/`exec`/signals, fault continuations, `interrupts=0/1`"
def told(found):
    """The cells, each printed as it is judged; a report is none of them."""
    for name, held, what in found:
        print('%s %s: %s' % ('NOTE' if held is None else 'HOLD' if held else 'FAIL', name, what),
              flush=True)
    return [row for row in found if row[1] is not None]


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.system')
    parser.add_argument('--isa', required=True, choices=sorted(TARGETS))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--kernel', required=True)
    parser.add_argument('--root', required=True, help='the root directory the program joins')
    parser.add_argument('--system-map', required=True, help='the kernel\'s System.map')
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--only', nargs='+',
                        choices=['marks', 'roots'] + [run.file for run in RUNS],
                        help='the cells of the markers, of the roots, or of these boots, alone')
    parser.add_argument('--compress', default='zstd', choices=sorted(CODECS))
    parser.add_argument('--timeout', type=int, default=1800, help='seconds a run may take')
    args = parser.parse_args()
    # The program that reads a trace is held to what the decoder is; a boot takes a cap of its
    # own.
    # PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
    # judged the same way."
    resource.setrlimit(resource.RLIMIT_AS, (READ_SPACE, resource.getrlimit(resource.RLIMIT_AS)[1]))
    try:
        results = run_all(args)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[system] cannot run: %s' % problem, file=sys.stderr)
        return 2
    failed = sum(not held for _, held, _ in results)
    print('[system] %s: %d held, %d failed' % (args.isa, len(results) - failed, failed))
    return 1 if failed or not results else 0


if __name__ == '__main__':
    sys.exit(main())
