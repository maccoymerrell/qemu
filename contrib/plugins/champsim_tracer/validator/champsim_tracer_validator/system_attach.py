#
# ChampSim Tracer validator: the cells of a program that carries no marker
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.system_attach --isa ISA --build-dir DIR --kernel IMAGE \
#          --root DIR -o OUT
#
# cst_attach is built for the guest with the guest's compiler and put in its root, with a program
# that has no marker (system_attached.cc).  A Linux guest boots four times.  Untraced, it runs
# the program alone and under the tool, which must change nothing the program can tell but the
# processors it is confined to, and has the tool refuse everything it is to refuse.  Traced by a
# marker window, it runs the program under the tool and then alone: the trace holds the first of
# the two, from the program's first instruction to its last.  Traced again, the program has run
# once before the tool starts it, and the tool is one linked at the program's own addresses: the
# emulator still holds the program's translations of that first run when the tool's code, at
# the same addresses, has been decoded since, and the trace is the program's all the same.
# The tool writes START and no END, so a window it opened is closed by the dead latch: the
# guest's init spins behind its runs until the latch ends the capture, whole.
# PLAN 02 §8.5: "or a dead latch (`latch_idle_insns`, or the opt-in wall-clock `latch_timeout`)"
# Traced and without the tool there is no trace.  OUT must not exist.  Exit status: 0 every cell
# held; 1 a cell failed; 2 the cells could not run.
# PLAN 02 §8.4: "`cst_attach` writes the marker into a program that has none, at its entry point
# once `exec` has mapped it, and refuses a guest it does not cover rather than mis-inject."
# PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
# names the bytes that executed"

import argparse
import os
import resource
import stat
import struct
import subprocess
import sys

from .build import Failure, image, tool
from .run import CODECS
from .system import OTHER_TEXT, symbols_of
from .system_isa import TARGETS, console
from .system_marks import BOOT_SPACE, HERE, PLUGIN_SOURCE, READ_SPACE, must, within, write
from .window_oracle import stats
from .trace import Trace, outcome

PAGE, TURNS, STATUS = 4096, 1000, 7     # every target's page, in the kernels in use
REFUSED, NOT_RUN = 125, 127             # the tool's own exit statuses
SIGNALLED = 128 + 15                    # a program ended by SIGTERM, as a shell has it
TOOL, PROGRAM = '/cst_attach', '/system_attached'
SHARING = '/cst_attach_sharing'         # the tool, linked at the addresses the program is at
# What a guest's init does behind its runs.  A guest with a window open spins: a shutdown would
# stop the capture as an error, and the latch closes it once this many instructions have run
# with no traced context among them, which the program's run alone is far short of.
# PLAN 02 §8.5: "which closes the segment once no traced context has executed for the threshold"
POWER_OFF, SPIN, LATCH = '/bin/busybox poweroff -f', 'while :; do :; done', 100000000

# A program each target's kernel runs and the tool does not cover: an ELF file of 32 bits, its
# machine, its flags and its entry, and what the tool says of it.  A 64-bit kernel runs its
# architecture's 32-bit programs; a MIPS program whose entry is odd is of the compressed
# instruction sets.
# PLAN 02 §0: "the ISA, one of the four targets: x86-64, AArch64, RV64 and 32-bit little-endian
# MIPS."
FOREIGN = {
    'riscv64': (243, 0, 0x400054, 'is not a riscv64 program'),
    'aarch64': (40, 0x05000000, 0x400054, 'is not a aarch64 program'),
    'x86_64': (3, 0, 0x400054, 'is not a x86_64 program'),
    'mipsel': (8, 0x70001000, 0x400055, 'is not mipsel code'),
}

# What the tool is to refuse, by the run's name: its command, its exit status, what it says.
REFUSALS = (
    ('a guest not covered', '/elsewhere ' + PROGRAM + ' x', REFUSED, 'a guest that is not covered'),
    ('a program not covered', TOOL + ' /foreign', REFUSED, None),
    ('no such processor', TOOL + ' --pin-cpu 900 ' + PROGRAM + ' x', REFUSED, 'processor 900'),
    ('not a processor', TOOL + ' --pin-cpu one ' + PROGRAM + ' x', REFUSED, 'names no processor'),
    ('two minds', TOOL + ' --no-pin --pin-cpu 0 ' + PROGRAM + ' x', REFUSED, 'usage'),
    ('no such option', TOOL + ' --pin ' + PROGRAM + ' x', REFUSED, 'usage'),
    ('no program', TOOL, REFUSED, 'usage'),
    ('no such program', TOOL + ' /absent', NOT_RUN, 'No such file'),
    ('not a program', TOOL + ' /cstinit.data', NOT_RUN, 'Exec format error'),
)

INIT = ('#!/bin/sh\n/bin/mount -t proc proc /proc\n/bin/mount -t devtmpfs devtmpfs /dev\n'
        'exec < /dev/console > /dev/console 2>&1\necho\n'       # past what a BIOS left of a line
        'run() { echo "ATTACH_RUN $1"; $2; echo "ATTACH_EXIT $?"; }\n%s%s\n')


def foreign(isa):
    """An ELF file of 32 bits for the target's kernel: its headers, and no code that matters."""
    machine, flags, entry, _ = FOREIGN[isa]
    head = (b'\x7fELF\x01\x01\x01'.ljust(16, b'\0') +
            struct.pack('<HHIIIIIHHHHHH', 2, machine, 1, entry, 52, 0, flags, 52, 32, 1, 0, 0, 0))
    segment = struct.pack('<IIIIIIII', 1, 0, 0x400000, 0x400000, 256, 256, 5, 0x1000)
    return (head + segment).ljust(256, b'\0')


# PLAN 04 §4.2: "**`cst_attach`** (new): writes the marker sequence into a program at its entry."
def build(isa, target, args):
    """The files the guest's root gets beside its own, in the directory `files` of out."""
    files = os.path.join(args.out, 'files')
    os.makedirs(files)
    cxx = [target.tool + 'g++', '-std=c++17', '-O2', '-static', '-Wall', '-Werror']
    source = os.path.join(PLUGIN_SOURCE, 'tools', 'cst_attach.cc')
    # The tool is linked where the program has no code, so that what its cells judge is the
    # tool; the one that shares the program's addresses is the linker's default, as the program
    # is.  `elsewhere` is the tool as a guest of another system would have it built: none is at
    # hand to boot.
    apart = '-Wl,-Ttext-segment=0x%x' % OTHER_TEXT
    for name, more in (('cst_attach', [apart]), ('elsewhere', [apart, '-U__linux__']),
                       (os.path.basename(SHARING), [])):
        must(tool(cxx + more + [source, '-o', os.path.join(files, name)]), 'cst_attach')
    # -O1: the program's loop is not unrolled.
    defines = ['-O1', '-DPAGE=%d' % PAGE, '-DTURNS=%d' % TURNS, '-DSTATUS=%d' % STATUS]
    program = os.path.join(files, 'system_attached')
    must(tool(cxx + defines + [os.path.join(HERE, 'system_attached.cc'), '-o', program]),
         'the program does not build')
    with open(os.path.join(files, 'foreign'), 'wb') as f:
        f.write(foreign(isa))
    write(os.path.join(files, 'cstinit.data'), 'echo ATTACHED by a shell\n')
    for name in ('foreign', 'cstinit.data'):
        os.chmod(os.path.join(files, name), stat.S_IRWXU)
    return program


# PLAN 03 §T7: "close `IDLE` (not a hard error: it is the configured expectation)"
def pack(args, name, runs, last):
    """The guest's initial RAM disk whose init makes `runs`, each a name and a command, and
    then does `last`."""
    tree = os.path.join(args.out, name + '.root')
    os.makedirs(tree)
    for source in (args.root, os.path.join(args.out, 'files')):
        must(tool(['cp', '-a', os.path.join(source, '.'), tree]), 'the root directory')
    write(os.path.join(tree, 'cstinit'),
          INIT % (''.join('run "%s" "%s"\n' % run for run in runs), last), stat.S_IRWXU)
    initrd = os.path.join(args.out, name + '.initrd.gz')
    with open(initrd, 'wb') as f:
        must(subprocess.run(['bash', '-c', 'set -o pipefail; find . | cpio -o -H newc --quiet'
                             ' | gzip -1'], cwd=tree, stdout=f, stderr=subprocess.PIPE),
             'the RAM disk')
    return initrd


# PLAN 02a §10: "Let a plugin setting reach the guest: the environment the guest sees is the
# user's, not the harness's (02 §9.5)."
def boot(args, target, name, runs, traced, last=POWER_OFF):
    """One boot, whose init does `last` behind its runs; {run: (exit status, what the tool and
    the program said)} and the emulator's exit status, None where it did not end."""
    base = os.path.join(args.out, name)
    command = [os.path.join(args.build_dir, target.qemu)] + target.machine + [
        '-smp', str(target.processors), '-nographic', '-kernel', args.kernel,
        '-initrd', pack(args, name, runs, last), '-append',
        ('console=%s rdinit=/cstinit panic=-1 quiet %s' % (target.console, target.append)).strip()]
    if traced:
        # PLAN 03 §T7: "`IDLE`: `latch_idle_insns` (any-context instructions since a gated context
        # last executed)"
        option = ('%s,outfile=%s,trace_window=marker,wp=0,memdata=0,regdata=0,interrupts=0,'
                  'latch_idle_insns=%d') % (
            os.path.join(args.build_dir, 'contrib', 'plugins', 'libchampsim_tracer.so'), base,
            LATCH)
        if CODECS[args.compress][0]:
            option += ',compress=' + CODECS[args.compress][0]
        command += ['-plugin', option]
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command, env={}, timeout=args.timeout, stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL,
                                    preexec_fn=within(BOOT_SPACE)).returncode
    except subprocess.TimeoutExpired:
        status = None
    return status, said(base + '.out')


def said(path):
    """What each run of a boot said, by the guest's console."""
    found, lines, name = {}, [], None
    for line in (line.strip() for line in console(path)):
        if line.startswith('ATTACH_RUN '):
            name, lines = line[len('ATTACH_RUN '):], []
        elif line.startswith('ATTACH_EXIT '):
            found[name] = int(line.split()[1]), lines
        elif line.startswith(('ATTACHED', 'cst_attach: ')):
            lines.append(line)
    return found


def words(code, argument, processors):
    """The line the program prints."""
    return ['ATTACHED %s on %s of %s' % (argument, ' '.join(map(str, processors)), code)]


# PLAN 04 §7: "the validator's cells each fail on a planted defect before they pass"
def untraced(args, target, code):
    """What the program is under the tool that it is alone, and what the tool refuses."""
    every = list(range(target.processors))
    last = every[-1]
    want = {
        'alone': (PROGRAM + ' one two', STATUS, words(code, 'one two', every)),
        'confined': (TOOL + ' ' + PROGRAM + ' one two', STATUS, words(code, 'one two', [0])),
        'confined where asked': ('%s --pin-cpu %d %s one two' % (TOOL, last, PROGRAM), STATUS,
                                 words(code, 'one two', [last])),
        'not confined': (TOOL + ' --no-pin ' + PROGRAM + ' one two', STATUS,
                         words(code, 'one two', every)),
        'ended by a signal': (TOOL + ' ' + PROGRAM + ' die', SIGNALLED, words(code, 'die', [0])),
    }
    runs = [(name, row[0]) for name, row in want.items()] + [row[:2] for row in REFUSALS]
    status, found = boot(args, target, 'untraced', runs, False)
    cells = [('the guest ends', status == 0, 'exit %s' % status)]
    for name, (_, exits, lines) in want.items():
        got = found.get(name)
        cells.append((name, got == (exits, lines), '%s; wanted %s' % (got, (exits, lines))))
    for name, _, exits, says in REFUSALS:
        got, says = found.get(name, (None, [])), says or FOREIGN[args.isa][3]
        cells.append(('refused: ' + name, got[0] == exits and len(got[1]) == 1 and
                      got[1][0].startswith('cst_attach: ') and says in got[1][0], str(got)))
    return cells


# PLAN 02 §3.1: "**Reality.** The instruction does not retire. The handler runs on behalf of the
# faulting thread, one nesting level deeper."
def identification(memory, at):
    """Whether the instruction at `at` is AArch64's read of an identification register, `mrs
    xN, S3_0_c0_cM_K`.  A program may not make it: it raises, and the kernel, which gives the
    program the value, returns behind it.  Such an instruction never retires."""
    word = bytes(memory.get(at + k, 0) for k in range(4))
    return int.from_bytes(word, 'little') >> 12 == 0xd5380


class Strand:
    """A thread's own instructions in a trace, in order, and where one does not follow from the
    one before it."""

    def __init__(self):
        self.count, self.first, self.last, self.breaks = 0, None, None, []
        self.lands, self.branched = None, False         # where the next entry is to begin

    def take(self, x, memory):
        """The next instruction, of the program whose bytes are `memory`."""
        fresh = self.last is None or x.entry.seq != self.last.entry.seq
        if fresh and self.last is not None and x.pc != self.lands and not (
                x.pc - 4 == self.lands and identification(memory, self.lands)):
            self.breaks.append('%x after %x' % (x.pc, self.last.pc))
        if x.branch not in ('BRANCH_NONE', 'BRANCH_SYSCALL'):
            went = outcome(x)
            self.lands, self.branched = went[1] if went else None, True
        elif fresh or not self.branched:                # a delay slot goes where its branch does
            self.lands, self.branched = x.pc + len(x.raw) // 2, False
        self.count += 1
        self.first = self.first or x
        self.last = x


# PLAN 02 §8.4: "START latches the marker's virtual address and opens the window there for the
# process that ran it"
def judged(target, trace, program, entry):
    """The cells of what the trace holds of the program."""
    symbols, memory = symbols_of(target, program), image(program)
    strands, before, turned, at = {}, set(), 0, symbols['at_turn'][0]
    for x in trace.executed():
        if not target.privileged(x.pc):
            strands.setdefault(x.entry.thread, Strand()).take(x, memory)
            turned += x.pc == at
        elif x.entry.thread not in strands:
            before.add(x.entry.thread)      # in the kernel with none of the program's code run
    if len(strands) != 1:
        return [('one thread', False, '%d threads run the program\'s code' % len(strands))]
    ((thread, own),) = strands.items()
    low, high = symbols['_exit']
    return [
        ('one thread', True, '%d instructions of the program\'s own' % own.count),
        # A processor the program is not on may be in the kernel as the window opens, and its
        # thread's instructions stand ahead of the program's first: the program's own thread has
        # none ahead of its entry.
        ('from its entry',
         own.first.pc == entry and own.first.entry.start == 0 and thread not in before,
         'the program\'s thread begins at %x, the program at %x; %d threads in the kernel ahead'
         % (own.first.pc, entry, len(before))),
        ('without a break', not own.breaks, '%d breaks %s' % (len(own.breaks), own.breaks[:4])),
        ('to its end', low <= own.last.pc < high and own.last.branch == 'BRANCH_SYSCALL',
         'the last is a %s at %x, _exit is at %x' % (own.last.branch, own.last.pc, low)),
        ('no run but the tool\'s', turned == TURNS, '%d turns of %d' % (turned, TURNS))]


def decoded(args, name):
    """The trace of a boot, decoded by the build's cst_decode into a file."""
    base = os.path.join(args.out, name)
    with open(base + '.tsv', 'wb') as out, open(base + '.decode', 'wb') as err:
        return subprocess.run([os.path.join(args.build_dir, 'contrib', 'plugins', 'cst_decode'),
                               '--format=tsv', base + '.cst'], stdout=out, stderr=err,
                              timeout=args.timeout, preexec_fn=within(READ_SPACE)).returncode


def window(args, target, program, entry, file, title, runs, want):
    """The cells of one traced boot that makes `runs`, of which the tool's is traced."""
    status, found = boot(args, target, file, runs, True, SPIN)
    cells = [(title + ': the guest runs', status == 0 and found == want,
              'exit %s, %s' % (status, found))]
    # PLAN 03 §T7: "close `IDLE` (not a hard error: it is the configured expectation)"
    said = stats(os.path.join(args.out, file))
    cells.append((title + ': the close', (said.get('close'), said.get('complete')) ==
                  ('IDLE', 'yes'), 'closed by %s, complete: %s; the dead latch is to close it, '
                  'whole' % (said.get('close'), said.get('complete'))))
    made = os.path.exists(os.path.join(args.out, file + '.cst'))
    failed = decoded(args, file) if made else None
    cells.append((title + ': a trace', failed == 0, 'cst_decode exits %s' % failed if made
                  else 'there is none'))
    if failed == 0:
        cells += [('%s: %s' % (title, name), held, what) for name, held, what in
                  judged(target, Trace(os.path.join(args.out, file + '.tsv')), program, entry)]
    return cells


def traced(args, target, program, entry, code):
    """The cells of the three traced boots."""
    every = list(range(target.processors))
    alone, under = (STATUS, words(code, 'x', every)), (STATUS, words(code, 'x', [0]))
    runs = [('under the tool', TOOL + ' ' + PROGRAM + ' x'), ('alone', PROGRAM + ' x')]
    cells = window(args, target, program, entry, 'tool', 'traced', runs,
                   {'under the tool': under, 'alone': alone})
    # The program's first run leaves its translations with the emulator; the tool's code is
    # decoded at the same addresses behind it; the program's run under the tool executes the
    # translations of the first.
    # PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a
    # record names the bytes that executed"
    shared = [('before', PROGRAM + ' x'), ('under the tool', SHARING + ' ' + PROGRAM + ' x')]
    cells += window(args, target, program, entry, 'sharing', 'traced at shared addresses', shared,
                    {'before': alone, 'under the tool': under})
    # PLAN 02 §8.4: "A marker is a property of the bytes, detected whole and only on the correct
    # path"
    status, found = boot(args, target, 'bare', runs[1:], True)
    made = os.path.exists(os.path.join(args.out, 'bare.cst'))
    cells.append(('no tool, no trace', status == 0 and found == {'alone': alone} and not made,
                  'exit %s, %s, %s' % (status, found, 'a trace' if made else 'no trace')))
    return cells


def run_all(args):
    target = TARGETS[args.isa]
    os.makedirs(args.out)
    program = build(args.isa, target, args)
    with open(program, 'rb') as f:
        head = f.read(32)
    entry, = struct.unpack_from('<Q' if head[4] == 2 else '<I', head, 24)
    memory, total = image(program), 0
    for at in range(entry & -PAGE, (entry & -PAGE) + PAGE):
        total = (total * 31 + memory[at]) & 0xffffffff
    code = '%08x' % total
    return untraced(args, target, code) + traced(args, target, program, entry, code)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.system_attach')
    parser.add_argument('--isa', required=True, choices=sorted(TARGETS))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--kernel', required=True)
    parser.add_argument('--root', required=True, help='the root directory the programs join')
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(CODECS))
    parser.add_argument('--timeout', type=int, default=1800, help='seconds a run may take')
    args = parser.parse_args()
    # PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
    # judged the same way."
    resource.setrlimit(resource.RLIMIT_AS, (READ_SPACE, resource.getrlimit(resource.RLIMIT_AS)[1]))
    try:
        results = run_all(args)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[attach] cannot run: %s' % problem, file=sys.stderr)
        return 2
    for name, held, found in results:
        print('%s %s: %s' % ('HOLD' if held else 'FAIL', name, found))
    failed = sum(not held for _, held, _ in results)
    print('[attach] %s: %d held, %d failed' % (args.isa, len(results) - failed, failed))
    return 1 if failed or not results else 0


if __name__ == '__main__':
    sys.exit(main())
