#
# ChampSim Tracer validator: the page-table cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.tables --isa riscv64 --build-dir DIR -o OUT
#
# A guest that is a machine's whole software (tables_riscv64.S) runs a marked program under
# page tables it states entry by entry, well-formed and malformed ones side by side.  What the
# trace says of the address space is judged against those tables as the architecture reads them
# and against what the guest's own loads found: the pages mapped when the segment opened, the
# physical page of every access under physaddr=1, and the root of every entry's address space.
# The guest is traced on two CPU models, which read some of the entries differently.  A program
# run in user mode under physaddr=1 has no physical page: its trace states none and does not
# name the flag.
# PLAN format §2: "its name is present in the ``header_flag`` map only when physical-page
# capture is active"
# OUT must not exist.  Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not
# run.
# PLAN 02 §9.6: "The member answers one question — which pages fault and which do not, at the
# open"
# PLAN 02 §1: "in system mode with `physaddr=1` the physical page it touched"
# PLAN 02 §5.4: "Every record carries its address space, as 01 §3.6 states it: the page-table
# root."

import argparse
import collections
import os
import re
import resource
import subprocess
import sys

from .build import Failure, tool
from .run import CODECS, capped as user_capped
from .system import HERE, TARGETS, must, symbols_of, write_markers

PAGE = 4096
R, W, X, U = 1, 2, 4, 8                 # a leaf's permissions, as the member carries them
WHOLE = 1 << 18                         # the pages of a gigabyte
TURNS = 64
RUN_SPACE, DECODE_SPACE = 8 << 30, 2 << 30      # address-space caps, in bytes

# Where the guest has everything.  Physical: the frames, each a page but for the 64 KiB GROUP
# and the 2 MiB SUPER.  Virtual: the *_PAGE names and CODE.  FLASH is the machine's own, its
# first flash device: memory to a load, and a device to a store, which commands it.
LAYOUT = collections.OrderedDict((
    ('FLASH', 0x20000000),
    ('BASE', 0x80000000), ('USER', 0x80002000), ('ROOT', 0x80003000), ('ROOT_B', 0x80004000),
    ('MIDDLE', 0x80005000), ('LAST', 0x80006000), ('BEHIND', 0x80007000), ('LOCKED', 0x80008000),
    ('FRAMES', 0x80009000), ('DATA', 0x80009000), ('SHARED', 0x8000a000), ('ODD', 0x8000b000),
    ('SHADOW', 0x8000c000), ('MACHINE', 0x8000d000), ('GROUP', 0x80010000),
    ('FRAMES_END', 0x80020000), ('SUPER', 0x80200000),
    ('CODE', 0x10000), ('DATA_PAGE', 0x20000), ('SHARED_PAGE', 0x21000),
    ('GROUP_PAGE', 0x40000), ('ODD_PAGE', 0x60000), ('SUPER_PAGE', 0x200000)))
AT = collections.namedtuple('Layout', LAYOUT)(**LAYOUT)

# One CPU model, and how it reads the entries the models read differently: whether it has the
# 64 KiB groups (Svnapot), shadow stacks (Zicfiss) and memory types (Svpbmt), and whether it
# sets an entry's accessed and dirty bits itself (Svadu) or faults (Svade).
Model = collections.namedtuple('Model', 'name cpu groups shadows types accessed')
MODELS = (
    Model('groups', 'rv64,svnapot=true,zicfiss=true,zimop=true,zcmop=true', True, True, False,
          True),
    Model('types', 'rv64,svpbmt=true,svade=true,svadu=false', False, False, True, False),
)

# The program's pages the guest loads from, in the order it does: every one an entry of the
# last two levels names, but its code's and the one its harts talk through.
PROBED = ([AT.DATA_PAGE] + [AT.GROUP_PAGE + k * PAGE for k in range(16)] +
          [AT.ODD_PAGE + k * PAGE for k in range(8)] +
          [AT.SUPER_PAGE, AT.SUPER_PAGE + 3 * PAGE, 0x400000, 0x600000, 0x800000, 0xa00000])


# PLAN 02 §9.6: "in system mode a page is present when the live page tables translate it (an
# absent page faults, and that fault is a real event the trace records)"
def mapped(model):
    """The runs of pages the guest's tables translate on the model, by the privileged
    architecture: (first address, pages, permissions, first frame), ascending.  A shadow-stack
    page is one an ordinary access may only read."""
    odd = AT.ODD_PAGE
    runs = [(AT.CODE, 1, R | X | U, AT.USER), (AT.DATA_PAGE, 1, R | W | U, AT.DATA),
            (AT.SHARED_PAGE, 1, R | W | U, AT.SHARED)]
    if model.groups:
        runs.append((AT.GROUP_PAGE, 16, R | W | U, AT.GROUP))
    if model.types:
        runs.append((odd + 1 * PAGE, 1, R | W | U, AT.ODD))
    if model.shadows:
        runs.append((odd + 2 * PAGE, 1, R | U, AT.SHADOW))
    if model.accessed:
        runs.append((odd + 4 * PAGE, 1, R | W | U, AT.ODD))
    # PLAN 02 §9.6: "pages are mapped at that moment, and so which accesses would page-fault"
    # A store to a page not dirty yet faults where the hart does not set the bit itself.
    runs.append((odd + 7 * PAGE, 1, R | W | U if model.accessed else R | U, AT.ODD))
    return runs + [(AT.SUPER_PAGE, 512, R | W | U, AT.SUPER),
                   (AT.BASE, WHOLE, R | W | X, AT.BASE),
                   (0xffffffffc0000000, WHOLE, R | W, AT.BASE)]


def joined(runs):
    """The runs with those that touch made one, where permissions and frames run on."""
    out = []
    for va, pages, perms, frame in runs:
        if out:
            at, n, had, first = out[-1]
            if at + n * PAGE == va and had == perms and frame is not None and \
                    first is not None and first + n * PAGE == frame:
                out[-1] = (at, n + pages, had, first)
                continue
        out.append((va, pages, perms, frame))
    return out


def frame_of(runs, address):
    """The frame the page of an address is mapped to, or None."""
    for va, pages, _, frame in runs:
        if va <= address < va + pages * PAGE:
            return frame + (address - va) // PAGE * PAGE
    return None


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def build_guest(target, out, name, flags):
    program = os.path.join(out, name)
    defines = ['-D%s=0x%x' % row for row in LAYOUT.items()]
    must(tool([target.tool + 'gcc', '-nostdlib', '-static', '-Wa,-I' + out, '-Wl,--no-relax',
               '-Wl,--build-id=none', '-Wl,-Ttext=0x%x' % AT.BASE, '-DTURNS=%d' % TURNS,
               '-DPAGES=%s' % ','.join('0x%x' % va for va in PROBED)] + defines + flags +
              [os.path.join(HERE, 'tables_riscv64.S'), '-o', program]),
         'the guest does not build')
    return program


def capped(space):
    """What a run does before it starts: it takes its address-space cap."""
    return lambda: resource.setrlimit(resource.RLIMIT_AS, (space, space))


def boot(args, target, program, name, cpu):
    """One traced run of the guest: its exit status and the path its files begin with."""
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    base = os.path.join(args.out, name)
    option = ('%s,outfile=%s,trace_window=marker,wp=0,memdata=0,regdata=1,interrupts=0,physaddr=1'
              % (os.path.join(plugins, 'libchampsim_tracer.so'), base))
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    command = [os.path.join(args.build_dir, target.qemu), '-M', 'virt', '-cpu', cpu, '-m', '64M',
               '-smp', '2', '-nographic', '-bios', 'none', '-kernel', program, '-plugin', option]
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command, env={}, timeout=args.timeout, stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL,
                                    preexec_fn=capped(RUN_SPACE)).returncode
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise Failure('%s: %s' % (command[0], problem))
    return status, base


def decode(args, base):
    with open(base + '.tsv', 'wb') as rows, open(base + '.decode', 'wb') as err:
        return subprocess.run([os.path.join(args.build_dir, 'contrib', 'plugins', 'cst_decode'),
                               '--format=tsv', base + '.cst'], stdout=rows, stderr=err,
                              timeout=args.timeout, preexec_fn=capped(DECODE_SPACE)).returncode


class Reading:
    """One pass over a decoded trace of the guest."""

    def __init__(self, runs, turn, moved):
        self.runs, self.turn, self.moved = runs, turn, moved
        self.leaves = []
        self.start = {}                             # template: its first PC
        self.roots = {}                             # an address space's index: its root
        self.entry = self.address = None
        self.pages, self.wrong = set(), []          # pages accessed; frames that are not theirs
        self.accesses = self.framed = 0             # accesses of memory; those with a frame
        # the machine part's accesses under its memory, by direction and page: how many, and
        # the frames they were given
        self.under = collections.defaultdict(lambda: [0, set()])
        self.below = False
        self.turns = collections.Counter()          # (thread, root): countdowns begun
        self.moves = collections.Counter()          # (thread, root): entries past the change
        self.program = collections.Counter()        # (thread, root): other entries of the program
        self.ended = False

    def row(self, f):
        if f[0] == 'cell':
            self.cell(f)
        elif f[0] == 'leaf':
            self.leaves.append((int(f[2], 16), int(f[3]), int(f[4], 16),
                                int(f[5], 16) * PAGE if f[5] else None))
        elif f[0] == 'template':
            self.start[f[1]] = int(f[2], 16)
        elif f[0] == 'space' and f[2]:
            self.roots[f[1]] = int(f[2], 16)
        elif f[0] == 'entry':
            pc, whose = self.start.get(f[2]), (int(f[3]), self.roots.get(f[4]))
            if pc == self.turn and f[5] == '0':
                self.turns[whose] += 1
            elif pc == self.moved:
                self.moves[whose] += 1
            elif pc is not None and AT.CODE <= pc < AT.CODE + PAGE:
                self.program[whose] += 1
        elif f[0] == 'end':
            self.ended = True

    # PLAN format §5.3.1: "the **physical PAGE base** of the access — the physical address
    # masked to the 4 KiB page granule"
    def cell(self, f):
        """An access's address comes before its frame, where it has one.  The machine part's
        addresses are physical, and under its memory are the machine's devices and its flash."""
        direction, _, what = f[5].partition('_')
        machine = int(f[4], 16) >= AT.BASE
        if what == 'ADDR':
            self.address = int(f[7], 16)
            self.below = machine and self.address < AT.BASE
            if self.below:
                self.under[direction, self.address // PAGE * PAGE][0] += 1
            else:
                self.accesses += 1
        elif what == 'PPAGE':
            page = self.address // PAGE * PAGE
            if self.below:
                self.under[direction, page][1].add(int(f[7], 16))
                return
            want = page if machine else frame_of(self.runs, page)
            self.framed += 1
            if not machine:
                self.pages.add(page)
            if int(f[7], 16) != want and len(self.wrong) < 4:
                self.wrong.append((f[4], hex(self.address), f[7], want and hex(want)))


def read(path, *more):
    reading = Reading(*more)
    with open(path) as rows:
        for line in rows:
            reading.row(line.rstrip('\n').split('\t'))
    return reading


def hexed(runs):
    return [(hex(va), pages, perms, frame and hex(frame)) for va, pages, perms, frame in runs]


def witness(name, base, runs):
    """What the guest's own loads found, against the tables: this judges the expectation the
    trace is judged by."""
    with open(base + '.out', errors='replace') as console:
        said = re.findall(r'([0-9a-f]{16}) ([0-9a-f]{16})\s', console.read(1 << 16))
    found = [(int(va, 16), int(value, 16)) for va, value in said]
    want = [(va, frame_of(runs, va)) for va in PROBED]
    want = [(va, (1 << 64) - 1 if frame is None else frame) for va, frame in want]
    unlike = [(hex(a), hex(b)) for a, b in found if (a, b) not in want]
    return (name + ' the guest\'s own loads', found == want,
            '%d of %d pages answered, %d faulted; not as the tables have it: %s'
            % (len(found), len(PROBED), sum(b == (1 << 64) - 1 for _, b in found), unlike[:4]))


# PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program ending in
# user mode would"
def ended(name, base, status, reading):
    """The run ended at END, not at the guest's own end of the machine after it: the guest says
    a word more there."""
    with open(base + '.out', errors='replace') as console:
        words = len(console.read(1 << 16).split())
    more = words - 2 * len(PROBED)
    return (name + ' ended at END', status == 0 and reading.ended and more == 0,
            'exit %d, the guest said %d words past its pages' % (status, more))


def judged(name, r, runs):
    """The cells of one model's trace."""
    want, have = joined(runs), joined(r.leaves)
    touched = {va for va in PROBED if frame_of(runs, va) is not None}
    first = [w for w in r.program if w[1] == AT.ROOT]
    movers = {thread for thread, _ in r.moves}
    under = {(direction, hex(page)): (count, sorted(hex(frame) for frame in frames))
             for (direction, page), (count, frames) in r.under.items()}
    flash = hex(AT.FLASH)
    return [
        (name + ' mappings', have == want,
         '%d runs of pages; not in the tables: %s; missing: %s'
         % (len(have), hexed(x for x in have if x not in want)[:6],
            hexed(x for x in want if x not in have)[:6])),
        (name + ' physical pages', touched <= r.pages and not r.wrong and r.framed == r.accesses,
         '%d accesses of memory, %d with a frame, on %d of the %d pages the guest touches; with '
         'another frame: %s'
         % (r.accesses, r.framed, len(touched & r.pages), len(touched), r.wrong)),
        # PLAN 02 §1: "an access with no RAM translation, a device or an"
        # absent page carries none.  The machine part, where it changes the root, loads from
        # the flash, which is read as memory there, and stores it a command.  An access given
        # no page writes none, and a reader has what its place held: nothing yet, which reads 0.
        # PLAN format §5.3.1: "emits no record, so the running per-``(template, ins_pos, slot)``
        # value simply holds"
        (name + ' a device has no page',
         under == {('LOAD', flash): (1, [flash]), ('STORE', flash): (1, ['0x0'])},
         'the machine part\'s accesses under its memory, by direction and page, and the frames '
         'read for them: %s' % under),
        # PLAN 02 §5.4: "A change is recorded where it happens, so a consumer re-establishes its
        # TLB model there"
        # PLAN 02 §5.2: "A thread is named by its user stack pointer at the true endpoints of its
        # kernel excursions, in"
        # its address space: past the change it is a thread first seen there.
        (name + ' roots', set(r.roots.values()) == {AT.ROOT, AT.ROOT_B} and first and
         len(r.moves) == 1 and {root for _, root in r.moves} == {AT.ROOT_B} and
         not movers & {thread for thread, _ in first},
         'spaces %s; the program under (thread, root) %s, past its change of root %s'
         % (sorted(hex(x) for x in r.roots.values()), dict(r.program), dict(r.moves))),
        # PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread
        # (SBI calls, `hvc`/`smc`) is that thread's work one level deeper."
        # PLAN 02 §5.1: "a context that maps them is traced: concurrent instances, successors,"
        (name + ' a hart in firmware at START', list(r.turns.values()) == [TURNS] and
         {root for _, root in r.turns} == {AT.ROOT} and
         not movers & {thread for thread, _ in r.turns},
         'the program it returned to counted down under (thread, root) %s, of %d turns'
         % (dict(r.turns), TURNS)),
    ]


# PLAN 02 §5.4: "is refused at the START marker, before any window opens"
def refused(args, target):
    """START where satp is bare and the hart in supervisor mode: there is no root to record."""
    program = build_guest(target, args.out, 'bare_guest', ['-DBARE'])
    status, base = boot(args, target, program, 'bare', MODELS[0].cpu)
    with open(base + '.err', errors='replace') as err:
        said = err.read(1 << 16).strip()
    left = os.path.exists(base + '.cst')
    return ('START with no root', status not in (0, 124) and not left and
            'address-space root is not programmed' in said,
            'exit %d, %s, it said %s'
            % (status, 'a trace was left' if left else 'no trace', said[:160]))


# A program of one load and one store, for the run in user mode.
USER = ('    .globl _start\n_start:\n    la a1, word\n    ld a0, 0(a1)\n    sd a0, 0(a1)\n'
        '    li a0, 0\n    li a7, 93\n    ecall\n    .data\nword:\n    .quad 7\n')


def user_traced(args, target):
    """The program's run in user mode under physaddr=1: its exit status and the path its
    files begin with."""
    base = os.path.join(args.out, 'user')
    with open(base + '.S', 'w') as f:
        f.write(USER)
    must(tool([target.tool + 'gcc', '-nostdlib', '-static', base + '.S', '-o', base + '.elf']),
         'the user-mode program does not build')
    option = '%s,outfile=%s,memdata=1,regdata=1,wp=0,physaddr=1' % (
        os.path.join(args.build_dir, 'contrib', 'plugins', 'libchampsim_tracer.so'), base)
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    command = [os.path.join(args.build_dir, 'qemu-' + args.isa), '-plugin', option,
               base + '.elf']
    try:
        with open(base + '.out', 'wb') as out:
            return subprocess.run(command, env={}, timeout=args.timeout, stdout=out,
                                  stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                  preexec_fn=user_capped).returncode, base
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise Failure('%s: %s' % (command[0], problem))


# PLAN 02 §1: "in system mode with `physaddr=1` the physical page it touched"
def user(args, target):
    """The cell of a user-mode run under physaddr=1: there is no physical page to state, so
    the trace names no such flag and carries no such field."""
    status, base = user_traced(args, target)
    found = collections.Counter()
    if status == 0 and decode(args, base) == 0:
        with open(base + '.tsv') as rows:
            for row in (line.rstrip('\n').split('\t') for line in rows):
                found['named'] += row[0] in ('map', 'header') and 'CST_FLAG_PHYSADDR' in row[-1]
                found['pages'] += row[0] == 'cell' and row[5].endswith('_PPAGE')
                found['accesses'] += row[0] == 'cell' and row[5] in ('LOAD_ADDR', 'STORE_ADDR')
    return ('a user-mode run states no physical page',
            found['accesses'] >= 2 and not found['named'] and not found['pages'],
            'exit %s; %d accesses, %d rows naming the flag, %d physical pages'
            % (status, found['accesses'], found['named'], found['pages']))


def run_all(args):
    target = TARGETS[args.isa]
    os.makedirs(args.out)
    write_markers(args.isa, args.out)
    program = build_guest(target, args.out, 'guest', [])
    labels = symbols_of(target, program)
    turn, moved = (labels[k][0] - AT.USER + AT.CODE for k in ('turn', 'moved'))
    results = []
    for model in MODELS:
        runs = mapped(model)
        status, base = boot(args, target, program, model.name, model.cpu)
        failed = decode(args, base)
        results.append((model.name + ' decodes', failed == 0, 'cst_decode exit %d' % failed))
        results.append(witness(model.name, base, runs))
        reading = read(base + '.tsv', runs, turn, moved)
        results.append(ended(model.name, base, status, reading))
        results += judged(model.name, reading, runs)
    return results + [refused(args, target), user(args, target)]


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.tables')
    parser.add_argument('--isa', required=True, choices=['riscv64'])
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(CODECS))
    parser.add_argument('--timeout', type=int, default=300, help='seconds a run may take')
    args = parser.parse_args()
    try:
        results = run_all(args)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[tables] cannot run: %s' % problem, file=sys.stderr)
        return 2
    for name, held, found in results:
        print('%s %s: %s' % ('HOLD' if held else 'FAIL', name, found))
    failed = sum(not held for _, held, _ in results)
    print('[tables] %s: %d held, %d failed' % (args.isa, len(results) - failed, failed))
    return 1 if failed or not results else 0


if __name__ == '__main__':
    sys.exit(main())
