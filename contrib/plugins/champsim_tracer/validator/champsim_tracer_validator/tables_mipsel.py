#
# ChampSim Tracer validator: the page-table cells of MIPS
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.tables_mipsel --build-dir DIR -o OUT
#
# The cells of tables.py on a MIPS machine.  A guest that is the machine's whole software
# (tables_mipsel.S) runs a marked program under page tables it states entry by entry, for the
# hardware page walker programmed in two ways.  What the trace says of the address space is
# judged against those tables as the walker reads them and against what the guest's own accesses
# found: the pages mapped when the segment opened, the physical page of every access under
# physaddr=1, and the root of every entry's address space.  Two more guests have no root to
# record: one runs START with its walker off, and one is given a core with no walker.  OUT must
# not exist.  Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not run.
# PLAN 02 §9.6: "The member answers one question — which pages fault and which do not, at the
# open"
# PLAN 02 §1: "in system mode with `physaddr=1` the physical page it touched"
# PLAN 02 §5.4: "Every record carries its address space, as 01 §3.6 states it: the page-table
# root."

import argparse
import collections
import os
import re
import subprocess
import sys

from . import tables
from .build import Failure, tool
from .run import CODECS
from .system import HERE, TARGETS, must, symbols_of, write_markers
from .tables import PAGE, R, U, W, X, capped, decode, frame_of, hexed, joined

KSEG0, KSEG1, KSEG2, KSEG3, TOP = (0x80000000, 0xa0000000, 0xc0000000, 0xe0000000, 1 << 32)
MEMORY = 64 << 20                       # the machine's, from physical address 0
NONE = 0xffffffff                       # what the guest prints for a load that faulted
TURNS = 64

# Where the guest has everything.  Physical: the frames, each a page but for the big ones, of 4
# MiB at most.  Virtual: the *_PAGE names and CODE, where tables.Reading looks for the program.
LAYOUT = collections.OrderedDict((
    ('BASE', 0x100000), ('START_AT', 0x101000), ('USER', 0x102000), ('ROOT', 0x103000),
    ('ROOT_B', 0x104000), ('MIDDLE', 0x105000), ('KMIDDLE', 0x106000), ('LAST', 0x107000),
    ('KLAST', 0x108000), ('BEHIND', 0x109000), ('DATA', 0x10a000), ('SHARED', 0x10b000),
    ('ODD', 0x10c000), ('OLD', 0x10d000), ('NEW', 0x10e000), ('FIXED', 0x10f000),
    ('KDATA', 0x110000), ('FRAMES_END', 0x111000), ('BIG', 0x400000), ('BIG_LAST', 0xc00000),
    ('CODE', tables.AT.CODE), ('DATA_PAGE', 0x20000), ('SHARED_PAGE', 0x21000),
    ('ODD_PAGE', 0x60000), ('ALONE_PAGE', 0x70000), ('MOVED_PAGE', 0x72000)))
AT = collections.namedtuple('Layout', LAYOUT)(**LAYOUT)

# One programming of the walker: the bytes an entry of the last directory maps, and the frame
# its fourth entry names.  An entry of 2 MiB makes the two 1 MiB pages of a TLB entry, the
# second a megabyte on, whichever of the two it names; two entries of 4 MiB make one TLB entry.
Walk = collections.namedtuple('Walk', 'name flags step next')
WALKS = (Walk('narrow', [], 4 << 20, AT.BIG + (4 << 20)),
         Walk('wide', ['-DWIDE'], 2 << 20, AT.BIG + (3 << 20)))

# The pages the TLB has otherwise than the tables, and what it has there.
IN_TLB = [(AT.ALONE_PAGE, 1, R | W | X | U, AT.FIXED), (AT.MOVED_PAGE, 1, R | W | X | U, AT.OLD)]
# The addresses those two entries translate and what lies between, and the segments no address
# of which is translated.
WIRED = (AT.ALONE_PAGE, AT.MOVED_PAGE + 2 * PAGE)
UNMAPPED = (KSEG0, KSEG2)


# PLAN 02 §9.6: "in system mode a page is present when the live page tables translate it (an
# absent page faults, and that fault is a real event the trace records)"
def mapped(walk):
    """The runs of pages the guest's tables translate, by the architecture of the walker and of
    the entries it makes: (first address, pages, permissions, first frame), ascending."""
    odd = [R | W | X, R | X, R | W, W | X, 0, 0, W, R | W | X, 0, R | W | X, X]
    step, all_of = walk.step, walk.step // PAGE
    runs = [(AT.CODE, 1, R | X | U, AT.USER), (AT.DATA_PAGE, 1, R | W | U, AT.DATA),
            (AT.SHARED_PAGE, 1, R | W | U, AT.SHARED)]
    runs += [(AT.ODD_PAGE + k * PAGE, 1, perms | U, AT.ODD)
             for k, perms in enumerate(odd) if perms]
    runs += [(AT.MOVED_PAGE, 1, R | W | X | U, AT.NEW),
             (2 * step, 2 * all_of, R | W | X | U, AT.BIG),
             (4 * step, all_of, R | X | U, AT.BIG_LAST),
             (6 * step + 5 * PAGE, 1, R | W | X | U, AT.ODD)]
    for base in (KSEG2, KSEG3, TOP - step):
        runs += [(base + PAGE, 1, R | W, AT.KDATA), (base + 2 * PAGE, 1, R | X, AT.KDATA),
                 (base + step - PAGE, 1, R | W | X, AT.KDATA)]
    return runs


def probed(walk):
    """The pages the guest accesses, in the order it does: what every entry of the tables maps
    or would if it were misread, but the program's code and the page its processors talk
    through."""
    step = walk.step
    return ([AT.DATA_PAGE] + [AT.ODD_PAGE + k * PAGE for k in range(11)] +
            [AT.ALONE_PAGE, AT.MOVED_PAGE, step + AT.ODD_PAGE, 2 * step, 2 * step + 3 * PAGE,
             2 * step + step // 2 + PAGE, 3 * step, 3 * step + step // 2 + 2 * PAGE, 4 * step,
             5 * step - PAGE, 5 * step + 3 * PAGE, 6 * step, 6 * step + 5 * PAGE,
             7 * step + 5 * PAGE] +
            [base + at for base in (KSEG2, KSEG3, TOP - step)
             for at in (0, PAGE, 2 * PAGE, step - PAGE)])


def perms_of(runs, address):
    return next((perms for va, pages, perms, _ in runs if va <= address < va + pages * PAGE), 0)


def translated(runs):
    """What an access finds: the TLB's entry where there is one, else the tables'."""
    return IN_TLB + [run for run in runs if perms_of(IN_TLB, run[0]) == 0]


def within(runs, spans):
    """The parts of the runs that lie in the spans of addresses, joined."""
    out = []
    for lo, hi in spans:
        for va, pages, perms, frame in runs:
            first, end = max(va, lo), min(va + pages * PAGE, hi)
            if first < end:
                out.append((first, (end - first) // PAGE, perms,
                            None if frame is None else frame + first - va))
    return joined(out)


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def build_guest(target, out, walk, name, flags):
    program = os.path.join(out, name)
    runs = translated(mapped(walk))
    pages = probed(walk)
    frames = sorted({frame_of(runs, va) for va in pages} - {None} | {AT.NEW})
    defines = ['-D%s=0x%x' % row for row in LAYOUT.items()]
    must(tool([target.tool + 'gcc', '-nostdlib', '-static', '-mno-abicalls', '-fno-pic',
               '-Wa,-I' + out, '-Wl,--build-id=none', '-Wl,-e,_start',
               '-Wl,-Ttext=0x%x' % (KSEG0 | AT.BASE), '-DTURNS=%d' % TURNS,
               '-DSTEP=0x%x' % walk.step, '-DBIG_NEXT=0x%x' % walk.next,
               '-DPAGES=%s' % ','.join('0x%x' % va for va in pages),
               '-DSTAMPED=%s' % ','.join('0x%x' % frame for frame in frames)] + defines +
              walk.flags + flags + [os.path.join(HERE, 'tables_mipsel.S'), '-o', program]),
         'the guest does not build')
    return program


# The P5600 is the one 32-bit core of the emulator's with the walker.  A machine of two of them
# has the power controller the first starts the second with.
# PLAN 01 §3.6: "**Every MIPS model with a hardware page walker is valid.** No model allowlist"
def boot(args, target, program, name, cpu='P5600', cpus=2):
    """One traced run of the guest: its exit status and the path its files begin with."""
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    base = os.path.join(args.out, name)
    option = ('%s,outfile=%s,trace_window=marker,wp=0,memdata=0,regdata=1,interrupts=0,physaddr=1'
              % (os.path.join(plugins, 'libchampsim_tracer.so'), base))
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    command = [os.path.join(args.build_dir, target.qemu), '-M', 'malta', '-cpu', cpu, '-m', '64M',
               '-smp', str(cpus), '-nographic', '-no-reboot', '-kernel', program, '-plugin',
               option]
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command, env={}, timeout=args.timeout, stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL,
                                    preexec_fn=capped(tables.RUN_SPACE)).returncode
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise Failure('%s: %s' % (command[0], problem))
    return status, base


class Reading(tables.Reading):
    """One pass over a decoded trace of the guest.  `places` names the addresses of the blocks
    whose entries' threads and depths are kept."""

    def __init__(self, places, *more):
        super().__init__(*more)
        self.places = places
        self.deep = collections.defaultdict(collections.Counter)    # place: (thread, depth)
        self.depths = collections.Counter()         # of the program's entries
        self.trapped = None                         # the thread whose kernel took its own trap

    # PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts"
    def row(self, f):
        super().row(f)
        if f[0] == 'entry':
            pc = self.start.get(f[2])
            place, program = self.places.get(pc), pc is not None and AT.CODE <= pc < AT.CODE + PAGE
            if self.trapped == f[3]:
                self.trapped = None if program else f[3]
                self.deep['handler'][int(f[3]), int(f[8])] += not program
            if place and f[5] == '0':
                self.deep[place][int(f[3]), int(f[8])] += 1
                self.trapped = f[3] if place == 'nest' else self.trapped
            if program:
                self.depths[int(f[8])] += 1

    # PLAN format §5.3.1: "the **physical PAGE base** of the access — the physical address
    # masked to the 4 KiB page granule"
    # PLAN 02 §1: "(an access with no RAM translation, a device or an absent page on the wrong
    # path, carries none)"
    def cell(self, f):
        """An access's address comes before its frame.  The kernel's unmapped segments hold the
        physical addresses in order, and the one instruction that reads a device reads nothing
        else: its frame is none, which the decoder has as 0."""
        if f[5] in ('LOAD_ADDR', 'STORE_ADDR'):
            self.address = int(f[7], 16)
        elif f[5] in ('LOAD_PPAGE', 'STORE_PPAGE'):
            page = self.address // PAGE * PAGE
            want = frame_of(self.runs, page)
            if KSEG0 <= page < KSEG2:
                want = page % (KSEG1 - KSEG0)
                want = want if want < MEMORY else 0
            self.accesses += 1
            self.pages.add(page)
            if int(f[7], 16) != want and len(self.wrong) < 4:
                self.wrong.append((f[4], hex(self.address), f[7], want and hex(want)))


def read(path, *more):
    reading = Reading(*more)
    with open(path) as rows:
        for line in rows:
            reading.row(line.rstrip('\n').split('\t'))
    return reading


def witness(name, base, walk, runs):
    """What the guest's own accesses found, against the tables and the TLB's two entries: this
    judges the expectation the trace is judged by."""
    with open(base + '.out', errors='replace') as console:
        said = re.findall(r'(\w{8}) (\w{8}) (\w{8}) (\w{8})\s', console.read(1 << 16))
    found = [tuple(int(word, 16) for word in row) for row in said]
    want = []
    for va in probed(walk):
        frame, perms = frame_of(runs, va), perms_of(runs, va)
        kernel = perms & (R | W | X)
        user = kernel if perms & U else 0
        want.append((va, frame if user & R else NONE, frame if kernel & R else NONE,
                     user | kernel << 3))
    unlike = [tuple(map(hex, row)) for row in found if row not in want]
    return (name + ' the guest\'s own accesses', found == want,
            '%d of %d pages answered, %d of them to nobody; not as the tables have it: %s'
            % (len(found), len(want), sum(row[3] == 0 for row in found), unlike[:4]))


# PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program ending in
# user mode would"
def ended(name, base, walk, status, reading):
    """The run ended at END, not at the guest's own end of the machine after it: the guest says
    a word more there."""
    with open(base + '.out', errors='replace') as console:
        words = len(console.read(1 << 16).split())
    more = words - 4 * len(probed(walk))
    return (name + ' ended at END', status == 0 and reading.ended and more == 0,
            'exit %d, the guest said %d words past its pages' % (status, more))


# PLAN 02 §9.6: "which pages are mapped at that moment, and so which accesses would page-fault"
# PLAN 04 §2.4: "per target, a leaf walk of the tables at `root`"
def mappings(name, r, runs):
    """The mappings member, in three parts that make the whole address space: the segments no
    address of which is translated, the pages the TLB has otherwise than the tables, and the
    rest."""
    parts = ((' mappings: the unmapped segments', [UNMAPPED]),
             (' mappings: pages the TLB has otherwise', [WIRED]),
             (' mappings: the tables\' own',
              [(0, WIRED[0]), (WIRED[1], UNMAPPED[0]), (UNMAPPED[1], TOP)]))
    cells = []
    for part, spans in parts:
        have, want = within(r.leaves, spans), within(runs, spans)
        cells.append((name + part, have == want and bool(r.leaves),
                      '%d runs of pages of %d; not in the tables: %s; missing: %s'
                      % (len(have), len(want), hexed(x for x in have if x not in want)[:6],
                         hexed(x for x in want if x not in have)[:6])))
    return cells


def judged(name, r, walk, runs):
    """The cells of one trace beside its mappings."""
    found = translated(runs)
    touched = {va for va in probed(walk) if perms_of(found, va) & (R | W)}
    root, root_b = KSEG0 | AT.ROOT, KSEG0 | AT.ROOT_B
    first = {thread for thread, under in r.program if under == root}
    movers = {thread for thread, _ in r.moves}
    return [
        (name + ' physical pages', touched <= r.pages and not r.wrong,
         '%d accesses, on %d of the %d pages the guest touches; with another frame: %s'
         % (r.accesses, len(touched & r.pages), len(touched), r.wrong)),
        # PLAN 02 §5.4: "A change is recorded where it happens, so a consumer re-establishes its
        # TLB model there"
        # PLAN 02 §5.2: "A thread is named by its user stack pointer at the true endpoints of its
        # kernel excursions, in"
        # its address space: past the change it is a thread first seen there.
        (name + ' roots', set(r.roots.values()) == {root, root_b} and bool(first) and
         len(r.moves) == 1 and {under for _, under in r.moves} == {root_b} and
         not movers & first,
         'spaces %s; the program under (thread, root) %s, past its change of root %s'
         % (sorted(hex(x) for x in r.roots.values()), dict(r.program), dict(r.moves))),
        # The user's addresses are not translated there, and the space maps the marker's bytes
        # all the same.
        # PLAN 02 §5.1: "a context that maps them is traced: concurrent instances, successors,"
        (name + ' a processor at error level at START', list(r.turns.values()) == [TURNS] and
         {under for _, under in r.turns} == {root} and
         not movers & {thread for thread, _ in r.turns},
         'the program it returned to counted down under (thread, root) %s, of %d turns'
         % (dict(r.turns), TURNS)),
    ]


# PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts: a level
# is entered where one is saved and left at the return that consumes it."
def nested(name, r):
    """The call whose handler takes a trap at exception level: the trap saves no return context
    and enters no level, so its handler is as deep as the call's, the one return leaves that
    level, and the program goes on as deep as it was before the call and ever after.  A return to
    the program leaves every level, so a level too many shows in the trap's handler alone."""
    ahead, inside, handler, behind = (dict(+r.deep[place]) for place in (
        'nests', 'nest', 'handler', 'nested'))
    thread = next(iter(ahead), (None, 0))[0]
    held = ahead == {(thread, 0): 1} and inside == {(thread, 1): 1} and behind == ahead
    return (name + ' a trap at exception level',
            held and set(handler) == {(thread, 1)} and set(r.depths) == {0},
            '(thread, depth) of the program before the call %s, of the kernel that takes the trap '
            '%s, of the trap\'s handler %s, of the program behind the call %s; the program\'s '
            'entries by depth %s' % (ahead, inside, handler, behind, dict(r.depths)))


# PLAN 02 §5.4: "what a consumer expecting an address space can use; such cores are refused at
# install"
# PLAN 02 §5.4: "is refused at the START marker, before any window opens"
def refused(args, target, name, words, flags=(), **core):
    """A run with no root to record: it ends with the cause said and no trace left."""
    program = build_guest(target, args.out, WALKS[0], name + '_guest', list(flags))
    status, base = boot(args, target, program, name, **core)
    with open(base + '.err', errors='replace') as err:
        said = err.read(1 << 16).strip()
    left = os.path.exists(base + '.cst')
    # The cause is the last thing a refused run says; what the emulator says of its own start
    # comes before it.
    return (name + ': refused', status not in (0, 124) and not left and words in said,
            'exit %d, %s, the last it said: %s'
            % (status, 'a trace was left' if left else 'no trace',
               (said.splitlines() or [''])[-1]))


def run_all(args):
    target = TARGETS['mipsel']
    os.makedirs(args.out)
    write_markers('mipsel', args.out)
    results = []
    for walk in WALKS:
        runs = mapped(walk)
        program = build_guest(target, args.out, walk, walk.name + '_guest', [])
        labels = symbols_of(target, program)
        turn, moved, nests, behind = (labels[k][0] % KSEG0 - AT.USER + AT.CODE
                                      for k in ('turn', 'moved', 'nests', 'nested'))
        places = {nests: 'nests', behind: 'nested', labels['nest'][0]: 'nest'}
        status, base = boot(args, target, program, walk.name)
        failed = decode(args, base)
        results.append((walk.name + ' decodes', failed == 0, 'cst_decode exit %d' % failed))
        results.append(witness(walk.name, base, walk, translated(runs)))
        reading = read(base + '.tsv', places, translated(runs), turn, moved)
        results.append(ended(walk.name, base, walk, status, reading))
        results.append(nested(walk.name, reading))
        results += mappings(walk.name, reading, runs) + judged(walk.name, reading, walk, runs)
    return results + [
        refused(args, target, 'walker_off', 'address-space root is not programmed', ['-DUNSET']),
        refused(args, target, 'no_walker', 'no address-space root register', cpu='24Kf', cpus=1)]


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.tables_mipsel')
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(CODECS))
    parser.add_argument('--timeout', type=int, default=300, help='seconds a run may take')
    args = parser.parse_args()
    try:
        results = run_all(args)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[tables_mipsel] cannot run: %s' % problem, file=sys.stderr)
        return 2
    for name, held, found in results:
        print('%s %s: %s' % ('HOLD' if held else 'FAIL', name, found))
    failed = sum(not held for _, held, _ in results)
    print('[tables_mipsel] %d held, %d failed' % (len(results) - failed, failed))
    return 1 if failed or not results else 0


if __name__ == '__main__':
    sys.exit(main())
