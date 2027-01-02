#
# ChampSim Tracer validator: the cells of a page-table root that changes
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# A program under an operating system has one page-table root (or two, where the kernel keeps
# tables of its own), and nothing it can read says which.  A machine that runs no software but
# the cells' own (system_roots.S) has as many as it writes, at addresses the linker gives, and
# says by its text what runs under each: under two roots that map the marker's bytes, under one
# that does not, and under one whose marker page is taken out and put back.  So the roots a trace
# holds, where each begins, and what the gate makes of each are held here to the program alone,
# and so is what it makes of a block that is in its middle where the root changes.
# PLAN 02 §5.1: "The change happens inside a kernel block, so the verdict can turn mid-block; the
# block follows the entry rule (§0)"
# PLAN 02 §5.4: "Every record carries its address space, as 01 §3.6 states it: the page-table
# root."
# PLAN 02 §5.1: "No page-table root, ASID or process id decides what is traced `[01 §3.6]`."

import collections
import os
import subprocess

from .build import Failure, tool
from .system_marks import HERE, READ_SPACE, emulated, must, within

TURNS = 100                 # of each loop

# How the machine is linked and loaded: its flags, the emulator's, and the format the loader
# takes it in, where that is not the linker's.
Board = collections.namedtuple('Board', 'flags options format')
BOARDS = {
    'riscv64': Board(['-Wl,-Ttext=0x80000000', '-Wl,--no-relax', '-mcmodel=medany'],
                     ['-M', 'virt', '-bios', 'none'], None),
    'aarch64': Board(['-Wl,-Ttext=0x40080000'], ['-M', 'virt', '-cpu', 'max'], None),
    # a multiboot loader takes the image as a 32-bit one
    'x86_64': Board(['-Wl,-Ttext=0x100000', '-no-pie'], ['-M', 'pc', '-cpu', 'max', '-no-reboot'],
                    'elf32-i386'),
    'mipsel': Board(['-Wl,-Ttext=0x80100000', '-mno-abicalls', '-fno-pic', '-G0', '-mips32r2'],
                    ['-M', 'malta', '-cpu', 'P5600'], None),
}

# The stretches of the program after START, each from its label to the next one's: the table it
# runs under, whether that table maps the marker as the root is written, and its loops.
# PLAN 02 §5.1: "An unreadable marker page gates the context off until the next address-space
# event; residency of the marker page is the user's contract"
Stretch = collections.namedtuple('Stretch', 'at table maps loops')
STRETCHES = (
    Stretch('opened', 'table_a', True, ('in_a',)), Stretch('at_b', 'table_b', True, ('in_b',)),
    Stretch('at_c', 'table_c', False, ('in_c',)), Stretch('at_back', 'table_a', True, ('in_back',)),
    Stretch('at_out', 'table_c', False, ('in_out',)),
    Stretch('at_middle', 'table_a', True, ('in_middle',)),
    Stretch('at_gone', 'table_b', False, ('in_gone', 'in_still')),
    Stretch('at_last', 'table_a', True, ('in_last',)))
LOADS = ('at_back', 'at_middle')    # the writes MIPS's machine has a load directly behind


class Held:
    """What the trace holds: {(address, root): times retired}, {address: the depths}, {(template,
    first index, end index): entries of the range}, and of the accesses of the instructions at the
    addresses `watched` {(address, field, value): times}."""

    def __init__(self, path, decoder, watched):
        self.times, self.depths = collections.Counter(), collections.defaultdict(set)
        self.code, self.roots = collections.defaultdict(list), {}
        self.sizes = collections.defaultdict(list)
        self.ranges, self.accesses = collections.Counter(), collections.Counter()
        self.watched = watched
        child = subprocess.Popen([decoder, '--format=tsv', path], stdout=subprocess.PIPE, text=True,
                                 stderr=subprocess.DEVNULL, preexec_fn=within(READ_SPACE))
        with child.stdout:
            for line in child.stdout:
                self.row(line.rstrip('\n').split('\t'))
        if child.wait() != 0:
            raise Failure('%s does not decode' % path)

    def row(self, f):
        if f[0] == 'space' and f[2]:
            self.roots[f[1]] = int(f[2], 16)
        elif f[0] == 'insn':
            self.code[f[1]].append(int(f[3], 16))
            self.sizes[f[1]].append(int(f[13]))
        elif f[0] == 'cell' and f[2] == '-1' and int(f[4], 16) in self.watched and \
                f[5] in ('N_LOADS', 'N_STORES', 'LOAD_ADDR', 'STORE_ADDR'):
            self.accesses[int(f[4], 16), f[5], int(f[7], 16)] += 1
        elif f[0] == 'entry':
            self.ranges[f[2], int(f[5]), int(f[6])] += 1
            for pc in self.code[f[2]][int(f[5]):int(f[6])]:
                self.times[pc, self.roots[f[4]]] += 1
                self.depths[pc].add(int(f[8]))


def build(args, target, isa):
    """The machine's image and its {symbol: address}."""
    board, base = BOARDS[isa], os.path.join(args.out, 'roots')
    must(tool([target.tool + 'gcc', '-nostdlib', '-static', '-Wl,--build-id=none', '-Wl,-N',
               '-Wa,-I' + args.out, '-DTURNS=%d' % TURNS] + board.flags +
              [os.path.join(HERE, 'system_roots.S'), '-o', base]), 'the roots\' machine')
    rows = (row.split() for row in must(tool([target.tool + 'nm', base]), 'nm').split('\n'))
    symbols = {row[2]: int(row[0], 16) for row in rows if len(row) == 3}
    if board.format:
        must(tool([target.tool + 'objcopy', '-O', board.format, base, base + '.img']), 'objcopy')
        base += '.img'
    return base, symbols


# PLAN 02 §5.4: "A change is recorded where it happens, so a consumer re-establishes its TLB
# model there `[ruling 2026-08-21]`."
def judged(title, held, symbols, every):
    """Each stretch is in the trace whole, from the instruction after the write that begins it
    and under the root that was written, or not at all; and the trace has no code of the
    machine's under a root its text does not run it under.  `every` is whether the window takes
    every context."""
    ends = [symbols[s.at] for s in STRETCHES[1:]] + [symbols['table_a']]
    wrong = []
    for stretch, end in zip(STRETCHES, ends):
        at, root = symbols[stretch.at], symbols[stretch.table]
        want = int(every or stretch.maps)
        if held.times[at, root] != want:
            wrong.append('%s once %d times' % (stretch.at, held.times[at, root]))
        wrong += ['%s %d turns' % (loop, held.times[symbols[loop], root]) for loop in stretch.loops
                  if held.times[symbols[loop], root] != TURNS * want]
        wrong += ['%s under %s' % (hex(pc), hex(under)) for pc, under in held.times
                  if at <= pc < end and under != root]
    return (title, not wrong, 'of %d stretches of %d turns, under %s: %s'
            % (len(STRETCHES), TURNS, ', '.join('%s %s' % (name, hex(symbols[name])) for name in
                                               ('table_a', 'table_b', 'table_c')),
               '; '.join(wrong[:4]) or 'each as the machine runs it'))


# PLAN 03 §T4: "if `!was && gated`: the next `after` opens an entry at its index (a continuation
# of that block by the entry rule, `lo = i`)"
# PLAN 02 §0: "it is never minted at another length, and it is keyed solely by its start PC"
def resumed(title, held, symbols, every):
    """The block that writes the root in its middle: the entry that holds the instruction behind
    the write is one, of the block from its true start, and begins at that instruction's index
    in it.  The instructions ahead of the write are an entry of their own where the window takes
    every context, and in no entry where it does not."""
    start, at = symbols['middle'], symbols['at_middle']
    found, ahead = [], 0
    for (template, lo, hi), times in held.ranges.items():
        code, sizes = held.code[template], held.sizes[template]
        if at in code[lo:hi]:
            whole = all(pc + size == behind for pc, size, behind in zip(code, sizes, code[1:]))
            found.append((hex(code[0]), lo, code.index(at), whole, times))
        elif any(start <= pc < at for pc in code[lo:hi]):
            ahead += times
    held_so = [(first, lo == index, whole, times) for first, lo, index, whole, times in found]
    return (title, held_so == [(hex(start), True, True, 1)] and ahead == int(every),
            'the block begins at %s, the instruction behind the write is at %s; the entries that '
            'hold it, as (block\'s start, first index, its index, block whole, times): %s; %d of '
            'what is ahead of it' % (hex(start), hex(at), found[:3], ahead))


# PLAN 02 §1: "each memory access with effective address, size, direction"
def loaded(title, held, symbols, at):
    """The instruction directly behind the write, at the symbol `at`, loads one word, from
    table_a."""
    want = {('N_LOADS', 1): 1, ('N_STORES', 0): 1, ('LOAD_ADDR', symbols['table_a']): 1}
    found = {(field, value): times for (pc, field, value), times in held.accesses.items()
             if pc == symbols[at]}
    return (title, found == want, 'the load at %s is of %s; the trace has %s' % (
        at, hex(symbols['table_a']), sorted((field, hex(value), times) for (field, value), times
                                            in found.items())[:6] or 'no row of it'))


# PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
# calls, `hvc`/`smc`) is that thread's work one level deeper. Work entered asynchronously (SMM, a
# firmware interrupt) is excluded like any interrupt (§4)."
def monitored(title, held, symbols, interrupts):
    """The monitor's two handlers, one instruction of each: the call's once, a level deeper than
    the code that calls; the interrupt's likewise where interrupts are recorded, and nowhere
    where they are not.  The loop after both is whole."""
    counts = collections.Counter()
    for (pc, _), n in held.times.items():
        counts[pc] += n
    called, taken, after = (symbols[name] for name in ('fw_called', 'fw_taken', 'in_after'))
    return (title, counts[called] == 1 and held.depths[called] == {1} and
            counts[taken] == interrupts and held.depths[taken] == ({1} if interrupts else set()) and
            counts[after] == TURNS and held.depths[after] == {0},
            'the call\'s handler %d times at depth %s, the interrupt\'s %d at %s, %d turns after'
            % (counts[called], sorted(held.depths[called]), counts[taken],
               sorted(held.depths[taken]), counts[after]))


# PLAN 02a §4: "the guest bytes at a virtual address read
# through the live context as a debugger reads them, unaffected by the guest's own access
# restrictions (02 §5.1)"
def called(title, held, symbols):
    """RISC-V's call into machine mode behind START, made with the marker's page aged: one
    instruction of its handler, once, a level deeper than the code that calls."""
    at = symbols['fw_called']
    times = sum(n for (pc, _), n in held.times.items() if pc == at)
    return (title, times == 1 and held.depths[at] == {1},
            'the call\'s handler %d times at depth %s' % (times, sorted(held.depths[at])))


def rooted(args, target):
    """Every cell of the machine, for the target `args` names: latched, with every context, and
    where the target has a monitor, with its interrupt left out and recorded."""
    image, symbols = build(args, target, args.isa)
    options = BOARDS[args.isa].options + ['-m', '128M', '-nographic', '-monitor', 'none']
    decoder = os.path.join(args.build_dir, 'contrib', 'plugins', 'cst_decode')
    runs = [('rootlatch', 'roots: what maps the marker', options, ',interrupts=0', False, None),
            # PLAN 02 §8.4: "Under `policy=trace-all` the first START widens capture to every
            # context."
            ('rootevery', 'roots: policy=trace-all', options, ':policy=trace-all,interrupts=0',
             True, None)]
    if args.isa == 'aarch64':
        secure = ['-M', 'virt,secure=on'] + options[2:]
        runs += [('rootcall%d' % irq, 'roots: a monitor, interrupts=%d' % irq, secure,
                  ',interrupts=%d' % irq, False, irq) for irq in (0, 1)]
    cells = []
    for name, title, machine, option, every, irq in runs:
        status, said = emulated(args, name, lambda plugin: [
            os.path.join(args.build_dir, target.qemu)] + machine +
                                ['-kernel', image, '-plugin', plugin], option)
        trace = os.path.join(args.out, name + '.cst')
        if status != 0 or not os.path.exists(trace):
            cells.append((title, False, 'exit %s: %s' % (status, said)))
            continue
        held = Held(trace, decoder, [symbols[at] for at in LOADS])
        cells.append(judged(title, held, symbols, every))
        cells.append(resumed(title + ', a root written in a block\'s middle', held, symbols, every))
        if args.isa == 'mipsel':
            cells += [loaded(title + ', a load behind the write', held, symbols, at)
                      for at in LOADS]
        if args.isa == 'riscv64':
            cells.append(called(title + ', a call into machine mode', held, symbols))
        if irq is not None:
            cells.append(monitored(title.replace('a monitor', 'a monitor\'s handlers'), held,
                                   symbols, irq))
    return cells
