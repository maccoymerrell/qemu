#
# ChampSim Tracer validator: the marker cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.markers --isa ISA --build-dir DIR -o OUT
#
# Small programs that run the START and END sequences in every arrangement a marker window has
# to tell apart, each traced under `trace_window=marker`.  What a trace must hold is the blocks
# the program is written to run between its markers, by the program's own labels and
# instruction counts.  A marked program prints a line once it is past its last END, so its own
# output says whether the run went on.  On RISC-V more programs run on the bare machine, where
# the traced work never returns to a user program.  OUT must not exist.  Exit status: 0
# every cell held; 1 a cell failed; 2 the cells could not run.
# PLAN 02 §8.4: "The segment closes when every latched window is closed. Under
# `policy=trace-all` the first START widens capture to every context."

import argparse
import collections
import importlib
import os
import sys

from . import build, cells, run
from .program import PID
from .trace import rows

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_SOURCE = os.path.dirname(os.path.dirname(HERE))
ISAS = ('riscv64', 'x86_64', 'aarch64', 'mipsel')
PAGE = 4096
TIMES = 3                               # the rounds of a program's short loop
LONG = 1000                             # the instructions of the second thread's block, which
                                        # a RISC-V branch still reaches back over
ROUNDS = 4000                           # and the most times it runs it
SHOWN = 64                              # the entries of a body whose order is kept
LINE = 'past the last END'
ENDS = 'CST_BB_FLAG_THREAD_END'

# One program: its cells' name, its assembly, the instructions of the block at each label, the
# labels of the blocks its trace holds in their order (None: the run is to be refused), what
# trace_window=marker is given beside, qemu's own options, and the machine it runs on bare.
Case = collections.namedtuple('Case', 'name text sizes blocks keys flags machine')

# A word one thread sets and another waits for: BASE holds its address in both, and it is set
# to a value that is not zero.
SET = {'riscv64': 'sw x28, 0(x28)', 'x86_64': 'movl $1, (%r15)', 'aarch64': 'str w21, [x21]',
       'mipsel': 'sw $16, 0($16)'}
WAIT = {'riscv64': 'lw x29, 0(x28)\n    beq x29, x0, %s',
        'x86_64': 'cmpl $0, (%%r15)\n    je %s',
        'aarch64': 'ldr w9, [x21]\n    cbz w9, %s',
        'mipsel': 'lw $8, 0($16)\n    nop\n    beq $8, $0, %s\n    nop'}

# The bare machine is powered off by a store to its test device, so that a program whose END
# is not honoured ends all the same.
POWEROFF = '    li t0, 0x100000\n    li t1, 0x5555\n    sw t1, 0(t0)\n9:  j 9b'
SUPERVISOR = '''    li t0, -1
    csrw pmpaddr0, t0
    li t0, 0x1f
    csrw pmpcfg0, t0
    li t0, 0x1800
    csrc mstatus, t0
    li t0, 0x800
    csrs mstatus, t0
    la t0, supervisor
    csrw mepc, t0
    mret'''

# Sv39 over one table of leaves of a gigabyte each for the supervisor: the devices and the memory
# the program is in, each mapped onto itself, and that memory once more, ALIAS above itself.
ALIAS = 0x40000000
TRANSLATED = '''    la t0, table
    srli t0, t0, 12
    li t1, -1
    slli t1, t1, 63
    or t0, t0, t1
    csrw satp, t0
    j 1f
    .balign 4096
table:
    .quad 0xcf, 0, 0x200000cf, 0x200000cf
    .zero 4064
1:'''

# A second table without the memory at its own address, where START is, and the satp of it in t2.
# The memory's last word is an instruction with nothing behind it, and the supervisor takes the
# fault of a fetch there itself.
APART = '''    la t2, apart
    srli t2, t2, 12
    or t2, t2, t1
    li t0, 0x87fffffc
    li t1, 0x00100313
    sw t1, 0(t0)
    li t0, 0x1002
    csrw medeleg, t0
    j 1f
    .balign 4096
apart:
    .quad 0xcf, 0, 0, 0x200000cf
    .zero 4064
1:'''
# Sv39 with the program's own memory under leaves of a page each, the devices under one of a
# gigabyte.  The page behind the one START begins on, %d bytes ahead of its end, has no leaf
# until a fetch there faults: the supervisor takes the fault itself, and its handler puts in the
# leaf machine mode took out (s10 where, s11 what) and goes back.
# PLAN 04 §2.7: "where it cannot extend it ends the block before the sequence's first
# instruction so the sequence opens the next block whole."
UNMAPPED = '''    la t0, fine
    la t1, mid
    srli t1, t1, 12
    slli t1, t1, 10
    ori t1, t1, 1
    sd t1, 16(t0)
    la t0, mid
    la t1, leaves
    srli t1, t1, 12
    slli t1, t1, 10
    ori t1, t1, 1
    sd t1, 0(t0)
    la t0, leaves
    li t1, 0x80000
    li t2, 512
2:  slli t3, t1, 10
    ori t3, t3, 0xcf
    sd t3, 0(t0)
    addi t0, t0, 8
    addi t1, t1, 1
    addi t2, t2, -1
    bnez t2, 2b
    la s10, marked
    addi s10, s10, %d
    la t0, _start
    sub s10, s10, t0
    srli s10, s10, 12
    slli s10, s10, 3
    la t0, leaves
    add s10, s10, t0
    ld s11, 0(s10)
    sd zero, 0(s10)
    la t0, fine
    srli t0, t0, 12
    li t1, -1
    slli t1, t1, 63
    or t0, t0, t1
    csrw satp, t0
    la t0, mapper
    csrw stvec, t0
    li t0, 0x1000
    csrw medeleg, t0
    j 1f
mapper:
    sd s11, 0(s10)
    sfence.vma
    sret
    .balign 4096
fine:
    .quad 0xcf
    .zero 4088
mid:
    .zero 4096
leaves:
    .zero 4096
1:'''

# The supervisor goes on ALIAS above where the program is linked, and waits for the window.  Its
# addresses are taken from where it runs (lla), so that they too are ALIAS above: under the
# second table nothing else of the program is mapped.
ALOFT = '''supervisor:
    lla t0, aloft
    li t1, %d
    add t0, t0, t1
    jr t0
aloft:
    lla x28, flag
    lla x29, opened
    lla t0, depart
    csrw stvec, t0
1:  lw x30, 0(x29)
    beqz x30, 1b''' % ALIAS

# What START's own block goes on to do.  Each of the kernel's threads has its pointer in tp, and
# to write one over another is to switch; the machine mode's root is the one satp holds.
Line = collections.namedtuple('Line', 'asm')
SWITCH = [Line('li tp, -32'), Line('li tp, -16')]
OFF_THE_END = [Line('li t0, 0xc7fffffc'), Line('jr t0')]
REROOT = [Line('li t0, -1'), Line('slli t0, t0, 63'), Line('csrw satp, t0')]
# The supervisor's root is the one in force as it is written: a second table that maps what the
# first does, so that START is still where it was under another root.
AGAIN = [Line('1: auipc t0, %pcrel_hi(again)'), Line('addi t0, t0, %pcrel_lo(1b)'),
         Line('srli t0, t0, 12'), Line('li t1, -1'), Line('slli t1, t1, 63'),
         Line('or t0, t0, t1'), Line('csrw satp, t0')]
SECOND = '''    .balign 4096
again:
    .quad 0xcf, 0, 0x200000cf, 0x200000cf
    .zero 4064'''


class Text:
    """A program's assembly, written block by block: how many instructions there are from each
    label to the end of the block it is in is counted as they are written."""

    def __init__(self, isa):
        self.isa, self.slots = isa, 3 if isa.NAME == 'x86_64' else 6
        self.lines, self.sizes, self.running = [], {}, []
        self.marks = 0

    def at(self, *labels):
        for label in labels:
            self.lines.append(label + ':')
            self.running.append(label)
            self.sizes[label] = 0

    def put(self, insts):
        self.lines += ['    ' + inst.asm for inst in insts]
        for label in self.running:
            self.sizes[label] += len(insts)

    def end(self, insts):
        """The instructions that end the block."""
        self.put(insts)
        self.running = []

    def mark(self, which, middle=None):
        """A marker sequence; `middle` labels the second of its three loads of the magic."""
        first = 'cv_m%d' % self.marks
        self.marks += 1
        self.lines += [first + ':', '    ' + which, first + 'e:']
        for label in self.running:
            self.sizes[label] += self.slots
        if middle:
            self.lines.append('    .set %s, %s + (%se - %s) / 3' % (middle, first, first, first))
            self.running.append(middle)
            self.sizes[middle] = self.slots - self.slots // 3

    def small(self):
        self.put(self.isa.small(self.isa.SCRATCH[0], 1))


def body(t):
    """Three blocks: one that runs into a loop, the loop, and what is behind it up to a jump
    `finish` writes.  Returns the labels of the blocks it runs."""
    t.at('after')
    t.put(t.isa.small(t.isa.COUNTER, TIMES))
    t.at('loop')
    t.small()
    t.end(t.isa.count_down(t.isa.COUNTER, 'loop'))
    t.at('tail')
    t.small()
    return ['after'] + ['loop'] * (TIMES - 1) + ['tail']


def leave(t, bare=False):
    """Out of the last block, past every END: the line the program prints, and its exit."""
    t.end(t.isa.jump('gone'))
    t.at('gone')
    if bare:
        t.lines.append(POWEROFF)
        return
    t.put(t.isa.write_call('said', len(LINE)) + t.isa.exit_process())
    t.lines += ['    .data', 'said:', '    .ascii "%s"' % LINE, '    .balign 16', 'flag:',
                '    .quad 0', 'tid:', '    .quad 0', '    .zero 4096', 'stack:', '    .quad 0']


# PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its
# start, so a window's first entry is a whole block (§8.5)."
# PLAN 02 §8.4: "the block END fired in is recorded whole `[ruling 2026-08-15]`"
def window(t, before=None, bare=False, supervisor=None, then=(), trap=()):
    """START in a block that goes on behind it, with `then`, a loop, and END in a block that
    goes on.  `before` places the START that many bytes ahead of a page's end.  `supervisor`
    is what machine mode does of translation before the program runs as the supervisor.
    `trap` ends END's block with a conditional trap that does not fire: the block ends there,
    and the emulator's translation of it goes on with what is behind."""
    if supervisor:
        t.lines += ['_start:', supervisor, SUPERVISOR]
        t.at('supervisor')
    else:
        t.at('_start')
    if before is not None:
        t.end(t.isa.jump('marked'))
        t.lines += ['    .balign %d' % PAGE, '    .skip %d' % (PAGE - before)]
        t.at('marked')
    t.mark('START_SEQ')
    t.put(then)
    t.small()
    t.end(t.isa.jump('after'))
    blocks = body(t)
    t.mark('END_SEQ')
    t.small()
    if trap:
        t.end(trap)
        t.small()
    leave(t, bare)
    if then is AGAIN:
        t.lines.append(SECOND)
    return blocks


def straight(t):
    """START and END in one block: the window's first block would be the next, and there is
    none."""
    t.at('_start')
    t.mark('START_SEQ')
    t.small()
    t.mark('END_SEQ')
    t.small()
    leave(t)
    return []


# PLAN 03 §T7: "An END with nothing latched: hard failure (02 §8.4). END in an ungated context:
# ignored."
def unlatched(t):
    t.at('_start')
    t.mark('END_SEQ')
    t.small()
    leave(t)


# PLAN 02 §8.4: "START latches its marker's address, and every context mapping those bytes is
# traced (§5.1) until an END closes that window"
def twice(t):
    """A second START inside the window, at an address of its own; one END, where both are
    mapped."""
    t.at('_start')
    t.mark('START_SEQ')
    t.end(t.isa.jump('second'))
    t.at('second')
    t.mark('START_SEQ')
    t.small()
    t.end(t.isa.jump('after'))
    blocks = body(t)
    t.mark('END_SEQ')
    leave(t)
    return ['second'] + blocks


# PLAN 02 §8.4: "a jump into the middle of the sequence is not a marker, and a wrong path never
# fires one"
def entered_late(t):
    """A jump into the middle of a START ahead of the window, and one into the middle of an
    END inside it."""
    t.at('_start')
    t.end(t.isa.jump('late_start'))
    t.mark('START_SEQ', middle='late_start')
    t.small()
    t.end(t.isa.jump('early'))
    t.at('early')
    t.small()
    t.end(t.isa.jump('marked'))
    t.at('marked')
    t.mark('START_SEQ')
    t.end(t.isa.jump('into'))
    t.at('into')
    t.small()
    t.end(t.isa.jump('late_end'))
    t.mark('END_SEQ', middle='late_end')
    t.small()
    t.end(t.isa.jump('after'))
    blocks = body(t)
    t.mark('END_SEQ')
    leave(t)
    return ['into', 'late_end'] + blocks


def wait(t, label):
    """Wait at `label` for the word `flag`, whose address BASE holds."""
    t.lines += [label + ':', '    ' + WAIT[t.isa.NAME] % label]


def spin(t):
    """The second strand's work: one long block, run many times, that is jumped to and says
    behind its first instruction that it runs."""
    t.put(t.isa.number(t.isa.COUNTER, ROUNDS))
    t.end(t.isa.jump('spin'))
    t.at('spin')
    t.small()
    t.lines.append('    ' + SET[t.isa.NAME])
    t.lines.append('    .rept %d' % (LONG - 2))
    t.small()
    t.lines.append('    .endr')
    t.end(t.isa.count_down(t.isa.COUNTER, 'spin'))
    t.sizes['spin'] += LONG - 2


# PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
def threads(t):
    """A thread started inside the window is in a block of thousands of instructions when the
    first one runs END."""
    isa = t.isa
    t.at('_start')
    t.mark('START_SEQ')
    t.end(isa.jump('make'))
    t.at('make')
    t.put(isa.address(isa.BASE, 'flag') + isa.spawn('child', 'stack', 'tid'))
    wait(t, 'ready')
    t.running = []
    t.at('last')
    t.mark('END_SEQ')
    leave(t)
    t.lines += ['    .text', 'child:']
    spin(t)
    t.put(isa.exit_thread())
    return ['spin', 'last']


# PLAN format §4.2a: "The segment close stamps it on the final entry it emits for a context —
# the pending block the close put on the wire at its measured extent."
def held(t):
    """A thread started inside the window runs off the end of the program's code: the block
    it was in has no end a fetch reaches, so its entry there, and every entry of the thread
    behind it, waits for the close.  The handler of its fault says that it runs and turns in
    a block of one instruction, of which a thread stopped between two translation blocks has
    nothing open: its last entry is one the close itself writes.  RISC-V's calls and layout."""
    isa = t.isa
    t.at('_start')
    t.mark('START_SEQ')
    t.end(isa.jump('make'))
    t.at('make')
    t.put(isa.address(isa.BASE, 'flag') + isa.spawn('child', 'stack', 'tid'))
    wait(t, 'ready')
    t.running = []
    t.at('last')
    t.mark('END_SEQ')
    leave(t)
    # rt_sigaction(SIGSEGV, act, 0, 8), and off the end; the handler never returns
    t.lines += ['    .text', 'child:', '    li a7, 134', '    li a0, 11', '    la a1, act',
                '    li a2, 0', '    li a3, 8', '    ecall', '    la t0, edge', '    jr t0',
                'caught:', '    ' + SET[isa.NAME], '    j turn']
    t.at('turn')
    t.end(isa.jump('turn'))
    t.lines += ['    .option push', '    .option norvc', '    .balign %d' % PAGE,
                '    .skip %d' % (PAGE - 8)]
    t.at('edge')
    t.small()
    t.small()
    t.running = []
    t.lines += ['    .option pop', '    .data', '    .balign 8', 'act:', '    .quad caught, 4, 0']
    return ['turn', 'last']


def depart(t, then):
    """The second hart's work: `then`, in the window, and a block that writes a root under
    which START's address holds nothing, so that what it runs behind that is not traced."""
    t.lines += [TRANSLATED, APART, SUPERVISOR, ALOFT]
    t.put(then)
    t.end(t.isa.jump('depart'))
    t.at('depart')
    t.small()
    t.put([Line('csrw satp, t2'), Line('sw x28, 0(x28)')])


def harts(t, then=None):
    """The same of two harts of the bare machine, neither of which ever leaves its machine
    mode: each is a thread of its own.  With `then` the second departs before END runs."""
    t.lines += ['_start:', '    csrr t0, mhartid', '    la x28, flag', '    bnez t0, other']
    t.at('marked')
    t.mark('START_SEQ')
    t.end(t.isa.jump('open'))
    t.lines += ['open:', '    la x29, opened', '    sw x29, 0(x29)']
    wait(t, 'ready')
    t.at('last')
    t.mark('END_SEQ')
    leave(t, bare=True)
    t.lines.append('other:')
    if then is None:
        t.lines += ['    la x29, opened', '1:  lw x30, 0(x29)', '    beqz x30, 1b']
        spin(t)
    else:
        depart(t, then)
    t.lines += ['2:  j 2b', '    .balign 8', 'opened:', '    .quad 0', 'flag:', '    .quad 0']
    return ['spin' if then is None else 'depart', 'last']


# PLAN 02 §5.4: "A core that has the register while the guest left it unprogrammed (a MIPS
# kernel booted without its walker enabled) is refused at the START marker, before any window
# opens."
def unprogrammed(t):
    """START in supervisor mode with translation off: there is no root to carry."""
    t.lines += ['_start:', SUPERVISOR]
    t.at('supervisor')
    t.mark('START_SEQ')
    leave(t, bare=True)


def cases(isa, seq_len):
    """Every program of the ISA."""
    out = []

    def case(name, write, *args, keys='', flags=(), machine=None, **more):
        t = Text(isa)
        blocks = write(t, *args, **more)
        out.append(Case(name, '\n'.join(t.lines) + '\n', t.sizes, blocks, keys, list(flags),
                        machine))
    single = ['-one-insn-per-tb']
    case('window', window)
    case('window-single', window, flags=single)
    case('window-across', window, 12)
    case('window-edge', window, seq_len)
    case('window-all', window, keys=':policy=trace-all')
    case('straight', straight)
    case('straight-single', straight, flags=single)
    case('unlatched', unlatched)
    case('unlatched-all', unlatched, keys=':policy=trace-all')
    case('twice', twice)
    case('twice-single', twice, flags=single)
    case('entered-late', entered_late)
    case('threads', threads)
    case('threads-single', threads, flags=single)
    if isa.NAME == 'mipsel':
        # The stack pointer is not zero, so the trap never fires.
        # PLAN 02 §2: "its family) ends its block like a conditional branch: taken when it
        # fires, not taken when it"
        case('window-trap', window, trap=[Line('teq $0, $29')])
    if isa.NAME == 'riscv64':
        case('held', held)
        case('bare', window, bare=True, machine=1)
        case('bare-rerooted', window, bare=True, then=REROOT, machine=1)
        case('bare-rerooted-below', window, bare=True, supervisor=TRANSLATED, then=AGAIN,
             machine=1)
        case('bare-switched', window, bare=True, supervisor=TRANSLATED, then=SWITCH, machine=1)
        case('bare-unmapped', window, 12, bare=True, supervisor=UNMAPPED % 12, machine=1)
        case('bare-harts', harts, machine=2)
        case('bare-departed', harts, then=SWITCH, machine=2)
        case('bare-unfetched', harts, then=OFF_THE_END, machine=2)
        case('bare-unprogrammed', unprogrammed, machine=1)
    return out


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def sequences(isa, out):
    """The marker macros of the ISA, as the plugin's own header has them, and a sequence's
    length."""
    generator = os.path.join(out, 'system_markers')
    made = build.tool(['c++', '-O1', '-std=c++17', '-I' + PLUGIN_SOURCE, '-o', generator,
                       os.path.join(HERE, 'system_markers.cc')])
    said = build.tool([generator, isa.NAME]) if made.returncode == 0 else made
    if said.returncode != 0:
        raise build.Failure('no marker: %s' % said.stderr.decode(errors='replace')[-300:])
    macros = said.stdout.decode()
    return macros, macros.count('.byte') // 2


# PLAN 02a §10: "Let a plugin setting reach the guest: the environment the guest sees is the
# user's, not the harness's (02 §9.5)."
def traced(cfg, case, macros, base):
    """Build the program and trace it; qemu's exit status."""
    with open(base + '.S', 'w') as f:
        f.write(macros + cfg.isa.PROLOGUE + '    .text\n    .globl _start\n' + case.text)
    link = ['-Wl,-Ttext=0x80000000', '-Wl,-nmagic'] if case.machine else []
    bare = cfg.isa._replace(CC_FLAGS=cfg.isa.CC_FLAGS + link) if link else cfg.isa
    build.link(bare, base + '.S', base + '.elf')
    option = ('%s,outfile=%s,memdata=1,regdata=1,wp=0,trace_window=marker%s'
              % (cfg.plugin, base, case.keys))
    if run.CODECS[cfg.compress][0]:
        option += ',compress=%s' % run.CODECS[cfg.compress][0]
    if case.machine:
        system = os.path.join(os.path.dirname(cfg.qemu), 'qemu-system-' + cfg.isa.NAME)
        command = [system, '-M', 'virt', '-bios', 'none', '-m', '128M', '-smp',
                   str(case.machine), '-display', 'none', '-monitor', 'none', '-serial', 'none',
                   '-plugin', option, '-kernel', base + '.elf']
    else:
        command = [cfg.qemu, '-seed', str(cfg.seed), '-pid', str(PID)] + case.flags + [
            '-plugin', option, base + '.elf']
    with open(base + '.stderr', 'wb') as err:
        return run.into(base + '.stdout', command, cfg, stderr=err, env={})


class Body:
    """One pass over a decoded trace: its first entries, and for each thread its last entry,
    how many of its entries end it, and whether its register file came ahead of them all."""

    def __init__(self, path):
        self.start, self.first, self.last = {}, [], {}
        self.entries, self.ended = 0, None
        self.ends, self.filed = collections.Counter(), {}
        self.partial = collections.Counter()    # thread: entries that are not a whole block
        self.whole = {}                         # thread: whether its last entry is one
        self.ranges = set()                     # (block's PC, range) of the entries, each once
        for row in rows(path):
            if row[0] == 'template':
                self.start[row[1]] = (int(row[2], 16), int(row[3]))
            elif row[0] == 'regfile':
                self.filed.setdefault(int(row[1]), int(row[1]) not in self.last)
            elif row[0] == 'entry':
                self.entry(row)
            elif row[0] == 'end':
                self.ended = int(row[1])

    def entry(self, row):
        pc, size = self.start.get(row[2], (None, 0))
        thread, ran, end = int(row[3]), (int(row[5]), int(row[6])), ENDS in row[7].split(',')
        self.entries += 1
        self.last[thread] = (pc, ran, end)
        self.ends[thread] += end
        self.partial[thread] += ran != (0, size)
        self.whole[thread] = ran == (0, size)
        if len(self.ranges) < PAGE:
            self.ranges.add((pc, ran))
        if len(self.first) < SHOWN:
            self.first.append((pc, ran))


def named(where, entries):
    """Entries as text, by the program's labels."""
    names = {pc: name for name, pc in where.items() if not name.startswith('cv_')}
    return ' '.join('%s[%d,%d)' % ((names.get(pc, pc),) + ran) for pc, ran in entries)


# PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
# PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
def strands(report, r, count, ender):
    """What holds of the threads of every window that END closes.  The close ends a thread on
    the entry it writes for it: the block END ran in, which begins at `ender`, and what another
    thread had run of a block when it was stopped.  A thread whose last block was whole, and
    written before the close, has no entry left for the mark; nothing of a thread follows its
    end."""
    report.hold('register files', len(r.last) == count and
                all(r.filed.get(thread) for thread in r.last),
                '%d threads of %d, their files ahead of their entries: %s'
                % (len(r.last), count, dict(sorted(r.filed.items()))))
    report.hold('thread ends', len(r.last) == count and
                all(r.ends[thread] == end and (end or (r.whole[thread] and pc != ender))
                    for thread, (pc, _, end) in r.last.items()),
                'for each thread, whether its last entry ends it, how many of its entries do, '
                'and whether its last is a whole block: %s'
                % {thread: (last[2], r.ends[thread], r.whole[thread])
                   for thread, last in r.last.items()})


def ordered(report, case, where, r):
    """A window one thread ran: the trace is the blocks from the START's next to the END's,
    each whole."""
    want = [(where[label], (0, case.sizes[label])) for label in case.blocks]
    report.hold('blocks', r.first == want and r.entries == len(want),
                '%d entries: %s; the program ran: %s'
                % (r.entries, named(where, r.first[:12]), named(where, want)))
    if want:
        strands(report, r, 1, want[-1][0])


# PLAN 02 §0: "an entry is emitted when execution leaves the block, at the range that ran, and
# the block itself never changes."
def together(report, case, where, r):
    """A window two threads ran: one is in its long block where the other's END closes it.  The
    emulator stops it at the end of a translation block: inside the long block, whose entry the
    close then writes at the range that ran, or between two runs of it, where the thread has
    nothing open and its last entry is the whole block, written before the close."""
    spun, last = (where[label] for label in case.blocks)
    size = case.sizes[case.blocks[0]]
    ending = {pc: (thread, ran) for thread, (pc, ran, _) in r.last.items()}
    thread, ran = ending.get(spun, (None, (0, 0)))
    report.hold('the other thread', ran[0] == 0 < ran[1] <= size and
                r.partial[thread] == (ran[1] < size),
                'its last entry is [%d,%d) of its block of %d; %d of its entries are not whole'
                % (ran + (size, r.partial[thread])))
    whole = (0, case.sizes[case.blocks[1]])
    report.hold('blocks', ending.get(last, (None, None))[1] == whole,
                'the thread that ran END ends with its block: %s'
                % named(where, [(pc, ran) for pc, (_, ran) in sorted(ending.items())]))
    strands(report, r, 2, last)


# PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
def departed(report, case, where, r):
    """A window whose second hart left it between two blocks: what it ran last inside is still
    held at END, behind a switch whose thread is not known or a block whose rest no fetch
    reached, and ends its thread there."""
    left, last = (where[label] for label in case.blocks)
    ending = {pc: (ran, end) for pc, ran, end in r.last.values()}
    ran, end = ending.get(left + ALIAS, ((0, 0), False))
    report.hold('the departed hart', ran[0] == 0 < ran[1] and end,
                'its last entry is [%d,%d) of the block it left in, and ends its thread: %s'
                % (ran + (end,)))
    whole = (0, case.sizes[case.blocks[1]])
    report.hold('blocks', ending.get(last) == (whole, True),
                'the thread that ran END ends with its block: %s'
                % named(where, [(pc, ran) for pc, (ran, _) in sorted(ending.items())]))


# PLAN format §4.2a: "The segment close stamps it on the final entry it emits for a context —
# the pending block the close put on the wire at its measured extent."
def held_back(report, case, where, r):
    """A window whose second thread ran off the end of the code: the two instructions it ran
    there are an entry, and its last entry, a whole block that waited behind that one for the
    close, ends its thread."""
    turn, last = (where[label] for label in case.blocks)
    ending = {pc: (ran, end) for pc, ran, end in r.last.values()}
    ran, end = ending.get(turn, ((0, 0), False))
    off = (where['edge'], (0, 2)) in r.ranges
    report.hold('the thread held back', off and ran == (0, 1) and end,
                'it ran two instructions off the code\'s end: %s; its last entry is [%d,%d) of '
                'its block of one, and ends its thread: %s' % (off, ran[0], ran[1], end))
    whole = (0, case.sizes[case.blocks[1]])
    report.hold('blocks', ending.get(last) == (whole, True),
                'the thread that ran END ends with its block: %s'
                % named(where, [(pc, ran) for pc, (ran, _) in sorted(ending.items())]))
    strands(report, r, 2, last)


def said(path, most=400):
    with open(path, 'rb') as f:
        return f.read(most)


# PLAN 02 §5.4: "is refused at the START marker, before any window opens."
def refused(report, case, status, base):
    """A run that must fail, naming the marker, and leave no trace."""
    text = said(base + '.stderr').decode(errors='replace').strip()
    marker = 'END' if 'unlatched' in case.name else 'START'
    report.hold('refusal', status > 0 and marker in text,
                'exit %d; %s' % (status, text or 'nothing said'))
    report.hold('no trace', not os.path.exists(base + '.cst') and not said(base + '.stdout'),
                'no container, and the program did not go on')


# PLAN 01 §3.7: "A detected correct-path END finalizes and terminates. An END that closes no
# window is a trace-invalidating defect, not a benign no-op."
def check(cfg, case, macros, out, report):
    base = os.path.join(out, case.name)
    report.program = case.name
    status = traced(cfg, case, macros, base)
    if case.blocks is None:
        refused(report, case, status, base)
        return
    text = said(base + '.stdout') + said(base + '.stderr')
    report.hold('ended at END', status == 0 and not text,
                'exit %d, and nothing said behind the END: %r' % (status, text))
    if not os.path.exists(base + '.cst'):
        report.hold('container', False, 'the run wrote no trace')
        return
    read = run.decode(cfg, base + '.cst', base + '.tsv')
    r = Body(base + '.tsv')
    audited = run.audit(cfg, base + '.cst', base + '.audit')
    report.hold('container', read == 0 and audited == 0 and r.ended == r.entries,
                'cst_decode exit %d, cst_audit exit %d, END counts %s of %d entries'
                % (read, audited, r.ended, r.entries))
    where = build.symbols(cfg.isa, base + '.elf')
    judge = {'spin': together, 'depart': departed, 'turn': held_back}.get(
        case.blocks[0] if case.blocks else None, ordered)
    judge(report, case, where, r)


def config(args):
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    isa = importlib.import_module('.' + args.isa, __package__)
    names = ('NAME', 'TOOL', 'CC_FLAGS', 'PROLOGUE', 'SCRATCH', 'BASE', 'COUNTER', 'small',
             'number', 'address', 'count_down', 'jump', 'spawn', 'write_call', 'exit_process',
             'exit_thread')
    parts = collections.namedtuple('Parts', names)(*(getattr(isa, name) for name in names))
    return run.Config(parts, 1, os.path.join(args.build_dir, 'qemu-' + args.isa),
                      os.path.join(plugins, 'libchampsim_tracer.so'),
                      os.path.join(plugins, 'cst_decode'), os.path.join(plugins, 'cst_audit'),
                      args.compress, args.timeout)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.markers')
    parser.add_argument('--isa', required=True, choices=ISAS)
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=300, help='seconds a run may take')
    args = parser.parse_args()
    report = cells.Report()
    try:
        cfg = config(args)
        os.makedirs(args.out)
        macros, seq_len = sequences(cfg.isa, args.out)
        for case in cases(cfg.isa, seq_len):
            check(cfg, case, macros, args.out, report)
    except (build.Failure, OSError) as problem:
        print('[markers] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[markers] %s: %d held, %d failed' % (args.isa, report.held, report.failed))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
