#
# ChampSim Tracer validator: a program's threads in user mode and in system mode
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.threads_system --isa ISA --build-dir DIR
#       --kernel IMAGE --root DIR -o OUT
#
# One program of five threads is traced from its START to its END twice: under the user-mode
# emulator, where a thread of the trace is a thread of the program by the emulator's own word,
# and as the marked program of a Linux guest on one processor and on two, where the tracer tells
# the threads apart itself.  Each thread of the user-mode trace is to have one thread of the
# system-mode trace that is it: every instruction the program's thread ran at user privilege, in
# its order, from its first to its last, under one id that holds no other thread's.  What a
# thread does while it waits for another is the one work the two runs may differ in, and is left
# out of what is compared.  OUT must not exist.  Exit status: 0 every cell held; 1 a cell
# failed; 2 the cells could not run.
# PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is claimed."
# PLAN 02 §8.2: "so a system-mode region covers the same user instructions a user-mode run of the
# program would `[01 §3.7]`."

import argparse
import bisect
import collections
import hashlib
import importlib
import os
import subprocess
import sys

from . import build, cells, markers, run
from .machine import SEGV
from .markers import Text
from .signals import ACTION, OPEN, PROTECT
from .system_isa import TARGETS
from .trace import Trace
from .window_program import EXIT, LINE, NAP, OWN_EXIT, SLEEP, TOUCH, YIELD, link
from .windows import Setup, read, traced
from .windows_system import ENDLESS, Boot, closed, pack, started

FAULT = 'fault'
SPAN = 65536                            # a stack, and the page shut: a page of any guest's
# The program's threads, each the next one's starter: its name, the instructions of a turn of
# its loop beside what the turn does, its turns, and what a turn does: nothing, a call the
# kernel answers at once, a sleep the kernel wakes it from, or a read of a page shut, whose
# signal's handler opens the page.
# PLAN 02 §3.4: "`sigreturn` restores the interrupted state. Both are the OS's doing."
CREW = (('main', 29, 40000, None), ('spins', 23, 60000, None), ('yields', 31, 3000, YIELD),
        ('sleeps', 37, 60, SLEEP), ('faults', 19, 40, FAULT))
NAMES = [name for name, *_ in CREW]
TURNS = {name: turns for name, _, turns, _ in CREW}
BOOTS = (Boot('crew', 'crew', 1, (), ENDLESS, '', 'END'),
         Boot('crew2', 'crew', 2, (), ENDLESS, '', 'END'))
BACK = 3                                # the times a thread is to go on behind another


def turn(t, name, size, does):
    """One turn of a thread's loop."""
    isa = t.isa
    if does == FAULT:
        t.put(isa.system(PROTECT, 'shut', 4096, 0) + isa.address(isa.POINTER, 'shut') +
              isa.load_pointer(isa.SCRATCH[0], isa.POINTER, 0))
    elif does:
        t.lines.append('    ' + does[isa.NAME])
    last = isa.count_down(isa.COUNTER, 'turn_' + name)
    for _ in range(size - len(last)):
        t.small()
    t.end(last)


def thread(t, k):
    """A thread's code: it starts the next thread, turns in its loop, waits until the thread
    it started has exited, and exits; the first runs START ahead of all that and END behind."""
    isa, (name, size, turns, does) = t.isa, CREW[k]
    after = NAMES[k + 1] if k + 1 < len(NAMES) else None
    t.at(*(('crew_' + name,) if k else ('_start', '__start', 'crew_' + name)))
    if not k:
        t.lines.append('    ' + TOUCH[isa.NAME])
        t.put(isa.system(ACTION, SEGV, 'act', 0, isa.SIGSET))
        t.mark('START_SEQ')
    t.small()
    if after:
        t.at('spawn_' + name)
        t.put(isa.spawn('crew_' + after, 'stack_' + after, 'tid_' + after))
        t.at('spawned_' + name)
    t.put(isa.number(isa.COUNTER, turns))
    t.end(isa.jump('turn_' + name))
    t.at('turn_' + name)
    turn(t, name, size, does)
    if after:
        t.at('wait_' + name)
        t.end(isa.join('tid_' + after, 'wait_' + name))
    t.at('out_' + name)
    if k:
        t.end(isa.exit_thread())
    else:
        # END's block ends with a jump, which is no event of the machine's
        t.mark('END_SEQ')
        t.end(isa.jump('gone_' + name))
    t.at('gone_' + name)
    if not k:
        t.put(isa.write_call('said', len(LINE)))
        t.lines.append('    ' + EXIT[isa.NAME] % OWN_EXIT)


# PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
# address space enter or leave the kernel at the same stack pointer"
def crew(isa):
    """The program."""
    t = Text(isa)
    for k in range(len(CREW)):
        thread(t, k)
    t.at('caught')
    t.end(isa.signal_entry() + isa.system(PROTECT, 'shut', 4096, OPEN))
    t.at('back')
    t.end(isa.signal_return(SEGV))
    t.at('crew_end')
    t.small()
    word = '.long' if isa.NAME == 'mipsel' else '.quad'
    t.lines += ['    .data', '    .balign 4096', 'buffer:', '    .zero 4096', 'said:',
                '    .ascii "%s"' % LINE, '    .balign 16', 'nap:', '    %s 0, %d' % (word, NAP),
                '    .balign 8', 'act:'] + isa.sigaction(SEGV, 'caught')
    for name in NAMES[1:] + ['side']:
        t.lines += ['    .balign 16', 'tid_%s:' % name, '    .quad 0', '    .zero %d' % SPAN,
                    'stack_%s:' % name, '    .quad 0, 0']
    # the stack a handler computes on, where the ISA's handlers have one
    t.lines += ['    .set cv_side, stack_side', '    .balign %d' % SPAN, 'shut:',
                '    .zero %d' % SPAN]
    return '\n'.join(t.lines) + '\n'


def layout(where):
    """The program's text in pieces, [(address, thread, kind)] in order: a thread's `own`
    code, the code it `wait`s in, and the code it starts the next thread with, which the
    thread started runs the end of."""
    pieces = []
    for k, name in enumerate(NAMES):
        pieces.append((where['crew_' + name], name, 'own'))
        if k + 1 < len(NAMES):
            pieces += [(where['spawn_' + name], name, 'spawn'),
                       (where['spawned_' + name], name, 'own'),
                       (where['wait_' + name], name, 'wait'), (where['out_' + name], name, 'own')]
    pieces += [(where['caught'], NAMES[-1], 'own'), (where['crew_end'], None, None)]
    return sorted(pieces, key=lambda piece: piece[0])


class Strand:
    """What one id of a trace ran of the program."""

    def __init__(self):
        self.own = collections.Counter()    # thread -> the instructions of its own code
        self.turns = collections.Counter()  # thread -> the turns of its loop begun
        self.n, self.first, self.last = 0, None, None
        self.sum = hashlib.blake2b(digest_size=16)

    def ran(self, pc, name, kind, head):
        if kind != 'spawn':
            self.own[name] += 1
        if head:
            self.turns[name] += 1
        if kind != 'wait':
            self.n += 1
            self.sum.update(pc.to_bytes(8, 'little'))
            self.first = pc if self.first is None else self.first
            self.last = pc

    def whole(self):
        return self.n, self.sum.hexdigest(), self.first, self.last


# PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is claimed."
def strands(path, pieces, heads):
    """({id: its Strand}, how often an id went on behind another's instructions) of a trace's
    instructions that are the program's: kernel code lies nowhere the program's does."""
    starts, found, before, back = [piece[0] for piece in pieces], {}, None, 0
    for x in Trace(path).executed():
        k = bisect.bisect_right(starts, x.pc) - 1 if x.pc is not None else -1
        if k < 0 or pieces[k][1] is None:
            continue
        mine = x.entry.thread
        back += before is not None and before != mine and mine in found
        found.setdefault(mine, Strand()).ran(x.pc, pieces[k][1], pieces[k][2], x.pc in heads)
        before = mine
    return found, back


def told(found):
    """({thread: the ids that ran its own code}, {id: the threads whose own code it ran})."""
    ids = {name: [] for name in NAMES}
    for mine, strand in found.items():
        for name in strand.own:
            ids[name].append(mine)
    return ids, {mine: sorted(strand.own) for mine, strand in found.items()}


# PLAN 02 §5.2: "Splitting one thread in two is the lesser error; two live threads under one id
# is never acceptable."
def apart(report, mode, found):
    """The cell that the ids of a trace are the program's threads, one each: a thread under
    two ids is split, and two under one are merged.  {thread: its Strand} where it holds."""
    ids, threads = told(found)
    split = {name: have for name, have in ids.items() if len(have) != 1}
    merged = {mine: names for mine, names in threads.items() if len(names) != 1}
    report.hold('%s: a thread, an id' % mode, len(found) == len(NAMES) and not split and
                not merged, '%d ids run the program\'s %d threads; threads not under one id: '
                '%s; ids not of one thread: %s' % (len(found), len(NAMES), split, merged))
    return None if split or merged else {name: found[have[0]] for name, have in ids.items()}


def whole(report, where, user, system):
    """The cells that each thread of the user-mode trace is one of the system-mode trace's,
    whole: the same instructions in the same order outside its wait, every turn of its loop,
    and its last where the thread ends."""
    differ, short, cut = [], [], []
    for name in NAMES:
        ours, theirs = user[name], system[name]
        if ours.whole() != theirs.whole():
            differ.append((name, ours.whole()[0], theirs.whole()[0]))
        if not ours.turns[name] == theirs.turns[name] == TURNS[name]:
            short.append((name, ours.turns[name], theirs.turns[name], TURNS[name]))
        ends = range(where['out_' + name], where['gone_' + name])
        if ours.last not in ends or theirs.last not in ends:
            cut.append((name, ours.last, theirs.last))
    report.hold('the same thread', not differ, 'threads whose instructions differ, with how '
                'many each mode has: %s, of %d threads' % (differ, len(NAMES)))
    report.hold('every turn', not short, 'threads whose loop turns (user, system, the '
                'program\'s) differ: %s' % short)
    report.hold('to its end', not cut, 'threads whose last instruction is not their end\'s '
                '(user, system): %s' % cut)


def judged(at, case, status, said, where, user):
    """The cells of one boot against the user-mode trace's threads."""
    report = at.report
    report.program = case.name
    raised = [line.strip() for line in said.splitlines() if 'ALERT' in line]
    report.hold('ended', status == 0 and not raised,
                'exit %s; %d alerts %s' % (status, len(raised), raised[:2]))
    closed(at, case.name, case.close)
    if read(at, case.name) is None:
        report.hold('trace', False, 'the boot left no trace that decodes and audits')
        return
    pieces = layout(where)
    found, back = strands(os.path.join(at.out, case.name + '.tsv'), pieces,
                          {where['turn_' + name] for name in NAMES})
    # A thread never taken from its processor shows nothing of how the tracer tells threads
    # apart: the boot is no subject unless they went on behind one another.
    report.hold('interleaved', back >= BACK,
                'a thread went on behind another\'s instructions %d times, of %d' % (back, BACK))
    system = apart(report, 'system mode', found)
    if user is None or system is None:
        report.hold('the same thread', False, 'the threads of a mode are not told apart')
        return
    whole(report, where, user, system)


def alone(at, elf, where):
    """The program traced in user mode; {thread: its Strand}, or none."""
    at.report.program = 'crew in user mode'
    status, _, said, wrong = traced(at, elf, 'crew-user', 'marker:simulation=%d' % ENDLESS)
    at.report.hold('ended', status == 0 and not said, 'exit %d; the program printed %r, the '
                   'run %r' % (status, said, wrong[:200]))
    if read(at, 'crew-user') is None:
        at.report.hold('trace', False, 'the run left no trace that decodes and audits')
        return None
    found, _ = strands(os.path.join(at.out, 'crew-user.tsv'), layout(where),
                       {where['turn_' + name] for name in NAMES})
    return apart(at.report, 'user mode', found)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.threads_system')
    parser.add_argument('--isa', required=True, choices=sorted(TARGETS))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--kernel', required=True)
    parser.add_argument('--root', required=True, help='the root directory the program joins')
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=1800, help='seconds a run may take')
    args = parser.parse_args()
    report, target = cells.Report(), TARGETS[args.isa]
    try:
        cfg = markers.config(args)
        cfg = cfg._replace(isa=importlib.import_module('.' + args.isa, __package__))
        os.makedirs(args.out)
        at = Setup(cfg, args.out, markers.sequences(cfg.isa, args.out)[0], report)
        elf = os.path.join(args.out, 'window_crew')
        link(cfg.isa, at.macros + crew(cfg.isa), elf)
        where = build.symbols(cfg.isa, elf)
        user = alone(at, elf, where)
        initrd = pack(args, {'crew': elf})
        for case in BOOTS:
            if case.processors <= target.processors:
                status, said = started(args, at, target, initrd, case)
                judged(at, case, status, said, where, user)
    except (build.Failure, OSError, subprocess.SubprocessError) as problem:
        print('[threads_system] cannot run: %s' % problem, file=sys.stderr)
        return 2
    print('[threads_system] %s: %d held, %d failed' % (args.isa, report.held, report.failed))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
