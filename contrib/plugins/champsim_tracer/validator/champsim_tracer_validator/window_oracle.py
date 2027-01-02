#
# ChampSim Tracer validator: where a window lies, by the BBV plugin's count
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The BBV plugin adds a translation block's instructions to its count as the block is entered.  A
# window opens at the first block whose addition passes its start, where that block begins one of
# the program's, and ends with the block of the program's the addition that reaches its stop is
# in.  What is read of a trace here is a window's or a small program's, and is held; it is decoded
# a row at a time.
# PLAN 02 §8.2: "The position counts correct-path instructions exactly as the BBV plugin counts
# them, never wrong-path ones"

import collections

from .trace import Trace, outcome

LOOPING = 'BRANCH_REP'                  # an iteration of a bulk-memory instruction
TRAP = 'BRANCH_SYSCALL'                 # a system call or trap: not taken where it did not fire

# One entry of a body: what it is and did (`key`), the PC of its first instruction, the
# instructions of its thread ahead of it, how many it has, whether another iteration of its one
# instruction follows, and its thread.
Entry = collections.namedtuple('Entry', 'key pc at n loops thread')

# One block the BBV plugin counted: the count ahead of it, its instructions, whether the
# program's block it is in goes on behind it, and whether it is an iteration another follows.
Counted = collections.namedtuple('Counted', 'at n long loops')

# A window's stretch of the whole run: the numbers of its first and last entries, and the
# instructions it holds ahead of the first behind its warmup.
Want = collections.namedtuple('Want', 'first last boundary')


def counts(path):
    """The instructions of each block a thread entered, as the BBV plugin wrote them with an
    interval of one: a line a block."""
    with open(path) as f:
        return [sum(int(pair.split(':')[2]) for pair in line[1:].split()) for line in f]


def stats(base):
    """The lines of a trace's sidecar as {name: what it says}."""
    try:
        with open(base + '.stats.log') as f:
            return dict(line.rstrip('\n').split(' ', 1) for line in f)
    except FileNotFoundError:
        return {}


class Read(Trace):
    """A decoded trace with its entries held."""

    def __init__(self, path, counter=None):
        super().__init__(path)
        self.entries, self.ends_at, self.values = [], [], []
        self.steered = 0                    # the entries of a program that end in a fetch decision
        self.whole = {}                     # thread -> whether its first entry is a whole block
        at, run, now = collections.Counter(), [], {}
        for x in self.executed():
            if run and run[-1].entry.seq != x.entry.seq:
                self.add(run, at, now, counter)
                run = []
            run.append(x)
        if run:
            self.add(run, at, now, counter)

    def add(self, run, at, now, counter):
        entry, last = run[0].entry, run[-1]
        went = outcome(last) if last.branch == LOOPING else None
        # PLAN 02 §6.2: "fired: the fall-through; not fired: the handler from kernel code, none
        # from user code"
        self.steered += any(x.branch not in (LOOPING, 'BRANCH_NONE') and
                            not (x.branch == TRAP and outcome(x) and not outcome(x)[0])
                            for x in run)
        key = (run[0].pc, entry.start, entry.stop,
               hash(tuple((x.pc, tuple(sorted(x.fields.items()))) for x in run)))
        if 'CST_BB_FLAG_THREAD_END' in entry.flags:
            self.ends_at.append(len(self.entries))
        self.whole.setdefault(entry.thread, (entry.start, entry.stop) == (0, entry.size))
        self.values.append(now.get(entry.thread))
        self.entries.append(Entry(key, run[0].pc, at[entry.thread], len(run),
                                  bool(went and went[0]), entry.thread))
        at[entry.thread] += len(run)
        for x in run:
            for k, name in enumerate(x.dsts):
                if name == counter and ('DST_REG', k) in x.fields:
                    now[entry.thread] = x.fields[('DST_REG', k)]

    @property
    def filed(self):
        """Whether every thread's register file is ahead of its entries."""
        return bool(self.whole) and all(self.regfile_first.get(t) for t in self.whole)


class Oracle:
    """The program traced whole beside the BBV plugin's count of it."""

    def __init__(self, whole, line, symbols, counter):
        self.entries, self.symbols, self.counter = whole.entries, symbols, counter
        self.values, self.line = whole.values, line
        self.total = sum(entry.n for entry in self.entries)
        self.starts = {entry.at: k for k, entry in enumerate(self.entries)}
        # the count's blocks, and how many of them begin inside one of the program's
        position, self.blocks = 0, []
        for n in line:
            k = self.starts.get(position)
            self.blocks.append(Counted(position, n, position + n not in self.starts,
                                       k is not None and self.entries[k].loops))
            position += n
        self.split = sum(block.long for block in self.blocks[:-1])

    def held(self, k):
        """What the program's loop counter holds ahead of entry `k`."""
        return self.values[k]

    def find(self, entries):
        """The instruction of the run at which a trace's entries begin, or none."""
        keys = [entry.key for entry in entries[:40]]
        return next((entry.at for k, entry in enumerate(self.entries)
                     if keys and [e.key for e in self.entries[k:k + len(keys)]] == keys), None)

    def inside(self, name):
        """The entries that begin a block of a function's."""
        low, high = self.symbols[name], self.symbols[name + '_end']
        return [k for k, entry in enumerate(self.entries) if low <= entry.pc < high]

    # PLAN 03 §T7: "with `c` the count before the tick and `c' = c + n`"
    # PLAN format §5.2: "a window never ends part-way through one architectural instruction's
    # iterations"
    def window(self, start, stop, position=None):
        """The stretch of the window that starts past `start` and stops at `stop` (none: the
        program's exit), with its SimPoint at `position`."""
        first = last = boundary = None
        before = 0
        for n in self.line:
            after = before + n
            k = self.starts.get(before)
            if first is None and k is not None and after > start:
                first = k
            if first is not None and boundary is None and k is not None and \
                    position is not None and after > position and \
                    not (k > first and self.entries[k - 1].loops):
                boundary = self.entries[k].at - self.entries[first].at
            if first is not None and stop is not None and after >= stop:
                last = max(k for k in range(first, len(self.entries))
                           if self.entries[k].at <= before)
                break
            before = after
        if first is None:
            return Want(0, -1, 0)
        last = len(self.entries) - 1 if last is None else last
        while self.entries[last].loops:
            last += 1
        return Want(first, last, boundary or 0)
