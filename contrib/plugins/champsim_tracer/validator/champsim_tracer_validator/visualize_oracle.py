#
# ChampSim Tracer validator: what cst_visualize is to draw, counted a second time
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The metrics of the visualizer, computed from the rows of `cst_decode --format=tsv` by the
# definitions its page states, with none of the tool's code.  The decoded trace is read a row
# at a time and an entry is held only while its rows arrive; what is kept is the dictionary,
# the models' state and one number per bin.
# PLAN 04 §4.2: "**`cst_visualize`** (new): the metrics of the golden's
# `visualizer.rst`."
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."

import collections
import math
import re

from .trace import MASK, rows

NAN = float('nan')
HISTORY, BTB, WAYS, SETS, LINE, PAGE, WINDOW, ROB = (0, 8, 16), (256, 1024, 4096), \
    (1, 2, 4, 8), 64, 64, 4096, 100000, 256
SIDE = ('REG_FLAGS', 'REG_PC', 'REG_ZERO')
COND, CALL, RETURN, SYSTEM = ('CST_INSN_FLAG_' + n for n in ('BRANCH_COND', 'CALL', 'RETURN',
                                                             'SYSTEM'))
NO_FETCH, FETCH_STOP = 'CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL', 'CST_BB_FLAG_TRANSLATION_UNAVAIL'

Insn = collections.namedtuple('Insn', 'pc opcode branch flags srcs dsts')
# One block of an entry: its template, the range that ran, its flags by name and what each
# instruction of the range carried.
Block = collections.namedtuple('Block', 'template lo hi flags seen')
Entry = collections.namedtuple('Entry', 'cp thread space depth wp')


class Seen:
    """What one executed instruction carried: its accesses by slot and its branch outcome."""
    __slots__ = ('count', 'slots', 'taken', 'target')

    def __init__(self):
        self.count, self.slots = {'LOAD': 0, 'STORE': 0}, {'LOAD': {}, 'STORE': {}}
        self.taken = self.target = None

    def accesses(self, way):
        """[address, size, physical page] of each load or each store, in slot order."""
        return [self.slots[way].get(k, [0, 0, None]) for k in range(self.count[way])]

    def both(self):
        return self.accesses('LOAD') + self.accesses('STORE')

    def cell(self, pc, field, slot, value):
        """One field of the instruction, its PC, slot and value as the decoder printed them."""
        way, _, what = field.partition('_')
        if way == 'N' and what in ('LOADS', 'STORES'):
            self.count[what[:-1]] = int(value, 16)
        elif way in self.slots and what in ('ADDR', 'SIZE', 'PPAGE'):
            held = self.slots[way].setdefault(int(slot), [0, 0, None])
            held[('ADDR', 'SIZE', 'PPAGE').index(what)] = int(value, 16)
        elif field == 'BRANCH_TAKEN':
            self.taken = int(value, 16) != 0
        elif field == 'BRANCH_TARGET':
            # PLAN 03 §T9: "`BRANCH_TAKEN`, `BRANCH_TARGET` (target − terminator pc) on the
            # terminator's position"
            self.target = (int(pc, 16) + int(value, 16)) & MASK


class Book:
    """The dictionary and the header of a decoded trace."""

    def __init__(self):
        self.insns, self.sizes, self.header, self.names = {}, {}, {}, set()

    def terminator(self, template):
        """The index of a template's first instruction with a branch type; -1 with none."""
        for index, insn in enumerate(self.insns[template]):
            if insn.branch != 'BRANCH_NONE':
                return index
        return -1

    def outcome(self, block):
        """(The terminator, what it carried) of a block whose range holds a terminator with an
        outcome; else (None, None)."""
        index = self.terminator(block.template)
        seen = block.seen.get(index) if block.lo <= index < block.hi else None
        if seen is None or (seen.taken is None and seen.target is None):
            return None, None
        return self.insns[block.template][index], seen

    def conditional(self, block):
        insn, seen = self.outcome(block)
        return (insn, seen) if insn and COND in insn.flags else (None, None)


def named(text):
    return [name for name in text.split(',') if name]


# PLAN 02 §0: "Entries are recorded in commit order within each thread, with each block's
# wrong path attached to the entry that retired its terminator."
def body(path, book):
    """The body of a decoded trace in its order: ('entry', Entry), and the thread and device
    rows as (kind, row).  The dictionary and the header are left in `book`."""
    entry, blocks = None, {}
    for row in rows(path):
        kind = row[0]
        if kind == 'cell':
            block = blocks[int(row[2])]
            if block.lo <= int(row[3]) < block.hi:
                block.seen.setdefault(int(row[3]), Seen()).cell(row[4], row[5], row[6], row[7])
        elif kind == 'wpblock':
            blocks[int(row[2])] = Block(int(row[3]), int(row[4]), int(row[5]), named(row[6]), {})
            entry.wp.append(blocks[int(row[2])])
        elif kind in ('entry', 'thread', 'devio_start', 'devio_stop', 'end'):
            if entry:
                yield 'entry', entry
            entry = None
            if kind == 'entry':
                cp = Block(int(row[2]), int(row[5]), int(row[6]), named(row[7]), {})
                entry, blocks = Entry(cp, int(row[3]), int(row[4]), int(row[8]), []), {-1: cp}
            elif kind != 'end':
                yield kind, row
        elif kind == 'insn':
            book.insns[int(row[1])].append(Insn(int(row[3], 16), row[4], row[5], named(row[7]),
                                                named(row[8]), named(row[9])))
        elif kind == 'template':
            book.insns[int(row[1])], book.sizes[int(row[1])] = [], int(row[3])
        elif kind == 'header':
            book.header[row[1]] = row[2] if len(row) > 2 else ''
        elif kind == 'map':
            book.names.add(row[3])


# --- the models, each as its page states it -----------------------------------------------------
# PLAN 01 §1: "predictor, no BTB, no replacement policy. Those belong to the consumer's"

class Gshare:
    """Two-bit counters, weakly not-taken at first, indexed by the branch PC folded on itself
    and with `history` bits of global history."""

    def __init__(self, history, bits=14):
        self.table, self.mask, self.history, self.ghr = {}, (1 << bits) - 1, history, 0

    def index(self, pc, ghr):
        return ((pc ^ (pc >> 2) ^ (pc >> 17)) ^ (ghr & ((1 << self.history) - 1))) & self.mask

    def predict(self, pc, ghr=None):
        return self.table.get(self.index(pc, self.ghr if ghr is None else ghr), 1) >= 2

    def update(self, pc, taken):
        at = self.index(pc, self.ghr)
        self.table[at] = min(self.table.get(at, 1) + 1, 3) if taken \
            else max(self.table.get(at, 1) - 1, 0)
        self.ghr = (self.ghr << 1 | taken) & MASK


class Btb:
    """`size` branches with their last targets, the least recently used one out."""

    def __init__(self, size):
        self.size, self.held = size, collections.OrderedDict()

    def access(self, pc, target):
        hit = self.held.get(pc, -1) == target
        if pc in self.held:
            del self.held[pc]
        elif len(self.held) == self.size:
            self.held.popitem(last=False)
        self.held[pc] = target
        return hit


class Cache:
    """SETS sets of `ways` lines, the least recently used line of a set out."""

    def __init__(self, ways):
        self.ways, self.sets = ways, collections.defaultdict(collections.OrderedDict)

    def access(self, line):
        held = self.sets[line[1] % SETS]
        if line in held:
            held.move_to_end(line)
            return True
        if len(held) == self.ways:
            held.popitem(last=False)
        held[line] = True
        return False


class Sliding:
    """The keys touched in the last `window` instructions."""

    def __init__(self, window=WINDOW):
        self.window, self.last, self.queue = window, {}, collections.deque()

    def touch(self, key, pos):
        self.expire(pos)
        if self.last.get(key) != pos:
            self.last[key] = pos
            self.queue.append((pos, key))

    def expire(self, pos):
        while self.queue and self.queue[0][0] + self.window <= pos:
            at, key = self.queue.popleft()
            if self.last.get(key) == at:
                del self.last[key]


class Reuse:
    """The distinct lines touched since a line's previous touch, -1 at its first: a mark per
    line at the time of its last touch, summed in a Fenwick tree over the times."""

    def __init__(self):
        self.size, self.when, self.clock = 1 << 16, {}, 0
        self.tree = [0] * (self.size + 1)

    def add(self, at, by):
        while at <= self.size:
            self.tree[at] += by
            at += at & -at

    def upto(self, at):
        total = 0
        while at > 0:
            total += self.tree[at]
            at -= at & -at
        return total

    def access(self, line):
        if self.clock == self.size:
            order = sorted(self.when, key=self.when.get)
            self.size, self.clock = max(self.size, 4 * len(order)), len(order)
            self.tree = [0] * (self.size + 1)
            for at, old in enumerate(order, 1):
                self.when[old] = at
                self.add(at, 1)
        self.clock += 1
        before, distance = self.when.get(line), -1
        if before is not None:
            distance = len(self.when) - self.upto(before)
            self.add(before, -1)
        self.when[line] = self.clock
        self.add(self.clock, 1)
        return distance


class Rob:
    """An ideal machine over ROB instructions at a time: an instruction issues the cycle after
    the latest of the writers of its source registers and of the stores to the addresses it
    loads, within the window; the hardwired zero has no writer."""

    def __init__(self):
        self.regs, self.mem, self.depth, self.count = {}, {}, 0, 0

    def step(self, entry, insn, seen):
        cycle = 0
        for reg in insn.srcs:
            cycle = max(cycle, self.regs.get((entry.thread, reg), 0) if reg != 'REG_ZERO' else 0)
        for access in seen.accesses('LOAD'):
            cycle = max(cycle, self.mem.get((entry.space, access[0]), 0))
        cycle += 1
        for reg in insn.dsts:
            if reg != 'REG_ZERO':
                self.regs[(entry.thread, reg)] = cycle
        for access in seen.accesses('STORE'):
            self.mem[(entry.space, access[0])] = cycle
        self.depth, self.count = max(self.depth, cycle), self.count + 1
        return cycle


def lines_of(seen, space, size):
    """The lines of `size` bytes an instruction's accesses cover, loads first; 64 of one access
    at the most."""
    for addr, width, _ in seen.both():
        first, last = addr // size, ((addr + max(width, 1) - 1) & MASK) // size
        for line in range(first, min(last, first + 63) + 1):
            yield space, line


def count_text(value):
    unit = 0
    while value >= 1000 and unit < 4:
        value, unit = value / 1000, unit + 1
    return ('%.1f' if unit else '%.0f') % value + ('', 'K', 'M', 'G', 'T')[unit]


def bucket(value):
    """The label of the power-of-two bucket a count lies in: 0, 1, 2-3, 4-7, ..."""
    if value < 2:
        return str(value)
    low = 1 << (value.bit_length() - 1)
    return '%s-%s' % (count_text(low), count_text(2 * low - 1))


# PLAN 02 §2: "Every block ending in a branch carries its resolved direction and target `[01
# §3.5]`."
def branch_class(insn, taken):
    if COND in insn.flags:
        return 'cond taken' if taken else 'cond not taken'
    plain = {'BRANCH_REP': 'rep', 'BRANCH_SYSCALL': 'syscall', 'BRANCH_ERET': 'eret'}
    if insn.branch in plain:
        return plain[insn.branch]
    if RETURN in insn.flags:
        return 'return'
    call = CALL in insn.flags
    if insn.branch == 'BRANCH_DIRECT':
        return 'call' if call else 'jump'
    return 'indirect call' if call else 'indirect jump'


class Oracle:
    """Every metric's numbers for one trace on an axis of bins `width` instructions wide
    that starts at the position `origin`; what lies ahead of the axis trains the models and
    is in no bin and no bar.
    `lines` is {(metric, pane, series): {bin: value}}, `gaps` the series whose empty bins are
    gaps and not zeros, `bars` {(metric, pane): {category: count}}."""

    def __init__(self, width, book, origin=0):
        self.width, self.book, self.origin, self.pos = width, book, origin, 0
        self.lines = collections.defaultdict(lambda: collections.defaultdict(float))
        self.bars = collections.defaultdict(lambda: collections.defaultdict(float))
        self.gaps = set()
        self.tally = collections.defaultdict(lambda: collections.defaultdict(float))
        self.subjects = collections.Counter()
        self.cp = {h: Gshare(h) for h in HISTORY}
        self.both = {h: Gshare(h) for h in HISTORY}
        self.gate = {h: Gshare(h) for h in HISTORY}
        self.follow, self.chains = Gshare(HISTORY[0]), collections.defaultdict(collections.Counter)
        self.btb = {n: (Btb(n), Btb(n)) for n in BTB}
        self.cache = {n: (Cache(n), Cache(n)) for n in WAYS}
        self.sets = {name: Sliding() for name in ('lines', 'pages', 'virtual', 'physical')}
        self.reuse, self.rob, self.pages = Reuse(), Rob(), {}
        self.branches = collections.defaultdict(lambda: [set(), 0, 0])
        self.depths, self.threads, self.thread = {}, collections.defaultdict(set), None
        self.open, self.level, self.peak, self.started = set(), {}, {}, {}

    def bin(self, pos):
        return (pos - self.origin) // self.width if pos >= self.origin else -1

    def add(self, key, at, by=1.0):
        self.lines[key][at] += by

    def spread(self, key, pos, count):
        while count:
            at = self.bin(pos)
            edge = self.origin + (at + 1) * self.width if at >= 0 else self.origin
            take = min(count, edge - pos)
            self.lines[key][at] += take
            pos, count = pos + take, count - take

    # PLAN 02 §8.2: "The position counts correct-path instructions exactly as the BBV plugin
    # counts them, never wrong-path ones"
    def entry(self, entry):
        cp, pos = entry.cp, self.pos
        insns = self.book.insns[cp.template]
        last = self.bin(pos + cp.hi - cp.lo - 1)
        self.spread(('', '', 'n'), pos, cp.hi - cp.lo)
        self.context(entry, insns, pos)
        for index in range(cp.lo, cp.hi):
            seen = cp.seen.get(index) or Seen()
            self.instruction(entry, insns[index], seen, pos + index - cp.lo)
        for name in self.sets:
            self.sets[name].expire(pos + cp.hi - cp.lo - 1)
        for name, key in (('lines', ('working_set', 'distinct lines and pages', 'cache lines')),
                          ('pages', ('working_set', 'distinct lines and pages', '4 KiB pages')),
                          ('virtual', ('ws_divergence', 'distinct 4 KiB pages', 'virtual pages')),
                          ('physical', ('ws_divergence', 'distinct 4 KiB pages',
                                        'physical pages'))):
            self.lines[key][last] = len(self.sets[name].last)
            self.gaps.add(key)
        self.terminator(entry, pos)
        self.wrong(entry, last)
        self.pos += cp.hi - cp.lo

    # PLAN 02 §9.4: "The trace records thread switches, every address-space change, each
    # thread's full register file"
    def context(self, entry, insns, pos):
        cp, first = entry.cp, self.bin(pos)
        kernel = SYSTEM in insns[cp.lo].flags
        self.subjects['kernel' if kernel else 'user'] += cp.hi - cp.lo
        self.spread(('user_kernel', 'correct-path instructions', 'kernel' if kernel else 'user'),
                    pos, cp.hi - cp.lo)
        self.spread(('asid_timeline', 'correct-path instructions', 'space %d' % entry.space),
                    pos, cp.hi - cp.lo)
        if self.thread not in (None, entry.thread):
            self.add(('thread_switch', 'per window', 'switches'), first)
            self.subjects['switches'] += 1
        self.thread = entry.thread
        self.threads[first].add(entry.thread)
        if cp.lo == 0 and first >= 0:
            self.bars[('bb_length', 'weighted by correct-path executions')][
                str(self.book.sizes[cp.template])] += 1
        # PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return
        # contexts"
        if entry.depth > self.depths.get(entry.thread, 0):
            self.tally['starts'][first] += 1
            self.subjects['faults'] += 1
        self.depths[entry.thread] = entry.depth
        if entry.depth:
            self.tally['depth'][first] += entry.depth
            self.tally['handlers'][first] += 1
            self.tally['deepest'][first] = max(self.tally['deepest'][first], entry.depth)

    def instruction(self, entry, insn, seen, pos):
        at, space = self.bin(pos), entry.space
        self.add(('gen_op', 'correct-path instructions', insn.opcode[len('GEN_OP_'):]), at)
        for reg in insn.dsts:
            if reg not in SIDE:
                self.add(('gen_reg', 'correct-path destination writes', reg[len('REG_'):]), at)
        self.add(('mem_pat', 'correct path', 'accessing' if seen.both() else 'none'), at)
        for line in lines_of(seen, space, LINE):
            for ways, (alone, filled) in self.cache.items():
                self.tally['looks %d' % ways][at] += 1
                self.tally['cache alone %d' % ways][at] += not alone.access(line)
                self.tally['cache filled %d' % ways][at] += not filled.access(line)
            self.sets['lines'].touch(line, pos)
            distance = self.reuse.access(line)
            self.bars[('reuse_distance', 'correct-path accesses')][
                'cold' if distance < 0 else bucket(distance)] += at >= 0
        for page in lines_of(seen, space, PAGE):
            self.sets['pages'].touch(page, pos)
        for addr, _, ppage in seen.both():
            if ppage is not None:
                self.physical(space, addr >> 12, ppage >> 12, pos)
        cycle = self.rob.step(entry, insn, seen)
        self.bars[('ilp', 'issue cycle within the window')]['>64' if cycle > 64 else str(cycle)] \
            += at >= 0
        if self.rob.count >= ROB:
            self.window(pos)

    # PLAN 02 §1: "`physaddr=1` the physical page it touched (an access with no RAM
    # translation, a device or an"
    def physical(self, space, vpage, ppage, pos):
        self.subjects['pages'] += 1
        self.sets['virtual'].touch((space, vpage), pos)
        self.sets['physical'].touch((0, ppage), pos)
        if (space, vpage) not in self.pages:
            self.tally['first'][self.bin(pos)] += 1
        elif self.pages[(space, vpage)] != ppage:
            self.tally['remap'][self.bin(pos)] += 1
        self.pages[(space, vpage)] = ppage

    def window(self, pos):
        at = self.bin(pos)
        for name, by in (('depth', self.rob.depth), ('windows', 1), ('insns', self.rob.count)):
            self.tally[name + ' of windows'][at] += by
        self.rob = Rob()

    def terminator(self, entry, pos):
        cp = entry.cp
        insn, seen = self.book.outcome(cp)
        if insn is None:
            return
        at = self.bin(pos + self.book.terminator(cp.template) - cp.lo)
        self.add(('branch_dir', 'correct path', branch_class(insn, seen.taken)), at)
        if seen.taken:
            for size, (alone, filled) in self.btb.items():
                self.tally['btb looks %d' % size][at] += 1
                self.tally['btb alone %d' % size][at] += not alone.access(insn.pc, seen.target or 0)
                self.tally['btb filled %d' % size][at] += not filled.access(insn.pc,
                                                                            seen.target or 0)
        if insn.branch == 'BRANCH_INDIRECT' and at >= 0:
            held = self.branches[('indirect', insn.pc)]
            held[0].update([seen.target or 0] if len(held[0]) <= 32 else [])
            held[1] += 1
        if COND in insn.flags:
            self.conditional(entry, insn, bool(seen.taken), at)

    def conditional(self, entry, insn, taken, at):
        self.subjects['conditionals'] += 1
        if at >= 0:
            held = self.branches[('conditional', insn.pc)]
            held[1], held[2] = held[1] + 1, held[2] + taken
        wasted = sum(w.hi - w.lo for w in entry.wp)
        memops = sum(len(seen.both()) for w in entry.wp for seen in w.seen.values())
        self.subjects['wasted'] += wasted
        for history in HISTORY:
            self.tally['mpki alone %d' % history][at] += self.cp[history].predict(insn.pc) != taken
            self.tally['mpki both %d' % history][at] += self.both[history].predict(insn.pc) != taken
            if self.gate[history].predict(insn.pc) != taken:
                self.tally['wasted insns %d' % history][at] += wasted
                self.tally['wasted memops %d' % history][at] += memops
            for model in (self.cp, self.both, self.gate):
                model[history].update(insn.pc, taken)
        self.follow.update(insn.pc, taken)

    # PLAN 02 §6.4: "recorded, and the excursion records what stopped it: the budget, or that
    # the fetch would fault."
    def wrong(self, entry, last):
        ran, ghr, followed, walking = 0, self.follow.ghr, 0, True
        for block in entry.wp:
            ran += block.hi - block.lo
            for index in range(block.lo, block.hi):
                seen = block.seen.get(index) or Seen()
                self.add(('mem_pat', 'wrong path', 'accessing' if seen.both() else 'none'), last)
                for line in lines_of(seen, entry.space, LINE):
                    for _, filled in self.cache.values():
                        filled.access(line)
            insn, seen = self.book.outcome(block)
            if insn is None:
                followed += (block.hi - block.lo) * walking
                continue
            self.add(('branch_dir', 'wrong path', branch_class(insn, seen.taken)), last)
            if seen.taken:
                for _, filled in self.btb.values():
                    filled.access(insn.pc, seen.target or 0)
            followed += (block.hi - block.lo) * walking
            if COND in insn.flags:
                for history in HISTORY:
                    self.both[history].update(insn.pc, bool(seen.taken))
                walking = walking and self.follow.predict(insn.pc, ghr) == bool(seen.taken)
                ghr = (ghr << 1 | bool(seen.taken)) & MASK
        if entry.wp:
            self.chains[last][followed] += 1
        self.stopped(entry, ran, last)

    # PLAN 03 §T9: "`fetch_faulted` is `WP_FIRST_TARGET_UNAVAIL` on the entry when `blocks` is
    # empty, else `TRANSLATION_UNAVAIL` on the last block; a chain with neither spent its budget"
    def stopped(self, entry, ran, last):
        budget = re.search(r'wpdepth=(\d+)', self.book.header.get('command', ''))
        if NO_FETCH in entry.cp.flags:
            why = 'no fetch'
        elif not entry.wp:
            return
        elif FETCH_STOP in entry.wp[-1].flags:
            why = 'translation stop'
        else:
            why = 'completed' if not budget or ran >= int(budget.group(1)) else 'short of budget'
        self.subjects[why] += 1
        self.add(('wp_termination', 'chains', why), last)

    # PLAN 02 §5.5: "Each disk request is recorded at its start (id, direction, length, block
    # number)"
    def device(self, kind, row):
        at, ident = self.bin(self.pos), int(row[1])
        if kind == 'devio_start':
            self.open.add(ident)
            self.started[ident] = self.pos
            self.subjects['devio'] += 1
            if int(row[2]) < 2:
                self.add(('devio_queue', 'bytes issued', 'write' if int(row[2]) else 'read'), at,
                         int(row[3]))
        else:
            self.open.discard(ident)
            start = self.started.pop(ident, None)
            if start is not None and self.bin(start) >= 0:
                self.bars[('devio_latency', 'requests')][bucket(self.pos - start)] += 1
        self.peak[at], self.level[at] = max(self.peak.get(at, 0), len(self.open)), len(self.open)

    def rates(self):
        """(series, numerator, denominator, scale) of every series that is a rate per bin."""
        yield ('fault_rate', 'fault-excursion starts', 'starts'), 'starts', 'n', 1000.0
        yield ('fault_rate', 'fault-nesting depth of handler entries', 'mean'), 'depth', \
            'handlers', 1.0
        yield ('fault_rate', 'fault-nesting depth of handler entries', 'max'), 'deepest', \
            'handlers', None
        yield ('dep_depth', 'critical path per window, ideal rename', 'depth'), \
            'depth of windows', 'windows of windows', 1.0
        yield ('ilp', 'instructions per cycle', 'IPC'), 'insns of windows', 'depth of windows', 1.0
        for name, tally in (('remaps', 'remap'), ('first translations', 'first')):
            yield ('translation_churn', 'per 1000 instructions', name), tally, 'n', 1000.0
        for history in HISTORY:
            series = 'history %d' % history
            yield ('branch_mpki', 'correct-path predictor', series), 'mpki alone %d' % history, \
                'n', 1000.0
            yield ('branch_mpki', 'predictor the wrong path also trains', series), \
                'mpki both %d' % history, 'n', 1000.0
            for metric, tally in (('wp_insns', 'wasted insns'), ('wp_memops', 'wasted memops')):
                yield (metric, 'gated by gshare mispredictions', series), \
                    '%s %d' % (tally, history), 'n', 1000.0
        for size in BTB:
            for pane, tally in (('correct-path BTB', 'alone'), ('BTB the wrong path also fills',
                                                               'filled')):
                yield ('btb_miss', pane, '%d entries' % size), 'btb %s %d' % (tally, size), \
                    'btb looks %d' % size, 100.0
        for ways in WAYS:
            for pane, tally in (('correct-path accesses', 'alone'),
                                ('cache the wrong path also fills', 'filled')):
                yield ('cache_miss', pane, '%d-way' % ways), 'cache %s %d' % (tally, ways), \
                    'looks %d' % ways, 100.0

    def finish(self, bins):
        """Close the last window and bring the tallies to the series of the charts, over
        `bins` bins: a rate is a gap where its denominator is nothing."""
        if self.rob.count and self.pos:
            self.window(self.pos - 1)
        self.tally['n'] = self.lines.pop(('', '', 'n'))
        for key, top, under, scale in self.rates():
            self.gaps.add(key)
            for at in range(bins):
                under_ = self.tally[under].get(at, 0)
                if under_ > 0:
                    over = self.tally[top].get(at, 0)
                    self.lines[key][at] = over if scale is None else scale * over / under_
        carry, depth = 0, ('devio_queue', 'peak outstanding requests', 'queue depth')
        for at in range(bins):
            self.lines[depth][at] = self.peak.get(at, carry)
            carry = self.level.get(at, carry)
        self.gaps.add(('thread_switch', 'per window', 'distinct threads'))
        for at, threads in self.threads.items():
            self.lines[('thread_switch', 'per window', 'distinct threads')][at] = len(threads)
        self.followed()
        self.distributions()

    def followed(self):
        pane = 'per chain, history %d' % HISTORY[0]
        for at, lengths in self.chains.items():
            total, passed = sum(lengths.values()), 0
            for length in sorted(lengths):
                passed += lengths[length]
                if passed * 2 >= total:
                    break
            for name, value in (('min', min(lengths)), ('median', length), ('max', max(lengths)),
                                ('mean', sum(k * v for k, v in lengths.items()) / total)):
                self.lines[('wp_divergence', pane, name)][at] = value
                self.gaps.add(('wp_divergence', pane, name))

    def distributions(self):
        for size in self.book.sizes.values():
            self.bars[('bb_length', 'static templates')][str(size)] += 1
        for (kind, _), (targets, runs, taken) in self.branches.items():
            if kind == 'indirect':
                metric, label = 'indirect_targets', '>32' if len(targets) > 32 \
                    else bucket(len(targets))
            else:
                share = taken / runs
                bits = 0.0 if share <= 0 or share >= 1 else \
                    -(share * math.log2(share) + (1 - share) * math.log2(1 - share))
                tenth = min(9, int(bits * 10))
                metric, label = 'branch_entropy', '%.1f-%.1f' % (tenth / 10, (tenth + 1) / 10)
            self.bars[(metric, 'static branches')][label] += 1
            self.bars[(metric, 'weighted by executions')][label] += runs
