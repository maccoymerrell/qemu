#
# ChampSim Tracer validator: reading a system-mode trace
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# One pass over the rows of `cst_decode --format=tsv`, as cst_decode writes them.  What is kept is
# bounded by the programs the guest runs (its instructions, its threads), never by the trace.
# Each thread is followed by the architecture's own rules: where an entry goes, the next begins;
# a level is entered at a vector and left by an exception return, to the place it was entered
# from.  What does not follow is kept as a finding, under the rule it breaks.
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are judged
# the same way."

import collections

from .system_census import Census
from .system_isa import ASYNC, EITHER, SYNC

WIDE = 512                  # the bits of a field cell as cst_decode prints one: a negative
                            # delta is its two's complement at this width
KEPT = 4                    # the findings of a kind that are kept; all are counted
NESTED = 16                 # the places of a thread's signal handlers that are kept
# The scheduler's switch of tasks, from the function that picks the next one down to those that
# write the page-table root and the stack pointer.
# PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one address
# space enter or leave the kernel at the same stack pointer"
SWITCH = frozenset(('__schedule', '__switch_to', '__switch_to_asm', 'cpu_switch_to', 'resume',
                    'switch_mm', 'switch_mm_irqs_off', 'check_and_switch_context',
                    'cpu_do_switch_mm', 'tlbmiss_handler_setup_pgd'))
# Those of them that write the page-table root.  A kernel with none of them writes it in the first.
TABLES = frozenset(('switch_mm', 'switch_mm_irqs_off', 'check_and_switch_context',
                    'cpu_do_switch_mm'))
# Where a task the kernel has made begins.
BORN = frozenset(('ret_from_fork', 'ret_from_fork_asm', 'ret_from_kernel_thread'))

# An instruction of a template: its address and size, how it ends its block, its destinations,
# its plain access, the most loads and stores the template states, its bytes, and its side.
Insn = collections.namedtuple('Insn', 'pc size kind dst plain bound raw system')

# A level of a thread: how it was entered, where execution was to go on, the other place an
# interrupted system call may go on (the call again), and the block cut there: (template, index).
Level = collections.namedtuple('Level', 'how resume again cut')

# PLAN 02 §0: "the rest is a **continuation entry** of the same template at the next index"
# The cut of a thread that goes on where the trace never saw it leave: it returned out of a level
# it was in before its first entry.  Its entry there continues, at whatever index, a block whose
# first part ran before the thread was traced.
UNSEEN = ('unseen',)


class Entry:
    """The entry being read."""
    __slots__ = ('template', 'thread', 'lo', 'hi', 'flags', 'depth', 'target', 'calls', 'addresses')

    def __init__(self, f):
        self.template, self.thread = int(f[2]), int(f[3])
        self.lo, self.hi, self.flags, self.depth = int(f[5]), int(f[6]), f[7], int(f[8])
        self.target, self.calls, self.addresses = None, [], {}


class Thread:
    """One thread as its entries so far leave it: where its next entry begins and at what depth,
    the block cut there, the levels it is in, the places its signal handlers were entered from,
    its general registers, and since its last entry the register file stated and the places it
    was stated at, in order."""
    __slots__ = ('next', 'cut', 'depth', 'levels', 'signals', 'regs', 'file', 'places', 'ended',
                 'stopped', 'last', 'end')

    def __init__(self):
        self.next = self.cut = None
        self.depth = 0
        self.levels, self.signals = [], []
        self.regs, self.file, self.places = {}, None, []
        self.ended = self.stopped = False
        self.last = self.end = None                 # its last entry's flags, and the entry


# PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator"
def take(lines, rows):
    """The rows of the decoder's text, each given to the reader `rows` has for its kind.  A row
    is whole where its line ends: a decoder that was ended while it wrote leaves its last row
    cut short, which is no row.  What ended it is the `decodes` cell's to say, by the decoder's
    status."""
    for line in lines:
        if not line.endswith('\n'):
            break
        f = line[:-1].split('\t')
        row = rows.get(f[0])
        if row:
            row(f)


# The instruction of the twins' call (sg_twin_call, system_guest.cc) that keeps a twin's own
# stack pointer while the call is made at the one the two borrow: mov %rsp, %r12; mov x9, sp;
# mv t3, sp.
KEEPS = {'x86_64': '4989e4', 'aarch64': 'e9030091', 'riscv64': '0a8e'}


# PLAN 02 §5.2: "Splitting one thread in two is the lesser error; two live threads under one
# id is never acceptable."
class Twins:
    """What the trace of the twins' run says of whose call is whose.  Each twin keeps its own
    stack pointer in a register ahead of every call (the instruction of bytes `raw`, inside
    `span`), so the value written there names the twin an entry is of."""

    def __init__(self, span, raw):
        self.span, self.raw = span, raw
        self.keeps = {}                             # template: the index of that instruction
        self.entry = None                           # (template, thread) of an entry that runs it
        self.entries = 0                            # the entries that run it
        self.under = collections.defaultdict(collections.Counter)   # thread: twin: its calls
        self.rows = {'insn': self.insn, 'entry': self.begin, 'cell': self.cell}

    def read(self, lines):
        take(lines, self.rows)

    def insn(self, f):
        if f[14] == self.raw and self.span[0] <= int(f[3], 16) < self.span[1]:
            self.keeps[int(f[1])] = int(f[2])

    def begin(self, f):
        at = self.keeps.get(int(f[2]))
        runs = at is not None and int(f[5]) <= at < int(f[6])
        self.entry = (int(f[2]), int(f[3])) if runs else None
        self.entries += runs

    # PLAN 02a §2: "**Each destination's value after the instruction**, available at the
    # instruction's completion"
    def cell(self, f):
        if self.entry and f[2] == '-1' and f[5] == 'DST_REG' and \
                int(f[3]) == self.keeps[self.entry[0]]:
            self.under[self.entry[1]][int(f[7], 16)] += 1


# PLAN 02 §0: "If the block resumes at that PC, the rest is a **continuation entry** of the
# same template at the next index; a stretch that executed nothing is not an entry."
class Reading:
    """What one trace holds.  `target` and `kernel` are the guest's architecture and kernel,
    `marks` the {address: name} of the program's instructions that are counted by thread,
    `handlers` the addresses its signal handlers begin at, `pages` the {virtual page: physical
    page} it read of itself, and `interrupts` and `faults` whether the run records the handlers
    of either."""

    def __init__(self, target, kernel, marks, handlers, pages, interrupts, faults):
        self.target, self.kernel, self.marks = target, kernel, marks
        self.handlers, self.pages, self.faults = handlers, pages, faults
        self.excluding = not (interrupts and faults)
        self.census = Census(kernel, target.stack, target.privileged)
        self.irq = set().union(*(kernel.named(name) for name in target.irq))
        self.tables = {name for name in TABLES if kernel.named(name)} or {'__schedule'}
        self.code = {}                              # template: its instructions
        self.marked = {}                            # template: [(index, name)]
        self.threads = {}
        self.entry = self.wrote = None
        self.count = collections.Counter()
        self.found = collections.defaultdict(list)  # a rule: the first findings against it
        self.tally = collections.Counter()          # (name, thread): times it retired
        self.ran = collections.Counter()            # (template, lo, hi): entries of the range
        self.cut = collections.Counter()            # (template, hi): entries that stop there
        self.firmware = set()                       # the addresses the firmware is entered at
        self.roots = {}                             # a space: its root
        self.under = collections.Counter()          # (space, whether of the kernel): entries
        self.leaves, self.first = [], None          # where the program's own thread begins
        self.opening = {}                           # the file that thread begins with
        self.began = {}                             # a thread: its first entry, its file there
        self.widths = {'mipsel': 4}.get(target.qemu.rsplit('-', 1)[1], 8)
        self.shift = 0                              # 4 KiB units in the member's page, by bits
        self.rows = {'cell': self.cell, 'entry': self.begin, 'regfile': self.file,
                     'insn': self.insn, 'end': self.finish, 'space': self.space,
                     'mappings': self.mapped, 'leaf': self.leaf}
        self.cells = {'N_LOADS': self.number, 'N_STORES': self.number,
                      'LOAD_ADDR': self.address, 'STORE_ADDR': self.address,
                      'LOAD_SIZE': self.size, 'STORE_SIZE': self.size,
                      'LOAD_PPAGE': self.page, 'STORE_PPAGE': self.page,
                      'DST_REG': self.value, 'DST_REG_WIDTH': self.width,
                      'BRANCH_TARGET': self.branch}

    def bad(self, rule, *what):
        self.count[rule] += 1
        if len(self.found[rule]) < KEPT:
            self.found[rule].append(' '.join('%x' % w if isinstance(w, int) else str(w)
                                             for w in what))

    # PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator"
    def read(self, lines):
        take(lines, self.rows)

    # ---- the rows ahead of the body ----

    def insn(self, f):
        template, index, raw = int(f[1]), int(f[2]), bytes.fromhex(f[14])
        pc = int(f[3], 16)
        self.code.setdefault(template, []).append(
            Insn(pc, int(f[13]), f[5], [x for x in f[9].split(',') if x], self.target.plain(raw),
                 (int(f[10]), int(f[11])), f[14], 'CST_INSN_FLAG_SYSTEM' in f[7].split(',')))
        if len(self.code[template]) != index + 1:
            self.bad('instructions out of order', template, index)
        if pc in self.marks:
            self.marked.setdefault(template, []).append((index, self.marks[pc]))

    # PLAN 02 §9.6: "The page mappings in force when the segment opens are recorded as a separate
    # member of the trace container"
    def mapped(self, f):
        self.count['mappings'] += f[1] != 'absent'
        self.shift = int(f[1]) - 12 if f[1] != 'absent' else 0

    # PLAN 02 §9.6: "The member answers one question — which pages fault and which do not, at the
    # open — and carries nothing else"
    def leaf(self, f):
        """A run of pages of the mappings member.  The program's are kept; one of the kernel's
        is no program's to use, and one of its code is executed and never written.  Where the
        architecture gives the kernel addresses through no page table there is no leaf: no
        table translates a page there."""
        va, n, perms = int(f[2], 16), int(f[3]) << self.shift, int(f[4], 16)
        frame = int(f[5], 16) << self.shift if f[5] else None
        if not self.target.privileged(va):
            self.leaves.append((va >> 12, n, perms, frame))
            return
        self.count['kernel leaves'] += 1
        # PLAN 02 §9.6: "in system mode a page is present when the live page
        # tables translate it (an absent page faults, and that fault is a real event the trace
        # records)"
        if max(va, self.target.unmapped[0]) < min(va + (n << 12), self.target.unmapped[1]):
            self.bad('a leaf where no table translates', va, n, perms)
        lo, hi = (self.kernel.at[name][0] for name in ('_stext', '_etext'))
        text = max(va, lo) < min(va + (n << 12), hi)
        self.count['leaves of kernel code'] += text
        if perms & 8 and va not in self.target.shown or text and perms & 6 != 4:
            self.bad('a leaf of the kernel\'s with other permissions', va, n, perms)

    # PLAN 02 §5.4: "Every record carries its address space, as 01 §3.6 states it: the page-table
    # root."
    def space(self, f):
        """A change of address space; the row holds the root where the space is first seen."""
        self.close()
        if f[2]:
            self.roots[int(f[1])] = int(f[2], 16)

    # PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
    def file(self, f):
        self.close()
        thread = self.threads.setdefault(int(f[1]), Thread())
        if thread.file is None:
            thread.file = {}
        thread.file[f[3]] = value = int(f[5], 16)
        if f[3] == 'REG_PC':
            thread.places.append(value)
        if f[3] in self.target.registers:
            thread.regs[f[3]] = value

    # ---- the cells of an entry's correct path ----

    def cell(self, f):
        if f[2] == '-1' and self.entry:
            take = self.cells.get(f[5])
            if take:
                take(f, self.code[self.entry.template][int(f[3])])

    def branch(self, f, insn):
        delta = int(f[7], 16)
        delta -= (1 << WIDE) if delta >> (WIDE - 1) else 0
        self.entry.target = (insn.pc + delta) & ((1 << 8 * self.widths) - 1)
        if self.widths == 4 and self.entry.target >> 31:
            self.entry.target &= 0xffffffff

    # PLAN 02 §1: "each memory access with effective address, size, direction"
    def number(self, f, insn):
        """An instruction's count of loads or stores, against the most its template states, and
        for a plain load or store against the architecture's: one access of its direction and
        none of the other."""
        store, n = f[5] == 'N_STORES', int(f[7], 16)
        self.count['counts'] += 1
        if n > insn.bound[store]:
            self.bad('more accesses than the instruction states', insn.pc, f[5], n)
        if insn.plain and (n != insn.plain.count if insn.plain.count and
                           insn.plain.store == store else bool(n) != (insn.plain.store == store)):
            self.bad('a plain access counted otherwise', insn.pc, insn.raw, f[5], n)

    # PLAN 02 §4: "every register that differs from the departure state is recorded as a
    # register-file update"
    def address(self, f, insn):
        """An access's address.  That of a plain load or store is its base register and its
        offset, and the register is what the trace has said of it so far: a change no record
        shows puts the address elsewhere."""
        at, store = int(f[7], 16), f[5] == 'STORE_ADDR'
        self.entry.addresses[store, f[6]] = at
        if store:
            self.census.store(at)
        if f[6] != '0' or not insn.plain or insn.plain.store != store:
            return
        base = self.threads[self.entry.thread].regs.get(insn.plain.base)
        if base is None:
            self.count['bases not known'] += 1
            return
        self.count['addresses'] += 1
        if (base + insn.plain.offset - at) & ((1 << 8 * self.widths) - 1):
            self.bad('an address its base register does not give', self.entry.thread, insn.pc,
                     insn.plain.base, base, at)

    # PLAN 02 §1: "the physical page it touched (an access with no RAM translation, a device or an
    # absent page on the wrong path, carries none)"
    def size(self, f, insn):
        """An operation on an address alone moves no byte, and touches no physical page."""
        if not int(f[7], 16):
            self.entry.addresses.pop((f[5] == 'STORE_SIZE', f[6]), None)

    def page(self, f, insn):
        """The physical page of an access to a page the program looked up itself."""
        at = self.entry.addresses.get((f[5] == 'STORE_PPAGE', f[6]))
        frame = self.pages.get(at >> 12) if at is not None else None
        if frame is not None:
            self.count['frames'] += 1
            if frame != int(f[7], 16) >> 12:
                self.bad('an access on another physical page', insn.pc, at, int(f[7], 16))

    def value(self, f, insn):
        slot = int(f[6])
        self.wrote = (slot, insn.dst[slot] if slot < len(insn.dst) else '', int(f[7], 16))

    # PLAN 02a §2: "**Each destination's value after the instruction**, available at the
    # instruction's completion"
    def width(self, f, insn):
        """How much of a destination's value the entry has: with none of it the trace says the
        register changed and not what it holds."""
        (slot, name, value), width = self.wrote, int(f[7], 16)
        self.count['values'] += 1
        self.count['system registers'] += name == 'REG_SYS'
        if not width or slot != int(f[6]):
            self.bad('a destination with no value', insn.pc, insn.raw, name)
        if insn.raw == self.target.call[0]:
            self.entry.calls.append((name, value))
        if name == 'REG_SP':
            e, code = self.entry, self.code[self.entry.template]
            short = int(f[3]) == e.hi - 1 and e.hi < len(code)
            self.census.stands(value, (code[0].pc, e.hi) if short else None)
        if insn.raw in self.target.cause:
            self.caused(self.threads[self.entry.thread], value)
        if name == 'REG_ZERO' or name not in self.target.registers:
            return
        regs = self.threads[self.entry.thread].regs
        if width >= 4:
            regs[name] = value
        else:
            regs.pop(name, None)

    def caused(self, t, value):
        """A handler reads why it was entered, which says what its level is."""
        if t.levels and t.levels[-1].how == EITHER:
            t.levels[-1] = t.levels[-1]._replace(how=ASYNC if value >> 63 else SYNC)

    # ---- an entry begins: does it follow? ----

    def begin(self, f):
        self.close()
        e = self.entry = Entry(f)
        code = self.code[e.template]
        here, start = code[e.lo].pc, code[0].pc
        t = self.threads.setdefault(e.thread, Thread())
        stated, t.file = t.file, None
        places, t.places = t.places, []
        self.count['entries'] += 1
        self.census.begin(start, e.lo, e.thread, stated is not None)
        user = not self.target.privileged(here)
        self.under[int(f[4]), not user] += 1
        # The program's own thread is the one of the first entry at a program's privilege:
        # START ran in it.  Work of the kernel's in the program's address space on another
        # processor is another thread, and its entries may come first.
        # PLAN 02 §5.1: "including kernel threads that borrow it, each as its own thread"
        self.began.setdefault(e.thread, ((here, e.lo), stated or {}))
        if self.first is None and user:
            self.first, self.opening = self.began[e.thread]
        if t.ended:
            self.bad('an entry after its thread\'s end', e.thread, here)
        # PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts"
        if user and e.depth:
            self.bad('program code inside a level', e.thread, here, e.depth)
        if t.last is None:
            self.appears(t, e, here, stated)
        elif here == t.next and e.depth == t.depth:
            self.follows(t, e, here)
        elif not (e.lo == 0 and e.depth == t.depth + 1 and t.next is not None and stated and
                  self.enters(t, here)) and \
                not (e.lo == 0 and t.next is not None and self.nests(t, e, here, places)):
            self.moves(t, e, here, user, stated)
        if e.lo == 0 and start in self.irq:
            self.count['interrupt handlers'] += 1
            if t.levels and t.levels[-1].how == EITHER:
                t.levels[-1] = t.levels[-1]._replace(how=ASYNC)
        t.next = None

    # PLAN 02 §5.3: "A thread first seen at a return to user with no matching entry (exec, clone, a
    # reused stack) is recorded with its full register file."
    def appears(self, t, e, here, stated):
        """A thread's first entry: its whole register file is ahead of it, every bank of the
        architecture's, and names its PC.  The first of a segment is a whole block; another's
        may be the rest of one its thread ran under no gate."""
        self.count['threads'] += 1
        self.count['unfiled'] += stated is None
        t.levels = [Level(EITHER, None, None, None)] * e.depth
        missing = [r for r in self.target.registers + ('REG_PC',) + self.target.file
                   if r not in (stated or {})]
        if missing:
            self.bad('a thread with no whole register file', e.thread, here, missing[:3])
        elif stated['REG_PC'] != here:
            self.bad('a register file of another place', e.thread, here, stated['REG_PC'])

    # PLAN 02 §3.1: "the stretch before the fault is emitted at the fault, the handler's blocks
    # follow at depth +1 under the same thread, and the resumption is a continuation."
    def follows(self, t, e, here):
        """The entry begins where its thread was to go on: the rest of the block cut there, at
        the next index, or a block from its start; where the trace never saw the thread leave
        that place, the rest of a block from any index."""
        if t.cut is None or t.cut is UNSEEN:
            self.count['by target'] += 1
            if e.lo and t.cut is None:
                self.bad('the middle of a block no cut left', e.thread, here, e.template, e.lo)
        elif t.cut == (e.template, e.lo):
            self.count['continued'] += 1
        else:
            self.bad('a cut block begun again', e.thread, here, e.template, e.lo, *t.cut)

    def within(self, pc):
        """Whether the address is the firmware's."""
        return bool(self.target.firmware) and \
            self.target.firmware[0] <= pc < self.target.firmware[1]

    # PLAN 03 §1: "A **block start** is a PC that execution reaches by a redirect"
    def entered(self, was, here):
        """How a level is entered at the address from the other, or None where it is no vector."""
        # Firmware is entered at one address whatever the cause (`firmware`): by its timer's
        # interrupt, or by an exception it does not leave to the kernel.
        # PLAN 02 §5.6: "Work entered asynchronously (SMM, a firmware interrupt) is excluded like
        # any interrupt (§4)."
        if self.within(here) and not self.within(was):
            return EITHER
        return self.target.vector(self.kernel, here, was)

    # PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts"
    def enters(self, t, here):
        """The processor enters the kernel at a vector: the thread is one level deeper, and is
        to go on where it was."""
        how = self.entered(t.next, here)
        if how is None:
            return False
        if self.within(here) and not self.within(t.next):
            self.firmware.add(here)
        self.count['delivered'] += 1
        t.levels.append(Level(how, t.next, t.next, t.cut))
        return True

    # PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it"
    # PLAN 02 §0: "a stretch that executed nothing is not an entry"
    def nests(self, t, e, here, places):
        """An exception taken at a vector, ahead of the first instruction there: the level under
        it is entered and has no entry yet.  The register files say so, one for each level, at
        its vector: the thread is as many levels deeper as they are, each to go on at the vector
        of the one before it, and the first where the thread was."""
        if len(places) < 2 or e.depth != t.depth + len(places) or places[-1] != here or \
                None in map(self.entered, [t.next] + places, places):
            return False
        for at in places:
            self.enters(t, at)
            t.next, t.cut = at, None
        return True

    # PLAN 02 §4: "The handler's return can go elsewhere (a signal, a thread change): the thread
    # continues at the actual target"
    def moves(self, t, e, here, user, stated):
        """The thread goes on elsewhere than its entries say, and a register file says where.  A
        handler the trace leaves out returns to where it was entered, to one of the program's
        signal handlers, or to a place one of those was entered from.  In the kernel a thread
        goes on elsewhere where it is switched in alone: its last entry is cut where it was
        switched out, or where the kernel left its tables, and it is taken up in the switch, as
        deep as it was.  A switch no register showed cuts no entry: it ends with a return on the
        other thread's stack, so the last entry goes where that one goes on, in the switch, or
        to where a new task begins.  Another program's task is in the trace from where it writes
        the program's root to where it is switched out, and no more: what it does between one
        such stretch and the next it does under its own tables, and it may be at another depth.
        So is a task of the kernel's own that goes on under another program's tables: where a
        handler the trace leaves out switched it out, its last entry is whole, anywhere in the
        kernel, and it is in the trace again from where it next writes the program's root.
        And where the handlers of faults are left out, one that found the kernel's own access
        refused goes on at the fixup the same function has for it; and the firmware's, where an
        exception goes to it first, at the kernel's vector, to which it hands on what it does
        not keep.  At any other place, or at another depth, work of the thread's own is not in
        the trace."""
        self.count['moved'] += 1
        named = stated is not None and stated.get('REG_PC') == here
        level = Level(EITHER, t.next, t.next, t.cut)
        if user:
            known = named and self.excluding and self.lands(t, level, here)
        else:
            function = self.kernel.function(here)
            fixed = not self.faults and t.cut not in (None, UNSEEN) and \
                function == self.kernel.function(t.next)
            handed = not self.faults and bool(self.target.firmware) and \
                self.target.vector(self.kernel, here, None) is not None
            # A thread the scheduler switched out goes on where it is switched in.
            # PLAN 02 §0: "Entries are recorded in commit order within each thread"
            out =t.stopped or t.next is not None and self.kernel.function(t.next) in SWITCH | BORN
            other = function in self.tables and e.thread not in self.census.program
            deep = e.depth == t.depth or other
            # PLAN 02 §4: "The handler and everything it runs are excluded, from delivery to the
            # return to the interrupted PC"
            away = other and self.excluding
            known = named and deep and (function in SWITCH and (out or away) or fixed or handed)
            self.count['fixups left out'] += known and fixed
            t.cut = None
        if not known:
            self.bad('a gap', e.thread, 'to' if t.next is None else t.next, here, e.lo,
                     'depth', t.depth, e.depth, 'file' if named else 'no file')
        elif user:
            self.follows(t, e, here)
        while len(t.levels) > e.depth:
            self.left(t.levels.pop())
        t.levels += [Level(EITHER, None, None, None)] * (e.depth - len(t.levels))

    # ---- an entry ends: where does its thread go on? ----

    def left(self, level):
        """A level is over."""
        self.count['exceptions'] += level.how in (SYNC, EITHER) and level.resume is not None
        self.count['interrupts'] += level.how == ASYNC

    # PLAN 02 §3.4: "A `sigreturn` to the PC where an entry was cut continues that block."
    def lands(self, t, level, to):
        """A return to the program goes to where its level was entered from, to the start of a
        signal handler, which keeps that place, or to a place a signal handler was entered
        from.  Says whether it is one of them."""
        if to == level.resume or to == level.again:
            t.cut = level.cut if to == level.resume else None
            return True
        t.cut = None
        if to in self.handlers:
            t.signals.append(level)
            # a handler the program leaves by a jump of its own keeps its place for ever
            # PLAN 01 §3.12: "Size, decode cost and decode memory are judged the same way."
            del t.signals[:-NESTED]
            return True
        for k in range(len(t.signals) - 1, -1, -1):
            if to in (t.signals[k].resume, t.signals[k].again):
                t.cut = t.signals[k].cut if to == t.signals[k].resume else None
                del t.signals[k:]
                return True
        return False

    def returned(self, t, e, to):
        """An exception return: the level it leaves is over.  One with no level to leave is a
        thread's first way out of the kernel it began in."""
        if not t.levels:
            self.count['returns out of no level'] += 1
            t.cut = UNSEEN
            return
        level = t.levels.pop()
        self.left(level)
        t.depth = e.depth - 1
        if level.resume is None:                    # entered before the trace saw the thread
            t.cut = UNSEEN
        elif not self.target.privileged(to):
            if not self.lands(t, level, to):
                self.bad('a return to the program from elsewhere', e.thread, to, level.resume)
        elif to == level.resume:
            t.cut = level.cut
        else:
            t.cut = None
            self.count['kernel fixups'] += 1

    def close(self):
        e, self.entry = self.entry, None
        if e is None:
            return
        t, code = self.threads[e.thread], self.code[e.template]
        self.ran[e.template, e.lo, e.hi] += 1
        for index, name in self.marked.get(e.template, ()):
            if e.lo <= index < e.hi:
                self.tally[name, e.thread] += 1
        t.last, t.depth, t.stopped, t.cut = e.flags, e.depth, e.target is None, None
        t.ended = 'THREAD_END' in e.flags
        t.end = e
        if e.target is None:
            self.cut[e.template, e.hi] += 1
            if e.hi < len(code):
                t.next, t.cut = code[e.hi].pc, (e.template, e.hi)
            return
        t.next, kind = e.target, code[-1].kind
        # PLAN 02 §3.2: "An exception taken after the instruction completes (syscall, unconditional
        # trap, firing conditional trap)"
        if kind == 'BRANCH_SYSCALL' and e.target != code[-1].pc + code[-1].size:
            self.trapped(t, e, code)
        elif kind == 'BRANCH_ERET':
            self.returned(t, e, e.target)

    # PLAN 02 §3.2: "The instruction retires and ends its block; its own architectural writes"
    def trapped(self, t, e, code):
        """A call or a trap that retired: the handler runs one level deeper, and the program
        goes on after the instruction, or makes an interrupted call again."""
        insn = code[-1]
        t.depth = e.depth + 1
        t.levels.append(Level('call', insn.pc + insn.size, insn.pc, None))
        self.count['traps'] += 1
        if self.within(e.target) and not self.within(insn.pc):
            self.count['firmware calls'] += 1
            self.firmware.add(e.target)
        if insn.raw != self.target.call[0] or insn.system:
            return
        self.count['calls'] += 1
        values = list(e.calls)
        for name, bits, want in self.target.call[1]:
            match = [v for v in values if v[0] == name and v[1] & bits == want(insn.pc)]
            if match:
                values.remove(match[0])
            else:
                self.bad('a call that leaves another value', insn.pc, name,
                         *(v for n, v in e.calls if n == name))

    def finish(self, f):
        self.close()
        self.count['end'] = int(f[1])
        self.census.finish()
        for t in self.threads.values():
            for level in t.levels:
                self.left(level)

    # ---- what the whole of it says ----

    # PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path alike"
    def retired(self):
        """{address: times it retired}: one that repeats in itself, once an iteration."""
        times = collections.Counter()
        for (template, lo, hi), n in self.ran.items():
            for insn in self.code[template][lo:hi]:
                times[insn.pc] += n
        return times

    def stops(self):
        """{address of the last instruction of an entry with no outcome: how many}."""
        out = collections.Counter()
        for (template, hi), n in self.cut.items():
            out[self.code[template][hi - 1].pc] += n
        return out
