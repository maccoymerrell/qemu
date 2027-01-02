#
# ChampSim Tracer validator: the cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# A cell holds one property of a trace against what the model computed for the program.  A
# cell that found nothing to compare fails: every cell states how much it compared.  A cell
# reads the body of a trace as a stream, and keeps of it a count or two for each thread.
# PLAN 04 §7: "the validator's cells each fail on a planted defect before they pass"

import collections
import itertools

from .machine import RETURN, SIGNAL, Partial, Within
from .trace import Registers, accesses, outcome, overcounted, rows

# What the cells read of one program: the ISA module, the model machine after its run, the
# Trace of each run (one run, or two of the same command line), the size and the digest of
# each run's members, and what the stages recorded (exit statuses, the start of each standard
# output, the audit's text).
Context = collections.namedtuple('Context', 'isa model traces members stages signalled')

SHOWN = 3                               # differences a cell prints before it only counts


class Report:
    """The verdicts, printed as they are reached, each under the program it is of."""

    def __init__(self):
        self.held = self.failed = self.absent = 0
        self.program = ''

    def hold(self, cell, ok, text):
        self.held += bool(ok)
        self.failed += not ok
        print('%-7s %s/%s: %s' % ('held' if ok else 'FAILED', self.program, cell, text))

    def none(self, cell, text):
        """The cell has no subject here: the ISA has no such instruction, or the program is
        not one the property is stated of."""
        self.absent += 1
        print('%-7s %s/%s: %s' % ('n/a', self.program, cell, text))


def aligned(ctx):
    """(thread, the model's step, the trace's instruction) for the instructions of the first
    run's body, in its order: a thread's are paired with its steps in order while their PCs
    agree.  The model's last step is the thread's exit, which `thread_end` holds."""
    steps = [modelled.steps for modelled in ctx.model.threads]
    at, apart = collections.Counter(), set()
    for x in ctx.traces[0].executed():
        thread = x.entry.thread
        mine = steps[thread] if thread < len(steps) else ()
        if thread in apart or at[thread] >= len(mine) - 1 or mine[at[thread]].pc != x.pc:
            apart.add(thread)
            continue
        at[thread] += 1
        yield thread, mine[at[thread] - 1], x


def judged(ctx, same, *measures):
    """{thread: (its pairs, how many of them differ, the first few of those as text, the sum
    of each measure over the pairs)}, for every thread of the program."""
    count, where = collections.Counter(), collections.defaultdict(list)
    for thread, step, x in aligned(ctx):
        count[thread, 'pairs'] += 1
        for k, measure in enumerate(measures):
            count[thread, k] += measure(step, x)
        if not same(step, x):
            count[thread, 'bad'] += 1
            if count[thread, 'bad'] <= SHOWN:
                where[thread].append('at 0x%x (entry %d)' % (x.pc, x.entry.seq))
    return {thread: (count[thread, 'pairs'], count[thread, 'bad'], '; '.join(where[thread]),
                     [count[thread, k] for k in range(len(measures))])
            for thread in range(len(ctx.model.threads))}


def scanned(ctx, *finders):
    """{thread: for each finder (how many things it names in the thread's instructions, the
    first few of them)}, for every thread the first run's trace holds."""
    count, shown = collections.Counter(), collections.defaultdict(list)
    for x in ctx.traces[0].executed():
        for k, finder in enumerate(finders):
            found, first = finder(x), shown[x.entry.thread, k]
            count[x.entry.thread, k] += len(found)
            first += found[:SHOWN - len(first)]
    return {thread: [(count[thread, k], shown[thread, k]) for k in range(len(finders))]
            for thread in ctx.traces[0].threads}


def container(ctx, report):
    trace, stages = ctx.traces[0], ctx.stages
    report.hold('container', stages['decode'] == [0] * len(ctx.traces),
                'cst_decode read every container whole (exit %s)' % stages['decode'])
    report.hold('container', trace.header.get('isa') == str(ctx.isa.TRACE_ISA),
                'the header names the ISA: %s' % trace.header.get('isa'))
    flags = set(trace.header.get('flag_names', '').split(','))
    report.hold('container', {'CST_FLAG_MEM_DATA', 'CST_FLAG_REG_DATA'} <= flags,
                'the header states memory and register capture')
    report.hold('container', trace.entries and trace.end == trace.entries,
                'END counts the %d entries of the body: %s' % (trace.entries, trace.end))


# PLAN 04 §7: "determinism (two runs identical); `cst_audit` 100 %"
def audit(ctx, report):
    text = ctx.stages['audit_text']
    whole = 'every byte of every member accounted for: yes' in text and '(100.00 %)' in text
    report.hold('audit', ctx.stages['audit'] == 0 and whole,
                'cst_audit accounts for every byte (exit %s)' % ctx.stages['audit'])


def guest(ctx, report):
    said, runs = bytes(ctx.model.output), len(ctx.traces)
    report.hold('guest', ctx.stages['exit'] == [0] * runs,
                'the program exits 0 under the tracer: %s' % ctx.stages['exit'])
    report.hold('guest', said and ctx.stages['stdout'] == [said] * runs,
                'it writes the %d bytes the model wrote' % len(said))


# PLAN 02 §0: "`thread_id` is a guest-thread identity, never a vCPU id"
def threads(ctx, report):
    want, have = list(range(len(ctx.model.threads))), sorted(ctx.traces[0].threads)
    report.hold('threads', want and want == have,
                'the trace holds the program\'s %d threads: %s' % (len(want), have))


# PLAN 04 §4.2: "correct-path attribution, memop counts, branch outcome consistency"
def attribution(ctx, report):
    told = judged(ctx, lambda step, x: True)
    for thread, modelled in enumerate(ctx.model.threads):
        want, pairs = len(modelled.steps) - 1, told[thread][0]
        have, pc, _ = ctx.traces[0].threads.get(thread, (0, None, None))
        last = have and pc == modelled.steps[-1].pc
        report.hold('attribution', want and pairs == want == have - bool(last),
                    'thread %d: %d instructions before its exit, %d in the trace, the first '
                    '%d the same' % (thread, want, have - bool(last), pairs))


# PLAN 02 §1.7: "Changed bytes under a block's start PC mint a new revision of that block"
def recorded_bytes(ctx, report):
    told = judged(ctx, lambda step, x: step.raw.hex() == x.raw)
    for thread, (pairs, bad, where, _) in told.items():
        report.hold('bytes', pairs and not bad,
                    'thread %d: %d instructions, %d with other bytes than ran %s'
                    % (thread, pairs, bad, where))


def same_accesses(wanted, recorded):
    return len(wanted) == len(recorded) and all(
        (a.addr, a.size) == r[:2] and a.value in (None, r[2]) for a, r in zip(wanted, recorded))


# PLAN 02 §1.2: "One access per architectural access, with its true address and size"
def memops(ctx, report):
    told = judged(ctx, lambda step, x: same_accesses(step.loads, accesses(x, 'LOAD')) and
                  same_accesses(step.stores, accesses(x, 'STORE')),
                  lambda step, x: len(step.loads), lambda step, x: len(step.stores))
    for thread, (_, bad, where, (loads, stores)) in told.items():
        report.hold('memops', loads and stores and not bad,
                    'thread %d: %d loads and %d stores, %d instructions with other accesses %s'
                    % (thread, loads, stores, bad, where))


# PLAN 04 §4.2: "correct-path attribution, memop counts, branch outcome consistency"
def counts(ctx, report):
    told = scanned(ctx, lambda x: [x.pc] if any(x.stated) else [],
                   lambda x: ['%x' % x.pc] if overcounted(x) else [])
    for thread, ((stating, _), (over, where)) in told.items():
        report.hold('counts', stating and not over,
                    'thread %d: %d executions of instructions that state load or store '
                    'positions, %d with more accesses than stated %s'
                    % (thread, stating, over, where))


def same_values(step, x):
    if [name for name, _ in step.dsts] != x.dsts:
        return False
    return all(value in (None, x.fields.get(('DST_REG', k)))
               for k, (_, value) in enumerate(step.dsts))


def unvalued(x):
    """The destinations of an instruction of which the trace holds no byte."""
    return ['0x%x %s' % (x.pc, name) for k, name in enumerate(x.dsts)
            if not x.fields.get(('DST_REG_WIDTH', k))]


# PLAN 02 §1: "with register capture on, each destination's value after the instruction"
def values(ctx, report):
    told, blank = judged(ctx, same_values, lambda step, x: len(step.dsts)), scanned(ctx, unvalued)
    for thread, (_, bad, where, (count,)) in told.items():
        report.hold('values', count and not bad,
                    'thread %d: %d destinations, %d instructions with other registers or '
                    'values %s' % (thread, count, bad, where))
        # PLAN 04 §2.2: "the current value of `facts->dst[i]` read from `env` at its declared
        # offset"
        none, first = blank.get(thread, [(0, [])])[0]
        report.hold('values', ctx.traces[0].threads.get(thread, [0])[0] and not none,
                    'thread %d: %d destinations of which the trace holds no byte: %s'
                    % (thread, none, first))


# PLAN 02 §2: "Every block ending in a branch carries its resolved direction and target"
def outcomes(ctx, report):
    told = judged(ctx, lambda step, x: step.outcome == outcome(x),
                  lambda step, x: bool(step.outcome and step.outcome[0]),
                  lambda step, x: bool(step.outcome and not step.outcome[0]))
    for thread, (_, bad, where, (taken, fell)) in told.items():
        report.hold('outcomes', taken and fell and not bad,
                    'thread %d: %d block ends taken and %d not, %d with another direction or '
                    'target %s' % (thread, taken, fell, bad, where))


# What a block is by its bytes, whatever of it ran: a block no entry reaches the end of (its
# branch's slot raised, and nothing came back) is in the dictionary whole all the same.
# PLAN 02 §0: "the instructions from a branch target up to and including the next instruction
# with a branch type"
# PLAN 02 §0: "with a branch type (§2), plus, on MIPS, that branch's delay slot"
# PLAN 02 §0: "its extent follows from its bytes, it is never minted at another length"
def shapes(ctx, report):
    """Every block of the dictionary ends with its first instruction that has a branch type,
    and with the one behind that where the instruction is a branch or a jump of an ISA with
    delay slots."""
    trace, wrong = ctx.traces[0], []
    for template, size in trace.sizes.items():
        kinds = [trace.insns.get((template, k), (None,) * 4)[3] for k in range(size)]
        ends = [k for k, kind in enumerate(kinds) if kind != 'BRANCH_NONE']
        slot = bool(ends) and ctx.isa.HAS_SLOT and kinds[ends[0]] in ('BRANCH_DIRECT',
                                                                      'BRANCH_INDIRECT')
        if not ends or size != ends[0] + 1 + slot:
            wrong.append('%s: %d instructions, of a branch type at %s' % (template, size, ends))
    report.hold('shapes', trace.sizes and not wrong,
                '%d blocks, each from its start to its first branch and that one\'s delay slot; '
                '%d are not %s' % (len(trace.sizes), len(wrong), wrong[:4]))


# PLAN 02 §0: "the instructions from a branch target up to and including the next instruction
# with a branch type"
# PLAN 02 §0: "with a branch type (§2), plus, on MIPS, that branch's delay slot"
# PLAN 02 §2: "A not-taken branch-likely annuls its slot: the slot is never recorded."
# PLAN 02 §3.4: "A `sigreturn` to the PC where an entry was cut continues that block."
def blocks(ctx, report):
    bad, ends, before = collections.Counter(), collections.Counter(), {}
    places = [Place(modelled) for modelled in ctx.model.threads]
    for thread, step, x in aligned(ctx):
        # the thread's pair before this one, and the slot of the step before that
        was, y, behind = before.get(thread, (None, None, None))
        before[thread] = (step, x, was is not None and was.slot)
        if was is None:
            continue
        closes = x.entry.seq != y.entry.seq
        ends[thread] += closes
        # the instruction that decides where control goes ends its block, or the delay
        # slot behind it does; an annulled slot is in the block and does not execute
        last = bool((was.outcome is not None and not was.slot) or behind)
        size = y.entry.size - (was.slot is False)
        bad[thread] += not places[thread].passed(last, closes, y.entry, size)
    for thread, place in enumerate(places):
        report.hold('blocks', ends[thread] and not bad[thread] and not place.cuts,
                    'thread %d: %d entries, each a whole block ending where the program '
                    'branches or the part of one on a side of the %d places a signal cut; %d '
                    'are not' % (thread, ends[thread], place.count, bad[thread]))


class Place:
    """Where in its block a thread is, instruction by instruction, by the model's account: a
    signal leaves a block at an index, and the return from it goes on at that index.  A block
    whose signal's handler was left for good is never gone on with: a thread that comes to
    that PC again comes there by a branch."""

    def __init__(self, modelled):
        self.moves = {move.at: move.kind for move in modelled.transfers}
        self.left = frozenset(modelled.left)
        self.steps = self.first = self.index = self.count = 0
        self.cuts = []                  # the index each signal being handled left its block at

    # PLAN 02 §0: "If the block resumes at that PC, the rest is a **continuation entry** of the
    # same template at the next index"
    def passed(self, last, closes, entry, size):
        """The thread goes on from the instruction behind the one it was at: whether the entry
        that one is of ends there exactly where it has to, and covers what it has to.  `last`:
        the instruction ends its block; `closes`: the trace ends an entry behind it; `size`:
        the instructions of the entry's block that execute."""
        self.steps += 1
        self.index += 1
        if self.steps in self.left:
            self.cuts.pop()
        move, stop = self.moves.get(self.steps), self.index
        if not last and move is None:
            return not closes
        right = closes and (entry.start, entry.stop) == (self.first, stop) and (
            stop == size if last else stop < size)
        self.first = 0
        if move == SIGNAL:
            self.cuts.append(0 if last else stop)
            self.count += not last
        elif move == RETURN and self.cuts:
            self.first = self.cuts.pop()
        self.index = self.first
        return right


def differs(old, new):
    """Whether the system changed a register from old to new; None where the model does not
    know.  A value it does not know on the new side only is one the system chose.  Two it does
    not know it cannot compare: the link register a handler was left with holds the return the
    system gave that delivery, the next delivery gives one of its own, the same or another,
    and the return from that one puts the first back."""
    # PLAN 02 §3.4: "Each is recorded as a register-file update of every register the OS changed"
    if old is None and (new is None or isinstance(new, Within)):
        return None
    if old is None or new is None or isinstance(new, Within):
        return old is not new
    known = [v if isinstance(v, Partial) else Partial(v, -1) for v in (old, new)]
    both = known[0].known & known[1].known
    if (known[0].value ^ known[1].value) & both:
        return True
    return None if both != -1 & (known[0].known | known[1].known) else False


def misstated(isa, move, stated):
    """The registers a record states otherwise than the system left them: one it changed that
    is missing or has another value, and one it did not change that is there."""
    wrong = []
    for n, new in move.after.items():
        name = isa.reg_name(n)
        changed, there = differs(move.before[n], new), name in stated
        if (changed is not None and changed != there) or \
                (there and new is not None and not new == stated[name]):
            wrong.append(name)
    if stated.get('REG_PC', move.target) != move.target:
        wrong.append('REG_PC')
    return wrong


# The records behind a thread's file are the system's changes to its registers: one where the
# model has each, between the same two instructions, and none anywhere else.
# PLAN 02 §3.4: "Each is recorded as a register-file update of every register the OS changed,
# plus the redirect to its target."
# PLAN 02 §3.4: "No register change the consumer cannot see is ever left out"
def transfers(ctx, report):
    steps, bad, where = collections.Counter(), collections.Counter(), []
    due = [collections.deque(modelled.transfers) for modelled in ctx.model.threads]
    filed, found = set(), collections.Counter()
    for x in ctx.traces[0].moments():
        if not isinstance(x, Registers):
            steps[x.entry.thread] += 1
            continue
        if x.thread not in filed:
            filed.add(x.thread)         # its register file, which `regfiles` holds
            continue
        moves = due[x.thread] if x.thread < len(due) else ()
        if not moves or moves[0].at != steps[x.thread]:
            bad['extra'] += 1
            continue
        move = moves.popleft()
        wrong = misstated(ctx.isa, move, x.values)
        found[move.kind] += 1
        bad[move.kind] += bool(wrong)
        where += ['%s behind instruction %d: %s' % (move.kind, move.at, wrong[:SHOWN])] \
            if wrong and len(where) < SHOWN else []
    for kind in (SIGNAL, RETURN):
        want = sum(move.kind == kind for t in ctx.model.threads for move in t.transfers)
        if not ctx.signalled and not want:
            report.none('transfers', 'the program installs no handler and takes no %s' % kind)
            continue
        report.hold('transfers', want and found[kind] == want and not bad[kind],
                    '%d of the %d %ss are register-file updates where they happen, %d with '
                    'other registers or values than the system left %s'
                    % (found[kind], want, kind, bad[kind], where))
    report.hold('transfers', filed and not bad['extra'],
                '%d register-file updates where the system changed nothing' % bad['extra'])


# PLAN 02 §3.5: "In user mode `exit`/`exit_group` retire and the thread's end is recorded there"
def thread_end(ctx, report):
    trace = ctx.traces[0]
    for thread, modelled in enumerate(ctx.model.threads):
        have, pc, seq = trace.threads.get(thread, (0, None, None))
        flagged = trace.ends.get(thread, [])
        ok = have and pc == modelled.steps[-1].pc and flagged == [seq]
        report.hold('thread_end', ok,
                    'thread %d: its exit call at 0x%x ends its last entry, which alone is '
                    'flagged THREAD_END (flagged: %s; the trace ends at %s)'
                    % (thread, modelled.steps[-1].pc, flagged,
                       hex(pc) if pc is not None else None))


# PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again"
def revisions(ctx, report):
    seen = collections.defaultdict(lambda: collections.defaultdict(set))
    for _, step, x in aligned(ctx):
        seen[step.pc][step.raw].add(x.entry.template)
    patched = {pc: by_raw for pc, by_raw in seen.items() if len(by_raw) > 1}
    bad = 0
    for by_raw in patched.values():
        named = list(by_raw.values())
        distinct = set().union(*named)
        bad += any(len(templates) != 1 for templates in named) or len(distinct) != len(named)
    report.hold('revisions', patched and not bad,
                '%d instructions ran with more than one form; %d do not name one template '
                'for each form' % (len(patched), bad))


# PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
def regfiles(ctx, report):
    trace = ctx.traces[0]
    for thread, modelled in enumerate(ctx.model.threads):
        have = trace.regfiles.get(thread, {})
        want = {'REG_PC': modelled.start_pc}
        want.update((ctx.isa.reg_name(n), value) for n, value in modelled.start_regs.items()
                    if value is not None)
        bad = sorted(name for name, value in want.items() if have.get(name) != value)
        report.hold('regfiles', have and trace.regfile_first.get(thread) and not bad,
                    'thread %d: its register file comes before its entries and holds the %d '
                    'registers the model knows; wrong: %s' % (thread, len(want), bad[:SHOWN]))


# PLAN 02 §9.3: "integer flags register, x86 (EFLAGS) and AArch64 (NZCV); RISC-V and MIPS have
# none, so no byte."
def metaflags(ctx, report):
    families = ctx.traces[0].families
    if not ctx.isa.HAS_FLAGS:
        report.hold('metaflags', families['DST_REG'] and not families['METAFLAGS'],
                    '%s has no integer flags register: %d METAFLAGS cells'
                    % (ctx.isa.NAME, families['METAFLAGS']))
        return
    names = ctx.traces[0].maps['metaflags']
    told = judged(ctx, lambda step, x: same_flags(ctx.isa, names, step, x),
                  lambda step, x: 'REG_FLAGS' in dict(step.dsts))
    for thread, (_, bad, where, (count,)) in told.items():
        report.hold('metaflags', count and not bad,
                    'thread %d: %d instructions write the flags, %d with another canonical '
                    'byte than theirs or with one and no flags written %s'
                    % (thread, count, bad, where))


# PLAN 02 §9.3: "Carry is the unsigned carry or borrow; parity exists on x86 only and reads 0
# on AArch64."
def canonical(isa, names, flags):
    """The canonical byte of a flags-register value, as far as the model knows the value: a
    flag under the trace's own name for its bit, and nothing in a bit the ISA has no flag
    for."""
    known = flags if isinstance(flags, Partial) else Partial(flags, -1)
    bits = [(names[name], bit) for name, bit in isa.CANONICAL.items()]
    return Partial(sum(to for to, bit in bits if known.value & bit),
                   ~sum(to for to, bit in bits if not known.known & bit))


def same_flags(isa, names, step, x):
    """An instruction that writes the flags carries their canonical byte, and no other
    instruction carries one."""
    have, written = x.fields.get(('METAFLAGS', 0)), dict(step.dsts)
    if 'REG_FLAGS' not in written:
        return have is None
    flags = written['REG_FLAGS']
    return have is not None and (flags is None or canonical(isa, names, flags) == have)


# PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path and wrong path alike"
def selfloop(ctx, report):
    if not ctx.isa.HAS_SELFLOOP:
        report.none('selfloop', '%s has no REP string and no MOPS instruction' % ctx.isa.NAME)
        return
    further, bad, before = collections.Counter(), collections.Counter(), {}
    blocks = collections.defaultdict(set)
    for thread, step, x in aligned(ctx):
        was = before.get(thread)
        before[thread] = step
        if was is None or was.pc != step.pc or was.outcome != (True, step.pc):
            continue                    # not an iteration behind another of its instruction
        further[thread] += 1
        alone = (x.entry.start, x.entry.stop, x.entry.size) == (0, 1, 1)
        bad[thread] += not alone or x.branch != 'BRANCH_REP'
        blocks[thread, step.pc, step.raw].add(x.entry.template)
    for (thread, _, _), named in blocks.items():
        bad[thread] += len(named) != 1
    for thread in range(len(ctx.model.threads)):
        report.hold('selfloop', further[thread] and not bad[thread],
                    'thread %d: %d iterations behind the first of their instruction, each an '
                    'entry of its one-instruction block; %d are not, or name more blocks than '
                    'one' % (thread, further[thread], bad[thread]))


# The header's datetime is the wall clock of the run and the one field two runs may differ
# in.  The size the header member has in the container goes with it: it is what the codec
# makes of a header with that datetime in it.
# PLAN 03 §T9: "`simpoint_weight`, `command`, `datetime`, `comment`, `target_name`"
def timeless(trace):
    """A run's rows without what the wall clock of the run decides, one at a time."""
    for row in rows(trace.path):
        if row[:2] == ['header', 'datetime']:
            continue
        if row[0] == 'member' and row[1].split('.')[0] == 'header':
            row[2] = ''                 # its size in the container
        yield row


# PLAN 02 §9.5: "Where the guest's execution is a function of its inputs (a single-vCPU user-mode
# run with the pins of 01 §3.9), the trace is bit-deterministic"
def determinism(ctx, report):
    if len(ctx.traces) < 2:
        report.none('determinism', 'the program\'s threads interleave as the host runs them')
        return
    first, second = ctx.members
    for name in ('body', 'templates', 'mappings'):
        if name in first or name in second:
            report.hold('determinism',
                        first.get(name, (0,))[0] and first.get(name) == second.get(name),
                        'the %s member is the same bytes in both runs' % name)
    count = differ = 0
    for mine, yours in itertools.zip_longest(*(timeless(trace) for trace in ctx.traces)):
        count += mine is not None
        differ += mine != yours
    report.hold('determinism', count and not differ,
                'both runs decode to the same %d rows, the header\'s datetime and the '
                'size its member compresses to aside' % count)


CELLS = (container, audit, guest, threads, attribution, recorded_bytes, memops, counts, values,
         outcomes, shapes, blocks, thread_end, revisions, regfiles, transfers, metaflags,
         selfloop, determinism)


def run(ctx, report):
    """Every cell over one program's context."""
    for cell in CELLS:
        cell(ctx, report)
