#
# ChampSim Tracer validator: the judgements of the system-mode cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Each function judges one thing of one run and returns a cell: (name, held, what was found).
# What it holds the trace to is the architecture's rules (system_read), the counts the guest is
# built with, what the guest printed of itself, the kernel's symbols, or the witness, a second
# plugin that counted beside the tracer (system_witness.cc).
# PLAN 04 §7: "system cells: marked process traced whole; fault continuation ranges; thread ids
# stable across a `clone`-heavy guest; `interrupts=0` excludes handlers; PAN read passes"

import collections
import re

from .system_census import borrowed, census, stood
from .system_isa import EITHER, SYNC

# What the guest does between its markers; it is built with these counts.
COUNT = collections.OrderedDict(
    SPINS=2000, CALLS=20, PAGES=8, SIGNALS=3, TURNS=6, WAVES=2, WORKERS=3, ITERATIONS=50,
    STACKS=2, SPREAD=4096, BARE=4)
WORKERS = COUNT['WAVES'] * COUNT['WORKERS']
# The program's threads: its first, the workers of every wave, the threads that hold the first
# one's per-thread pointer, the thread that signals the first on the stack it leaves, and the
# threads that stack is handed to.
THREADS = 1 + WORKERS + COUNT['BARE'] + 1 + COUNT['STACKS']
# The signals its first thread takes: those it raises itself, and one the first worker of each
# wave sends it while it waits inside the kernel, switched out.
SIGNALLED = COUNT['SIGNALS'] + COUNT['WAVES']
# How often each counted instruction of the guest retires, all threads together.
# An illegal one never does: its handler leaves it.
# PLAN 02 §3.1: "The instruction does not retire. The handler runs on behalf of the faulting
# thread, one nesting level deeper."
# PLAN 02 §3.2: "The instruction retires and ends its block; its own architectural writes"
RETIRES = {
    'sg_spin_at': COUNT['SPINS'], 'sg_calls_at': COUNT['CALLS'], 'sg_touch_at': COUNT['PAGES'],
    'sg_illegal_at': 0, 'sg_trap_at': 1, 'sg_refused_at': 1, 'sg_on_signal_at': SIGNALLED,
    'sg_took_at': COUNT['TURNS'], 'sg_aged_at': 1, 'sg_worker_at': WORKERS * COUNT['ITERATIONS'],
    'sg_bare_at': COUNT['BARE'] * COUNT['ITERATIONS'],
    'sg_stack_user_at': COUNT['STACKS'] * COUNT['ITERATIONS'],
    'sg_on_stack_at': 1 + COUNT['STACKS'],
}
# MIPS's own: a conditional trap that does not fire and one that does, and a branch whose delay
# slot faults: neither retires at the fault, and each once after it.
# PLAN 02 §2: "A fault in a slot re-executes the branch: neither retires, and the entry's range
# ends before the branch."
RETIRES_OF = {'mipsel': {'sg_quiet_at': 1, 'sg_fires_at': 1, 'sg_branch_at': 1, 'sg_slot_at': 1}}
# The system calls the guest is sure to make: two for every turn of its threads' loops.
CALLED = COUNT['CALLS'] + COUNT['ITERATIONS'] * (2 * WORKERS + 2 * COUNT['BARE'] +
                                                 COUNT['STACKS'])
# What the guest prints of itself, the threads that changed processor aside.
DID = {'signals': SIGNALLED, 'turns': COUNT['TURNS'], 'stacks': 1 + COUNT['STACKS'], 'aged': 1,
       'bares': COUNT['BARE'], 'fetched': 1, 'refused': 1}
TRAPPED = {'mipsel': 3}         # an illegal instruction and a trap; on MIPS a conditional one too

ALERT = 'champsim_tracer: ALERT: '
# What the tracer says where work goes on as another thread than the one it ran as, and nothing
# before it told the two apart: a return to user that resumes another thread, or a load of the
# stack pointer back to a stack whose thread has gone on elsewhere under the same name.
UNSEEN = (ALERT + 'work resumes as a different thread with no switch seen before it: the '
          'architecture cannot tell the threads apart there')
# And where two threads that run at once enter the kernel at one stack pointer.
# PLAN 03 §T4: "a thread appearing live on two vCPUs at once; a CPU model with no per-thread pointer
# register. Each: one line per segment"
TWICE = (ALERT + 'a thread appears live on two vCPUs at once: the architecture cannot tell the '
         'threads apart there')


class Said:
    """What a guest printed of itself: what it had mapped at START (runs of pages, each its
    first, how many, the physical page it begins on and its permissions; and the pages of the
    kernel's own making), pages it looked up, where its block over a page's end begins, the time
    its window took, what it did, and the lines beyond those."""

    def __init__(self, lines):
        self.pages, self.cross, self.window, self.did, self.rest = {}, None, None, {}, []
        self.held, self.special = [], []
        for line in lines:
            word = line.split()
            if word[0] == 'SYSTEM_GUEST_MAPS':
                self.held, self.special = [], []
            elif word[0] == 'SYSTEM_GUEST_HELD' and len(word) == 5:
                self.held.append(tuple(int(w, 16) for w in word[1:]))
            elif word[0] == 'SYSTEM_GUEST_SPECIAL' and len(word) == 3:
                self.special.append(tuple(int(w, 16) for w in word[1:]))
            elif word[0] == 'SYSTEM_GUEST_PAGE' and len(word) == 3:
                self.pages[int(word[1], 16)] = int(word[2], 16)
            elif word[0] == 'SYSTEM_GUEST_CROSS' and len(word) == 2:
                self.cross = int(word[1], 16)
            elif word[0] == 'SYSTEM_GUEST_WINDOW' and len(word) == 2:
                self.window = int(word[1].split('=')[1])
            elif word[0] == 'SYSTEM_GUEST_DID':
                self.did = {k: int(v) for k, v in (w.split('=') for w in word[1:])}
            else:
                self.rest.append(line)


class Witness:
    """What the second plugin counted (system_witness.cc)."""

    def __init__(self, path):
        self.fact, self.ran, self.away, self.raised = {}, {}, {}, []
        with open(path) as f:
            for line in f:
                word = line.split()
                if word[0] == 'ran':
                    self.ran[int(word[1], 16)] = int(word[2])
                elif word[0] == 'raised':
                    self.raised.append((int(word[1], 16), int(word[2], 16), int(word[3])))
                elif word[0] == 'away':
                    self.away[int(word[1], 16)] = int(word[2])
                else:
                    self.fact[word[0]] = word[1:]

    def number(self, name, at=0, base=16):
        return int(self.fact[name][at], base)


def rules(name, r, *broken):
    """The rules of `broken` that something in the trace breaks, with the first of each."""
    count = sum(r.count[rule] for rule in broken)
    return count, '; '.join('%d %s %s' % (r.count[rule], rule, r.found[rule])
                            for rule in broken if r.count[rule])


# ---- the guest itself ----

# PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program ending in
# user mode would"
def did(name, isa, status, said, traced):
    """The guest did all it is built to do, and a traced one nothing after END."""
    want = dict(DID, trapped=TRAPPED.get(isa, 2))
    short = {k: said.did.get(k) for k in want if said.did.get(k) != want[k]}
    after = [] if traced else ['SYSTEM_GUEST_OUTLIVED', 'SYSTEM_GUEST_EXIT=0']
    return (name + (' ended at END' if traced else ' run'),
            status == 0 and not short and said.rest == after and said.window is not None,
            'exit %s, the guest did %s, short of its counts %s, after END it printed %s'
            % (status, said.did, short, said.rest[:3]))


# PLAN 02 §7.2: "The tracer's own cost, instrumentation and excursions alike, shifts guest-visible
# time as little as possible, and the remaining shift is measured and reported"
def guest_time(name, said, untraced):
    """The shift, measured by the guest's own clock.  The plan gives it no bound, so there is
    nothing to hold it to: it is a report, and no cell."""
    known = said.window and untraced
    return (name + ' guest time', None,
            'the window took %s ns of the guest\'s time traced and %s untraced: %s times'
            % (said.window, untraced, '%.1f' % (said.window / untraced) if known else '?'))


# What a kernel says where its timers ran late or a processor of its stood still.
LATE = re.compile(r'rcu.*stall|hrtimer: interrupt took|soft lockup|hung task|'
                  r'clocksource.*(unstable|Long readout|skew)')


# PLAN 04 §4.2: "`wp=0` within the measured shift; no lost tick in `dmesg`"
def late(console):
    """What the kernel said of late timers and stuck processors in the console of a boot, each
    from where it begins: a message of the kernel's may stand behind a line of the program's."""
    with open(console, errors='replace') as lines:
        return [found.string[found.start():].strip()[:100]
                for found in filter(None, map(LATE.search, lines))]


# PLAN 02 §7.2: "Time is never offered as the cause of a guest that stops progressing; that is a
# state defect"
def on_time(name, said, untraced):
    """The kernel says of its timers and its processors, traced, no more than it says with no
    tracer: the whole boot is read, the kernel's own start ahead of the markers too."""
    return (name + ' kernel on time', len(said) <= len(untraced),
            'the kernel said %s; with no tracer it said %s' % (said[:3], untraced[:3]))


# PLAN 02 §5.2: "**Where the architecture cannot tell threads apart** (equal thread-pointer values
# switched in the"
def raised_in(log):
    """The alerts a run's standard error holds.  No run raises more than one of a kind."""
    with open(log, errors='replace') as f:
        return [line.strip() for _, line in zip(range(1000), f) if 'ALERT' in line]


# PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
# address space enter or leave the kernel at the same stack pointer"
def alerts(name, log):
    """The kernel does each thread's work on a stack of that thread's own, and switches by
    loading the stack pointer from one to the next: the architecture tells every thread apart
    there, whatever the program does with the stack it hands from thread to thread and with the
    per-thread pointer its threads share.  An alert is the tracer's mistake."""
    raised = raised_in(log)
    return (name + ' alerts', not raised, '%d raised %s, of none' % (len(raised), raised[:2]))


# PLAN 02 §5.2: "the tracer **alerts loudly** at the condition, continues, and counts it"
def twins(name, log, status, trace):
    """The run of two threads that enter the kernel at one stack pointer, each on a processor of
    its own: no two live threads do, so the architecture shows them for one.  The alert is
    raised, once; the run goes on to its END, and its trace is there.  Either of the two may
    also be taken for resumed by the other's return, which is the other alert."""
    raised = raised_in(log)
    held = status == 0 and trace and raised.count(TWICE) == 1 and \
        raised.count(UNSEEN) <= 1 and set(raised) <= {TWICE, UNSEEN}
    return (name + ' alerts', held, 'exit %s, %s trace; %d raised %s, of one that a thread is '
            'live twice' % (status, 'a' if trace else 'no', len(raised), raised[:3]))


# PLAN 02 §5.2: "Splitting one thread in two is the lesser error; two live threads under one
# id is never acceptable."
def twins_apart(name, t, problem):
    """The twins' trace, read: an entry that runs the instruction keeping a twin's own stack
    pointer is that twin's, by the value it writes.  No thread has calls of both twins; both
    twins' calls are there, every one with its value, as many as each makes.  A twin under more
    threads than one is the lesser error: said, and not failed."""
    calls = collections.Counter()
    for held in t.under.values():
        calls.update(held)
    both = sorted(thread for thread, held in t.under.items() if len(held) > 1)
    held = problem is None and not both and t.entries == 2 * COUNT['SPINS'] and \
        sorted(calls.values()) == [COUNT['SPINS']] * 2
    return (name + ' apart', held, '%d entries keep a stack pointer; with its value, %s calls of '
            '%d twins under %d threads; threads with calls of both: %s; %s'
            % (t.entries, sorted(calls.values()), len(calls), len(t.under), both[:4],
               problem or 'read whole'))


# ---- the trace against the architecture's rules ----

# PLAN 02 §0: "an entry is emitted when execution leaves the block, at the range that ran, and the
# block itself never changes"
def whole(name, r):
    """Every entry begins where its thread was to go on: at its last one's target, at the next
    index of the block cut there, or at a vector, one level deeper; and as many levels deeper
    as exceptions were taken where one was taken at a vector ahead of its first instruction,
    each of which the thread's register file states at its vector."""
    broken, what = rules(name, r, 'a gap', 'the middle of a block no cut left',
                         'a cut block begun again', 'instructions out of order')
    c = r.count
    return (name + ' traced whole', not broken and c['by target'] > 0 and c['continued'] > 0 and
            c['entries'] == c['end'],
            '%d entries of %d threads: %d by target, %d continue a cut block, %d at a vector, %d '
            'after a register file elsewhere; %s'
            % (c['entries'], c['threads'], c['by target'], c['continued'], c['delivered'],
               c['moved'], what or 'none out of place'))


# PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it. A
# handler that returns somewhere other than where it was entered (a fixup, a signal, another task)
# still ends its level"
def levels(name, r, faults):
    broken, what = rules(name, r, 'program code inside a level',
                         'a return to the program from elsewhere')
    c = r.count
    fixups, left_out = c['kernel fixups'], c['fixups left out']
    return (name + ' levels', not broken and c['calls'] > 0 and
            (fixups > 0) == bool(faults) and (left_out > 0) != bool(faults),
            '%d calls and traps, %d exceptions, %d interrupts entered a level; %d returns to a '
            'fixup of the kernel\'s, %d of a handler left out; %s'
            % (c['traps'], c['exceptions'], c['interrupts'], fixups, left_out,
               what or 'the program is at level 0 throughout'))


# PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and wherever
# its registers change with no instruction to show it"
def registers(name, r):
    """A thread begins with its whole file, every bank of it; and the file, with every change the
    trace shows since, gives the address of every plain load and store.  A register that gives
    none, of the floating-point or the vector unit, holds in the program's own file what the
    program put there ahead of START."""
    broken, what = rules(name, r, 'a thread with no whole register file',
                         'a register file of another place',
                         'an address its base register does not give')
    c, (kept, bits, want) = r.count, r.target.kept
    there = r.opening.get(kept, 0) & bits
    return (name + ' register files', not broken and c['addresses'] > 0 and c['threads'] > 0 and
            there == want,
            '%d threads begin with a whole file; %d addresses are their base register\'s, %d of a '
            'register not known; %s holds %x of %x; %s'
            % (c['threads'], c['addresses'], c['bases not known'], kept, there, want,
               what or 'no other address'))


# PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
def filed(name, r):
    c = r.count
    return (name + ' first files', c['threads'] > 0 and c['unfiled'] == 0,
            '%d threads, %d of them with an entry ahead of their register file'
            % (c['threads'], c['unfiled']))


# PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
# PLAN format §4.2a: "a positive marker, not an exhaustive one"
def ended(name, r):
    """The thread that runs END ends with its block, and nothing of a thread follows an entry
    that ends it.  Of a thread asleep then the last entry was on the wire already, and the mark
    is no part of it."""
    main, past = sorted(under(r, 'sg_spin_at')), r.count['an entry after its thread\'s end']
    return (name + ' thread ends', len(main) == 1 and r.threads[main[0]].ended and not past,
            'the last entries of %s end their threads, main %s; %d entries follow their thread\'s '
            'end' % (sorted(n for n, t in r.threads.items() if t.ended), main, past))


# PLAN 02 §1: "each memory access with effective address, size, direction"
def accesses(name, r):
    broken, what = rules(name, r, 'more accesses than the instruction states',
                         'a plain access counted otherwise')
    return (name + ' memop counts', not broken and r.count['counts'] > 0,
            '%d counts of loads and stores; %s' % (r.count['counts'], what or 'none otherwise'))


# PLAN 02a §2: "**Each destination's value after the instruction**, available at the
# instruction's completion"
def values(name, r):
    broken, what = rules(name, r, 'a destination with no value')
    c = r.count
    return (name + ' values', not broken and c['system registers'] > 0,
            '%d destinations, %d of them system registers; %s'
            % (c['values'], c['system registers'], what or 'each has its value'))


# PLAN 02 §3.2: "its own architectural writes (x86 `SYSCALL` writes RCX and R11) are its
# destinations in either mode"
def calls(name, r):
    broken, what = rules(name, r, 'a call that leaves another value')
    return (name + ' system calls', not broken and r.count['calls'] >= CALLED,
            '%d by the program\'s code, which makes %d in its loops alone; %s'
            % (r.count['calls'], CALLED, what or 'each leaves what the architecture says'))


# PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
def sides(name, r, privileged):
    bad = [t for t, code in r.code.items()
           if {insn.system for insn in code} != {privileged(code[0].pc)}]
    return (name + ' SYSTEM', len(r.code) > 0 and not bad,
            '%d templates, %d not uniform or on the wrong side %s'
            % (len(r.code), len(bad), bad[:3]))


# PLAN 02 §4: "The handler and everything it runs are excluded, from delivery to the return to the
# interrupted PC"
# PLAN 02 §4: "**`faults=0`.** A synchronous handler is excluded the same way an asynchronous one
# is."
def handlers(name, r, interrupts, faults):
    """Which handlers the run holds.  An interrupt enters the kernel at a vector as any
    exception does, so a handler left out in part shows at the vector, or as a gap."""
    c = r.count
    irq = c['interrupts'] + c['interrupt handlers']
    held = (irq > 0) == bool(interrupts) and (c['exceptions'] > 0) == bool(faults) and \
        (interrupts or faults or c['delivered'] == 0)
    return (name + ' handlers', held,
            '%d entries at a vector: %d levels of interrupts, %d of exceptions; %d entries of the '
            'kernel\'s interrupt handler'
            % (c['delivered'], c['interrupts'], c['exceptions'], c['interrupt handlers']))


# PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI calls,
# `hvc`/`smc`) is that thread's work one level deeper."
def firmware(name, r):
    """The kernel's calls of its firmware: entered at one address, one level deeper than the
    call, as any level is (the cell `levels`), and left to the instruction after it."""
    return (name + ' firmware', r.count['firmware calls'] > 0 and len(r.firmware) == 1,
            '%d calls, entered at %s' % (r.count['firmware calls'],
                                         sorted(hex(a) for a in r.firmware)[:3]))


# ---- the trace against the guest's own counts ----

def under(r, mark):
    """{thread: how often it retired the instruction}."""
    return {thread: n for (name, thread), n in r.tally.items() if name == mark}


# PLAN 04 §7: "system cells: marked process traced whole"
def counted(name, r, isa, marks):
    """Each counted instruction of the guest retires as often as the guest is built to run it,
    and the guest has every one its target's cells name."""
    want = dict(RETIRES, **RETIRES_OF.get(isa, {}))
    found = {mark: sum(under(r, mark).values()) for mark in want}
    absent = sorted(set(want) - set(marks.values()))
    wrong = {mark: (n, want[mark]) for mark, n in found.items() if n != want[mark]}
    return (name + ' counts', not absent and not wrong,
            '%d instructions counted, %d retire otherwise than the guest runs them %s; %d are not '
            'in the guest %s' % (len(found), len(wrong), wrong, len(absent), absent))


# PLAN 02 §3.1: "the block's template, known only up to there, is completed under the same id when
# the rest is fetched. It is one block (§0), never two."
def crossing(name, r, at):
    """The block that runs over the end of a page whose next is first refused: one template,
    which stops where the fetch faulted and goes on from there."""
    found = {t: code for t, code in r.code.items() if code[0].pc == at}
    ranges = sorted((lo, hi, n) for (t, lo, hi), n in r.ran.items() if t in found)
    length = len(next(iter(found.values()))) if len(found) == 1 else 0
    return (name + ' a block over two pages', length > 2 and
            ranges == [(0, 1, 1), (1, length, 1)],
            '%d templates begin at %s, of %d instructions; ranges and their entries %s'
            % (len(found), hex(at) if at else at, length, ranges))


# PLAN 02 §5.2: "Splitting one thread in two is the lesser error; two live threads under one id is
# never acceptable."
def threads(name, r):
    """Every thread of the program runs its code under an id of its own.  The handler on the
    stack that is handed on begins once under each thread the stack is given to, whatever stack
    pointer it returns to user at."""
    n = COUNT['ITERATIONS']
    main, worker, bare, user, stack = (under(r, mark) for mark in (
        'sg_spin_at', 'sg_worker_at', 'sg_bare_at', 'sg_stack_user_at', 'sg_on_stack_at'))
    groups = [set(main), set(worker), set(bare), set(user)]
    apart = len(set().union(*groups)) == sum(len(g) for g in groups)
    held = (len(main) == 1 and apart and worker and set(worker.values()) == {n} and
            len(worker) == WORKERS and set(user.values()) == {n} and
            len(user) == COUNT['STACKS'] and
            len(bare) == COUNT['BARE'] and set(bare.values()) == {n} and
            set(stack) == set(main) | set(user) and set(stack.values()) == {1})
    return (name + ' thread ids', held,
            'main %s, workers %s, of one pointer %s, handed the stack %s, its handler under %s'
            % (sorted(main), worker, bare, user, stack))


# PLAN 02 §5.2: "A thread keeps its id across CPU migration `[01 §3.6]`."
def migrated(name, said):
    """The threads whose ids `thread ids` judges did change processor."""
    return (name + ' migrations', said.did.get('moved', 0) > 0,
            'the workers changed processor %s times' % said.did.get('moved'))


def pages(runs):
    """{page: (its permissions, the physical page it is on)} of runs of pages."""
    return {va + k: (perms, None if frame is None else frame + k)
            for va, n, frame, perms in runs for k in range(n)}


# PLAN 02 §9.6: "The page mappings in force when the segment opens are recorded as a separate
# member of the trace container"
# PLAN 02 §9.6: "in system mode a page is present when the live page tables translate it"
def mappings(name, r, said):
    """The program's pages by the mappings member are those it had at START by the kernel's own
    account of it, page by page and none beside: each on the physical page its pagemap says,
    readable, executed where its area is, and written at most where its area is (a page not yet
    the program's own is not).  Pages of the kernel's making in the program's space are left
    out.  And no leaf of the kernel's is the program's to use, or lets its code be written, or
    lies where the architecture translates through no table."""
    held = pages(said.held)
    made = pages((va, n, None, 0) for va, n in said.special)
    found = {page: row for page, row in pages((va, n, frame, perms) for va, n, perms, frame in
                                              r.leaves).items() if page not in made}
    missing, extra = sorted(set(held) - set(found)), sorted(set(found) - set(held))
    other = [(hex(p), found[p], held[p]) for p in sorted(set(held) & set(found))
             if found[p][1] != held[p][1] or found[p][0] & 0xd != held[p][0] & 5 | 8 or
             found[p][0] & 2 > held[p][0] & 2]
    broken, what = rules(name, r, 'a leaf of the kernel\'s with other permissions',
                         'a leaf where no table translates')
    return (name + ' mappings', held and not missing and not extra and not other and not broken,
            '%d pages of the program\'s, %d by the guest; %d missing %s, %d the guest has not %s, '
            '%d (permissions, frame) otherwise %s; %d leaves of the kernel\'s, %d of its code%s'
            % (len(found), len(held), len(missing), [hex(p) for p in missing[:3]], len(extra),
               [hex(p) for p in extra[:3]], len(other), other[:2], r.count['kernel leaves'],
               r.count['leaves of kernel code'], '; ' + what if what else ''))


# PLAN 02 §1: "the physical page it touched (an access with no RAM translation, a device or an
# absent page on the wrong path, carries none)"
def frames(name, r):
    broken, what = rules(name, r, 'an access on another physical page')
    return (name + ' physical pages', not broken and r.count['frames'] >= COUNT['PAGES'],
            '%d accesses of pages the guest looked up; %s'
            % (r.count['frames'], what or 'each on the page the guest found it on'))


# ---- the trace against the witness ----

# PLAN 02 §3.1: "it retired whole or it raised, and the faulting attempt is never a partial
# execution `[note 2026-11-05]`"
def attempts(r, w):
    """{address: how often the instruction there raised}, by the witness: the exception PC named
    it and the processor went on at a vector of exceptions.  At a vector of interrupts an
    instruction that repeats in itself is named and has done one of its iterations."""
    raised = collections.Counter()
    for pc, to, n in w.raised:
        if r.target.vector(r.kernel, to, pc) in (SYNC, EITHER) or \
                r.within(to) and not r.within(pc):
            raised[pc] += n
    return raised


# PLAN 04 §7: "system cells: marked process traced whole"
# PLAN 02 §4: "No interrupt or event is ever fabricated or lost `[01 §3.8]`."
def witnessed(name, r, w, aside, run):
    """Every instruction, address by address, retired as often as it was begun, less the attempts
    that raised, neither number the trace's: those of the program, and with every handler
    recorded those of the kernel in its address space too, its interrupt handlers among them.
    `aside` are the functions the markers are in, where the witness and the trace begin and end
    apart.  The kernel's are one processor's cell: the window's two ends are instants of the
    processor the markers run on, and what another processor does around them is inside for
    whichever of the witness and the tracer looked first.  The program's threads begin behind
    START and are joined ahead of END, so the program's are judged on any number."""
    everything = run.interrupts and run.faults and run.processors == 1
    retired, raised = r.retired(), attempts(r, w)
    lost, extra, judged, failed = [], [], 0, 0
    for pc in set(retired) | set(w.ran):
        if any(lo <= pc < hi for lo, hi in aside) or \
                (r.target.privileged(pc) and not everything):
            continue
        judged += w.ran.get(pc, 0)
        failed += raised[pc]
        more = w.ran.get(pc, 0) - raised[pc] - retired[pc]
        if more > 0:
            lost.append((hex(pc), more))
        elif more < 0:
            extra.append((hex(pc), -more))
    return (name + ' witnessed', judged > 0 and failed > 0 and not lost and not extra,
            '%d instructions begun%s, of which %d raised; at %d addresses fewer retired %s, at %d '
            'more %s' % (judged, '' if everything else ' by the program', failed, len(lost),
                         sorted(lost)[:4], len(extra), sorted(extra)[:4]))


# PLAN 02 §8.5: "END closes on the whole block it fired in"
# PLAN 02 §4: "The handler and everything it runs are excluded, from"
def ends(name, r, w, run):
    """The first entry is the block after START's, from its start; the last of the thread that
    ran END is END's, whole, with where it went.  The block after START's is where the witness
    counted first; where that is the kernel's, of an interrupt taken as the marker's function
    was left, and the run leaves the handler out, it is where the program went on."""
    main, last = sorted(under(r, 'sg_spin_at')), w.number('last')
    e = r.threads[main[0]].end if main else None
    code, (at, index) = r.code[e.template] if e else [], r.first or (0, None)
    first = w.number('first')
    if r.target.privileged(first) and not run.interrupts:
        first = w.number('own')
    held = ((at, index) == (first, 0) and e is not None and e.hi == len(code) and
            e.target is not None and any(insn.pc == last for insn in code[e.lo:e.hi]))
    return (name + ' first and last', held,
            'begins at %s index %s, by the witness at %s (it counted first at %s); the last '
            'entry of the thread that runs END is [%s, %s) of %d instructions, END in it at %s'
            % (hex(at), index, hex(first), w.fact['first'][0], e and e.lo, e and e.hi,
               len(code), hex(last)))


# PLAN 02 §5.4: "Every record carries its address space, as 01 §3.6 states it: the page-table
# root."
# PLAN 02 §5.4: "Kernel work a thread does under KPTI's kernel tables stays that thread's."
def space(name, r, w, apart):
    """All the program's threads run under one root, and so does the kernel's work for them;
    where the kernel keeps tables of its own for the program, `apart` is the bit of the root
    that tells them, and its work is under both.  What the root is, this run cannot say but by
    the instrument that gives it to the tracer: the machine that writes its own roots
    (system_roots.py) does."""
    root = w.number('root')
    program, kernel = ({r.roots.get(s) for s, of_kernel in r.under if of_kernel == side}
                       for side in (False, True))
    held = root != 0 and program == {root} and kernel == {root, root ^ apart}
    return (name + ' address space', held, 'the program under roots %s, the kernel under %s, '
            'START by the witness under %s' % ([hex(v or 0) for v in program],
                                               [hex(v or 0) for v in kernel], hex(root)))


# PLAN 02 §5.1: "The change happens inside a kernel block, so the verdict can turn mid-block; the
# block follows the entry rule (§0), its terminator unresolved when it turns off."
def turned_off(name, r, w, processors):
    """The entry that holds the instruction that took the program's tables away ends there.  On
    one processor every turn the guest takes with the other program takes them away; on two
    that program may run beside the guest, and the cell is of the times the witness saw."""
    stops = r.stops()
    wrong = [(hex(pc), n, stops[pc]) for pc, n in w.away.items() if stops[pc] < n]
    least = COUNT['TURNS'] if processors == 1 else 1
    return (name + ' gate turns off', sum(w.away.values()) >= least and not wrong,
            'the root changed to another %d times, after %d instructions; %d of them the trace '
            'runs on from %s' % (sum(w.away.values()), len(w.away), len(wrong), wrong[:3]))


# PLAN 02 §5.1: "At every committed change of the address space governing execution, the bytes at
# that address are read through the live context, as the tracer's own read and not the guest's (so
# the guest's access restrictions, PAN or SMAP, never apply to it)"
def gate(name, r, w, other, target, processors):
    """The cells of the turns the guest takes with the program that has no marker.  The guest
    cannot go on from a turn until that program has answered it, so at each the kernel changes
    the address space to that program's and back.  That program holds other bytes at the
    marker's address, and neither it nor work of the kernel's under its tables is in the trace
    (the cell `address space`).  Where the architecture can refuse the kernel its access to a
    user page, the witness found it refused at every return to the program's tables, and the
    guest is traced on after each: that is one processor's cell, for on two the other program
    may run beside the guest and no table change.  The last turn comes once the kernel has aged
    the guest's pages: the marker's page is resident, and its leaf is one the guest's own access
    would fault on or have the processor mark."""
    took, aged = (sum(under(r, mark).values()) for mark in ('sg_took_at', 'sg_aged_at'))
    strays = sum(n for (t, _, _), n in r.ran.items()
                 if other[0] <= r.code[t][0].pc < other[1])
    cells = [(name + ' content gate', strays == 0 and took == COUNT['TURNS'],
              '%d entries in the program with other bytes at the marker\'s address, which took %d '
              'turns' % (strays, took)),
             (name + ' marker page aged', aged == 1,
              'the guest is traced on after %d of the 1 turn it took with its pages aged' % aged)]
    if target.restrict and processors == 1:
        n, m = w.number('refused', 0, 10), w.number('refused', 2, 10)
        cells.append((name + ' PAN read passes', took == COUNT['TURNS'] and n == m > took,
                      'the kernel\'s access to a user page was refused at %d of %d returns to the '
                      'program\'s tables; the guest is traced on after %d of %d turns'
                      % (n, m, took, COUNT['TURNS'])))
    return cells


# PLAN 02a §3: "**Asynchronous interrupt entry**, with the departure PC, and the return to that PC
# in the departed context (02 §4)."
# PLAN 02 §4: "No interrupt or event is ever fabricated or lost `[01 §3.8]`."
def interrupted(name, w):
    """The instrument's own events of an interrupt, read by a plugin that only counts: as many
    are entered as the kernel ran its handler of interrupts, which that plugin counts by the
    handler's own instructions and no event; the exception return that goes to a place an
    interrupt left, in its address space, is that interrupt's, and what runs next is there.  A
    task an interrupt took the processor from has not returned while it does not run: at END
    that is the idle task, which goes on only when nothing else does, and at most one more of
    the kernel's own that it was given up for."""
    entered, returned, wrong, left, taken = (w.number('interrupts', at, 10)
                                             for at in (0, 2, 4, 6, 8))
    return (name + ' INT_ENTER and its return', returned > 0 and wrong == 0 and
            entered == taken and entered == returned + left and left <= 2,
            '%d interrupts entered, the kernel\'s handler run %d times; %d returned to where they '
            'left, %d elsewhere, %d not yet' % (entered, taken, returned, wrong, left))


def judged(name, r, isa, target, run, marks):
    """The cells every traced run has."""
    return [whole(name, r), levels(name, r, run.faults), registers(name, r), filed(name, r),
            ended(name, r), accesses(name, r), values(name, r), calls(name, r),
            sides(name, r, target.privileged), handlers(name, r, run.interrupts, run.faults),
            counted(name, r, isa, marks), threads(name, r), census(name, r.census, THREADS),
            borrowed(name, r.census), stood(name, r.census)]
