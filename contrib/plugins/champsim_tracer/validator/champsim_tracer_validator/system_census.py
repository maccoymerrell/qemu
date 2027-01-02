#
# ChampSim Tracer validator: the kernel's own record of whose work a trace holds
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# A thread id of a system-mode trace is held to the task the kernel ran there, which the kernel
# itself shows: each task has a stack of its own, and every switch of tasks goes through named
# functions of the scheduler.
# PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one address
# space enter or leave the kernel at the same stack pointer"

import collections

KEPT = 4                    # the findings of a kind that are kept; all are counted
BETWEEN = 16                # the stacks kept of a stretch away from an id's own


# PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel taking
# over a thread never changes its id"
class Census:
    """Every switch of tasks reaches the scheduler's finish_task_switch on the stack of the task
    switched in, so the first store of an entry that begins the function names that task by its
    stack; a stack met again after schedule_tail ran, or after the task it named reached
    do_task_dead, is a new task's, begun on a stack a dead one left.  The entry's thread id is the
    id the trace gives the task there.  A thread that enters the kernel from program code has its
    registers stored on the stack of the task whose code it was, so the first store on a task's
    stack after an id's program code names that task: the one last switched in under the id, or
    the id holds the code of two.  What the kernel gives the stack pointer says whose stack it
    works on between those two places.

    A task born under an id that has run the program's code is a second task under that id, begun
    where the trace shows no switch to it: the birth is counted, and the id keeps its task.

    The trace orders the records of a thread and claims none across threads.  Each id's records
    are therefore read as a stream of their own.  What is kept is by task, by id and by stack,
    and a few findings of each kind: none of it grows with the length of the trace."""

    # PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is
    # claimed."
    def __init__(self, kernel, bits, privileged):
        self.switched, self.born, self.ended = (
            kernel.named(name) for name in ('finish_task_switch', 'schedule_tail',
                                            'do_task_dead'))
        self.bits, self.privileged = bits, privileged
        self.pending = self.now = None              # an entry's id: of a switch; of any entry
        self.fresh, self.task = set(), {}           # ids: a birth seen; the task switched in
        self.dead, self.took = {}, {}               # an ended task's stack: the switches read by
                                                    # its end; id: such a stack it began on
        self.shared = 0                             # births under another
        self.entering = {}                          # id: False in program code, True past it
        self.generation = collections.Counter()
        self.ids = collections.defaultdict(set)     # task: the ids it was switched in under
        self.own = collections.defaultdict(set)     # id: the stacks of the tasks it was given
        self.strays, self.astray = 0, []            # (id, its task's stack, the stack entered)
        self.stood = collections.defaultdict(set)   # id: every stack it was on
        self.unborn = collections.defaultdict(set)  # stack: the ids on it, no live task known there
        self.ahead = collections.defaultdict(set)   # id: stacks it was on ahead of a birth there
        self.among = collections.defaultdict(set)   # id: the stacks of live tasks it was on
        self.stack = {}                             # id: the one it is on
        self.landing = {}                           # id: (block, index, stack) its entry ended on
        self.between = collections.defaultdict(list)    # id: those since one of its own
        self.away = collections.Counter()           # how many others lay between: how often
        self.far = []                               # (how many, the id, the stacks) of the most
        self.program, self.every = set(), set()     # ids: of program code, of any entry
        self.switches = self.unread = 0
        self.linked = self.unjudged = self.silent = 0   # entries to the kernel, by what they name

    def begin(self, pc, lo, thread, resumed):
        """An entry of the thread begins, at index lo of the block that starts at pc; resumed
        where the trace stated its register file since its last entry, as it does where a
        thread is taken up."""
        self.unread += self.pending is not None     # a switch whose entry stored nothing
        self.pending, self.now = None, thread
        self.every.add(thread)
        block, index, stack = self.landing.pop(thread, (None, None, None))
        if (block, index) == (pc, lo) and not resumed:
            self.stand(thread, stack)               # the id itself goes on behind the instruction
        if not self.privileged(pc):
            self.left(thread)
            self.entering[thread] = False
            if not lo:
                self.program.add(thread)
            return
        if thread in self.entering:
            self.entering[thread] = True
        if lo:
            return
        if pc in self.born:
            self.fresh.add(thread)
        elif pc in self.ended and thread in self.task:
            self.dead[self.task[thread][0]] = self.switches
        elif pc in self.switched:
            self.pending = thread

    def left(self, thread):
        """The id is back in program code.  A stretch of the kernel it came through with no store
        on the stack of a task some switch has shown names no task: the id's own is not shown
        before its first switch, and a handler may save no register."""
        if self.entering.pop(thread, False):
            self.silent += thread in self.task
            self.unjudged += thread not in self.task

    def store(self, address):
        """The address of a store of the entry begun last."""
        stack = address >> self.bits
        if self.entering.get(self.now) and stack in self.generation:
            del self.entering[self.now]
            if self.now not in self.task:
                self.unjudged += 1
            elif self.task[self.now][0] != stack:
                self.strays += 1
                if len(self.astray) < KEPT:
                    self.astray.append((self.now, self.task[self.now][0], stack))
            else:
                self.linked += 1
        if self.pending is None:
            return
        # The kernel begins a task's thread at the return its first switch comes to, so the id
        # that made the switch runs the rest of it on the newborn's stack, ahead of the birth
        # this switch shows; an id on a stack whose task the switch shows alive was among its
        # frames.
        # PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
        new = self.pending in self.fresh or stack in self.dead
        for thread in self.unborn.pop(stack, set()) - {self.pending}:
            (self.ahead if new else self.among)[thread].add(stack)
        self.generation[stack] += new
        self.dead.pop(stack, None)
        if self.pending in self.fresh and self.pending in self.program:
            self.shared += 1
        else:
            self.given(self.pending, (stack, self.generation[stack]))
        self.switches += 1
        self.fresh.discard(self.pending)
        self.pending = None

    def given(self, thread, task):
        """The switch that ends brought the task in under the id."""
        self.task[thread] = task
        self.ids[task].add(thread)
        if task[0] not in self.own[thread]:
            self.own[thread].add(task[0])
            # the stack was the id's own before a switch named it
            since, self.between[thread] = self.between[thread], []
            for stack in since:
                self.passes(thread, stack)

    # PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
    # judged the same way."
    # PLAN 02 §5.1: "kernel work running in that address space, including kernel threads that
    # borrow it, each as its own thread"
    def stands(self, address, goes_on=None):
        """The address an instruction of the entry begun last left in the stack pointer; goes_on
        is the (block, index) behind that instruction where the entry ends on it short of its
        block's end.  An id is on a stack where it runs an instruction there.  What the last
        instruction of such an entry leaves is where the work goes on, and under the same id
        only where the id's next entry begins behind that instruction with no register file
        stated for it since: the load of a switch ends its entry, what it loads is the stack of
        the thread switched to, and the thread that made it is taken up later at that very
        place, with its registers stated."""
        stack = address >> self.bits
        if goes_on:
            self.landing[self.now] = goes_on + (stack,)
        else:
            self.stand(self.now, stack)

    def stand(self, thread, stack):
        """The id runs on the stack.  The stack an id is first on is its task's own.  One a task
        left that ended, with a switch read since its end, is a new task's, as it is where a
        switch shows one switched in: what an ended task runs on is the one switch away from it,
        which on one processor no other comes before.  A stack no switch has named, or one an
        ended task left, has no live task known on it: the next switch that names it says whose
        it was (store)."""
        if stack in self.generation and stack not in self.dead:
            self.among[thread].add(stack)
        else:
            self.unborn[stack].add(thread)
        if self.stack.get(thread) != stack:
            if thread not in self.stack and self.switches > self.dead.get(stack, self.switches):
                self.took[thread] = stack
            self.stack[thread] = stack
            self.stood[thread].add(stack)
            self.passes(thread, stack)

    def passes(self, thread, stack):
        """The id goes on to a stack.  One of its own ends a stretch away from them; of the
        stretch no more is kept than shows it too long."""
        between = self.between[thread]
        if stack in self.own[thread]:
            self.returned(thread, between)
            between.clear()
        elif len(between) < BETWEEN:
            between.append(stack)
        else:
            between[:] = self.others(between + [stack])[:BETWEEN]

    def others(self, stacks):
        """Those of the stacks that are tasks', each but once for a run of it."""
        out = []
        for stack in stacks:
            if stack in self.generation and out[-1:] != [stack]:
                out.append(stack)
        return out

    def returned(self, thread, between):
        stacks = self.others(between)
        self.away[len(stacks)] += 1
        if len(stacks) > 1:
            self.far = sorted(self.far + [(len(stacks), thread, stacks[:3])], reverse=True)[:KEPT]

    def finish(self):
        """The trace is over: so is each id's last stretch."""
        for thread, stacks in self.own.items():
            if stacks:
                self.returned(thread, self.between[thread])


# PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
# taking over a thread never changes its id"
def census(name, k, threads):
    """The thread-census cell: the program's threads are its tasks, one id each and no other id;
    a task is switched in under one id every time, from its birth to its end, whether or not it
    reaches the program's code before it is switched out; no task of the kernel's own shares a
    program thread's id; and an id's program code is its task's, which the stack the id next
    enters the kernel on names.  An id no task was switched in under yet has no task to be judged
    against, and a handler that saves no register stores on no task's stack: those entries are
    counted.  No task is born under the id of a thread of the program.

    An id no switch shows is a task's that is never switched in under the gate: another
    program's, whose work comes into the traced address space where it switches to a thread of
    the program.  It comes there on its own stack, and the load of the switch, which ends its
    work there, puts it on no other (Census.stands).  Its own stack is one no switch names, or
    the one it began on where a task that ended had left it (Census.stand): the kernel gives a
    new task the stack a dead one left, and no switch shows a task born outside the traced
    address space.  So an id no switch shows that runs on stacks the switches name, and on none
    of its own, is a piece split off a task of those stacks; and two such ids on one stack of
    their own are pieces of one task.  A stack it ran on only ahead of the birth of the task a
    switch then shows there is no task's yet: the id that switches to a newborn runs the rest of
    the switch on the newborn's stack, as any id does (Census.store).  One whose work is on no
    stack the trace shows, or on none but such a one, has none to be judged by: it is counted."""
    split = sorted((task, sorted(ids)) for task, ids in k.ids.items() if len(ids) != 1)
    owned = {task: min(ids & k.program) for task, ids in k.ids.items() if ids & k.program}
    unseen = k.every - k.program - set().union(*k.ids.values())
    own = {i: {s for s in k.stood[i] if s not in k.generation or k.took.get(i) == s}
           for i in unseen}
    theirs = {i: {s for s in k.stood[i] - own[i] if s in k.among[i] or s not in k.ahead[i]}
              for i in unseen}
    pieces = sorted(i for i in unseen if theirs[i] and not own[i])
    early = sum(bool(k.stood[i]) and not own[i] and not theirs[i] for i in unseen)
    nowhere = sum(not k.stood[i] for i in unseen)
    on = collections.Counter(s for stacks in own.values() for s in stacks)
    crowded = sorted(hex(s) for s, n in on.items() if n > 1)
    held = (k.switches > 0 and not k.unread and len(k.program) == threads and not split and
            len(owned) == threads and set(owned.values()) == k.program and
            k.linked > 0 and not k.strays and k.shared == 0 and not pieces and not crowded)
    return (name + ' thread census', held,
            '%d switches read, %d not; program code under %d ids of %d threads, %d tasks of the '
            'program; %d tasks under more than one id %s; %d entries to the kernel from program '
            'code on the stack of their id\'s task, %d on another\'s %s, %d under an id with no '
            'task yet, %d of an id with one that stored on no task\'s stack; '
            '%d ids no switch showed, %d of them begun on the stack an ended task left, %d on '
            'other tasks\' stacks and none of their own %s, %d on none but a newborn\'s ahead of '
            'its birth, %d on no stack, %d of their stacks '
            'under more than one %s; %d tasks born under the id of a thread of the program'
            % (k.switches, k.unread, len(k.program), threads, len(owned), len(split),
               [(hex(t[0]), t[1], len(ids)) for t, ids in split[:4]], k.linked, k.strays,
               [(i, hex(a), hex(b)) for i, a, b in k.astray], k.unjudged, k.silent,
               len(unseen), sum(i in k.took for i in unseen), len(pieces), pieces[:6], early,
               nowhere, len(crowded), crowded[:4], k.shared))


# PLAN 02 §5.1: "kernel work running in that address space, including kernel threads that borrow
# it, each as its own thread"
def borrowed(name, k):
    """The kernel's own tasks that ran in the program's address space, by the scheduler's
    switches: the trace holds some, each under an id, and no two under one."""
    under = collections.defaultdict(list)
    for task, ids in k.ids.items():
        if not ids & k.program:
            for thread in ids:
                under[thread].append(task)
    crowded = sorted((thread, len(tasks)) for thread, tasks in under.items() if len(tasks) > 1)
    return (name + ' kernel threads', len(under) > 0 and not crowded,
            '%d tasks of the kernel\'s own under %d ids; ids of more than one (id, tasks) %s'
            % (len({task for tasks in under.values() for task in tasks}), len(under), crowded[:4]))


# PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
# taking over a thread never changes its id"
def stood(name, k):
    """The cell of the stacks the kernel works on.  An id's work is on the stack of its own task.
    A switch is the load of the stack pointer, and the work behind the load is the thread's whose
    stack it loads.  So between two stretches on its own stack an id runs on no other task's,
    but for a task it is the first to switch to: that one's thread begins at the first return
    made from the frame the kernel built for it, and its work up to there is recorded under the
    id that made the switch, once for a task.  More is the work of a thread the id is not."""
    stretches, wrong = sum(k.away.values()), sum(n for m, n in k.away.items() if m > 1)
    return (name + ' kernel stacks',
            k.switches > 0 and stretches > 0 and not wrong and k.away[1] <= len(k.ids),
            '%d stretches of an id on the stack of its task, with other tasks\' stacks between '
            'them: %s; %d with more than one %s'
            % (stretches, ', '.join('%d on %d' % (k.away[m], m) for m in sorted(k.away)), wrong,
               [(i, n, [hex(s) for s in on]) for n, i, on in k.far]))
