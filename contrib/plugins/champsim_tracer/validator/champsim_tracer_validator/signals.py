#
# ChampSim Tracer validator: the signals of a program and the calls that make them
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# A program installs two handlers, closes a page to itself and reads it, and sends itself a
# signal.  The read faults inside a block: its handler opens the page and returns to the
# instruction, which is run again.  The signal the program sends itself is delivered where the
# call that sent it ends, between two blocks.  Both handlers write every register the program
# computes in, so that a return that goes unrecorded leaves none of them right.
# PLAN 02 §3.4: "A `sigreturn` to the PC where an entry was cut continues that block. No
# register change the consumer cannot see is ever left out"

from .machine import ALRM, ILL, SEGV, Inst

PAGE = 4096
OPEN = 3                                # PROT_READ | PROT_WRITE

# The calls a program makes for its signals, by their names here.
ACTION, PROTECT, TELL, RETURN = 'rt_sigaction', 'mprotect', 'tgkill', 'rt_sigreturn'


# PLAN 02 §3.2: "The instruction retires and ends its block"
def calls(numbers, arg, result, word, handler_at, leaves):
    """{call number: what the call does on the model, returning its result}, for an ISA whose
    calls are numbered as `numbers` has them by name, whose argument k arg(thread, k) is and
    whose result register result(thread) reads: struct sigaction holds the handler, `word`
    bytes wide, `handler_at` bytes in, and a delivery leaves in the registers what `leaves`
    says."""
    def action(m, t):
        m.handlers[arg(t, 0)] = (m.load(arg(t, 1) + handler_at, word), leaves)
        return 0

    def protect(m, t):
        span = (arg(t, 0), arg(t, 0) + arg(t, 1))
        (m.closed.discard if arg(t, 2) else m.closed.add)(span)
        return 0

    def tell(m, t):
        signal = arg(t, 2)
        t.then = lambda: m.deliver(t, signal)
        return 0

    # The call retires where it is made, with no result of its own.
    # PLAN 04 §2.3: "`do_sigreturn`/`do_rt_sigreturn` after the restore"
    def back(m, t):
        t.then = lambda: m.resume(t)
        return result(t)
    does = {ACTION: action, PROTECT: protect, TELL: tell}
    return {number: does.get(name, back) for name, number in numbers.items()}


def handler(b, signal, body, leave=None):
    """A handler of the signal, and the call that installs it.  It ends with the return from
    the signal, or with the instructions `leave`."""
    entry, act = b.label('H'), b.label('A')
    was = b.into('handler')
    b.bind(entry)
    b.emit(b.isa.signal_entry())
    for reg in b.isa.SCRATCH:
        b.emit(b.isa.small(reg, b.rng.choice(b.isa.SMALL)))
    body(b)
    b.emit(leave or b.isa.signal_return(signal))
    b.into(was)
    b.data += ['    .balign 8', '%s:' % act] + b.isa.sigaction(signal, entry)
    b.emit(b.isa.system(ACTION, signal, act, 0, b.isa.SIGSET))


def opens(b):
    b.emit(b.isa.system(PROTECT, 'cv_page', PAGE, OPEN))


def install(b, inside):
    """Both handlers; `inside` are regions the second one runs."""
    def busy(b):
        for region in inside:
            region(b)
    handler(b, SEGV, opens)
    handler(b, ALRM, busy)


# The instructions around the read are of its block, so the fault cuts the block inside.
# PLAN 02 §3.1: "the stretch before the fault is emitted at the fault"
def faulting(b, around):
    """A read of the closed page in the middle of a block; `around` writes the rest of it."""
    b.emit(b.isa.system(PROTECT, 'cv_page', PAGE, 0))
    around(b)
    b.emit(b.isa.address(b.isa.POINTER, 'cv_page', 8 * b.rng.randrange(8)))
    b.emit(b.isa.load_pointer(b.rng.choice(b.isa.SCRATCH), b.isa.POINTER, 0))
    around(b)


# PLAN 02 §2: "A fault in a slot re-executes the branch: neither retires, and the entry's range
# ends before the branch."
def faulting_slot(b, around):
    """The same read in the delay slot of a jump, on an ISA that has them."""
    if not b.isa.HAS_SLOT:
        return
    behind = b.label()
    b.emit(b.isa.system(PROTECT, 'cv_page', PAGE, 0))
    around(b)
    b.emit(b.isa.address(b.isa.POINTER, 'cv_page', 8 * b.rng.randrange(8)))
    b.emit(b.isa.jump_loading(behind, b.rng.choice(b.isa.SCRATCH), b.isa.POINTER))
    b.bind(behind)


# PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a fixup, a
# signal, another task) still ends its level; the trace continues at the actual target."
def leaving(b, label):
    """What siglongjmp comes to: the stack of the place the handler goes to, and the jump."""
    def run(m, t):
        m.abandon(t)
        return first.run(m, t)
    first, *slot = b.isa.jump(label)
    return b.isa.stack('cv_top') + [Inst(first.asm, run)] + slot


# The jump's block is the jump and its slot, whatever the slot holds: the slot raises, neither
# retires, and nothing comes back to them.  What the trace has of the block is its template.
# PLAN 02 §1.6: "The instruction is classified as illegal, with its length, in its block's
# template. It does not retire; the exception follows (§3.1)."
# PLAN 02 §2: "A fault in a slot re-executes the branch: neither retires, and the entry's range
# ends before the branch."
def undefined_slot(b, around):
    """A jump whose delay slot is no instruction, on an ISA that has slots; the handler of the
    signal leaves for where the jump goes, for good."""
    if not b.isa.HAS_SLOT:
        return
    behind = b.label()
    handler(b, ILL, lambda b: None, leaving(b, behind))
    around(b)
    b.emit(b.isa.jump_undefined(behind))
    b.bind(behind)


# The loop's first instruction is one of the block that runs into the loop, and the first of
# the block the loop's branch begins there.  The block that ran into it was cut there by a
# signal nothing returned from, so what the second signal cuts there is the loop's own block.
# PLAN 02 §3.4: "A `sigreturn` to the PC where an entry was cut continues that block."
# PLAN 02 §0: "A **block** is a true basic block: the instructions from a branch target up to
# and including the next instruction with a branch type"
def retried(b, around):
    """A read of the closed page at the head of a loop, whose handler leaves for a retry the
    first time; the retry comes to the read by the loop's branch, and the read faults again:
    that handler opens the page and returns."""
    top, retry = b.label(), b.label()

    def pointed():
        return b.isa.address(b.isa.POINTER, 'cv_page', 8 * b.rng.randrange(8))
    b.emit(b.isa.system(PROTECT, 'cv_page', PAGE, 0))
    handler(b, SEGV, lambda b: None, leaving(b, retry))
    b.emit(pointed() + b.isa.small(b.isa.COUNTER, 3))
    b.bind(top)
    b.emit(b.isa.load_pointer(b.rng.choice(b.isa.SCRATCH), b.isa.POINTER, 0))
    around(b)
    b.bind(retry)
    handler(b, SEGV, opens)
    b.emit(pointed() + b.isa.count_down(b.isa.COUNTER, top))


def telling(b, pid):
    """The process's first thread sends itself a signal."""
    b.emit(b.isa.system(TELL, pid, pid, ALRM))


# PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
# wherever its registers change with no instruction to show it"
def answered(b):
    """A call into a page the system answers for, on an ISA whose system has one: no
    instruction there runs, and the registers the answer changes are the system's doing."""
    if b.isa.HAS_ANSWERED_PAGE:
        b.emit(b.isa.answered_call('cv_time'))
