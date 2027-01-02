Architecture
============

.. index::
   single: architecture
   single: template store
   single: decode log
   single: entry builder
   single: context tracker
   single: content gate
   single: marker window
   single: thread; stack
   single: wrong path; driver
   single: static templates
   single: position clock
   single: segment
   single: emitter
   single: encoder
   single: writer
   single: Tracer lock

This page describes how the code of ChampSim Tracer is built, for a reader
who is about to change it.  The code is in
``contrib/plugins/champsim_tracer/``.  What the emulator gives the plugin,
and how each target supplies it, is :doc:`qemu_modifications`; the bytes of a
trace are :doc:`format`; the options are :doc:`reference`; the steps of each
kind of change are :doc:`extending`.

The tracer records what executed: instructions, registers, memory accesses,
where control went, and the wrong path behind each branch.  It never records
when.  The trace describes what a real machine does with the program, and the
emulator is the instrument that shows it: where the emulator's own way of
working differs from the machine's (a translation block that ends in the
middle of a basic block, an instruction attempted twice), the tracer undoes
the difference before anything is written.

The parts
---------

The plugin is one C++17 module.  Each part is one translation unit with a
header, and ``contrib/plugins/meson.build`` lists them.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Files (``champsim_tracer`` ...)
     - What the part owns
   * - ``.cc``
     - The plugin's entry point: the arguments, the refusals at install, the
       table of per-vCPU records, the run's one ``Tracer``, and the
       registration of every callback.
   * - ``_common.h``
     - The one place that includes ``qemu-plugin.h``; the generic register
       ids; ``refuse()``, through which every refusal goes.
   * - ``_vocab.h``, ``_vocab.cc``
     - The vocabulary: the table from generic words to opcodes, and the
       register map from a target's registers to generic ids.
   * - ``_template.h``, ``_template.cc``
     - The decode log (``Decoded``), the template store of a segment
       (``TemplateStore``), the branch history kept on the templates, and the
       translation callback.
   * - ``_entry.h``, ``_entry.cc``
     - The entry builder: the ``after`` callback of every instruction, the
       memory callback, and the sealing of entries.
   * - ``_context.h``, ``_context.cc``
     - The context tracker: the content gate, the guest's threads and address
       spaces, exception depth, the stacks the kernel leaves threads on,
       excluded handlers, and the owners of device requests.
   * - ``_wrongpath.h``, ``_wrongpath.cc``
     - The wrong-path driver: which side to run, and the excursion over the
       emulator's session.
   * - ``_static.h``, ``_static.cc``
     - The minter of static templates.
   * - ``_marker.h``
     - The START and END byte sequences of each ISA, in plain C, included by
       the plugin and by ``tools/cst_attach.cc``.
   * - ``_window.h``, ``_window.cc``
     - The position clock, windows, SimPoint schedules, markers, segments and
       closes.  The header also declares the structures that join the parts:
       ``Options``, ``Vcpu``, ``Segment`` and ``Tracer``.
   * - ``_emit.h``, ``_emit.cc``
     - The emitter: the order of a segment's records.
   * - ``_encode.h``, ``_encode_cst.h``, ``_encode_cst.cc``
     - The encoder: an abstract interface, and its one implementation, which
       writes the bytes of :doc:`format`.
   * - ``_writer.h``, ``_writer.cc``
     - The writer: the thread, the compressors and the container.
   * - ``_stats.h``, ``_stats.cc``
     - The close reasons, the alerts, the counters, the summary and
       histogram, and the statistics sidecar.

An instruction passes through them in this order::

   translation --> decode log            (once a translation)
   block entry --> tick, count           (events, gate, clock, windows)
   mem         --> access buffer
   after       --> events --> entry builder --seal--> template store
                                                      wrong-path driver
                                                      static minter
                                                      emitter --> encoder --> writer

State, owners and lifetimes
---------------------------

.. list-table::
   :header-rows: 1
   :widths: 20 28 24 28

   * - Structure
     - Owner
     - Key
     - Lifetime
   * - ``Tracer``
     - ``tracer()`` in the entry file
     - one a run
     - made at first use and never destroyed: the process can exit while
       other vCPU threads are inside the plugin
   * - ``Vcpu``
     - the entry file's table, in chunks that never move
     - vCPU index
     - made in the vCPU's init callback, never destroyed; under user mode an
       index whose thread has ended serves the next thread
   * - ``Insn``
     - ``Decoded``, one log for every address space
     - PC, then content
     - the run; a decode made only by wrong paths can be freed
       (`The memory limit on wrong-path templates`_)
   * - ``BlockHead``
     - ``Tracer``
     - its own content
     - the run: it is the callback data of the translations it describes
   * - ``Thread``
     - ``ThreadTable``
     - its id; while it is inside the kernel, address space and user stack
       pointer
     - the run; a ``Thread`` never moves
   * - address space
     - ``SpaceTable``
     - page-table root; its index is the order of first sight
     - the run
   * - latched marker
     - ``LatchSet``
     - virtual address of the START sequence
     - from a START to the END that closes it
   * - doorbell
     - ``Doorbells``
     - the emulator's number for it
     - the last ``KEPT`` of them
   * - ``Exclusion``
     - ``Thread``
     - at most one a thread
     - from the delivery of a handler left out to its return
   * - ``Cut``
     - ``Thread`` for a block of its program, ``ThreadTable`` for a block of
       kernel work
     - the PC and stack pointer the block resumes at
     - until the return that takes it up
   * - ``Segment``
     - ``Tracer``: its list of open segments, or of awaited ones
     - ordinal, from 1
     - from open to finalize
   * - ``Template``
     - the segment's ``TemplateStore``
     - id; also found by start PC and by the PC of its terminator
     - the segment
   * - ``Entry``
     - the builder while it is open; then the emitter
     - \-
     - from its first instruction until it is written
   * - delta state
     - the segment's encoder
     - template, instruction position, field
     - the segment; the wrong path's part, one chain

The open entry and what is in it are allocated from an arena of their vCPU.

.. _tb-vs-true-bb:

Blocks and translation blocks
-----------------------------

A template is a basic block: the instructions from a start PC to the first
instruction that transfers control, and that instruction's delay slot where it
has one.  ``Insn``'s ``ends_block`` says where that is, from the kind the
decode rule states.

A QEMU translation block is another thing.  It can end inside a basic block,
at a page boundary for example, and it can hold several, since a conditional
trap that does not fire goes on inside one.  No part of the tracer reads a
block's extent from a translation block.  The entry builder keeps the vCPU's
position in its basic block (``VcpuBuild``: the start, how many instructions
have retired, the PC expected next), and a block is known by its
instructions.

An entry is one execution of a block, or of a range of it.  A block that
something interrupts has one entry for the part before the interruption and
another, from the next index on, for the part after it.  Both name the same
template.

From a translation to the decode log
------------------------------------

The translation callback, ``translate()`` in ``champsim_tracer_template.cc``,
runs once for every translation, on the vCPU's thread and under the emulator's
translation lock.  For each instruction it

1. reads the facts the target's decode rules stated
   (``qemu_plugin_insn_facts``), maps the word to an opcode and each register
   to its generic id, and puts the result in the decode log;
2. registers the instruction's ``after`` callback, with the log's ``Insn`` as
   its data.  Under a marker window the instruction that ends a whole START or
   END sequence gets a callback of its own;
3. marks which instructions are delivered from a context that is not traced:
   the end of a marker always, and in system mode a call or a return, because
   the context tracker follows those in the kernel;
4. registers the memory callback.

It then registers the two callbacks of the block's entry, ``tick`` and
``count`` (`The position clock`_).

Two decodes are the same ``Insn`` when their bytes and everything stated about
them agree.  Different content at one PC is another ``Insn`` beside the first.
The most recent one the correct path decoded comes first at its PC, and only
those are followed when a block is read out of the log.  What a wrong path
decodes is entered without that rank, so a wrong path cannot change how the
correct path's block is named.

.. _cp-flow:

The correct path of one instruction
-----------------------------------

While an instruction executes, ``mem`` puts each access into the vCPU's access
buffer with its address, its size, the bytes moved and, under ``physaddr=1``
in system mode, its physical page.  Nothing is kept of an access in a context
that is not traced.

When the instruction has completed, ``after`` runs.  On the correct path it
does the following in order.

1. **Catch up.**  Instructions of an untraced context need not be delivered
   one by one.  ``catch_up`` asks the emulator how many went by and moves the
   vCPU's position past them.
2. **Apply events.**  The vCPU's queue of events is drained and each one is
   applied, in the order it happened (`Events and the context tracker`_).
   They precede the instruction, so the thread, the address space and the
   gate are right when it is recorded.
3. **Discard what did not retire.**  An instruction that raised is in no
   entry, and its accesses are dropped.  A delay slot that raised takes its
   branch with it, because the machine runs the branch again.
4. **Locate.**  If the PC is the one expected, the block goes on.  Otherwise
   execution left the block, and an entry open there is sealed as cut.
5. **Record.**  The first traced instruction of an entry names the block and
   opens the entry.  The instruction joins it with its accesses, the values of
   its destinations under ``regdata=1``, and its active lanes.
6. **Seal at the terminator.**  The delivery that ends the block carries the
   outcome: whether the branch was taken and where control went.
7. **Follow the kernel.**  A call or return in the kernel is handed to the
   context tracker.

Naming a block needs its whole length, and the emulator translates no further
than execution has come.  ``name_block`` therefore decodes the rest through
``qemu_plugin_decode_at``, in the context that is running.

An entry sealed at its terminator goes to every open segment that was open
when the block began.  For each such segment, in turn, ``record_terminator``

* finds or makes the template in that segment's store;
* adds the outcome to the branch's history on the template;
* runs the wrong path that this history selects;
* hands the entry to the emitter;
* mints static templates under ``static_templates=1``.

An entry sealed as cut has no outcome, no wrong path and no place in the
history.

In user mode a system call's ``after`` arrives once the host has completed the
call.  Registers the call changed beyond the stated destinations follow the
entry as a register-file record.

.. _template-lifetimes:

The template store
------------------

Each segment has a ``TemplateStore`` of its own, which begins empty.
``find_or_create`` is asked with a start PC, the block's instructions, the
path that asks and the block's side of the kernel/user split.

* A template at that PC with the same instructions and the same side is the
  answer.
* A template whose end was not known yet takes the rest of its block.  If it
  is already written it keeps the length it was written at, and the longer
  block is another template.
* Otherwise a template is made.  Executed templates are numbered from 1 in the
  order they are made, and static ones from ``STATIC_ID_BASE``.

A template counts the entries that name it and are not written yet
(``flying``), and records whether it has been handed to the encoder.

The branch history is on the templates too: how often the block retired its
terminator, and how often control went to each target.  Several templates can
end at one branch, when a block is entered in its middle, so the history of a
branch is the sum over every template that ends at its PC.  It belongs to the
segment, and a second open segment has its own.

.. _smc-revisions:

Revisions
~~~~~~~~~

Code that changes under a start PC gives another template at the same PC.
Bytes that return to an earlier form are the earlier template again.  The
store compares instructions and needs no notice of the write: when the bytes
under an open entry change, the arriving instruction is not the one the block
holds at that position, the entry is sealed as cut, and the block is named
again.  The same rule keeps two programs with different code at one address
apart.  :doc:`format` says how a reader tells the templates of one PC apart.

The memory limit on wrong-path templates
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Wrong paths reach code that the program never runs, and their templates can
outgrow the program's.  ``wp_template_limit`` bounds, for each segment, the
bytes held by templates that a wrong path made; 0 is no limit.

The limit is applied when the emulator flushes its translation cache.  At that
moment no translation refers to an ``Insn``, so what the callbacks were
registered with can be freed.  ``reclaim`` runs there and, in each segment
over its limit, takes the instructions out of every template that a wrong path
made, that is written, and that no unwritten entry names.  The template keeps
its id, its history, its length and a hash of its content.  Then the log drops
the decodes that only wrong paths made and that no template holds.

A block seen again with the same length and hash is the same template, with
the same id.  Nothing in the trace changes, at any value of the limit.  The
sidecar reports the bytes held at the close (``templates_wp_bytes``), the
templates freed and seen again (``templates_wp_freed``,
``templates_wp_restored``), and the size of the log (``decoded_insns``,
``decoded_insns_freed``).

Events and the context tracker
------------------------------

The context tracker knows whose instructions a vCPU executes and whether they
are traced.  It reads no structure of an operating system.  Its sources are
the emulator's events, the registers, and the kernel's own calls and returns.

``apply`` handles one event.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Event
     - What happens
   * - ``EVENT_EXC_ENTER``, ``EVENT_INT_ENTER``
     - The block is left and its cut kept.  From user mode, the thread is
       filed under its address space and user stack pointer.  The thread goes
       one level deeper, or the handler is excluded.
   * - ``EVENT_EXC_RETURN``
     - The thread leaves a level, and a block cut at the target resumes.  A
       return to user mode names the thread that resumes.
   * - ``EVENT_AS_CHANGE``
     - The address space changes, and the content gate is read again there.
       The open entry is sealed, and the block goes on in another entry.
   * - ``EVENT_THREAD_CREATE``, ``EVENT_THREAD_EXIT``
     - User mode: a thread is made with its registers, or its last entry is
       marked.
   * - ``EVENT_SIGNAL``, ``EVENT_SIGRETURN``
     - User mode: the block is left, or taken up again, and the registers the
       system changed are written.

A thread's depth is the number of exception levels it is in.  It is written
with each entry.  A return to user mode puts it at 0.

.. _single-address-space:

Single address space
~~~~~~~~~~~~~~~~~~~~

In system mode an address space is a page-table root.  ``SpaceTable`` numbers
the roots in the order they are first seen, and an entry carries the number of
the space it ran in.  A root is never the identity of what is traced: it can
be reused, and it can change while the program goes on.  What is traced is
decided by content alone (`Marker windows and the address-space pin`_).

A kernel that keeps tables of its own gives one thread two spaces, one for its
program and one for kernel work.  Both are written as they were in force, and
the thread is the same.

In user mode there is one address space, the process's.

Threads in system mode
~~~~~~~~~~~~~~~~~~~~~~

A thread is one context of execution, followed from its beginning to its end,
and the tracker follows it by its stack.  Each live thread has a stack of its
own, in the program and in the kernel, and a kernel goes from one thread's
work to another's by putting the stack pointer on the other's stack.  The
tracker therefore watches the kernel's writes of the stack pointer, its calls
and returns, and the exceptions.  No register's value names a thread, and
every record is written under its thread's id at once: nothing is held back
until a thread is known.

At translation, each instruction that writes the stack pointer is sorted by
where the dependency map says the new value comes from.

.. list-table::
   :header-rows: 1
   :widths: 14 40 46

   * - Write
     - The new value comes from
     - What it shows
   * - along
     - the stack pointer itself: a push, a pop, a frame made or dropped
     - The work stays on its stack.  Not watched.
   * - frame
     - the frame pointer
     - The work is back on the stack its frame is on.
   * - stacked
     - memory the stack pointer addresses (``pop %rsp``, ``iretq``,
       ``ld sp, 16(sp)``)
     - The stack gives the value up.  The frame it came from is kept for the
       return from an exception that follows.
   * - load
     - anything else
     - The work goes to another stack.

In kernel code the last three are watched, and the stack pointer is also read
ahead of each of them and of an exception return, so that both ends of the
move are known.

**A switch.**  A load from one stack to another leaves the thread that was
running at rest, at the stack pointer the load left.  A later load of exactly
that stack pointer, on any vCPU, takes the thread up again: the work that
follows is its work.  A write that lands where the vCPU's own thread rests
shows the work back from a stack that is no thread's, such as an interrupt
stack, and no switch was made.

**The work's own frames.**  The tracker keeps the highest stack pointer the
work is known to stand at on the stack it is on: where the delivery of an
exception put the handler, or where a watched write last landed outside what
was known.  From the stack pointer of the moment up to that one the stack
holds the work's own frames, and a live thread's frames are no other live
thread's memory.  A watched write that lands among them, above the stack
pointer it leaves and no higher than that mark, moves the work along its
stack whatever its value was made of: a function that realigns its frame
keeps its caller's stack pointer in another register and gives it back by an
instruction that is a load to look at (``lea -8(%r10), %rsp``).  It leaves no
thread behind and takes none up, and a thread on record as resting where it
lands is one that ended, whose stack the kernel has given to the running
thread; the record is dropped.  The mark is kept with a thread that rests,
since nothing moves a resting thread's stack, and is the work's again where
the thread is taken up; a return from an exception to kernel work gives back
the mark of the work it returns to.

**The handler's own stack.**  A level is entered at some stack pointer.  A
load that leaves that stack pointer, or comes back to it, is the handler
putting the work on the stack it is to run on or giving it its stack back, at
any point of the level, and no thread is left behind by it: a handler that
takes its stack from memory, one that tried the register and took it up
again, firmware that restores the interrupted work's stack pointer by a load
before it returns.  The level's first load is the handler's own in one more
case: the hardware itself delivered an entry from user mode on a stack of its
choosing, and the handler has called nothing that is still to return (an
entry stack that every thread passes over).  A load that lands where a thread
rests is a switch whatever the level, with one exception: a load that comes
back to the stack pointer the level was entered at.  The thread stood at that
very place when the exception came, so the stack is its own; a thread on
record as resting there is one that ended, whose stack the kernel has since
given to this one, and it rests there no more.  A load made inside calls leaves
their frames standing: a thread left where it will go on.  The level's record
is the work's: an exception that interrupts the work keeps it, with the point
the work had arrived at, and the return there gives both back.

**A thread begins.**  A load can bring the work to a stack no thread is known
to rest on.  The work goes on as the thread it was, and the tracker keeps
where it arrived.  Everything the work then puts on that stack is below that
point.  A return made from a frame at or above it consumes a frame that stood
there before the work came: the kernel runs a thread for the first time, from
a frame made for it.  The thread begins at a function return to an address no
call left, or at a return to user mode from such a frame.  It is written with
its whole register file.

**A return to user mode.**  The thread that last entered the kernel at that
user stack pointer, in that address space, goes on, unless it is another
vCPU's or rests inside the kernel.  A return at a stack pointer no thread
entered at is the vCPU's own thread on a frame the kernel made for it (a
signal handler), unless the kernel loaded that stack pointer itself or the
frame stood before the work came; then a thread begins.  A stack switch in
user mode changes no thread.

**A return inside the kernel.**  A return to the place where an exception
interrupted another thread's kernel work takes that thread up: a hypervisor
that swaps the saved contexts of two guests switches them this way, with no
load of the stack pointer.  A return to a place no exception left, at a stack
pointer other than the one the thread left its level at, is judged by the
stack it is made on.  Where it takes no more than its own frame off the stack
it stood on, it is the work's own: a kernel returns to its own next
instruction this way to serialise the processor, and firmware returns from a
far call this way.  It ends no level and changes no thread.  Where it leaves
that stack (a stack pointer the hardware held aside and a handler replaced, a
frame that names another stack), or is made from a frame that stood there
before the work came, a thread begins.

Two conditions raise an alert, because there the machine does not tell the
threads apart: a return to user mode that resumes another thread with no
switch seen before it (a kernel that runs every thread on one stack and
copies their saved frames), and a thread that appears live on two vCPUs.
Where the tracker has to choose, it makes a thread of its own rather than put
two threads under one id.

.. _async-exclusion:

Asynchronous interrupts and the two handler-tracing flags
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``interrupts=0``, the default, leaves out the handlers of asynchronous
interrupts.  ``faults=0`` leaves out the handlers of exceptions that execute
their instruction again, such as a page fault.  Handlers of system calls and
traps are recorded under either setting.

A handler left out is an ``Exclusion`` on the thread it interrupted.  It holds
every register as the departure left it.  While it lasts, the thread's
instructions make no entries.  It ends at the return that leaves the last
level entered since the departure, and the registers that differ are then
written as an update.  The exclusion is the thread's, and not the vCPU's,
because the kernel may run other threads inside the handler and resume this
one on another vCPU.  Those other threads are recorded.

A handler that is recorded runs at a greater depth than what it interrupted.
The sidecar counts the handlers left out as ``excluded_handlers``.

Owners of device requests
~~~~~~~~~~~~~~~~~~~~~~~~~

With ``devio=1`` in system mode, the emulator tells the plugin of a store that
rings a device's doorbell, and of each request's start and completion.  A
request belongs to the thread whose store rang the doorbell it names.  A
request with no doorbell, or one older than those kept, has no owner; an owner
is never guessed.  The sidecar counts ``devio_requests`` and
``devio_unowned``.

.. _wp-flow:

The wrong path
--------------

``choose`` picks the PC of a wrong path when a correct-path terminator is
sealed.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Terminator
     - Where the wrong path starts
   * - conditional direct branch
     - the side not taken; none where both sides are one PC
   * - unconditional direct branch
     - the fall-through
   * - indirect branch
     - the target seen most often other than the actual one, the earliest seen
       on a tie; the fall-through where there is none
   * - system call or trap that fired, exception return
     - the fall-through
   * - conditional trap that did not fire
     - its handler, inside the kernel; none from user mode
   * - one iteration of a repeated instruction
     - none
   * - the call that ends a thread, in user mode
     - none

``wpprune=1`` omits the wrong path of a direct branch never seen going anywhere
but to its fall-through, and of an indirect branch seen going to one target.
``wpprune=2`` also omits that of a conditional branch seen going one way.

``run`` executes the choice in a session of the emulator
(``qemu_plugin_spec_begin`` to ``qemu_plugin_spec_end``), which leaves the
machine as it was.  Inside it, the ordinary callbacks run.  The entry builder
sees the session in ``VcpuBuild`` and takes another way: it applies no events,
keeps no history, moves no clock, ignores markers, and puts each block into the
wrong path of the entry.  An instruction that raises stays in its block,
marked, and execution goes on.

The history a segment holds selects the wrong path, so with two segments open a
branch can have a different one in each, and each is run.

.. _wp-termination:

How an excursion ends
~~~~~~~~~~~~~~~~~~~~~

* **The budget is spent.**  Once ``wpdepth`` instructions have executed, the
  block in flight runs on to its terminator, for at most another ``wpdepth``
  instructions.  A block that is longer than that is cut.
* **The next fetch would fault.**  This is asked before every block, the first
  included, at the privilege of the terminator.  In user mode a system call on
  the wrong path ends it in the same way, since its handler is outside the
  trace.
* **The session asks to be run again.**  Everything it produced is dropped and
  the excursion starts over.  The sidecar counts ``rerun_sessions``.

With address translation off, the emulator opens no session and the branch has
no wrong path.

.. _static-templates:

Static templates
----------------

With ``static_templates=1``, each sealed terminator also gives templates for
the side control did not go to, decoded and not executed.  ``mint_untaken``
starts at that side and follows the fall-through and the static target of each
block it mints, ``static_depth`` levels deep, breadth first.  It works the same
way behind a block of a wrong path.

A PC that has a template is not decoded again.  An address that no fetch
reaches is skipped and asked again the next time; a block with no end within
its bound is skipped for the rest of the segment.  The sidecar counts both as
``static_skips``.

A static template never becomes an executed one.  If the block executes, it
gets the template and the id it would have had anyway, and the static one is
left out of the trace.

Windows and segments
--------------------

A segment is one trace: its own container, templates, history, counters and
encoder.  Nothing passes from one to another.  Several are open at once where
SimPoint regions overlap, and each receives every entry.

The position clock
~~~~~~~~~~~~~~~~~~

Windows are placed on a count of correct-path instructions, counted at block
entry as QEMU's own BBV plugin counts them (``contrib/plugins/bbv.c``).  In
user mode each thread has a count.  In system mode there is one count, of the
user-mode instructions of the program that the first START latched.

Two callbacks run at the entry of a translation block.

* ``tick`` runs where the vCPU's instructions are being delivered or an event
  waits.  It applies events, reads the gate if that is owed, states the
  register file of a thread that needs one, and notices a failed write.
* ``count`` runs where the vCPU's slot of a scoreboard is set.  It too applies
  events, reads the gate and states the register file; and it advances the
  clock, opens and closes windows, and sweeps for a dead or stalled run.

In system mode the slot is set through the user code of the program whose
instructions the position counts, and ``count`` runs at each of its blocks.
In user mode under a window the translated code keeps the position itself.
Each block adds its instructions to a second slot of the vCPU's as it is
entered, as the BBV plugin's blocks add theirs, and ``count`` is also called at
the block whose entry takes the thread's position to ``due``, the least
position at which a window has something to decide, and at every entry of a
block of the symbol that a ``symbol`` window names.  There ``count`` credits
the thread's count with what the slot advanced by since it last looked, decides
the windows, and sets the slot against the next such position.  Where that
position changes after, or the counts begin again at a marker, the slot no
longer stands for the vCPU's position, and the vCPU's next block runs ``count``
whoever made the change.  A stretch of the program in which no window has
anything to decide runs with no call at its blocks.  A wrong path's blocks are
entered through the same code, and the driver puts the slot back as it was when
the excursion ends.

``set_level`` keeps the slot, and also tells the emulator how much to deliver:
every instruction where the vCPU's work is recorded, the marked ones in kernel
work that is not, and otherwise only what carries an event.  Kernel work that
is not recorded is that of an untraced context and that of a handler excluded
from its thread: the events that end the handler, and the marked instructions
that move the stack pointer inside it, are all the tracer needs of it.

.. _asid-pin:

Marker windows and the address-space pin
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A marker is a run of instructions that loads one 32-bit value into one scratch
register ``CST_MARKER_SEQ_LEN`` times.  ``champsim_tracer_marker.h`` holds the
sequences.  At install they are registered with the emulator, so that no
translation block ends inside one.

A START latches the virtual address of its own bytes.  From then on a context
is traced if the START bytes can be read at a latched address.  This is the
content gate.  ``refresh`` recomputes it where the address space changes, where
a vCPU starts, and at the next block after the latches change; each vCPU reads
through its own context.  Under a dead latch a gated vCPU reads its gate once
more where the marked program's clock has stood still for the latch's threshold
(``stale`` in ``champsim_tracer_window.cc``): a program that has ended leaves its
address space behind with no change to say so, and what the kernel runs there
would count as traced for ever.  That reading confirms the gate or turns it off.
With ``policy=trace-all`` every context is traced
once something is latched, and the program of the first START still drives the
clock.

A START that runs later latches its address as well and opens nothing.  An END
unlatches the addresses that its context maps, at the end of the block it ran
in.  When none is left, the run ends.  An END in an untraced context is
ignored, and an END with nothing latched fails the run.  A START that runs
before the core has a page-table root is refused.

.. warning::

   Identity is content at an address.  A second process that maps the same
   bytes at the same address is therefore traced as well, as if it were part of
   the program.  Fork is not supported: a child is a separate process and not
   another thread, and tracing it is not intended.  Do not run programs that
   are traced in user mode with markers at the same time, and do not trace a
   program that makes a system call which can produce a duplicate process with
   the marker at the same address.  Replacing the program with ``execv`` is not
   supported either, since that starts another process.

Opening a segment
~~~~~~~~~~~~~~~~~

``open_segment`` makes the store, the encoder and the writer, and tells every
vCPU.  When it is called depends on the window.

* With no window, at install.  The whole run is traced.
* ``icount`` and ``simpoint``: at the first block whose count passes the start.
  An ``icount`` window is a schedule of one region.
* ``symbol``: at the chosen entry of the symbol.
* ``marker``: at the first START; with ``simpoints=``, at the regions of the
  schedule counted from it.

A segment begins with whole blocks: a vCPU that is inside a block when a
segment opens joins it at its next one.  Each thread's full register file is
written before its first entry in the segment, and again after the thread has
run untraced.  The page mappings in force are walked once for the segment.

Closing a segment
~~~~~~~~~~~~~~~~~

A segment closes for one reason, which the sidecar gives as ``close``.

.. list-table::
   :header-rows: 1
   :widths: 20 60 20

   * - ``close``
     - When
     - ``complete``
   * - ``BUDGET``
     - the block that completes the window's budget is sealed
     - yes
   * - ``END``
     - the block in which an END closed the last latch is sealed
     - yes
   * - ``EXIT``
     - the program exits, in user mode
     - yes
   * - ``IDLE``
     - no traced context has executed for ``latch_idle_insns`` instructions or
       ``latch_timeout`` milliseconds
     - yes
   * - ``CEILING``
     - the clock has stood still for ``stall_ceiling_any`` instructions of any
       context
     - no
   * - ``SHUTDOWN``, ``RESET``
     - the guest machine shuts down or is reset
     - no
   * - ``WRITE_ERROR``
     - bytes of the trace could not be written
     - no

An incomplete close makes the run exit with a failure and name the cause.  A
write error closes the segment where it happens: the emitter sees the failure
behind an entry, and the next block entry ends the run.

``BUDGET`` and ``END`` wait for the end of their block, so the last entry is a
whole block.  The other closes come with no boundary to wait for, and cut the
open entries where they stand.

When a budget, an END, a sweep or a failed write ends the run, the vCPU stops
recording and asks the emulator, by ``qemu_plugin_reset``, to stop every vCPU.
``finish`` then runs, closes what is open and ends the process.  If regions of
a schedule are still to come, or another segment is open, a ``BUDGET`` close
ends its segment only and the run goes on.

A budget can be met while an entry of the segment is still held, in a pending
span or behind an excursion.  The segment is then *awaited*: it takes nothing
except those entries, and is finalized behind the last.  The sidecar counts
``closes_awaited``.

``finalize`` writes the records that still wait, the count of entries, the
templates not written yet in the order of their ids, and the header.  It then
finishes the writer and writes the sidecar.  A schedule whose regions did not
all open raises an alarm that names them.

From an entry to the container
------------------------------

The emitter
~~~~~~~~~~~

``emit::push`` takes a sealed entry.  If the block's length is not known yet,
the entry waits, and the later records of its thread wait behind it.  Each
template is written before the first entry that names it.  A record of another
address space or thread than the last is preceded by the switch.  Every
``iframe_rate`` executions of a template the entry is followed by an IFRAME.

The encoder
~~~~~~~~~~~

``Encoder`` is an abstract class with one call for each kind of record, and
``CstEncoder`` implements it.  The parts above it know no byte of the format.

For an entry the encoder lists every field that the execution states, and
writes the fields whose value differs from the one held for the same template,
position and field.  This delta state is kept per template.  A wrong path is
read against a layer of its own above the correct path's, which is emptied for
each chain, so no wrong path changes what the next entry is written against.
:doc:`format` defines the rule that a reader follows.

Every number in a trace is given a name in the header's encoding maps.
``CST_MAGIC`` identifies the epoch of the format.

The writer
~~~~~~~~~~

Each open segment has one writer with one thread.  Records are gathered into
runs of bytes and queued.  The queue is bounded: when it is full, the vCPU
waits, so a slow disk or compressor slows the run and never grows its memory.

The body goes straight into the container, through a compressor when
``compress=`` names one.  Each of the other members goes to a file of its own
beside the container.  At the finish they are copied in and the member headers
are patched, which is why the output must be a regular file.  If a write
failed, the headers stay unpatched and the file cannot be taken for a whole
trace.

A compressor is started so that it is no child of the process, because a user
program that waits for its children would find it.  In user mode the writer's
file descriptors are held out of the guest's way
(``qemu_plugin_hold_fd``).

Statistics, histogram and alerts
--------------------------------

``account`` counts an entry when it is written.  The counts of the correct path
and of the wrong path are separate: instructions, loads, stores, branch types,
opcodes, and registers read and written.  ``write_stats`` writes them to
``<name>.stats.log`` at the close, one name and value to a line, after the
close reason, the times and the counters.  ``run_ns`` is the time the segment
was open and ``close_ns`` the time its close took.  ``time_shift_ns`` is how
long the guest's clock was held still for the tracer's work.  The line
``access_overflows`` is written, and no part of the plugin raises it.

``histogram=N`` divides the same counts over the segment in slices of equal
width, in correct-path instructions.  The width is the window's length divided
by N, rounded up, and one slice more than N takes what runs past the length.  A
run that outgrows its slices, as one without a known length does, joins them in
pairs, and each slice is then twice as wide and still exact.  An entry is counted whole, with its wrong path, in the slice it begins
in.

An alert is one line on standard error for each segment and a counter in the
sidecar: ``resume_without_switch`` and ``thread_on_two_vcpus``.

.. _multi-vcpu:

Several vCPUs, threads and locks
--------------------------------

Each vCPU runs its callbacks on its own host thread.  The records of all of
them go into the one body of each segment, in the order they are sealed.  A
record names a guest thread and never a vCPU.

The host threads that run plugin code are

* the vCPU threads;
* the emulator's threads that report the start and completion of a device
  request;
* one writer thread for each open segment.

.. list-table::
   :header-rows: 1
   :widths: 26 40 34

   * - Lock
     - Guards
     - Rules
   * - ``Tracer``'s ``lock``
     - The decode log, the threads, spaces, latches and doorbells, the
       schedule, and every segment with its store, emitter and encoder.
     - Taken for a mutation.  It may be taken under the emulator's translation
       lock, so nothing that takes a lock of the emulator is called under it.
   * - ``vcpu_chunks_lock``
     - The making of a chunk of the per-vCPU table.
     - Held for nothing else.  Reading the table takes no lock.
   * - the writer's ``lock``, with ``not_full`` and ``not_empty``
     - The queue, the bytes gathered for it, and the first error.
     - A producer takes it under the ``Tracer``'s lock.  The writer thread
       takes no other lock.

The ``Tracer``'s lock is let go around

* a wrong path and a mint, which execute and decode in the emulator;
* ``qemu_plugin_decode_at``, which takes the translation lock;
* the content gate's reads of guest memory and the walk of the page mappings,
  which in user mode take the emulator's lock on the guest's memory map;
* ``qemu_plugin_reset``.

Code that lets it go must look its segment up again afterwards, by ordinal
(``taking``), since the segment may have closed in between.

A ``Vcpu`` record is touched by its own vCPU's thread and needs no lock.  There
are two exceptions: another vCPU sets ``refresh_owed`` when the latches change,
and the end of the run seals every vCPU's open entry once all are stopped.
Values that are read at each block entry without the lock are atomic: the
clock's counts and the number of times they were set to 0, the least position
at which a window has something to decide
(``due``), the number of segments opened, and the flags ``closing`` and
``failing``.  The scoreboard is how one vCPU makes another look: opening a
segment or changing the latches sets every slot, and each vCPU runs ``count``
at its next block.

User mode and system mode
-------------------------

.. list-table::
   :header-rows: 1
   :widths: 24 38 38

   * -
     - User mode
     - System mode
   * - Window
     - any, or none for the whole run; no schedule on a marker
     - a marker window is required
   * - Thread
     - a vCPU is one guest thread; the emulator reports its creation and exit
     - named by the user stack pointer; a vCPU starts in a thread of the
       kernel's own
   * - Kernel
     - outside the trace: a call is one instruction with its results
     - recorded for the traced program, at the depth of its level
   * - Clock
     - one count a thread
     - one count for the program
   * - Address space
     - one
     - each page-table root
   * - Physical pages, device requests
     - none
     - with ``physaddr=1`` and ``devio=1``
   * - Sweeps for a dead or stalled run
     - none
     - from the first START on
   * - Ends by
     - a budget, an END, the program's exit
     - a budget, an END, a sweep, shutdown or reset

System mode refuses a configuration in which nothing could end the capture:
``stall_ceiling_any=0`` with neither ``latch_idle_insns`` nor
``latch_timeout``.
