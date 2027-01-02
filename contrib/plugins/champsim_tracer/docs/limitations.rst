Limits
======

Every limit here is a bound the ChampSim Tracer chooses or a fact of the
architectures it traces.  Each entry says what happens where the limit is met
and where to see that it was.

.. _limits-bounds:

Bounds of a record
------------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Bound
     - What happens past it
   * - 512 loads and 512 stores for one instruction
     - The record carries the first 512 of a direction, in the order they were
       made, and its access count is of those it carries.  The sidecar's
       ``cp_loads`` and ``cp_stores`` count every access made, so a sidecar with
       more than the records carry shows that the bound was met, and its
       ``access_overflows`` counts the accesses no record carries.  Long vector
       structure loads reach it.
   * - 255 loads and 255 stores stated for one instruction of a template
     - A template states the most accesses of each direction its instruction
       may make, for its dependencies and lanes to refer to.  An instruction
       that can make more states none, and no lane; its records carry the
       accesses it made all the same.  A RISC-V vector load or store is judged
       by the most elements any ``vtype`` allows at the CPU's ``VLEN``.  An
       AArch64 SVE or SME one is judged by the longest vector the CPU can be
       given and, where that many do not fit, by the lengths in force when its
       code was translated: a program that raises its vector length afterwards
       makes more accesses than its templates state.  ``cst_decode --strict``
       and ``cst_audit`` name every instruction whose executions made more
       than its template states (:ref:`decoder-strict`).
   * - 64 bytes for one value
     - See :ref:`limits-mem-value-width`.
   * - 64 lanes for one operand's mask
     - The mask covers lanes 0 to 63; what the lanes past them did is not
       stated.  AArch64 vectors of more than 64 byte elements, and RISC-V
       register groups of more than 64 elements, have such lanes.
   * - 255 generic register ids
     - The names are fixed at build time and fit
       (``champsim_tracer_common.h`` fails to compile otherwise).  Registers with
       no id of their own share ``REG_SYS`` (:ref:`registers`).
   * - 4096 slices of the sidecar's histogram
     - A larger ``histogram`` is refused.

.. _limits-mem-value-width:

Values wider than 64 bytes
~~~~~~~~~~~~~~~~~~~~~~~~~~

A register value holds its low 64 bytes at most: a 256-byte AArch64 SVE register
is recorded as its first 64 bytes, with that width.  The rest is not in the
trace, and nothing marks the value as shortened but its width.

A memory access of more than 64 bytes has its address and its size, and no
value.  Such an access comes from an instruction that writes a block as one, such
as AArch64 ``DC ZVA`` on a core whose block is larger than that.

.. _limits-bulk-memory:

Values read back from memory
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Where the emulator moves an access's bytes in one piece, the value recorded is
the one that moved.  Where it moves them in several, the tracer reads the bytes
back from memory as the access completes.  Another thread that writes the same
bytes in between leaves its own value there, and that is the value recorded.
An access whose bytes cannot be read back, such as one to a device's registers,
has no value; its address and size are recorded all the same.

.. _limits-modelling:

What the instruction model leaves out
-------------------------------------

An instruction's registers are what its encoding and the architecture name.
Four kinds of state are not modelled as such:

- **The AArch64 SME accumulator.**  ``ZA`` is no operand: an instruction that
  computes on it shows its vector and predicate registers, and a load or a store
  of it shows its memory accesses.  A dependency between two instructions
  through ``ZA`` is not in the trace.
- **An SVE predicate's value.**  A predicated instruction names its governing
  predicate as a source, and its lane masks say which lanes that predicate made
  active.  The predicate's own value appears where an instruction wrote it, and
  in the thread's first register file.
- **Accumulated floating-point exception flags.**  Arithmetic reads the rounding
  controls and is not shown writing the exception bits it may set: AArch64
  ``FPSR``, RISC-V ``fflags``, MIPS ``FCSR`` and x86-64 ``MXCSR``.  An explicit
  read or write of these registers is recorded as any other, so the dependency of
  such a read on the arithmetic before it is missing.
- **RISC-V vector tails and** ``vstart``.  A vector instruction that leaves its
  tail or its masked-off elements undisturbed keeps part of its old destination,
  and the old destination is not listed as a source for that.  Vector
  instructions also reset ``vstart``; only an explicit access to it is recorded.

No instruction is left out in silence.  One whose decode site states no operation
aborts the run with ``insn-facts: statement gap``, the site and the
instruction's address.

What is refused
---------------

A run the tracer cannot make correctly ends before it begins, with
``champsim_tracer: refused:`` and the cause.  :ref:`plugin-args` lists what each
argument refuses.  Two refusals are about the machine and not the arguments.

**A system-mode run with no marker window** is refused when the plugin loads:

.. code-block:: text

   champsim_tracer: refused: a system-mode capture needs a marker window: a clock cannot say whose instructions it counts.  Use trace_window=marker:simulation=<insns>, and compose a SimPoint schedule onto it with +simpoints=<path>

**A core with no page-table root.**  A record's address space is the root of its
page tables, and a MIPS core without a hardware page walker has no register that
holds one.  Such a core is refused as soon as it exists.  Of the MIPS models,
``P5600`` has a walker and ``24Kc`` has none:

.. code-block:: text

   champsim_tracer: refused: this core has no address-space root register (no hardware page walker), and a record's address space is its page-table root: choose a core that has one

A core that has the register and whose guest has not put it to use when START
runs is refused at START, which says ``a START marker ran while the core's
address-space root is not programmed`` and why.  On MIPS this is a kernel that
does not use the walker, and on RISC-V a START with translation off.

An END marker that has no START to close ends the run with a failure status and
``the trace is incomplete``.

.. _limits-one-process:

One program, no fork and no exec
--------------------------------

The tracer traces one program and its threads.  **It does not support fork and it
does not support exec.**  A second process is not a second thread, and following
one is no part of the design.

.. warning::

   In user mode with a marker window, do not run several traced programs at the
   same time, and do not use any system call that can leave a second process with
   the marker's bytes at the same address: ``fork``, ``vfork``, or ``clone``
   without a shared address space.  In either mode do not trace a program that
   starts others.

What happens where the rule is broken follows from how a traced program is
known:

- **In system mode** a program is traced because the marker's bytes are mapped
  at the address START ran at.  A forked child has a copy of the same pages, so
  the child is traced as well, in the same trace and under thread ids of its own;
  its address space differs.  So is a second copy of the program loaded at the
  same address.  A program that replaces itself with another no longer maps the
  marker, and nothing of what follows is traced.
- **In user mode** a fork copies the emulator and the tracer in it, and both
  copies hold the one trace file open: do not rely on it.  An exec replaces the
  emulator process, so the trace is never closed and ``cst_decode`` refuses it.

With ``-pid`` on the command line ``qemu-<target>`` itself refuses the fork and
ends the run with ``-pid names one thread group``.

What a system-mode trace cannot tell
------------------------------------

.. _limits-kernel-strand:

Threads inside the kernel
~~~~~~~~~~~~~~~~~~~~~~~~~

A thread is followed by its stack (:doc:`architecture`, "Threads in system
mode"): a kernel shows a switch where it loads the stack pointer with another
thread's, or returns from an exception to the place another thread's work was
interrupted at.  Three things a kernel can do are not seen that way.

**A thread's first kernel work.**  The first time a kernel runs a thread, it
loads the stack pointer to a stack no thread is known to rest on.  The thread
shows as begun at the first return that consumes a frame made for it.  The
kernel work between that load and that return is recorded under the thread the
kernel switched from.  This happens once for a thread; from then on the stack
it rests on names it at the load.

**A kernel with one stack for every thread.**  A kernel that keeps all its
threads on one kernel stack, and switches by copying their saved frames, never
loads the stack pointer with another thread's.  The switch is seen at the
return to user mode, where the stack pointer and the address space name the
thread that goes on, and the tracer alerts that it resumes another with no
switch seen (:doc:`troubleshooting`, "Alerts").  The kernel work from the
entry to that return is recorded under the thread that entered.

**A new thread started from the hardware's entry stack.**  Where the hardware
delivers an entry from user mode on a stack of its own choosing, the handler's
first load of the stack pointer, made before it has called anything, is read as
the handler moving the work it was handed, since that is what an entry stack
shared by every thread looks like.  A kernel that instead uses that very load
to start a thread that has never run, and returns to user mode from the frame
made for it, shows the new thread as the interrupted one until its next entry
to the kernel, and nothing alerts.  A thread that has run before is still named
at the return, with the alert.

A thread's end
~~~~~~~~~~~~~~

The machine has no event for the end of a thread.  In system mode a thread that
ended and one that did not run again look the same, and neither's last entry is
marked.  In user mode a thread's exit is a system call the emulator serves, and
its last entry carries ``CST_BB_FLAG_THREAD_END``.  In both modes the close of the
trace puts the same flag on the last entry of a thread it finds running: there it
says that the trace ended, not the thread.

A thread that ended inside the kernel stays on record at the stack pointer its
last switch left it at, and a kernel gives that stack to a thread it makes
later.  The record goes when a thread is next switched out at that stack
pointer, where a handler's reload of the stack pointer it was entered at lands
on it, and where a write of the stack pointer that lands among the running
thread's own frames lands on it (:doc:`architecture`, "Threads in system
mode").  A load that lands exactly there for a reason other than a switch, and
not among frames the tracker knows to be the running thread's (it lands below
the stack pointer it leaves, or above the highest one the work is known to
stand at), reads as a switch to the thread that ended, and the work goes on
under that id.

A marker page that is not in memory
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The tracer reads the marker's address without causing a page fault.  Where the
guest's kernel has evicted the page, the read finds nothing and the context is
not traced until a later read finds it.  Keep the marker's page resident
(:doc:`quickstart`).

A guest that faults without running
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A guest whose exception handler cannot be fetched takes fault after fault and
runs no instruction.  Each delivery is recorded and the guest's timers are
still served, so an interrupt can end the faults.  Where none does, the closes
that count instructions (``stall_ceiling_any``, ``latch_idle_insns``) never
fire, since nothing is counted; only ``latch_timeout`` or the user ends such a
run.  The same guest hangs a machine that is not traced.

The AArch64 address space
~~~~~~~~~~~~~~~~~~~~~~~~~

The recorded root is the one that translates user addresses, ``TTBR0``.  An
operating system that changes only the kernel's tables, ``TTBR1``, shows no
change of address space.

.. _limits-wrong-path:

The wrong path
--------------

**Which instructions are there.**  A wrong path can go where the program never
goes, into data or into the middle of an instruction.  The bytes found there are
decoded as they stand: some make instructions no compiler wrote, and those that
make none are recorded as ``GEN_OP_UNKNOWN``.  The addresses and the bytes are
right; that they mean anything is not promised.

**Where it stops.**  It ends early where its next fetch would fault, marked
``CST_BB_FLAG_TRANSLATION_UNAVAIL``, or
``CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL`` where not even its first fetch was
possible.  Code that is not in memory yet is such a place, although a real
machine might reach it later.  In system mode there is no wrong path while
address translation is off.

**What it reads.**  A load from a page that is not mapped, and a read of a
device, are not made: the load has its address and no value, and what depends on
it is computed from zero.  The path after it is one possible path.

**What it is not.**  An executed branch has at most one wrong path, bounded by
``wpdepth``, whether or not a predictor would have mispredicted it.  How far a machine gets down
it before the branch resolves is the simulator's to decide.

What is out of scope
--------------------

- **Time.**  No cycle, latency or stall is recorded.
- **What the operating system does, in user mode.**  A system call is one
  instruction whose results are its destinations.  Memory the system wrote is
  not recorded; a later load shows the value it finds.  To trace the kernel, use
  system mode.
- **Data a device moves.**  A block-device request has its place, size and
  direction.  Its data is seen when the program loads it.  Other devices have no
  records.
- **Other targets.**  The register maps are for ``x86_64``, ``aarch64``, ``riscv64`` and ``mipsel``; the plugin refuses to
  load into an emulator for any other.
- **MIPS Release 6 and nanoMIPS.**  The decoder's tables have rows for both, and
  the tracer does not refuse a core that runs them.  The validator runs no
  program of either, so nothing here vouches for such a trace.

.. _limits-reproducibility:

Reproducing a trace
-------------------

A trace is a function of the program and of everything the program can observe.
Two runs are the same where those are the same.

**User mode.**

- ``-seed`` fixes the random bytes the emulator gives the program, and ``-pid``
  its process and thread ids.
- The program's stack starts below its arguments and its environment, so the
  length of any of these strings moves every stack address.  Run with the same
  environment, for example under ``env -i``.
- The program can ask which host processor it is on: ``RDTSCP`` and ``RDPID`` on
  x86-64, and the ``getcpu`` system call.  ``taskset`` pins the answer.
- Reads of the time-stamp and cycle counters come from one count for the
  process that advances at each read while the tracer is loaded, and do not
  follow the host.  The system's clocks, asked by a system call, do.
- Threads run in parallel, and how they interleave is the host's to decide.

**System mode.**

- Without ``-icount`` the guest's clock follows the host's, and timers fall where
  the host lets them.  Two boots do not repeat instruction for instruction.
- With ``-icount`` they do, given ``-seed`` and ``-rtc clock=vm``.  Without the
  latter the guest reads the date from the host.
- ``latch_timeout`` closes a trace by the host's clock.

.. _wp-time-transparency:

The guest's clock while it is traced
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In system mode the guest's clock stands still while the tracer works, wrong
paths included, and the sidecar's ``time_shift_ns`` says for how long.  A
processor whose instructions are traced holds the clock through its translated
code and lets it run for a moment at each block's entry.  What the emulator
does between blocks, and while the processor waits, is in the guest's time as
it is untraced.  A traced block so costs the guest one turn of the clock,
whatever its instructions are: over the same instructions a traced guest does
not see the time an untraced one sees, and the validator's system guests report
the two side by side.  The guest has one clock for all its processors: while
any of them is inside traced code it runs only at the turns, whichever
processor takes one, and never while one of them is inside the tracer's own
work.  Outside a window nothing is recorded and no processor holds the clock
through its code, but the code is still the code translated for the tracer:
it counts each instruction as it runs, and it delivers to the tracer the
kernel's calls, returns and changes of stack, by which a thread is followed.
That slower code is in the guest's time: a guest starts its first program
later in its own time than it does untraced, between three and four times
later for an x86-64 guest of one processor or of two with the tracer
alone.  While a block is translated the clock runs
as the emulator reads the block's instructions, which it does more slowly for
the tracer, and stands still as the block's host code, most of it the
tracer's, is made.  A handler excluded from the trace
(``interrupts=0``, ``faults=0``) runs as untraced kernel work does, in the
host's time.  Under
``-icount`` the clock counts instructions and the difference does not arise.
