Troubleshooting
===============

Start with two things: what the run printed on standard error, and the
first two lines of the ``.stats.log`` file beside the trace.  Every line
of the tracer's own begins ``champsim_tracer:``.  The word after it says
what kind of line it is:

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - The line begins
     - What it says
   * - ``champsim_tracer: refused:``
     - The run did not start, or stopped at its START marker, because
       what was asked cannot be traced.  Exit status 1
       (`The tracer refuses the run`_).
   * - ``champsim_tracer: the trace is incomplete:``
     - The run ended where no trace should.  Exit status 1
       (`The trace is incomplete`_).
   * - ``champsim_tracer: write error:``
     - Some of the trace could not be written.  Exit status 1
       (:ref:`troubleshooting-write-error`).
   * - ``champsim_tracer: ALARM:``
     - The run ended before everything asked for was traced.  What was
       traced is good (`A window never opened`_).
   * - ``champsim_tracer: ALERT:``
     - The guest did something the architecture cannot tell apart
       from something else.  The run goes on
       (:ref:`troubleshooting-alerts`).

A run that prints nothing and leaves a sidecar with ``complete yes`` is
a good one.

.. contents:: On this page
   :local:
   :depth: 2

The tracer refuses the run
--------------------------

A refusal is one line and exit status 1.  All but one of them come
before the guest executes anything; the last one below comes when the
guest reaches START.  The tables leave out ``champsim_tracer: refused:``,
and show the values of an example.

Any run
~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 48 52

   * - The refusal
     - What to do
   * - ``unknown plugin argument `wpdeth```
     - The option does not exist.  The names are at :ref:`plugin-args`.
   * - ``malformed value: wpdepth=many is not a count``
     - The option takes a number in decimal digits, with no sign, suffix
       or separator.
   * - ``malformed value: wp=2 is not 0 or 1``
     - The option is a switch.
   * - ``malformed value: wpprune=3 is past 2``
     - The value is larger than the option's largest.
   * - ``wpdepth must be positive when wp=1``
     - Leave wrong paths out with ``wp=0``.
   * - ``histogram=5000 is past 4096 slices``
     - Ask for 4096 slices or fewer.
   * - ``malformed value: outfile= names no file``
     - Give ``outfile`` a name.  ``.cst`` is added to it, and is not a
       name by itself.
   * - ``outfile=pipe: pipe.cst is not a regular file; the container's member headers are patched in place at its close, so it cannot be a pipe or a device``
     - Write to a file.  A trace is compressed as it is made with
       ``compress=``, not through a pipe.
   * - ``compress=`cat`: a reader undoes zstd, xz, gzip, bzip2 or lz4, not `cat```
     - Use one of the five programs, named by itself or by its path.

Windows
~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 48 52

   * - The refusal
     - What to do
   * - ``unknown window mode `cycles`: trace_window takes icount, simpoint, symbol or marker``
     - Use one of the four modes.
   * - ``window key `start` is not key=value``
     - Give the key a value: ``start=1000``.
   * - ``window key `warmup` does not belong to window mode `icount```
     - Each mode has keys of its own (:ref:`plugin-args`).
   * - ``window key `start` is given twice``
     - Keep one of them.
   * - ``trace_window=symbol needs name=`` and
       ``trace_window=simpoint needs file=``
     - Give the key the mode cannot do without.
   * - ``trace_window=icount: stop must be past start``
     - Both are counts from the beginning of the run, not lengths.
   * - ``trace_window=symbol: occurrence counts from 1``
     - The first entry of the function is ``occurrence=1``.
   * - ``trace_window=simpoint: interval must be positive`` and
       ``trace_window=marker: interval must be positive``
     - Give the interval the vectors were cut with.
   * - ``trace_window=marker: simulation must be positive``
     - Give the most instructions the window may hold.
   * - ``trace_window=marker: policy is latch or trace-all, not `all```
     - Use one of the two.
   * - ``trace_window=marker: interval= and warmup= position a schedule; give simpoints=<path> with them``
     - Add the schedule, or drop the two keys.
   * - ``trace_window=marker: policy=trace-all has no single clock to position a schedule on; drop simpoints= or use policy=latch``
     - Do one or the other.
   * - ``a schedule composed onto a marker is a system-mode window; under qemu-user use trace_window=simpoint:file=<path>``
     - Use the ``simpoint`` mode in user mode.

SimPoint files
~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 48 52

   * - The refusal
     - What to do
   * - ``the SimPoint schedule missing.simpoints cannot be read``
     - Check the path, from the directory the emulator is started in.
   * - ``no valid simpoints in: empty.simpoints``
     - The file holds only blank lines and comments.
   * - ``word.simpoints: `two` is not the number of an interval or a cluster``
     - A schedule's columns are whole numbers.  The same line about a
       ``.weights`` file means its second column.
   * - ``three.simpoints: `1 ...` is no line `<interval> [<cluster>]` of a run that can be counted``
     - A line has one or two columns.  An interval so far along that its
       position does not fit a 64-bit count is refused with it.
   * - ``twice.simpoints: interval 4 is given twice``
     - Two traces would have one name.  Keep one line.
   * - ``badw.weights: a line is `<weight> <cluster>`, not `heavy ...```
     - The weight comes first in a weights file.
   * - ``pr-0_0001B.cst is not a regular file, and a region's trace is to be written there``
     - Something that is no file, such as a pipe or a directory, has the
       name of a region's trace.

System mode
~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 48 52

   * - The refusal
     - What to do
   * - ``a system-mode capture needs a marker window: a clock cannot say whose instructions it counts.  Use trace_window=marker:simulation=<insns>, and compose a SimPoint schedule onto it with +simpoints=<path>``
     - Mark the program and use the ``marker`` window
       (:ref:`marker-window`).
   * - ``this capture cannot end: stall_ceiling_any=0 with neither latch_idle_insns nor latch_timeout``
     - Leave the ceiling on, or set one of the other two.
   * - ``this core has no address-space root register (no hardware page walker), and a record's address space is its page-table root: choose a core that has one``
     - A MIPS core without a hardware page walker, such as the Malta
       board's default.  Use ``-cpu P5600``.
   * - ``a START marker ran while the core's address-space root is not programmed (the guest has not set it); a record's address space is its page-table root, so START must run with translation on``
     - A bare-metal program or a kernel ran START before it set its page
       tables.  Set them first.  On MIPS the kernel has to turn the page
       walker on.

The trace is incomplete
-----------------------

The window was open and something other than its own end closed it.  The
sidecar says ``complete no``, except where noted.  What was recorded up
to there is whole and can be read, but the trace does not end where its
window does.

``the machine was shut down with a window open``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``close SHUTDOWN``.  The guest powered off, or the emulator was told to
quit, before the window's budget or an END marker closed it.  The usual
causes:

* The program finished without executing END, and the start-up script
  then powered the machine off.  Put END on every way out of the
  program, or set ``latch_idle_insns`` so that the trace closes soon
  after the program has gone.  The second is the answer for a program
  marked by ``cst_attach``, which places no END.
* ``simulation`` is longer than the program.  With no END the budget is
  the only end.  Set it lower, or add END.
* A bare-metal program powers the machine off in the block END is in.
  The window closes when that block ends, and it never does.  Put a
  branch between END and the store that turns the power off.

``the machine was reset with a window open``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``close RESET``.  The guest rebooted, as when its script ends in
``reboot -f``.  The causes are those of a shutdown, and the guest's
console shows what came before.  Nothing after the reset is traced.

.. _troubleshooting-escaped-stall:

``the traced program's clock stood still``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: none

   champsim_tracer: the trace is incomplete: the traced program's clock stood still while the guest ran more than 30000000 instructions in any context (stall_ceiling_any=30000000)

``close CEILING``.  The machine executed ``stall_ceiling_any``
instructions while the marked program executed none at user level.
Look for the reason in this order:

* The program ended without END.  This is the shutdown case above in a
  guest that stays up.  ``latch_idle_insns`` closes the trace as
  ``IDLE``, a complete one.
* The program is blocked, waiting for input, a device or another
  process that does not come.
* The program is waiting for something real that takes long, while the
  rest of the guest is busy.  Raise ``stall_ceiling_any``; its default
  is 2000000000.
* Other programs keep the processor.  Give the guest less to run beside
  the traced program.

An END marker that closes nothing
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: none

   champsim_tracer: the trace is incomplete: an END marker ran with no START latched
   champsim_tracer: the trace is incomplete: an END marker closed no window: no latched START is mapped where it ran

The first is an END with no START ahead of it: the program skipped
START, or START was never whole (`A window never opened`_).  The second
is an END in a program that has overwritten or unmapped its START
marker, so that nothing connects the two.  Neither leaves a sidecar, and
a trace file left behind has no templates and no header: discard it.

.. _troubleshooting-write-error:

The trace could not be written
------------------------------

.. code-block:: none

   champsim_tracer: write error: wfull.cst: short write of the body: File too large
   champsim_tracer: the trace is incomplete: wfull.cst: short write of the body: File too large

The first write that fails is reported at once, and the run ends at the
next block with ``close WRITE_ERROR`` and a ``write_error`` line in the
sidecar.  The end of the line is the operating system's reason, here a
limit on the size of a file; a full disk is reported the same way.  The
file that is left is not a trace: its sizes were never filled in, and
the tools refuse it.

.. code-block:: console

   $ head -3 wfull.stats.log
   close WRITE_ERROR
   complete no
   write_error wfull.cst: short write of the body: File too large
   $ build/contrib/plugins/cst_decode wfull.cst
   cst_decode: malformed trace: the container has no header.cst member

Other forms of the line:

``short write of the body: Broken pipe``
    The compressor ended early.  It has printed its own complaint above
    the tracer's line: an option it does not know, most often.  Try the
    command by itself on any file.

``cannot create the container: No such file or directory``
    The directory ``outfile`` names does not exist.  The tracer creates
    files, not directories.  No sidecar can be written there either, so
    a second line says that ``.stats.log`` ``is not whole``.

A line that says the sidecar is not whole, with no write error, concerns
the sidecar alone.  The trace beside it is good.

A window never opened
---------------------

A run that ends well and leaves no trace file opened no window.  Two
windows say so, and the run's exit status is still the program's:

.. code-block:: none

   champsim_tracer: ALARM: the run ended before 1 of 2 regions opened; not traced: late-0_09B.cst
   champsim_tracer: ALARM: the run ended before the window's symbol was entered as often as its occurrence asks: nothing is traced

* **Regions not traced.**  The program is shorter than the schedule
  thinks.  The schedule was cut with another ``interval``, or from a run
  with other inputs; in system mode an END came first.  The regions
  that were traced are complete, and each says in ``unopened_regions``
  how many were not if it was still open at the end.  An ``icount``
  window whose ``start`` is past the program's end prints the same line.
* **The symbol not entered.**  The function is not called that often,
  the compiler put it inline, or the program is stripped and has no
  names.  A C++ function goes by its mangled name.

A ``marker`` window whose START never ran prints nothing.  Check that:

* the program reached START at all;
* the bytes are what they should be.  Disassemble the program and look
  for the six instructions, or on x86-64 the three, one right after
  another.  An assembler that reorders is the usual cause on MIPS: with
  the marker at the end of a function the last instruction ends up
  behind the return.  ``.set noreorder`` prevents it.  On RISC-V a
  compressed instruction in the sequence does the same harm, and
  ``.option norvc`` prevents that;
* the program is not in one of the few places where a marker may be
  missed (:doc:`quickstart`, *Where a marker is seen whole*).

.. _troubleshooting-alerts:

Alerts
------

.. code-block:: none

   champsim_tracer: ALERT: a thread appears live on two vCPUs at once: the architecture cannot tell the threads apart there

In system mode the tracer tells one thread from another by its stack: the
stack pointer a thread enters and leaves the kernel with, and the stack
pointer the kernel loads when it goes from one thread's work to the
next.  Where those cannot settle it, the tracer says so once for each
trace, counts every occurrence in the sidecar and goes on.  It would
rather give one thread two numbers than two threads one.

.. list-table::
   :header-rows: 1
   :widths: 40 24 36

   * - The alert
     - Counted as
     - What it comes from
   * - ``work resumes as a different thread with no switch seen before it``
     - ``resume_without_switch``
     - The kernel returned to another thread than the one that entered
       it, and loaded no stack pointer in between.  A kernel that does
       every thread's work on one stack and copies the saved registers
       of the next thread into place does this.  The threads keep their
       numbers; the kernel's work up to the return is recorded under
       the thread that entered.
   * - ``a thread appears live on two vCPUs at once``
     - ``thread_on_two_vcpus``
     - Two running threads entered the kernel with one stack pointer in
       one address space, or a kernel stack one vCPU still works on was
       loaded on another.

Around an alert, thread numbers may split one thread in two.  The
instructions, addresses and values are not in doubt.

A run that does not end
-----------------------

In user mode a traced program that runs for ever is traced for ever.
Give the window a length.

In system mode the stall ceiling ends a run whose program has stopped,
once a window has opened.  Nothing ends one whose START never runs: the
guest boots, does what its script says and stays up.  Let the script
power the machine off when the program has ended, whatever became of the
program, and run the emulator under ``timeout``.

A run that is only slow is making progress, which shows in the size of
the trace: the body is written as the guest runs.  Under a tracer a
guest is much slower than without one.  Wrong paths cost the most;
``wp=0`` leaves them out, and ``wpdepth`` and ``wpprune`` make them
shorter and fewer.

A run that has not reached its window writes nothing.  In user mode the
program ahead of a window runs at a few times the emulator's own cost,
far faster than it is traced, and its own output is the sign that it
goes on.

Two runs that should be equal differ
------------------------------------

:ref:`reproducibility` lists what enters a user-mode run beside its
files.  When a pinned run still differs, print both traces with
``cst_decode --format=tsv`` and find the first line that is not the
same; the instruction on it has read what changed.  Causes easily
missed:

* the program's output goes to a different file in each run, and its C
  library asks for that file's status;
* the two runs are started from different paths, or with a variable
  more in the environment;
* the program reads the time of day.

A tool refuses a trace
----------------------

``cst_decode`` and ``cst_audit`` read every byte and stop at the first
that cannot be right, with exit status 1 and a line that says what is
wrong:

.. list-table::
   :header-rows: 1
   :widths: 48 52

   * - After ``malformed trace:``
     - What it means
   * - ``the container has no header.cst member``
     - The run did not close the trace: it was killed, is still running,
       or ended with a write error.  Look at the sidecar; with none
       there, the run never came to its close.
   * - ``container truncated: no end-of-archive blocks`` and
       ``member body.cst truncated: 23398429 bytes declared, 12039680 present``
     - The file was cut short after it was made, in a copy or a
       download.  Copy it again.
   * - ``member header.cst: magic 0x1e5453bc, expected 0x1e545343``
     - Damaged bytes, or a trace of another format than this decoder's.
       Read a trace with the tools of the build that made it.
   * - ``member suffix .lzo names no codec``
     - The archive was put together by something other than the tracer.
   * - ``the container has no templates.cst member``
     - A member was removed or renamed.
   * - Any other, such as
       ``template 159: a delta section declares 16052 bytes and holds 4``
     - Damaged bytes inside a member.  A complaint of the
       decompressor's beside it says the same.

``cannot open`` with exit status 2 is about the path, not the trace.
A tool asked for something it does not know prints its usage, with the
same status.

A good trace that surprises, with a program's threads or addresses not
where they were expected, is a matter for :doc:`limitations`.

``cst_attach`` refuses
----------------------

``cst_attach`` prints one line.  Exit status 125 is a refusal of its
own, and 127 says that the program could not be started:

.. list-table::
   :header-rows: 1
   :widths: 48 52

   * - The line, after ``cst_attach:``
     - What to do
   * - ``refused: usage: cst_attach [--pin-cpu N | --no-pin] PROGRAM [ARGUMENT ...]``
     - Name a program.
   * - ``refused: --pin-cpu x names no processor``
     - Give a number.
   * - ``refused: the program cannot be confined to processor 1000: Invalid argument``
     - The guest has no such processor, or may not use it.
   * - ``refused: the program is not a x86_64 program``
     - The program is of another architecture or word size than
       ``cst_attach`` itself.  A 32-bit program on a 64-bit guest is
       not covered.
   * - ``refused: this build is for a guest that is not covered: Linux on x86-64, AArch64, RV64 or 32-bit little-endian MIPS before Release 6 is``
     - Build it with the compiler of one of the four guests.
   * - ``./missing: No such file or directory`` and
       ``lib.sh: Permission denied``
     - Status 127: the path is wrong, or the file is not executable.

Any other refusal names the step the guest's kernel did not allow.  A
kernel that forbids tracing one process from another forbids
``cst_attach``.
