Validator (champsim_tracer_validator)
=====================================

The validator is the regression suite of ChampSim Tracer: the Python
package ``contrib/plugins/champsim_tracer/validator/champsim_tracer_validator/``.
It runs programs under the tracer and holds each trace to an account of
the program that was not made by the tracer.  One property held to that
account is a *cell*.

There are two ways in:

* ``python -m champsim_tracer_validator`` generates programs from a seed
  and judges their traces instruction by instruction, on any of the four
  ISAs.
* ``python -m champsim_tracer_validator.<module>`` runs the cells of one
  subject: markers, windows, the wrong path, page tables, a whole Linux
  guest, and so on.  :ref:`validator-modules` lists them.

Both are run from ``contrib/plugins/champsim_tracer/validator/``.

.. _validator-run:

Running it
----------

.. code-block:: console

   $ cd contrib/plugins/champsim_tracer/validator
   $ python -m champsim_tracer_validator all --isa riscv64 --seed 4242 \
         --build-dir ../../../../build -o out
   [all] decoder=../../../../build/contrib/plugins/cst_decode
   held    solo/container: cst_decode read every container whole (exit [0, 0])
   held    solo/container: the header names the ISA: 3
   ...
   held    solo/attribution: thread 0: 218 instructions before its exit, 218 in the trace, the first 218 the same
   ...
   held    solo/memops: thread 0: 42 loads and 28 stores, 0 instructions with other accesses
   ...
   n/a     solo/selfloop: riscv64 has no REP string and no MOPS instruction
   ...
   held    solo/determinism: the body member is the same bytes in both runs
   ...
   [all] riscv64 seed 4242: 120 held, 0 failed, 10 n/a

There are two commands.  ``all`` generates, builds, traces, decodes and
judges.  ``check`` judges again what an earlier ``all`` left in the
output directory, without running the emulator.

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Option
     - Meaning
   * - ``--isa``
     - required: ``riscv64``, ``x86_64``, ``aarch64`` or ``mipsel``
   * - ``--seed``
     - required: a number, decimal or ``0x`` hexadecimal
   * - ``--build-dir``
     - required: the QEMU build under test
   * - ``-o``
     - required: the output directory, made if it is not there
   * - ``--cst-decode``
     - the build's ``cst_decode``; by default
       ``contrib/plugins/cst_decode`` in the build directory
   * - ``--compress``
     - a keyword, ``none``, ``zstd`` (the default), ``xz`` or ``gzip``;
       it is not the command string the plugin's ``compress=`` takes
   * - ``--timeout``
     - the seconds one run may take, 600 by default

The emulator, the plugin and ``cst_audit`` are always those of
``--build-dir``.  The decoder has to be too, since another build's reads
the trace with another reader; one that lies outside is refused:

.. code-block:: console

   $ python -m champsim_tracer_validator all --isa riscv64 --seed 4242 \
         --build-dir build-a --cst-decode build-b/contrib/plugins/cst_decode -o out
   [all] decoder=build-b/contrib/plugins/cst_decode
   [all] cannot run: the decoder is not the build under test's

What it needs on the host is the compiler of the target:
``riscv64-linux-gnu-gcc``, ``aarch64-linux-gnu-gcc``,
``mipsel-linux-gnu-gcc``, or for x86-64 the host's own ``gcc``; and the
program named by ``--compress``.

.. _validator-reports:

Reports and exit status
-----------------------

A cell prints one line for each verdict.

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Word
     - Meaning
   * - ``held``, ``HOLD``
     - the trace says what the account says
   * - ``FAILED``, ``FAIL``
     - it does not, or the cell found nothing to compare
   * - ``n/a``
     - the cell has no subject here: the ISA has no such instruction, or
       the program is not one the property is stated of
   * - ``NOTE``
     - a measurement and no verdict; ``system`` alone prints these

The line goes on with what was compared and how much of it, so a verdict
can be read without the code.  The seed's cells, ``bounds``, ``markers``,
``memory_limit``, ``performance``, ``summary``, ``visualize``, ``windows``
and ``windows_system`` print the first of each pair of words, the other
modules the second.  The last line
of a run counts the verdicts.

The exit status is the same everywhere: 0 when every cell held, 1 when
one failed, 2 when the cells could not be run, because a tool is missing,
a program does not build or a run does not end in its time.  A run in
which no cell held is not a success.

.. _validator-seed-programs:

What a seed makes
-----------------

The seed alone decides the program: the same seed gives the same
assembly text, byte for byte.  A program is a shuffled sequence of
regions, each a small shape a trace has to get right.  Every kind of
region occurs at least once:

* straight computation;
* loads and stores;
* a branch around a diamond, and a branch to the instruction behind it,
  where both directions lead to one place;
* a counted loop;
* direct and indirect calls with their returns, and a jump through a
  table;
* atomics;
* a system call that writes a line;
* an instruction the program writes over, runs, writes back and runs
  again;
* on x86-64 and AArch64, bulk-memory instructions (``REP`` strings and
  FEAT_MOPS), of which every iteration is an entry of its own.

Four programs are made from each seed:

.. list-table::
   :header-rows: 1
   :widths: 24 14 34 28

   * - Program
     - Threads
     - Signals
     - Traced
   * - ``solo``
     - 1
     - none
     - twice, for determinism
   * - ``duo``
     - 2
     - none
     - once
   * - ``signalled``
     - 1
     - a read that faults inside a block; a signal it sends itself
     - twice
   * - ``signalled-duo``
     - 2
     - the same
     - once

A program is linked static, with no library and no start-up code, at
fixed addresses, so its trace holds the generated instructions and
nothing else.  It is traced whole in user mode with ``memdata=1``,
``regdata=1`` and ``wp=0``, under ``-seed`` and ``-pid``.  The output
directory keeps everything, under ``<isa>-<seed>-<program>``: the
assembly (``.S``), the program (``.elf``), and for each run ``a`` and ``b``
the trace (``.a.cst``), its rows (``.a.tsv``) and what the run printed; and
the audit report and the sidecar.

The guest's environment
~~~~~~~~~~~~~~~~~~~~~~~

A user-mode guest finds its arguments and its environment on its own
stack, so their lengths are part of its input: one more variable moves
the stack, and with it every address the trace records there.  The
validator therefore starts every traced emulator with an empty
environment, and everything that sets up a run is an option.  Nothing
exported in the shell that starts the validator reaches the guest, and
no variable names the decoder: use ``--cst-decode``.  The guest still
sees the path of its program.  Runs that are compared with each other are
the same command line, or command lines of one length.

.. _validator-cells:

The cells of a seed
-------------------

What a trace must hold is computed, never taken from another trace.
``machine.py`` is a model of the machine written from the architecture:
registers, memory, threads and the program's instructions, each with what
it does.  The ISA modules (``riscv64.py``, ``x86_64.py``, ``aarch64.py``,
``mipsel.py``) give every generated instruction twice, as assembly text
and as its effect on the model.  The model knows nothing of the tracer or
of QEMU.  It takes from the linked program only where each instruction
landed and the bytes of its segments.

The trace is read through ``cst_decode`` and compared thread by thread:

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Cell
     - What it holds the trace to
   * - ``container``
     - the decoder reads it whole; the header names the ISA and the
       capture that was asked for; the end record counts the entries
   * - ``audit``
     - ``cst_audit`` accounts for every byte
   * - ``guest``
     - the program ends with status 0 and prints what the model printed
   * - ``threads``
     - the model's threads and no other
   * - ``attribution``
     - each thread's instructions, all of them and in the model's order
   * - ``bytes``
     - the bytes that ran, also where the program wrote over its code
   * - ``memops``
     - every load and store: address, size and value
   * - ``counts``
     - no instruction makes more accesses than its template states
   * - ``values``
     - the destinations of every instruction and their values after it
   * - ``outcomes``
     - the direction and target at the end of every block, with blocks
       that were taken and blocks that were not among them
   * - ``shapes``
     - every block of the dictionary runs to its first branch and, on
       MIPS, that branch's delay slot
   * - ``blocks``
     - every entry is a whole block, or the part of one on a side of a
       place where a signal cut it
   * - ``thread_end``
     - the exit call is in the thread's last entry, which alone is
       flagged as the last
   * - ``revisions``
     - each form of an instruction that was written over has one template
   * - ``regfiles``
     - a thread's register file comes before its entries and holds the
       registers the model knows
   * - ``transfers``
     - a signal's delivery and its return are register-file updates, where
       they happen, of the registers the system changed
   * - ``metaflags``
     - the canonical flags are those of the flags value the model
       computed; an ISA without a flags register has none
   * - ``selfloop``
     - each further iteration of a bulk-memory instruction is an entry of
       its one-instruction block
   * - ``determinism``
     - two runs of one command line give the same body, templates and
       mappings, byte for byte, and the same rows but for the header's
       date

.. _validator-modules:

The other modules
-----------------

Each module is a program of its own.  They share ``--build-dir``, ``-o``,
``--compress`` and ``--timeout``, and most take ``--isa``; ``--help`` prints
the rest.  They take the decoder from the build directory.  The output
directory must not exist, except for ``static_templates`` and
``wrongpath``.

The emulators of a build directory find their firmware beside them, under
``qemu-bundle``.  A directory that holds copies of the binaries alone runs
the user-mode cells and fails those of the machines that need a firmware
file.

User-mode programs
~~~~~~~~~~~~~~~~~~

These run on all four ISAs.

.. list-table::
   :header-rows: 1
   :widths: 22 42 36

   * - Module
     - What it judges
     - Against what
   * - ``markers``
     - a marker window under each arrangement of START and END it has to
       tell apart, with one thread and with two.  On RISC-V, also on a
       bare machine
     - the labels and instruction counts of the programs, and the line a
       program prints once it is past its last END
   * - ``windows``
     - the ``icount``, ``symbol``, ``simpoint`` and ``marker`` windows:
       where each opens and closes, that a region's trace is the one it
       has alone, and what a failed compressor leaves
     - the count of QEMU's own BBV plugin (``contrib/plugins/libbbv.so``
       of the build) on the same program with an interval of one
       instruction, and the trace of the whole run
   * - ``wrongpath``
     - that each wrong path ends by its budget or at a fetch that would
       fault, that the outcome counts of a branch are its correct-path
       outcomes, that a wrong path leaves nothing behind, that each
       wrong path begins where the branch before it went most often
       otherwise, a tie going to the target it went to first, and that
       the wrong path behind a trap that did not fire in kernel code
       begins at the trap's handler; in user mode and on a bare machine
     - programs whose correct path checks, behind each branch, that the
       side not taken had no effect; and the same run with ``wp=0``, whose
       correct path must be the same
   * - ``static_templates``
     - the templates ``static_templates=1`` adds for code that never ran.
       On RISC-V, also on a bare machine
     - runs of the same program under another argument count, which
       execute that code; and the body without the option, which must be
       the same bytes
   * - ``summary``
     - the counts in the sidecar, whole and in slices under
       ``histogram=N``
     - a count of the decoded trace, line for line
   * - ``memory_limit``
     - that neither a small translation buffer nor the limit on
       wrong-path templates changes a trace
     - the trace of the same program under a large buffer and no limit;
       the sidecars must say that the flushes and the frees took place
   * - ``bounds``
     - riscv64 and aarch64: what a template states of an instruction that
       can make a vector's worth of accesses, on CPUs of several vector
       lengths: their number where a template can state it, none where it
       cannot; that the record carries the accesses made, to its 512; the
       sidecar's count of those past them; and that ``cst_decode --strict``
       and ``cst_audit`` name the instructions whose executions pass what
       their templates state, and no other
     - the number of elements each instruction moves at the CPU's vector
       lengths (:ref:`limits-bounds`)
   * - ``visualize``
     - every table ``cst_visualize`` writes: of a seed's program with one
       thread and with two, on bins of two widths, and of two regions of
       a schedule drawn as one aggregate; and that every chart is a
       well-formed picture.  ``--trace`` holds a trace of another run, a
       system-mode one among them, to the same counts, and ``--with``
       names the metrics that trace must give something to count
     - each metric counted again from the decoded trace, by a program of
       the module's own that shares nothing with the tool
       (:doc:`visualizer`)
   * - ``performance``
     - what a trace costs: one program's first twenty million
       instructions, traced with the wrong path off and with it on,
       values captured on both paths.  That the window closes on its
       budget; that the emulator and the compressor it starts execute no
       more of the host's instructions than one core does in five minutes,
       a count the host's load does not change; that the emulator at its
       largest is smaller than the body it wrote, so the body was
       streamed; and that ``cst_decode`` reads the trace through in
       512 MiB.  The times are the host's, whatever else it is doing: each
       line gives the run and the close apart, and no cell judges them.
       The program is also run whole twice, under the emulator with no
       plugin and under the tracer with a window at a position it never
       reaches: that the second ends as the program ends, with the alarm
       that its window did not open and with no trace, and that it
       executes no more than nine times the host's instructions of the
       first, which is what reaching a window far into a program costs.
       The cells need ``perf`` and the right to count a process's
       instructions
     - the host's count of the instructions executed, the sidecar's times
       and counts, and the peak sizes the host reports of the emulator and
       of the decoder

``static_templates`` and ``wrongpath`` also take ``--seed``, because one of
their programs is the seed's ``solo``.  ``visualize`` takes
``--cst-visualize`` for a visualizer that is not the build's.  ``windows`` as an example:

.. code-block:: console

   $ python -m champsim_tracer_validator.windows --isa riscv64 --build-dir ../../../../build -o out
   held    the count/the whole run: the trace holds 17223 instructions and the BBV plugin counts 17223, in 172 blocks, 28 of them inside one of the program's
   held    icount from the start/ended: exit 0; the program printed '', the run ''
   ...
   [windows] riscv64: 209 held, 0 failed

Bare machines
~~~~~~~~~~~~~

These boot a guest that is the whole software of its machine, so every
instruction in the trace is one the module's own assembly file states,
and no kernel is needed.  What must be in the trace follows from that text
and from the architecture; each guest also runs untraced, or prints what
it found, to show that it ran as written.

.. list-table::
   :header-rows: 1
   :widths: 20 16 64

   * - Module
     - ISA
     - What it judges
   * - ``traps``
     - riscv64
     - which thread, address space and depth each piece of code has under
       a kernel, firmware, a hypervisor and machine mode alone; the two
       ids where the kernel switches inside a function it has called;
       whose handler it is where a thread takes a trap in the kernel on a
       stack given to it from a thread that ended, at the stack pointer
       that one was left at; whose work goes on where, in place of that
       trap, the thread keeps the stack pointer in another register, makes
       a frame below it and takes it back from the register;
       under a kernel that keeps both threads on one kernel stack, the
       alert and the sidecar's count of returns to user mode that resume
       another thread with no switch seen; and
       that a kernel whose handler cannot be fetched, faulting with no
       instruction until a timer ends it, is traced to its END in memory
       that does not grow with the faults.  Every guest first reads back
       the ``pmpaddr`` register it wrote all ones to, and ends in failure
       where the ten bits RV64 does not have read anything but zero
   * - ``bare``
     - x86_64, aarch64
     - debug exceptions, management mode, a guest under the virtualization
       extension, single-stepping, and the fault of an unaligned
       load-exclusive, which the syndrome reports as a read's.  On x86_64,
       also a handler that returns by ``iretq`` to its own next instruction
       before the return that ends it: what it goes to is the same thread
       at the same depth
   * - ``tables``
     - riscv64
     - the mappings member, the physical page of every access and the root
       of every address space, against page tables the guest states entry
       by entry; and that a user-mode run given ``physaddr=1`` states no
       physical page
   * - ``tables_mipsel``
     - mipsel
     - the same for the hardware page walker, and the refusal of a core
       that has none or has it off
   * - ``system_worlds``
     - aarch64
     - two worlds under a hypervisor and a monitor, each under tables of
       its own: what is traced where START is mapped in only some of them

.. code-block:: console

   $ python -m champsim_tracer_validator.bare --isa aarch64 --build-dir ../../../../build -o out
   HOLD bare run: exit 1, exceptions taken '0000007f' of '0000007f'
   ...
   HOLD handlers recorded what a trap follows: the instructions are held {'once_first': 1, 'once_second': 1, 'once_third': 1} times
   ...
   [bare] aarch64: 17 held, 0 failed

.. _validator-system:

Linux guests
~~~~~~~~~~~~

These boot a Linux kernel with one marked program in it.  They take the
kernel and a root directory from the user:

``--kernel``
   the kernel image, with a serial console and support for an initial RAM
   disk; for ``devio_system`` also with the virtio disk's driver.
``--root``
   a directory of the target's files with ``/bin/sh``, ``/bin/mount`` and
   ``/bin/busybox``.  The module copies it, adds its programs and an init,
   ``/cstinit``, and packs the copy with ``cpio`` and ``gzip``.  The
   directory itself is not changed.
``--system-map``
   for ``system``, the ``System.map`` of that kernel.
``--only``
   run only the boots named.  ``system_attach`` has no such option.

The target's ``g++`` builds the guest programs, named as the compilers
above, and ``x86_64-linux-gnu-g++`` for x86-64.  The host's ``c++`` builds
a generator of the marker sequences and, for ``system``, the witness
plugin, which also needs ``pkg-config`` and GLib's headers.

.. list-table:: The machines
   :header-rows: 1
   :widths: 16 48 36

   * - ISA
     - Emulator options
     - Added to the kernel's command line
   * - riscv64
     - ``-M virt -m 512M``
     -
   * - aarch64
     - ``-M virt -cpu max -m 512M``
     - ``nokaslr``; ``nokaslr kpti=on`` for the boot with the kernel's
       tables apart
   * - x86_64
     - ``-M pc -cpu max -m 512M``
     - ``nokaslr nopti``; ``nokaslr pti=on`` for the boot with the kernel's
       tables apart
   * - mipsel
     - ``-M malta -cpu P5600 -m 256M``
     - ``ieee754=relaxed``

.. list-table::
   :header-rows: 1
   :widths: 20 42 38

   * - Module
     - What it judges
     - Against what
   * - ``system``
     - the marked process traced whole: threads, depths, continuations,
       system calls, privilege, mappings, with handlers recorded and left
       out, on one processor and on two; that two threads live at one
       stack pointer are an id each; that the kernel says no more of
       its timers with the tracer than without; the markers and
       page-table roots on bare machines (``--only marks roots``)
     - the architecture's rules for where control and values go, the
       counts the program is built with and prints, the kernel's symbols,
       and a second plugin, ``system_witness.cc``, that counts instructions
       beside the tracer in the same run
   * - ``system_attach``
     - a program without a marker run by
       :ref:`cst_attach <decoder-attach>`: what the tool leaves alone, what
       it refuses, and that the trace is the program's from its first
       instruction to its last
     - the program's own report of itself, alone and under the tool, and
       its symbols
   * - ``windows_system``
     - regions composed onto a marker, budgets, and every way a run ends:
       ``END``, the stall ceiling, a dead latch, shutdown, reset, a failed
       write; that a wrong path in kernel code, and one behind a thread
       that sleeps, begins where its branch went before and is recorded
       in one piece; and, on ``mipsel``, that no wrong path lies behind a
       trap of the program's that did not fire
     - a user-mode run of the same program, counted by the BBV plugin
   * - ``closes_system``
     - overlapping regions whose budgets are met while an entry of the other
       processor's waits behind its wrong path, and that close at once where
       no wrong path is run.  It needs two processors and refuses ``mipsel``
     - the counts in the sidecars, which must agree with the entries
   * - ``timer_system``
     - the guest's clock and its timer interrupts, no more than its time
       calls for and as many with wrong paths as without, under the
       host's clock and under ``-icount``
     - the guest's own reading of its clock and of the kernel's interrupt
       count, the untraced boot, and ``time_shift_ns`` in the sidecar
   * - ``devio_system``
     - the owner of every disk request, or that it has none
     - the requests each thread of the program makes, on blocks of its own
   * - ``threads_system``
     - that each thread of a five-thread program is one id of the
       system-mode trace, holding every instruction the thread ran at user
       privilege, in order, and no other thread's; on one processor and on
       two (``mipsel``: on one)
     - the user-mode trace of the same program, thread for thread

.. code-block:: console

   $ python -m champsim_tracer_validator.system --isa riscv64 --build-dir ../../../../build \
         --kernel Image --root root --system-map System.map -o out --only marks roots bare i0
   HOLD marker: START and END: exit 0; of 1000 turns the trace holds 1000 of the loop inside and 0 of the one after; ...
   ...
   HOLD interrupts=0 traced whole: 1870579 entries of 21 threads: 1865650 by target, 774 continue a cut block, 4121 at a vector, 14 after a register file elsewhere; none out of place
   ...
   HOLD interrupts=0 witnessed: 162876 instructions begun by the program, of which 4117 raised; at 0 addresses fewer retired [], at 0 more []
   ...
   [system] riscv64: 42 held, 0 failed

The boots of ``system`` are ``bare`` (untraced), ``i0`` and ``i1``
(``interrupts=0`` and ``1``), ``f0`` (``faults=0``), ``p2`` (two
processors), ``i2`` (``interrupts=1`` on two processors), ``k0`` (the
kernel's tables apart, on ``x86_64`` and ``aarch64``), ``ev`` (the
witness alone) and ``tw`` (two threads the architecture shows as one).

The witness counts on every processor from the moment ``START`` runs,
and the tracer opens the window on another processor at that
processor's next block, so the two begin apart there by what that
processor ran in between.  The count of the kernel's instructions is therefore judged on
the one-processor boots, and the program's on all of them: the
program's threads begin behind ``START`` and are joined ahead of
``END``.

In ``tw`` each of the two threads keeps its own stack pointer in a
register ahead of every call it makes at the borrowed one.  The value
that instruction writes names the thread in the trace, and no id holds
calls of both.

.. note::

   The init of these guests starts the marked program with ``execve``.
   That is how the harness gets a program running in a guest, and no more:
   ``execve`` starts another process, and neither it nor ``fork`` is
   something ChampSim Tracer supports in a program it traces.  A process
   that holds the marker's bytes at the marker's address is picked up
   whatever started it, so each guest runs one marked program at a time.
   Keep to that in runs of your own: do not run two marked programs at
   once, and do not trace a program that makes a system call which
   duplicates its process.

.. _validator-layout:

The package's files
-------------------

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - File
     - What it holds
   * - ``program.py``, ``signals.py``
     - the generator: the regions, their order, and the signal handlers
   * - ``machine.py``
     - the model of the machine a program is run on
   * - ``riscv64.py``, ``x86_64.py``, ``aarch64.py``, ``mipsel.py``
     - each ISA's instructions, as text and as effect
   * - ``build.py``, ``run.py``
     - the assembler and linker; the emulator, ``cst_decode`` and
       ``cst_audit``
   * - ``trace.py``, ``cells.py``
     - the reader of the decoder's rows; the cells of a seed and the
       report
   * - ``window_program.py``, ``window_oracle.py``
     - the program of the window cells, and the count its windows are held
       to
   * - ``system_isa.py``
     - for each target its machine, and what its architecture says of the
       kernel's addresses, entries and system calls
   * - ``system_read.py``, ``system_cells.py``, ``system_census.py``
     - the reader and the cells of ``system``; the census holds each thread
       to the kernel stack its task has: an id runs on the stack of its own
       task, the load of a switch being the last instruction of the thread
       that makes it, and on another task's only up to the return that
       begins the thread of a task it is the first to switch to
   * - ``system_marks.py``, ``system_roots.py``
     - its markers and roots cells
   * - ``*_guest.cc``, ``system_*.cc``, ``*.S``, ``*.ld``
     - the guests, the marker generator and the witness

.. _validator-decoder-readers:

What reads the decoder's output
-------------------------------

The package starts ``cst_decode`` with ``--format=tsv`` and no other
format, and stops at a container it does not read.  Anyone who changes
those rows (:doc:`decoder`) has these readers to change:

.. list-table::
   :header-rows: 1
   :widths: 46 54

   * - Where the decoder is started
     - Who depends on it
   * - ``run.py``
     - the seed's cells, ``bounds``, ``markers``, ``memory_limit``,
       ``static_templates``, ``summary``, ``windows`` and ``wrongpath``;
       most read the rows through ``trace.py``
   * - ``system.py``
     - ``system``, through ``system_read.py``
   * - ``system_marks.py``, ``system_roots.py``
     - the marker and root cells of ``system``
   * - ``tables.py``
     - ``tables`` and ``tables_mipsel``
   * - ``bare.py``, ``closes_system.py``, ``devio_system.py``,
       ``system_attach.py``, ``system_worlds.py``, ``threads_system.py``,
       ``traps.py``
     - each its own module

The ``audit`` cell reads two phrases of ``cst_audit``'s report, and
``summary``, ``memory_limit`` and the modules that judge how a run ended
read lines of the sidecar.

.. _validator-adding:

Adding a cell
-------------

A cell of the seed's programs is a function in ``cells.py`` that takes the
context and the report, and is named in ``CELLS``.  The context has the
model's account of the program, the decoded traces and what the runs
printed.  ``aligned`` pairs each instruction the model ran with the one in
the trace; ``report.hold(cell, ok, text)`` gives the verdict, and
``report.none(cell, text)`` says that there is no subject.  An instruction
or shape no program has yet goes into the ISA modules, with its text and
its effect on the model, and into ``REGIONS`` in ``program.py``.  In the
other modules a cell is a name, a verdict and what was found.

Three rules make a cell worth having:

* **It has a subject.**  The verdict includes how much was compared, and a
  cell that compared nothing fails.
* **Its expectation is independent.**  It comes from the architecture, the
  program's text, a count made by something else or the guest's own
  word, and never from an earlier trace.
* **It has been seen to fail.**  Plant the defect it is for, build, run
  the cell, and see it reported.  Plant one defect at a time, in a source
  tree and a build directory of their own, so that no planted line can
  reach a commit; ``--build-dir`` names that build.

Whether a cell reads the rows it means to can be seen without a build.
``check`` judges what is in the output directory, so change a value in a
copy of it.  Here one destination value of ``riscv64-4242-solo.a.tsv`` was
changed by one bit:

.. code-block:: console

   $ cp -a out planted
   $ python -m champsim_tracer_validator check --isa riscv64 --seed 4242 \
         --build-dir ../../../../build -o planted
   ...
   FAILED  solo/values: thread 0: 181 destinations, 1 instructions with other registers or values at 0x10000 (entry 1)
   ...
   FAILED  solo/determinism: both runs decode to the same 10045 rows, the header's datetime and the size its member compresses to aside
   ...
   [check] riscv64 seed 4242: 118 held, 2 failed, 10 n/a

.. _validator-bounds:

Memory and time
---------------

A trace has no bound, so none is ever read into memory.  The decoder
writes its rows to a file or a pipe, and they are read one at a time;
what is kept is the dictionary, a few counts for each thread and its
register file.  The accounts the traces are held to are as long as the
programs, which are short.  The members of a container are decompressed
in pieces and compared by size and hash.  A report of ``cst_audit`` over
1 MiB is refused unread.

Every emulator and decoder is started with a limit on its address space,
and with a time limit.  The seed's runs have 16 GiB, or less where the
validator itself was started under a lower limit; the boots of Linux
guests have 8 GiB.  A run that does not end in ``--timeout`` seconds
fails; it is never read as a verdict on what it left behind.  A run under
a limit that is too low for it shows a defect, not a limit to be raised.

Traced boots of a Linux guest take minutes, and their modules allow 1800
seconds for each; ``--only`` keeps to the boots that matter.  Nothing else
here needs more than its default.
