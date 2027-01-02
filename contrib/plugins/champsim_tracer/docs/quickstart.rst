Quickstart
==========

This page takes a program from source to a trace that has been read:
building the emulator and the tracer, tracing in user mode and in
system mode, choosing the part of a run that is traced, ending a run,
reading what it wrote, and making a run repeatable.  The words the
page uses (template, entry, wrong path, window) are explained in
:doc:`concepts`; every option, with its default, is in the table at
:ref:`plugin-args`.

Building
--------

What a build needs
~~~~~~~~~~~~~~~~~~

The tracer is a TCG plugin of the QEMU this repository holds.  It uses
plugin interfaces that this QEMU adds (:doc:`qemu_modifications`), so
it loads into the emulators built from this tree and into no other.
Beside QEMU's own requirements it needs:

* a C++17 compiler;
* GLib 2.66 or later;
* Python 3.8 or later, which the build runs for two checks of the
  tracer's tables;
* a command-line compressor for traces that are compressed as they are
  written: ``zstd``, ``xz``, ``gzip``, ``bzip2`` or ``lz4``.

The tracer and its build use no second instruction decoder.

Configure and compile
~~~~~~~~~~~~~~~~~~~~~

From the root of the repository:

.. code-block:: console

   $ mkdir build && cd build
   $ ../configure --enable-plugins --disable-capstone \
         --target-list=x86_64-linux-user,aarch64-linux-user,riscv64-linux-user,mipsel-linux-user,x86_64-softmmu,aarch64-softmmu,riscv64-softmmu,mipsel-softmmu
   $ make -j12

The ``-linux-user`` targets are the user-mode emulators
(``qemu-x86_64`` and so on), the ``-softmmu`` targets the system-mode
ones (``qemu-system-x86_64``).  A shorter target list builds only what
is needed.  After a change to the tracer or its tools:

.. code-block:: console

   $ ninja -C build contrib-plugins

What the build leaves
~~~~~~~~~~~~~~~~~~~~~

Under ``build/contrib/plugins/``:

.. list-table::
   :header-rows: 1
   :widths: 32 68

   * - File
     - What it is
   * - ``libchampsim_tracer.so``
     - The tracer.  One file serves all four guest architectures, in
       both modes.
   * - ``cst_decode``
     - Prints a trace as text and checks it while reading it.
   * - ``cst_audit``
     - Accounts for every byte of a trace.
   * - ``cst_attach``
     - Marks a program that has no marker of its own.  This one is
       built for the host; a guest of another architecture needs one
       built for it (`Marking a program from outside`_).
   * - ``libbbv.so``
     - QEMU's basic-block-vector plugin, whose counts position a
       SimPoint schedule.

The commands below are run from the directory that holds ``build``.

A first trace
-------------

The program of this page's examples calls a function ``work`` a
thousand times and prints a total:

.. code-block:: c

   #include <stdio.h>

   static int table[256];

   __attribute__((noinline)) int work(int n)
   {
       int sum = 0;

       for (int i = 0; i < 64; i++) {
           table[(n + i) & 255] += i ^ n;
           if (table[(n * i) & 255] & 4) {
               sum += table[i];
           }
       }
       return sum;
   }

   int main(void)
   {
       long total = 0;

       for (int n = 0; n < 1000; n++) {
           total += work(n);
       }
       printf("total %ld\n", total);
       return 0;
   }

Built with ``gcc -O1 -static -o prog prog.c``, it is traced by loading
the plugin into the user-mode emulator:

.. code-block:: console

   $ build/qemu-x86_64 -plugin build/contrib/plugins/libchampsim_tracer.so,outfile=run ./prog
   total 427302426

The plugin's options follow its path as ``key=value`` pairs separated
by commas.  ``outfile`` names the output; with no ``outfile`` the name
is ``champsim_tracer_out``.  With no window chosen, a user-mode run is
traced whole, from the first instruction of the process to its exit,
wrong paths included.  The run writes two files:

.. code-block:: console

   $ ls run.*
   run.cst
   run.stats.log

The tracer prints nothing of its own on a run that goes well.  What it
does print goes to standard error and begins ``champsim_tracer:``;
:doc:`troubleshooting` has every line.

A program for another architecture is traced by that architecture's
emulator, with the same plugin and the same options.

What a run writes
-----------------

The trace file
~~~~~~~~~~~~~~

A ``.cst`` file is a tar archive of four members:

.. code-block:: console

   $ tar -tf run.cst
   body.cst
   templates.cst
   header.cst
   mappings.cst

``body`` is the stream of what executed, ``templates`` the dictionary
of the blocks it refers to, ``header`` describes the run and names
every number the other members use, and ``mappings`` lists the pages
the guest had mapped when the trace opened.  :doc:`format` defines
each of them.

The body is written as the program runs.  The other three members are
held in files named ``<outfile>.cst.<member>.part`` beside the trace
and moved into it when it closes, so a trace is whole only once its
run has ended.  The archive's sizes are filled in at the close too:
the output has to be a regular file, not a pipe.

Compression
~~~~~~~~~~~

``compress=`` takes a command that reads bytes on standard input and
writes them compressed on standard output.  Each member goes through a
run of the command of its own, and takes the suffix of its codec:

.. code-block:: console

   $ build/qemu-x86_64 -plugin "build/contrib/plugins/libchampsim_tracer.so,outfile=small,compress=zstd -T0 -3 -q -c" ./prog
   total 427302426
   $ tar -tf small.cst
   body.cst.zst
   templates.cst.zst
   header.cst.zst
   mappings.cst.zst

The program named must be ``zstd``, ``xz``, ``gzip``, ``bzip2`` or
``lz4``, by name or by path, because those are the ones a reader
undoes.  The quotes keep the command's spaces inside the plugin's
option.  A comma ends an option, so one inside a value is written
twice, as ``,,``.  Compressing as the trace is made is the usual way to
run.

A compressor or a disk slower than the guest slows the run down and
loses nothing.  A write that fails ends the run
(:ref:`troubleshooting-write-error`).

The stats sidecar
~~~~~~~~~~~~~~~~~

``<outfile>.stats.log`` holds one ``name value`` pair a line and says
how the trace closed, how long it took, what the tracer met on the way
and what executed.  It begins:

.. code-block:: console

   $ cat run.stats.log
   close EXIT
   complete yes
   ...

The first two lines are the ones to read after every run.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Line
     - Meaning
   * - ``close``
     - Why the trace closed (`How a run ends`_).
   * - ``complete``
     - ``yes`` where the trace ends where its window does; ``no``
       after a shutdown, a reset, the stall ceiling or a write error.
   * - ``write_error``
     - The first write that failed.  Present only with
       ``close WRITE_ERROR``.
   * - ``run_ns``
     - Host nanoseconds from the open of the trace to its close.  At
       an END marker this includes the time the emulator takes to
       stop.
   * - ``close_ns``
     - Host nanoseconds the close itself took: the last members and
       the compressors' end.
   * - ``time_shift_ns``
     - System mode: how long the tracer held the guest's clock still
       while it worked, wrong paths included.  0 under ``-icount``,
       where guest time is a count of instructions.
   * - ``access_overflows``
     - Accesses made past the 512 of one direction that a record holds.
   * - ``excluded_handlers``
     - Handlers left out of the trace: interrupts, unless
       ``interrupts=1``, and fault handlers under ``faults=0``.
   * - ``returns_without_level``
     - Exception returns that ended a handler the tracer had not seen
       begin, as one already running when the window opened.
   * - ``entries_held``, ``entries_released``, ``closes_awaited``
     - The tracer's own bookkeeping of entries held back while their
       wrong path runs (:doc:`architecture`).
   * - ``unopened_regions``
     - Regions of a SimPoint schedule the run ended before reaching.
   * - ``static_skips``
     - Addresses ``static_templates=1`` did not decode because a fetch
       there would fault.
   * - ``rerun_sessions``
     - Wrong paths walked again from their start because the emulator's
       translation buffer filled up under them.
   * - ``templates_wp_bytes``
     - Memory held for blocks only wrong paths have reached, the
       figure ``wp_template_limit`` bounds.
   * - ``templates_wp_freed``, ``templates_wp_restored``
     - Blocks whose memory the limit gave back, and those of them that
       were met again.  The limit acts when the emulator flushes its
       translation cache.
   * - ``decoded_insns``, ``decoded_insns_freed``
     - Decoded instructions the emulator holds for the tracer, and
       those it has given back.
   * - ``devio_requests``, ``devio_unowned``
     - Disk requests recorded, and those of them whose thread is not
       known (`Disk requests`_).
   * - ``resume_without_switch``, ``thread_on_two_vcpus``
     - The alerts of :ref:`troubleshooting-alerts`, counted.

After these come the summary lines.  Those that begin ``cp_`` count
the correct path and those that begin ``wp_`` the wrong paths:
instructions, loads and stores, then one line for each branch type,
opcode, source register and destination register that occurred, under
the names the trace itself uses:

.. code-block:: console

   $ cat run.stats.log
   ...
   cp_insns 1001386
   cp_loads 171209
   cp_stores 75627
   cp_branch_BRANCH_DIRECT 188279
   cp_branch_BRANCH_INDIRECT 5607
   cp_branch_BRANCH_SYSCALL 16
   cp_branch_BRANCH_REP 131
   cp_opcode_GEN_OP_INT_ADD 221906
   ...

``histogram=N`` adds the same table cut along the run, one count for
each of at most *N* slices of equal length; *N* is at most 4096:

.. code-block:: console

   $ build/qemu-x86_64 -plugin "build/contrib/plugins/libchampsim_tracer.so,outfile=hist,histogram=8,compress=zstd -T0 -3 -q -c" ./prog
   total 427302426
   $ grep -A3 ^histogram_ hist.stats.log
   histogram_interval 131072
   histogram_slices 8
   histogram_cp_insns 131072 131074 131075 131071 131073 131067 131073 83881
   histogram_cp_loads 21952 20830 22784 22720 22657 22838 22639 14789
   histogram_cp_stores 5598 10016 10587 10602 10618 10572 10622 7012
   ...

A slice is ``histogram_interval`` correct-path instructions long, to
within a block.  A run whose length is not known ahead starts with
short slices and joins them in pairs each time they run out.

Reading a trace
---------------

As text
~~~~~~~

.. code-block:: console

   $ build/contrib/plugins/cst_decode run.cst | head -60
   ; cst_decode disassembly
   ; magic=0x1e545343
   ; isa=1
   ; flags=0xc
   ; flag_names=CST_FLAG_PROFILE,CST_FLAG_WP
   ; start_insn=0
   ; warmup_insns=0
   ; total_target_insns=0
   ; simpoint_weight=0
   ; command=build/qemu-x86_64 -plugin build/contrib/plugins/libchampsim_tracer.so,outfile=run ./prog
   ; datetime=2026-12-26T00:26:54Z
   ; comment=
   ; target_name=
   ; warmup_end_trace_insn_idx=0
   ; num_templates=2906
   ; mappings page_shift=12 leaves=9
   ;   vaddr=0x400000 pages=1 perms=r--u
   ;   vaddr=0x401000 pages=126 perms=r-xu
   ...

The header comes first, with the command line that made the trace,
then the mappings, then the body in the order it executed.  An entry
is a line that begins ``; -----``, followed by the instructions that
ran.  A wrong path follows the entry whose last branch it leaves, one
``; .....`` line for each of its blocks:

.. code-block:: console

   ; ----- BB 3 entry pc=0x403d90 insns=22 seq=2 tid=0 space=0 branch=taken target=0x403dd0 -----
   ; profile: exec_cp=1 exec_wp=1
   ; target[0]: pc=0x403dd0 taken_cp=1 nottaken_cp=0 taken_wp=1 nottaken_wp=0
   0x000000403d90 <__libc_start_main>: f3 0f 1e fa             NOP   ->
   ...
   ; ..... wp[0] BB 4 n_insns=1 -----
   0x000000403ddb <__libc_start_main>: e8 60 66 01 00          BRANCH  %sp, %pc, $91744 -> %sp  st(0x2aaaab2aa5f8)  # 0x41a440 taken  ...
   ; ..... wp[1] BB 5 n_insns=11 -----
   0x00000041a440 <_dl_aux_init>: f3 0f 1e fa             NOP   ->
   ...

``--templates-only`` prints the dictionary and leaves the body out,
``--format=tsv`` prints one fact a line for a script, and
``--verify-branch`` checks every branch's recorded outcome against
where its thread went next:

.. code-block:: console

   $ build/contrib/plugins/cst_decode --verify-branch run.cst > /dev/null
   ; verify-branch: checked=194032 mismatches=0 deferred=0 resumed=0 never_resumed=0 wp_checked=2425031

The decoder checks the whole file as it reads it, so an exit status of
0 says the trace is well formed to its last byte.  :doc:`decoder`
describes the output and the exit statuses.

Where the bytes went
~~~~~~~~~~~~~~~~~~~~

``cst_audit`` puts every byte of every member in one named slot:

.. code-block:: console

   $ build/contrib/plugins/cst_audit run.cst
   member body.cst: 23397440 bytes decompressed, 23397440 in the archive
     slot                                bytes  % member % payload
     magic                                   8     0.00%     0.00%
     space_switch                           18     0.00%     0.00%
     thread_switch                           2     0.00%     0.00%
     regfile                              1113     0.00%     0.00%
     entry_head                         413478     1.76%     1.71%
     section_framing                   5629412    24.05%    23.37%
   ...
   container payload 24078291 bytes, 24078291 accounted for (100.00 %)
   every byte of every member accounted for: yes

Choosing what is recorded
-------------------------

Every memory access is recorded with its address and size, always.
The rest is chosen by options:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - To record
     - Options
   * - Addresses, branches and wrong paths, for cache, prefetcher and
       branch-predictor studies
     - The defaults
   * - The correct path alone
     - ``wp=0``
   * - Longer or shorter wrong paths
     - ``wpdepth=N``, in instructions
   * - No wrong path for branches that have shown nothing to
       mispredict
     - ``wpprune=1`` leaves out a direct branch never seen taken and an
       indirect branch or return with fewer than two targets seen;
       ``wpprune=2`` also a conditional branch seen going only one way
   * - The values loaded and stored
     - ``memdata=1``
   * - The value each destination register holds after the instruction
     - ``regdata=1``
   * - Values on the correct path but not on wrong paths
     - ``memdata=1,regdata=1,wp_memdata=0,wp_regdata=0``
   * - Blocks next to the executed ones that never ran themselves, for
       a simulator that walks wrong paths of its own
     - ``static_templates=1``, ``static_depth=N`` blocks deep
   * - Interrupt handlers (system mode)
     - ``interrupts=1``
   * - No page-fault and system-call handlers (system mode)
     - ``faults=0``
   * - The physical page of each access (system mode)
     - ``physaddr=1``
   * - No disk requests (system mode)
     - ``devio=0``

``wp_memdata`` and ``wp_regdata`` follow ``memdata`` and ``regdata``
unless they are given.  ``program=`` and ``comment=`` put a name and a
note of the user's into the header, as ``target_name`` and
``comment``.

.. _regdata-semantics:

What ``regdata=1`` records
~~~~~~~~~~~~~~~~~~~~~~~~~~

Each destination register is recorded with the value it holds when its
instruction has finished, up to 64 bytes of it, on the instruction's
own record; the last instruction of a block is no exception.  Where an
instruction writes the flags register, the record also carries the
common condition flags in one form for all architectures.  With
``regdata=1,memdata=1`` the decoder prints the values behind the
registers and the accesses:

.. code-block:: console

   0x000000401897 <work>: 41 31 c0                XOR  %gpr8, %gpr0 -> %flags[0x246/w8], %gpr8[0x0/w8], %mflags[ZP]
   0x00000040189a <work>: 44 01 04 91             INT_ADD  %gpr1, %gpr2, %gpr8 -> %flags[0x246/w8], %mflags[ZP]  ld(0x4abb40)=0x0/w4  st(0x4abb40)=0x0/w4  ...

In user mode the operating system is outside the trace.  What a system
call changed in the registers follows the call's entry as a register
record of its thread; the memory it wrote is not recorded.

With or without ``regdata``, each thread's whole register file is
recorded before the thread's first entry.

Choosing the part that is traced
--------------------------------

``trace_window=MODE:KEY=VALUE+KEY=VALUE`` picks one of four windows,
with ``+`` between the window's own keys.

.. list-table::
   :header-rows: 1
   :widths: 14 46 40

   * - Mode
     - Traced
     - Used in
   * - none given
     - The whole run
     - User mode
   * - ``icount``
     - From one instruction count to another
     - User mode
   * - ``symbol``
     - From the Nth entry of a function
     - User mode
   * - ``simpoint``
     - Each region of a SimPoint schedule, in a trace of its own
     - User mode
   * - ``marker``
     - From a START marker the program executes
     - Both modes; the only mode of a system-mode run

A window opens at the beginning of a block and closes at the end of
one, so its length is the configured one to within a block.  A run
ends when its last window closes: the emulator exits there, and the
program does not run on to its own end.

By instruction count
~~~~~~~~~~~~~~~~~~~~

.. code-block:: console

   $ build/qemu-x86_64 -plugin "build/contrib/plugins/libchampsim_tracer.so,outfile=slice,trace_window=icount:start=100000+stop=300000,compress=zstd -T0 -3 -q -c" ./prog
   $ grep -E '^(close|complete|cp_insns) ' slice.stats.log
   close BUDGET
   complete yes
   cp_insns 200007

``start`` defaults to 0, and without ``stop`` the window runs to the
program's exit.  The count is the one QEMU's basic-block-vector plugin
keeps, correct-path instructions of each thread by itself, and the
window opens and closes when a thread's own count crosses its bounds.

By function
~~~~~~~~~~~

.. code-block:: console

   $ build/qemu-x86_64 -plugin "build/contrib/plugins/libchampsim_tracer.so,outfile=sym,trace_window=symbol:name=work+occurrence=10+simulation=50000,compress=zstd -T0 -3 -q -c" ./prog

The window opens at the ``occurrence``-th entry of the function
(default 1) and holds ``simulation`` instructions, or the rest of the
run where ``simulation`` is not given.  The name is looked up in the
program's symbol table, so a stripped program has none.

By SimPoint
~~~~~~~~~~~

A SimPoint schedule says which intervals of a run stand for the whole
of it.  The vectors SimPoint clusters come from ``libbbv.so``, run over
the same program with the same inputs:

.. code-block:: console

   $ build/qemu-x86_64 -plugin build/contrib/plugins/libbbv.so,interval=100000,outfile=vectors ./prog
   total 427302426
   $ ls vectors*
   vectors.0.bb

SimPoint writes two files.  Each line of the schedule is an interval's
number and its cluster's; each line of the weights is a weight and a
cluster.  The weights file stands beside the schedule under the same
name, with ``.weights`` in place of ``.simpoints``.  Here interval 2
stands for six tenths of the run and interval 5 for the rest:

.. code-block:: console

   $ cat prog.simpoints
   2 0
   5 1
   $ cat prog.weights
   0.6 0
   0.4 1
   $ build/qemu-x86_64 -plugin "build/contrib/plugins/libchampsim_tracer.so,outfile=sp,trace_window=simpoint:file=prog.simpoints+interval=100000+warmup=50000+simulation=100000,compress=zstd -T0 -3 -q -c" ./prog
   $ ls sp*
   sp-0_0002B.cst
   sp-0_0002B.stats.log
   sp-0_0005B.cst
   sp-0_0005B.stats.log

One pass over the program writes one trace for each interval.  Each is
complete by itself, with its own templates, header and sidecar, and
carries its weight in its header.  The number in the file name is the
position in billions of instructions, with ``_`` for the decimal
point.  ``interval`` has to be the interval the vectors were cut with.
``simulation`` is the length traced, one interval unless given, and
``warmup`` opens the trace that much earlier; the header's
``warmup_end_trace_insn_idx`` says where the warmup ends.  In both
files blank lines and lines that begin with ``#`` are passed over, a
line with no cluster takes its line's number, counted from 0, and an
interval with no weight gets 0.

.. _marker-window:

By marker
~~~~~~~~~

A marker is a short run of instructions that does nothing a program
notices.  A program executes the START marker where tracing is to begin
and the END marker where it is to stop:

.. code-block:: console

   $ build/qemu-x86_64 -plugin "build/contrib/plugins/libchampsim_tracer.so,outfile=marked,trace_window=marker:simulation=20000000,compress=zstd -T0 -3 -q -c" ./marked
   $ head -2 marked.stats.log
   close END
   complete yes

``simulation`` is the most the window holds, 1000000 instructions
unless given.  END ends the run, whatever is left of the budget, so
nothing the program would print after END appears.  In a run with any
other window the marker's bytes are ordinary instructions.

Marking a program
-----------------

The marker's instructions
~~~~~~~~~~~~~~~~~~~~~~~~~

The marker loads one 32-bit value into one register, three times in a
row.  START loads ``0x43535453`` and END ``0x43535445``, and each
changes nothing but that register:

.. list-table::
   :header-rows: 1
   :widths: 18 62 20

   * - Architecture
     - One load of START's value (END's differs in the last part)
     - Register
   * - x86-64
     - ``mov $0x43535453, %eax``
     - ``rax``
   * - AArch64
     - ``movz w9, #0x5453`` then ``movk w9, #0x4353, lsl #16``
     - ``x9``
   * - RV64
     - ``lui t1, 0x43535`` then ``addi t1, t1, 0x453``, both four
       bytes long
     - ``t1``
   * - MIPS
     - ``lui $t0, 0x4353`` then ``ori $t0, $t0, 0x5453``
     - ``$t0``

The bytes are written out in ``champsim_tracer_marker.h``, a header a C
program can include.  This program marks itself on any of the four:

.. code-block:: c

   #include <stdio.h>
   #include <stdint.h>
   #include <sys/mman.h>

   /* The two sequences differ in the last three digits of the value they load. */
   #if defined(__x86_64__)
   #define LOAD(end) "movl $0x43535" end ", %%eax\n"
   #define CLOBBER "eax"
   #elif defined(__aarch64__)
   #define LOAD(end) "movz w9, #0x5" end "\n movk w9, #0x4353, lsl #16\n"
   #define CLOBBER "x9"
   #elif defined(__riscv)
   #define LOAD(end) "lui t1, 0x43535\n addi t1, t1, 0x" end "\n"
   #define CLOBBER "t1"
   #elif defined(__mips__)
   #define LOAD(end) "lui $8, 0x4353\n ori $8, $8, 0x5" end "\n"
   #define CLOBBER "$8"
   #endif

   #if defined(__riscv)
   #define MARKER(end) asm volatile(".option push\n .option norvc\n" \
       LOAD(end) LOAD(end) LOAD(end) ".option pop" ::: CLOBBER, "memory")
   #elif defined(__mips__)
   #define MARKER(end) asm volatile(".set push\n .set noreorder\n" \
       LOAD(end) LOAD(end) LOAD(end) ".set pop" ::: CLOBBER, "memory")
   #else
   #define MARKER(end) asm volatile(LOAD(end) LOAD(end) LOAD(end) ::: CLOBBER, "memory")
   #endif

   __attribute__((noinline)) void trace_start(void) { MARKER("453"); }
   __attribute__((noinline)) void trace_end(void) { MARKER("445"); }

   /* table and work() as in the first program */

   int main(void)
   {
       uintptr_t page = (uintptr_t)trace_start & ~(uintptr_t)4095;
       long total = 0;

       if (mlock((void *)page, 8192) != 0) {
           perror("mlock");
       }
       trace_start();
       for (int n = 0; n < 1000; n++) {
           total += work(n);
       }
       trace_end();
       printf("total %ld\n", total);
       return 0;
   }

The assembler must leave the instructions as they are written.
``.option norvc`` keeps the RISC-V ones four bytes long, and
``.set noreorder`` keeps the MIPS assembler from moving the last one
into the delay slot of the return that follows it, which would put a
jump inside the marker.

``mlock`` matters in system mode.  There the tracer recognises the
program by reading START's bytes at START's address, and a page the
guest has reclaimed cannot be read: the program would drop out of the
trace until the kernel next switches address spaces with the page back
in place.

Where a marker is seen whole
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A marker counts when all its instructions run in order from the first.
A jump into the middle of one is not a marker, and a wrong path that
runs over one is not one either.

The emulator runs code in pieces of its own choosing and never lets a
piece end inside a marker: it carries the piece on to the marker's end,
or ends it ahead of the marker's first instruction.  It cannot do so,
and a marker there may be missed, in these placements:

* the marker is executed while the guest single-steps itself with its
  architecture's own debug facility (AArch64 software step, a RISC-V
  instruction-count trigger);
* the code lies outside the machine's RAM, in a device's memory;
* the marker opens a piece whose length is fixed from outside: an
  instruction the emulator executes again by itself, a debugger's
  single step, or a page that holds a breakpoint, a debugger's or the
  guest's own, or that lies directly ahead of one that does;
* the marker opens a piece and the emulator's own buffer for that
  piece is full;
* on MIPS, the marker's first instruction is in the delay slot of a
  branch.  The slot is the last instruction of the branch's basic block
  and the rest of the marker begins the next one, so the marker lies in
  two blocks and is never seen.  A START placed so does not open the
  window, and the END behind it stops the run as an END with no START.
  An END placed so does not close the window, which stays open to the
  program's exit.  In assembly written by hand, a branch that a marker
  follows needs a ``nop`` in its slot.

A marker in ordinary code, in a function of its own as above, is in
none of them.  Crossing from one page to the next does no harm, and
neither does ``-one-insn-per-tb``.

What is traced once START has run
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

START's address is remembered, and from then on whatever has START's
bytes at that address is traced.  Nothing else identifies the program:
no process id, no page-table address.  This is what lets one program
be followed through a whole operating system, and it has consequences
to plan for.

.. warning::

   Trace one marked program at a time, and do not trace a program that
   starts other processes.

   Fork is not supported.  A child is a separate process, not another
   thread, and tracing children is not what the tracer is for.  But a
   child has its parent's bytes at its parent's addresses, so inside a
   guest it is picked up all the same, and its instructions go into
   the parent's trace.  Two programs that hold the marker at the same
   address, or two runs of one program at once, are picked up in the
   same way.  In user mode a fork copies the whole emulator, the
   tracer and its open trace included.

   In either mode, do not run programs with markers simultaneously, and
   avoid every system call that may produce a second process with the
   marker's bytes at the same address.

   Starting another program with ``exec`` is not supported either.  In
   system mode a marked program is itself started that way, by the
   guest's shell; that is as far as it goes.

Threads are another matter: the threads of the marked program are all
traced, each under its own thread number.

With ``policy=latch``, the default, a program that executes START while
another's window is open adds its address to those remembered.  END
closes the addresses that the context it runs in has mapped, and the
trace closes when none is left.  With ``policy=trace-all`` the first
START opens the window for everything the machine runs, the kernel's
idle work and other processes included, and only the first marked
program's instructions count toward ``simulation``.

.. _attach-after-execve:

Marking a program from outside
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``cst_attach`` starts a program with a START marker placed ahead of its
first instruction, for a program that cannot be rebuilt.  It is a guest
program: it runs inside a system-mode Linux guest, and is built for the
guest's architecture.

.. code-block:: console

   $ aarch64-linux-gnu-g++ -std=c++17 -O2 -static contrib/plugins/champsim_tracer/tools/cst_attach.cc -o cst_attach

In the guest:

.. code-block:: console

   # cst_attach /prog

The program gets one locked page of its own, which holds the marker and
a jump to the program's entry point; none of the program's own bytes
change.  ``cst_attach`` keeps the program on one processor, the first it
may use, ``--pin-cpu N`` another, and ``--no-pin`` leaves it free.  It
waits for the program and ends as the program did: with its exit
status, or 128 and the signal's number.

It places no END.  The window closes when its ``simulation``
instructions are spent; for a program that may be shorter, set
``latch_idle_insns`` (`How a run ends`_), so that the trace closes after
the program has ended rather than when the machine powers off.

.. _canonical-system-config:

System mode
-----------

In system mode the tracer follows one marked program inside a whole
guest: its own instructions, and the kernel's work on its behalf, the
system calls and page faults, as entries one level deeper.  Interrupt
handlers are left out unless ``interrupts=1`` asks for them.

A run needs a kernel, a root file system with the marked program in it
and a start-up script.  A RAM disk is the simplest form.  With a
directory ``root`` that holds a statically linked BusyBox and its
``sh`` and ``mount``, the program is added with a script that runs it
and powers the machine off:

.. code-block:: console

   $ cat root/start
   #!/bin/sh
   /bin/mount -t proc proc /proc
   /bin/mount -t devtmpfs devtmpfs /dev
   exec < /dev/console > /dev/console 2>&1
   /marked
   /bin/busybox poweroff -f
   $ cp marked root/marked
   $ (cd root && find . | cpio -o -H newc --quiet | gzip -1) > rootfs.cpio.gz

and the machine is started with the plugin beside its other options:

.. code-block:: console

   $ build/qemu-system-x86_64 -M pc -cpu max -m 512M -nographic \
         -kernel vmlinuz -initrd rootfs.cpio.gz \
         -append "console=ttyS0 nokaslr nopti rdinit=/start panic=-1" \
         -plugin "build/contrib/plugins/libchampsim_tracer.so,outfile=guest,trace_window=marker:simulation=20000000,compress=zstd -T0 -3 -q -c"
   ...
   $ grep -E '^(close|complete|time_shift_ns|excluded_handlers|cp_insns) ' guest.stats.log
   close END
   complete yes
   time_shift_ns 6825891019
   excluded_handlers 13
   cp_insns 812120

The guest boots untraced, the trace opens at START, and the emulator
exits at END without waiting for the guest to power off.

The rules of a system-mode run:

* **A marker window is required.**  An instruction count cannot say
  whose instructions it counts, so the other windows are refused.
  ``simulation`` counts the marked program's own user-level
  instructions; the kernel's work for it is traced and does not count.
* **The kernel shares the program's page tables.**  This is
  ``nopti`` on x86-64.  With page-table isolation on, kernel work is
  traced as well, with the changes of page tables at each crossing
  recorded among it.
* **The kernel is where its symbols say**, with ``nokaslr``, when kernel
  addresses are to be looked up in its ``System.map`` or compared
  between boots.
* **START runs with address translation on.**  A record's address space
  is its page-table root, and START is refused where the guest has not
  set one.

.. _system-cpu-support:

Machines
~~~~~~~~

These are the machines the validator boots, with the options to give
the kernel:

.. list-table::
   :header-rows: 1
   :widths: 16 44 40

   * - Architecture
     - Machine
     - Kernel command line
   * - x86-64
     - ``-M pc -cpu max -m 512M``
     - ``console=ttyS0 nokaslr nopti``
   * - AArch64
     - ``-M virt -cpu max -m 512M``
     - ``console=ttyAMA0 nokaslr``
   * - RV64
     - ``-M virt -m 512M``
     - ``console=ttyS0``
   * - MIPS
     - ``-M malta -cpu P5600 -m 256M``
     - ``console=ttyS0 ieee754=relaxed``

A MIPS core needs the hardware page walker, whose base register is the
address-space root a record carries.  The P5600 has it; the Malta
board's default core does not and is refused.  The kernel has to use
the walker.  The P5600 is one processor whatever ``-smp`` says.

.. _marker-simpoints:

A SimPoint schedule in system mode
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A schedule is added to the marker window with ``simpoints=``:

.. code-block:: none

   trace_window=marker:simulation=50000+simpoints=prog.simpoints+interval=100000+warmup=20000

START starts the count and each region opens at its position on it,
into a trace of its own as in user mode.  The positions count the
marked program's user-level instructions, so vectors gathered in user
mode fit as far as the program does the same there; the marker has to
stand where the vectors' count began.  An END ends the run even with
regions left to trace.  A schedule cannot be combined with
``policy=trace-all``, and user mode takes it as
``trace_window=simpoint``.

Disk requests
~~~~~~~~~~~~~

With ``devio=1``, the default, each request to a disk is recorded where
it is made and where it completes, with its direction, length and block
number, and the thread that made it where that is known.  It is known
when the store that hands the request to the device is carried out on
the guest's own processor.  For a virtio disk that takes
``ioeventfd=off`` and no iothread:

.. code-block:: none

   -drive file=disk.raw,format=raw,if=none,id=d0 -device virtio-blk-pci,drive=d0,ioeventfd=off

The decoder then prints the owner:

.. code-block:: console

   ; DEVIO START req=1 read bytes=4096 block=0 (thread=176 space=10 attr=exact)
   ; DEVIO STOP req=1

A virtio disk's default, ``ioeventfd=on``, passes that store to another
host thread, and the same program's requests have no owner:

.. code-block:: console

   ; DEVIO START req=1 read bytes=4096 block=0 (owner unknown)
   ; DEVIO STOP req=1

Time in the guest
~~~~~~~~~~~~~~~~~

The trace says what executed, never when.  Time still matters to a
guest, because its kernel's timers decide what runs.

By default guest time follows the host's clock.  The clock stands still
while the tracer works and while a processor runs traced code, where it
turns once at each block, and ``time_shift_ns`` says for how long.  The
emulator itself is far slower than a real machine, so a traced window
covers more guest time than the same instructions would on hardware.
Timers that are due are served at the end of a
processor's slice of 65535 instructions, so a timer is served at most
that many instructions late, and a guest whose tick is shorter than a
slice takes one timer interrupt a slice.

``-icount`` makes guest time a count of instructions.  The tick then
comes at a realistic rate for the instructions executed, and the tracer
takes no guest time at all.

.. _marker-window-ends:

How a run ends
--------------

The ``close`` line of the sidecar is one of these:

.. list-table::
   :header-rows: 1
   :widths: 18 52 14 16

   * - ``close``
     - What happened
     - ``complete``
     - Exit status
   * - ``EXIT``
     - User mode: the program ended with the window open.
     - ``yes``
     - The program's
   * - ``BUDGET``
     - The window's length was traced.  The run ends here once no
       region of a schedule is left.
     - ``yes``
     - 0
   * - ``END``
     - An END marker closed the last open window.
     - ``yes``
     - 0
   * - ``IDLE``
     - System mode: nothing traced ran for ``latch_idle_insns``
       instructions of the machine, or for ``latch_timeout``
       milliseconds of the host's clock.
     - ``yes``
     - 0
   * - ``SHUTDOWN``, ``RESET``
     - System mode: the machine was shut down or reset with the window
       open.
     - ``no``
     - 1
   * - ``CEILING``
     - System mode: the marked program executed nothing at user level
       while the machine executed ``stall_ceiling_any`` instructions.
     - ``no``
     - 1
   * - ``WRITE_ERROR``
     - The trace could not be written.
     - ``no``
     - 1

A system-mode run that nothing ends would go on for ever, so
``stall_ceiling_any`` is on by default, at 2000000000 instructions, and
may be turned off (0) only when ``latch_idle_insns`` or
``latch_timeout`` is set.  For a program that may finish without
executing END, ``latch_idle_insns`` is the one to set:

.. code-block:: none

   trace_window=marker,latch_idle_insns=30000000

Both of its clocks are off by default.  ``latch_idle_insns`` counts
instructions and does not depend on the host's load;
``latch_timeout`` reads the host's clock and does.

A bare-metal program that marks itself and then powers the machine off
has to leave END's block first: the window closes when that block ends,
so there must be a branch, any branch, between END and the store that
turns the power off.  Without one the machine shuts down with the
window open, and the trace closes as ``SHUTDOWN``.

.. _reproducibility:

Reproducibility
---------------

A user-mode run of a program with one thread can be repeated so that
the trace comes out the same byte for byte, wrong paths included.  Two
runs do that when the program is given the same input, and a program
has more input than its files and arguments.

.. _reproducibility-flags:

The pins
~~~~~~~~

.. code-block:: console

   $ setarch -R taskset -c 26 env -i build/qemu-x86_64 -seed 1 -pid 4242 -plugin "build/contrib/plugins/libchampsim_tracer.so,outfile=one,regdata=1,memdata=1,compress=zstd -T0 -3 -q -c" ./prog > /dev/null

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Pin
     - What it fixes
   * - ``-seed N``
     - The random bytes the guest is given: ``getrandom`` and the
       sixteen every process receives at its start, from which the C
       library makes its stack guard.
   * - ``-pid N``
     - The process and thread numbers.  Every program sees one: the C
       library asks for its thread number as it starts.  The emulator
       refuses a second process under this option.
   * - ``env -i``
     - The environment.  Its strings lie at the top of the guest's
       stack, so their length moves every stack address and their
       content is guest memory.  A variable the program needs is set
       after ``env -i``, the same in every run.
   * - ``taskset -c N``
     - The host processor.  x86 ``RDTSCP`` and ``RDPID`` and the system
       call ``getcpu`` answer with the host's processor number.  A
       wrong path can run over such a read in a program that never
       executes one.
   * - ``setarch -R``
     - The host's address randomisation.  The emulator places the
       guest's mappings by the guest's own requests, and the run above
       gives the same trace without this pin; it takes one more thing
       that varies out of a comparison.

The program's path and arguments are on the guest's stack as well:
``./prog`` and ``/home/user/prog`` are different inputs.  So is what
the program's standard output is, because a C program asks for its
file's status before it prints: send both runs to the same file or to
``/dev/null``.  The emulator's own options, the plugin's among them, do
not reach the guest.

The guest's cycle counters (``RDTSC``, the AArch64 virtual counter,
``rdcycle`` and ``rdtime``) need no pin.  While the tracer is loaded
they read one counter that starts at the same value in every run and
moves on by the same step at every read.  The time of day does not:
``clock_gettime`` answers with the host's clock, and a program that
acts on it differs from run to run.

.. _repro-identity:

Comparing two traces
~~~~~~~~~~~~~~~~~~~~

Two ``.cst`` files of identical runs still differ, because the header
holds the time of the run and its command line.  Compare the other
members instead:

.. code-block:: console

   $ for t in one two; do tar -xOf $t.cst body.cst.zst | zstd -dc | sha256sum; done
   e7394d04ac9f6f200fb8ac04e778ad81ffa02b8623c43964e714e2604f5267d7  -
   e7394d04ac9f6f200fb8ac04e778ad81ffa02b8623c43964e714e2604f5267d7  -

What does not repeat
~~~~~~~~~~~~~~~~~~~~

A program with several threads is interleaved by the host, and its
trace differs from run to run.  In system mode the guest's clock
follows the host's.  One boot repeats another instruction for
instruction under ``-icount`` with a seed and a clock that starts at a
fixed date and counts guest time:

.. code-block:: none

   -icount shift=1,sleep=off -rtc base=2026-01-01T00:00:00,clock=vm -seed 4242

``-seed`` fixes the random numbers the machine gives the guest, and
``-rtc`` with ``clock=vm`` takes the time of day from guest time; without
either, what the guest is given depends on the host.

The validator
-------------

:doc:`validator` describes the test suite.  Where traces are to be
decoded by a build other than the default one, name its decoder with
the flag ``--cst-decode``: an environment variable would reach a
user-mode guest and change its trace.

Where to go next
----------------

* :doc:`decoder` — the decoder's output, line by line.
* :doc:`reference` — options, opcodes, register numbers and flags.
* :doc:`limitations` — what a trace does not say.
* :doc:`troubleshooting` — every message, and what to do about it.
