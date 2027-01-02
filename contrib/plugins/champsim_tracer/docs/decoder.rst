Decoder and offline tools
=========================

The programs described here live in
``contrib/plugins/champsim_tracer/tools/``.  All but one work outside
the emulator, on a trace that exists or on the source tree; the
exception, ``cst_attach``, runs inside a guest and prepares a program
to be traced.

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Program
     - What it is for
   * - :ref:`cst_decode <decoder-cc>`
     - prints a trace, as a disassembly or as rows for a program to read
   * - :ref:`cst_audit <audit-cc>`
     - accounts for every byte of a trace
   * - :ref:`cst_attach <decoder-attach>`
     - runs a program that carries no START marker behind one
   * - :ref:`cst_reader.h <decoder-reader>`
     - the C++ library both readers are built on, for writing another
   * - :ref:`cst_referee.py <decoder-referee>`
     - scores the instructions of a trace against LLVM and Capstone
   * - :ref:`cst_compare.py <decoder-compare>`
     - compares a trace with what another simulator, or a processor, did
   * - :ref:`cst_pin.cc <decoder-pin>`
     - the Pin tool that writes one of the texts ``cst_compare.py`` reads
   * - :ref:`the build-time tools <decoder-build-tools>`
     - check and generate the tables the emulator states its facts from

``ninja -C build contrib-plugins`` builds ``cst_decode``,
``cst_audit`` and ``cst_attach`` into ``build/contrib/plugins/``,
beside the plugin.  The layout of a trace is specified in
:doc:`format`, the names it carries in :doc:`reference`; neither is
repeated here.

.. _decoder-cc:

cst_decode
----------

::

    cst_decode [--format=disasm|tsv] [--templates-only] [--verify-branch] [--strict] TRACE.cst

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Option
     - Effect
   * - ``--format=disasm``
     - the default: a disassembly to be read by a person
   * - ``--format=tsv``
     - one row for each fact, tab-separated, to be read by a program
   * - ``--templates-only``
     - print the header, the dictionary and the page mappings, and do
       not open the body
   * - ``--verify-branch``
     - also check every recorded branch outcome against where execution
       went on
   * - ``--strict``
     - also name every instruction of which an execution made more loads
       or more stores than its template states
   * - ``--help``, ``-h``
     - print the usage, with the columns of every row of
       ``--format=tsv``

.. list-table::
   :header-rows: 1
   :widths: 14 86

   * - Exit status
     - Meaning
   * - 0
     - the trace was read whole
   * - 1
     - the trace is malformed; the cause is on standard error
   * - 2
     - wrong usage, or a file that cannot be opened or written
   * - 3
     - ``--verify-branch`` found an outcome its continuation contradicts
   * - 4
     - ``--strict`` found an execution that made more accesses than its
       template states

The examples below are of a small RISC-V program, traced in user mode
with ``memdata=1,regdata=1,wpdepth=8,iframe_rate=2``.  Lines that end
in an ellipsis are shortened, and a line that holds only an ellipsis
stands for lines left out.

The disassembly
~~~~~~~~~~~~~~~

.. code-block:: console

   $ cst_decode run.cst
   ; cst_decode disassembly
   ; magic=0x1e545343
   ; isa=3
   ; flags=0xf
   ; flag_names=CST_FLAG_MEM_DATA,CST_FLAG_REG_DATA,CST_FLAG_PROFILE,CST_FLAG_WP
   ; start_insn=0
   ...
   ; num_templates=36
   ; mappings page_shift=12 leaves=8
   ;   vaddr=0xf000 pages=2 perms=r-xu
   ...
   ; space 0 root=0x0 sig=0x0
   ; REGFILE tid=0 n=105
   ;   %vec0=0x00000000000000000000000000000000/w16
   ...
   ; ----- BB 1 entry pc=0x10000 insns=14 seq=1 tid=0 space=0 (thread_switch) branch=taken target=0x1005c -----
   ; profile: exec_cp=1 exec_wp=0
   ; target[0]: pc=0x1005c taken_cp=1 nottaken_cp=0 taken_wp=0 nottaken_wp=0
   0x000000010000: 37 21 02 00             MOV  $139264 -> %sp[0x22000/w8]
   0x000000010004: 13 01 01 41             INT_ADD  %sp, $1040 -> %sp[0x22410/w8]
   ...
   0x000000010034: 63 74 e7 02             BRANCH  %gpr14, $40 ->  # 0x1005c taken
   ; ..... wp[0] BB 2 n_insns=9 -----
   0x000000010038: 93 df 2e 02             SHR  %gpr29, $34 -> %gpr31[0x3fffffff/w8]
   ...
   0x000000010058: 6f 00 00 01             BRANCH  %pc, $16 -> %zero[0x0/w8]  # 0x10068 taken
   ; ----- BB 3 entry pc=0x1005c insns=16 seq=2 tid=0 space=0 branch=not-taken target=0x1009c -----
   ...
   0x00000001005c: 03 58 2e 1b             LOAD  %gpr28, $434 -> %gpr16[0x234a/w8]  ld(0x201b2)=0x234a/w2  prof: memops_cp=1 ...
   ...
   ; IFRAME seq=13 ok
   ...
   ; END entries=31

A line that begins with ``;`` is about the trace; every other line of
the body is one executed instruction.

``; name=value``
   The fields of the header, one a line.  ``flag_names`` spells out
   ``flags``.
``; mappings``
   The pages mapped when the segment opened: a line for each run of
   pages, with ``perms`` as read, write, execute and user, and
   ``ppage`` where the trace has the physical page.  A trace without
   the member says ``; mappings absent``.
``; space``
   An address space at its first sighting, with its page-table root and
   the signature the trace gives it.
``; REGFILE``
   A register file recorded for a thread, then one line a register:
   the value in hexadecimal and its width in bytes behind ``/w``.
``; DEVIO START``, ``; DEVIO STOP``
   A disk request as it is issued and as it completes.  The start names
   the operation (``read``, ``write`` or ``flush``), its bytes and its
   block, and the thread and address space it belongs to, or
   ``owner unknown``.
``; ----- BB n entry ... -----``
   One entry of the correct path: the template ``n``, its start PC, the
   number of instructions that ran, the entry's sequence number from 1,
   its thread and its address space.  ``(thread_switch)`` marks an entry
   whose thread record stands ahead of it.  Four fields appear only
   where they say something: ``fault_depth=`` when the depth is not 0,
   ``range=[a,b)`` when only a part of the block ran, ``status=FAULT@``
   for the instructions that raised, and ``flags=`` for the block flags.
   ``branch=`` and ``target=`` are the outcome of the terminator; an
   entry that does not reach its terminator, or whose outcome is
   unresolved, has neither.
``; profile:``, ``; target[k]:``
   The counts the trailer keeps of the block over the whole segment,
   printed when the trace carries profiles.
``; ..... wp[k] BB n``
   Block ``k`` of the wrong path that follows the entry above it.  Its
   instructions are printed like the correct path's.
``; IFRAME seq=n ok``
   An absolute copy of an entry, which the decoder has compared with
   the state it holds.
``; END``
   The end of the body, with the number of entries it states.

An instruction line holds the PC, the symbol where the template has
one, the bytes, the opcode without its ``GEN_OP_`` prefix, the source
registers, the immediate behind ``$``, and behind ``->`` the
destination registers.  With register data in the trace each
destination carries its value after the instruction and the width
written, ``%sp[0x22000/w8]``; an instruction that writes the integer
flags has the canonical flags byte too, by its letters, as
``%mflags[ZC]``.  Then follow its accesses, ``ld(address)`` and
``st(address)``, with ``=value/wbytes`` where the trace has the datum
and ``pa=`` where it has the physical page; for a terminator ``#`` with
its target and direction; and the memory profile of the instruction.

Entries stand in the order the trace holds them, which is commit order
within a thread.  Nothing in the dump says when an instruction ran: the
trace records what executed, not timing.

With ``--templates-only`` the header is followed by one paragraph for
each template, then by the addresses that have more than one, which is
what code that was written over leaves, and last by the mappings:

.. code-block:: console

   $ cst_decode --templates-only run.cst
   ...
   BB24 0x30008
   profile: exec_cp=1 exec_wp=2
   target[0]: pc=0x10240 taken_cp=1 nottaken_cp=0 taken_wp=2 nottaken_wp=0
   0x000000030008: 93 06 a0 48             INT_ADD  %zero, $1162 -> %gpr13
   0x00000003000c: 67 80 00 00             BRANCH  %pc, %lr, $0 -> %zero
   ...
   REVISIONS
   ---------
   0x30000: 2 revisions: BB15 BB18
   0x30008: 2 revisions: BB16 BB24
   ...

The rows of ``--format=tsv``
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The first column of a row is its kind.  Strings escape tab, newline and
backslash; counts are decimal, addresses and values hexadecimal behind
``0x``; a column with nothing to say is empty.

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Row
     - Columns after the kind
   * - ``member``
     - name, bytes in the archive, bytes decompressed
   * - ``budget``
     - member, slot, bytes; the same accounting ``cst_audit`` prints
   * - ``header``
     - field, value
   * - ``map``
     - encoding map, value, name
   * - ``mappings``
     - page shift and number of leaves, or ``absent``
   * - ``leaf``
     - index, virtual address, pages, permissions, physical page (empty
       when unknown)
   * - ``template``
     - id, start PC, number of instructions, fall-through PC, symbol
   * - ``insn``
     - template, index, PC, opcode, branch type, flags, names of the
       flags, sources, destinations, load positions, store positions,
       immediate (empty for none), size, bytes, dependency flags (empty
       for none)
   * - ``dep``
     - template, index, one of ``dst``, ``store_data``, ``load_addr`` and
       ``store_addr``, position, mask
   * - ``target``
     - template, index, PC
   * - ``tprofile``
     - template, correct-path and wrong-path executions
   * - ``tprofile_target``
     - template, target index, then taken and not taken on the correct
       path and on the wrong path
   * - ``iprofile``
     - template, index, accesses on each path, pattern flags, then lowest
       address and span on each path
   * - ``space``
     - index, page-table root, signature (both empty after the first
       sighting)
   * - ``thread``
     - id; the entries below it are that thread's
   * - ``regfile``
     - thread, place in the record from 0, register, width, value
   * - ``devio_start``
     - request, operation, bytes, block, attribution, owning thread,
       owning space (both empty when unknown)
   * - ``devio_stop``
     - request
   * - ``entry``
     - sequence number, template, thread, space, start and stop of the
       range, block flags, depth, number of wrong-path blocks
   * - ``wpblock``
     - entry, block of the chain, template, start and stop of the range,
       block flags
   * - ``fault``
     - entry, block, position in the list, instruction that raised
   * - ``cell``
     - entry, block, instruction index, PC, field, slot, value
   * - ``iframe``
     - entry, ``ok``
   * - ``end``
     - number of entries

In ``fault`` and ``cell`` the block is ``-1`` for the correct path and
the index of the wrong-path block otherwise.  An entry's ``cell`` rows
are its complete state and not the records the wire spent on it:

.. code-block:: console

   $ cst_decode --format=tsv run.cst
   ...
   entry	1	1	0	0	0	14		0	1
   cell	1	-1	0	0x10000	N_LOADS	0	0x0
   ...
   wpblock	1	0	2	0	9

These rows have readers in the tree.  The validator starts the decoder
with ``--format=tsv`` everywhere (:ref:`validator-decoder-readers` lists
the places), and so do ``cst_referee.py`` and ``cst_compare.py``.  No
program in the tree reads the disassembly.

What is checked while reading
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A trace is checked as it is read, by every tool built on the reader
library alike, and the first thing wrong ends the run.  What was printed
up to there stands, the cause goes to standard error behind
``malformed trace:``, and the exit status is 1.

* **The container.**  Every member is present that the format requires,
  has the size its header declares, begins and ends as the format says,
  and is followed by nothing.  The decompressor is a program of the
  host, chosen by the member's suffix (``zstd``, ``xz``, ``gzip``,
  ``bzip2``, ``lz4``); its exit status is checked.
* **The names.**  Every identifier is resolved through the encoding maps
  the trace carries.  A value with no name, or a structural name the
  maps lack, is refused.
* **The dictionary.**  Every section holds the bytes it declares, no
  template is defined twice, and the templates member and the header's
  trailer name the same templates.
* **The body.**  Every entry names a defined template and comes after
  the opening space and thread records; its range lies inside the block
  and its records inside the range; every chain and delta section holds
  the bytes it declares; the end record's count is the number of entries
  read.
* **The running state.**  An ``IFRAME`` holds an entry in absolute form,
  and the entry the decoder arrived at by its deltas must equal it.

A container that was cut short, and one byte of a recorded value
changed in an uncompressed trace taken with ``iframe_rate=1``:

.. code-block:: console

   $ cst_decode cut.cst
   cst_decode: malformed trace: member header.cst.zst truncated: 21941 bytes declared, 8704 present

   $ cst_decode frames-bad.cst
   ...
   0x000000010098: 73 00 00 00             SYSCALL   -> %gpr10[0xc/w8]  # 0x1009c not-taken
   cst_decode: malformed trace: the IFRAME after entry 2 disagrees with the running state

A changed value is found only by an ``IFRAME`` behind it or by the
codec's own checksum.  In an uncompressed trace a changed value with no
``IFRAME`` behind it is still a well-formed trace, and decodes with
exit status 0.

``--verify-branch``
~~~~~~~~~~~~~~~~~~~

For each thread in each address space, the target an entry records is
compared with the PC at which that context's next entry begins, and the
recorded direction with whether the target is the fall-through.  Inside
a wrong path each block is compared with the one after it.  A contradiction
is printed and makes the exit status 3.  The summary is on standard error:

.. code-block:: console

   $ cst_decode --verify-branch run.cst
   ...
   ; verify-branch: checked=30 mismatches=0 deferred=0 resumed=0 never_resumed=0 wp_checked=18

A pair is deferred, not compared, where the trace itself says that
control went elsewhere in between: the two entries differ in depth or
privilege, either lies inside a handler, or the second begins inside
its block.  ``deferred`` counts these pairs, ``resumed`` the deferred
targets a later entry of the context began at, and ``never_resumed``
those none did.

.. _decoder-strict:

``--strict``
~~~~~~~~~~~~

A template states the most loads and the most stores each of its
instructions may make.  For every instruction, on the correct path and
on the wrong path, the decoder keeps the most of each that one execution
shows, and names the instructions that show more than their templates
state, one line each and their sum on standard error, with exit status 4:

.. code-block:: none

   memop-over-max: pc 0x10018: N_LOADS in 1 executions, 256 at most, where the template states 0
   memop-over-max: pc 0x1001c: N_STORES in 1 executions, 256 at most, where the template states 0
   memop-over-max: 2 counts of 2 instructions pass what their templates state

Such an instruction is one that states no position because it can make
more than a template holds, or one of a program that raised its vector
length after its code was first translated (:ref:`limits-bounds`).  Any
other is a defect of the tracer.

Memory
~~~~~~

The body is read as a stream.  What is held is the dictionary, the
field state each template has reached, and one entry with its wrong
path, so memory grows with the code a trace covers and not with its
length.  A member is decompressed through a pipe and never written out
or held whole.

.. _audit-cc:

cst_audit
---------

::

    cst_audit TRACE.cst

``cst_audit`` reads a trace whole, with every check above, and prints
where its bytes went.  There is one table for each member of the
container and one row for each slot.  A slot is a kind of thing the
format spends bytes on; every byte read is charged to exactly one.

.. code-block:: console

   $ cst_audit run.cst
   member body.cst.zst: 7298 bytes decompressed, 2053 in the archive
     slot                                bytes  % member % payload
     magic                                   8     0.10%     0.00%
     ...
     regfile                              1309    17.93%     0.60%
     entry_head                             62     0.84%     0.02%
     ...
     cp_field.DST_REG                      857    11.74%     0.39%
     ...
     wp_field.DST_REG                      959    13.14%     0.44%
     ...
     total                                7298   100.00%     3.37%
   ...
   member mappings.cst.zst: 47 bytes decompressed, 60 in the archive
     slot                                bytes  % member % payload
     magic                                   8    17.02%     0.00%
     fixed_fields                            2     4.25%     0.00%
     mapping_leaves                         37    78.72%     0.01%
     total                                  47   100.00%     0.02%
   ...
   container payload 216033 bytes, 216033 accounted for (100.00 %)
   every byte of every member accounted for: yes

Sizes are of the decompressed bytes; only the line that heads a member
gives its size in the archive.  The first percentage is of the member,
the second of all members together.  Percentages are rounded down, so a
sum short of the whole never prints as ``100.00``.

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Slots
     - What is charged to them
   * - ``magic``, ``fixed_fields``, ``strings``, ``encoding_maps``,
       ``warmup_index``
     - the parts of the header, and the magics of every member
   * - ``trailer_count``, ``trailer_targets``, ``trailer_profile``
     - the header's trailer: the targets and the counts of each template
   * - ``template_framing``, ``template_header``, ``insn_descriptors``,
       ``dependency_blocks``
     - the dictionary
   * - ``mapping_leaves``
     - the page mappings
   * - ``space_switch``, ``thread_switch``, ``regfile``, ``devio``,
       ``end``
     - the records of the body that are not entries
   * - ``entry_head``, ``iframe_head``, ``section_framing``,
       ``wp_chain_head``
     - what frames entries, absolute copies, delta sections and
       wrong-path chains
   * - ``cp_field.`` *F*, ``wp_field.`` *F*, ``iframe_field.`` *F*
     - the records of field *F* on the correct path, on the wrong path
       and in absolute copies

``cst_audit`` also runs the check of :ref:`decoder-strict` over every
trace, and prints its ``memop-over-max`` lines with the report.

The exit status is 0 when every byte is accounted for and no execution
made more accesses than its template states, 1 otherwise or when a
member is short or the trace is malformed, and 2 on wrong usage or a
file that cannot be opened.

.. _decoder-attach:

cst_attach
----------

::

    cst_attach [--pin-cpu N | --no-pin] PROGRAM [ARGUMENT ...]

A marker window (see :doc:`quickstart`) opens where the traced program
runs the START marker.  ``cst_attach`` runs a program that carries none
so that the window opens at its entry.  It is a program of the guest: it
is built for the guest's architecture, put in the guest's root, and
started there in place of the program.  The one the build leaves in
``build/contrib/plugins/`` is the host's own.

.. code-block:: console

   $ aarch64-linux-gnu-g++ -std=c++17 -O2 -static tools/cst_attach.cc -o cst_attach

The program is started under ``ptrace`` and stops where the kernel has
mapped it, ahead of its first instruction.  ``cst_attach`` has it map one
private page, readable, executable and locked in memory, and writes to
that page the START marker and a jump to the program's entry.  Then it
lets the program go at the marker.  The page stays mapped as long as the
program lives, because that is what the tracer recognises it by.  When
the program is released its own memory is as it was, and of its
registers only the one the marker loads differs from what the kernel
gave it.

``cst_attach`` writes no END marker.  A run traced this way ends by one
of the other ways a segment closes.  A guest that powers off with the
window open leaves a whole trace that its sidecar calls incomplete, and
the emulator exits with status 1.

The program is confined to the first processor it may run on;
``--pin-cpu N`` names another and ``--no-pin`` leaves it alone.

.. code-block:: console

   $ ./cst_attach ./hello one two
   2 arguments
   $ echo $?
   3
   $ ./cst_attach
   cst_attach: refused: usage: cst_attach [--pin-cpu N | --no-pin] PROGRAM [ARGUMENT ...]
   $ ./cst_attach ./nosuch
   cst_attach: ./nosuch: No such file or directory

The exit status is the program's own (128 and the signal's number where
a signal ended it), 127 where the program could not be run, and 125
where ``cst_attach`` refused.  A refused program never runs: it is
killed with the tool.  It is refused when

* it is not a program of the architecture the tool was built for, or its
  entry is not aligned as that architecture's code is;
* its registers or memory cannot be read or written, or it cannot be
  given the page;
* it cannot be traced or confined, or it ends before its first
  instruction;
* the tool was built for a guest it does not cover.  It covers Linux on
  the 64-bit x86-64, AArch64 and RISC-V ABIs, little-endian where there
  is a choice, and on the 32-bit little-endian MIPS ABI before Release 6.

.. warning::

   What is traced is recognised by its content: the marker's bytes at
   the marker's address.  A second process that maps the same bytes at
   the same address is therefore picked up as well, and its instructions
   enter the trace.  ChampSim Tracer supports neither ``fork`` nor
   ``execve``: a child is a separate process, which is not the same as
   another thread, and a program that replaces itself is another
   program.  Do not run two marked programs at the same time, and do not
   trace a program that makes a system call which duplicates its
   process with the marker at the same address.

.. _decoder-reader:

cst_reader.h: writing a consumer
--------------------------------

``cst_decode`` and ``cst_audit`` are two uses of one reading of the wire,
the header ``tools/cst_reader.h``.  A C++17 program that includes it
reads traces with the same checks and the same bounded memory.  It
needs nothing of QEMU, and links with ``-pthread``.

A consumer derives from ``cst::Visitor``, overrides the calls it wants,
and hands itself to a ``cst::Reader``:

.. code-block:: cpp

   #include <csignal>
   #include <cstdio>

   #include "cst_reader.h"

   // The address of every load of the correct path, with its thread and its PC.
   class Loads final : public cst::Visitor {
   public:
       void entry(const cst::EntryView &e) override
       {
           for (const cst::Cell &c : e.cp.cells) {
               if (c.fam == cst::F_LOAD_ADDR) {
                   std::printf("%llu 0x%llx %s\n", (unsigned long long)e.thread,
                               (unsigned long long)e.cp.t->insns[c.ipos].pc,
                               cst::hex(c.v).c_str());
               }
           }
       }
   };

   int main(int argc, char **argv)
   {
       cst::tool_name() = "loads";
       if (argc != 2) {
           std::fputs("usage: loads TRACE.cst\n", stderr);
           return 2;
       }
       std::signal(SIGPIPE, SIG_IGN);
       Loads loads;
       cst::Reader(argv[1], loads, false).run();
       return 0;
   }

.. code-block:: console

   $ c++ -std=c++17 -O2 -pthread -I contrib/plugins/champsim_tracer/tools loads.cc -o loads
   $ ./loads run.cst
   0 0x1005c 0x201b2
   0 0x10068 0x20070
   0 0x1006c 0x2017a
   0 0x10070 0x20018
   ...

``Reader(path, visitor, templates_only)`` does nothing until ``run()``,
which makes the calls in this order.  Each has an empty default.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Call
     - When, and with what
   * - ``member``, ``budget``
     - as each member has been read: its sizes, then its slots
   * - ``header``, ``dictionary``
     - once: the header with the encoding maps, and every template by
       id, joined with the trailer's targets and profiles
   * - ``mappings``, ``mappings_absent``
     - once, one or the other
   * - ``space``, ``thread``, ``regfile``, ``devio_start``,
       ``devio_stop``
     - for each such record of the body, where it stands
   * - ``entry``
     - for each entry, with its wrong path
   * - ``iframe``
     - for each absolute copy, once it has been found to agree
   * - ``end``
     - once, with the number of entries

With ``templates_only`` the walk ends behind the mappings.

An ``EntryView`` carries the sequence number, the thread, the space, the
correct-path block ``cp`` and the wrong-path blocks ``wp``.  A block is
a ``BlockView``: the template, the range that ran, the block flags, the
depth, the instructions that raised, and ``cells``, the value of every
field each executed instruction has.  Deltas are applied before the
call, so a consumer reads values and keeps no state of its own for
them.  An address stands in a cell only for an access that was made, and
a datum only where the trace recorded one: a missing cell means that the
fact is not in the trace, not that it is zero.  Values are ``cst::U512``,
512 bits wide.

Opcodes, flags and registers are numbers whose names the trace carries.
``Header::maps`` resolves them in either direction: ``must`` gives the
name of a value and rejects a trace that has none, ``required`` the value
of a name the format demands, ``mask`` the bit of a flag, or 0 where the
trace does not name it.

A malformed trace ends the process with status 1 and the cause behind
``cst::tool_name()``; a file that cannot be opened ends it with status
2.  ``run()`` returns only from a trace it has read to its end.  A
program should ignore ``SIGPIPE``, as the tools do: the reader writes to
a decompressor through a pipe, and one that stops early is then reported
by its status.

.. _decoder-referee:

cst_referee.py: the decode referee
----------------------------------

.. code-block:: console

   $ python3 tools/cst_referee.py --cst-decode build/contrib/plugins/cst_decode run.cst

The tracer takes what it says of an instruction from QEMU's decoder and
consults no other.  The referee asks two others afterwards.  It reads
the templates through ``cst_decode --format=tsv --templates-only`` and
hands the recorded bytes of every distinct instruction to

* **LLVM 18**: ``llvm-mc`` disassembles the bytes, and the instruction
  descriptions are read out of ``libLLVM`` through ``ctypes``;
* **Capstone**: its Python module.

To what they answer it adds what the architecture states and no
decoder carries, derives what the trace should hold, and compares the
opcode class, the atomic flag, the branch type and flags, the registers
read and written, whether the instruction loads and stores, the
immediate, and the registers an address is made of.

Each difference is one of three things.  A ``choice`` is a row recorded
in the script where the tracer is right to differ, with the reason; a
``workaround`` is a recorded defect of a reference decoder; anything else
is a ``DISAGREE`` line, with the first instruction it was seen on.

.. code-block:: console

   $ python3 tools/cst_referee.py --cst-decode build/contrib/plugins/cst_decode --jobs 2 cp.cst
   169 distinct instructions scored
   choice         26  * reads auipc|jalr?|c\.j|c\.jr|c\.jalr: an instruction that computes from its own address reads the PC ...
   ...
   workaround     12  * load sc\.[wd](\.\w+)*: both decoders mark a store-conditional as reading memory; ...
   1 mnemonics with no opcode class stated in reference.rst: lui
   0 disagreements in 0 classes

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Option
     - Meaning
   * - ``--cst-decode``
     - the decoder that reads the trace
   * - ``--tsv FILE``
     - rows already decoded, in place of a trace
   * - ``--libllvm``, ``--llvm-mc``
     - where LLVM 18 is; by default under ``/usr/lib/llvm-18``
   * - ``--jobs``
     - how many ``llvm-mc`` run at one time, 12 by default
   * - ``--limit``
     - how many classes of disagreement are printed, 60 by default
   * - ``--variant``
     - the instruction set of the traced CPU where its encodings are not
       the usual ones: ``zfinx``, ``zce`` or ``xthead`` on RISC-V; ``fr0``,
       ``r5``, ``r6``, ``mm``, ``mm6`` or ``nm`` on MIPS

The exit status is 0 when every difference is recorded, 1 on a
disagreement, and 2 when the referee could not score: no instruction in
the trace, a decoder that answers nothing, or an LLVM that fails the
referee's check of it.  A wrong path can run through bytes that are
data, and the two references need not agree with QEMU on what such
bytes are; a trace taken with ``wp=0`` holds executed code alone.

The referee is the only user of Capstone and of LLVM in the tree.
Nothing in the plugin, in QEMU's part of the tracer or in their build
reaches it.

.. _decoder-compare:

cst_compare.py: the comparison harness
--------------------------------------

::

    cst_compare.py --against SOURCE --cst-decode CST_DECODE TRACE.cst REFERENCE

``cst_compare.py`` holds the correct path of a trace against what
something else did with the same program.

.. list-table::
   :header-rows: 1
   :widths: 14 48 38

   * - Source
     - ``REFERENCE``
     - Programs
   * - ``spike``
     - Spike's log, ``-l --log-commits``: the user-mode instructions of
       its one hart
     - RISC-V
   * - ``gem5``
     - gem5's execution trace, ``--debug-flags=ExecAll``; for x86-64 and
       AArch64 ``ExecAll,IntRegs,CCRegs``, for MIPS ``ExecAll,IntRegs``
     - all four ISAs in syscall-emulation mode; whole systems on RISC-V
       and AArch64, with ``Faults`` added
   * - ``pin``
     - the lines :ref:`cst_pin.cc <decoder-pin>` wrote as the program ran
       on a processor
     - x86-64

Both sides are brought to one form, a stream of executed instructions
for each thread, and paired in order by PC and instruction word.  For a
pair the harness compares the registers written, the loads and stores
and where control went.  What a source is silent on is not compared.  Of
a whole system it compares the program's user-mode instructions only,
because the kernel's execution on another machine is another execution;
the trace for that is one taken with ``interrupts=0``.  Wrong paths are
not compared.

``--against`` has a fourth choice, listed by ``--help``, that compares
the dictionaries of two ``.cst`` traces and not their bodies; the second
is read through a decoder of its own, named with ``--reference-decode``.

.. code-block:: console

   $ spike --isa=rv64gc -l --log-commits --log=spike.log pk ./prog
   $ python3 tools/cst_compare.py --against spike --cst-decode build/contrib/plugins/cst_decode \
         --scratch "$TMPDIR" cp.cst spike.log
   thread 0: 219 executed in the trace, 216 in the reference, 216 in both
   ...
   0 disagreements in 0 classes

Differences are reported like the referee's: ``choice`` for a recorded
choice of the tracer, ``defect`` for a recorded defect of the source,
``silent`` for what the source cannot show, ``DISAGREE`` for the rest.
The three instructions Spike does not have above are system calls,
which its log does not list.

``--tsv`` and ``--reference-text`` take either side already brought to
text, ``--limit`` is the number of disagreement classes printed, and
``--scratch`` the directory for temporary files.  Neither side is held
in memory: the reference's instructions are kept in a temporary file for
each thread while the trace is read.

The exit status is 0 when every difference is recorded, 1 on a
disagreement, and 2 when nothing could be compared, as when the two
hold no instruction in common.

.. _decoder-pin:

cst_pin.cc: the Pin tool
------------------------

``tools/cst_pin.cc`` runs an x86-64 program on the host's processor under
Intel's Pin and writes a line for each instruction executed, for
``cst_compare.py --against pin``.  Nothing in the tree builds it: its
user does, with a Pin kit, as the comment at the head of the file
describes.  The output file is named with ``-o`` and is ``cst_pin.out``
by default.

A line gives the thread, the PC, the bytes and the name of the
instruction; the registers it wrote, with the values it left; the
address and size of each read and write, with the datum written; and
the PC that executed next in the thread.  Where the tool cannot state a
register or an access it says so in the line, and the comparison leaves
that out.  A repeated string instruction has one line an iteration.  The
last instruction of a thread has no successor, so its line gives its
reads and nothing it left.

.. _decoder-build-tools:

The build-time tools
--------------------

QEMU's translators state what each instruction is from tables kept
beside them: ``insn-facts-words.tsv`` (the word a decode site states),
``insn-facts-implicit.tsv`` (the registers it reads and writes that its
encoding does not name, and the decisions about system registers) and
``insn-facts-lanes.tsv`` (the shape of its vector operands), under
``target/riscv``, ``target/i386``, ``target/arm`` and ``target/mips``.
Four scripts keep the tables, the translators and the plugin together.
The build runs them; they read only the source tree.  Each prints what
it found wrong on standard error and ends with status 1, which stops
the build.

``vocab_check.py``
   Checks that the plugin has an opcode for every word.  It reads the
   words table of each ``--target`` and the vocabulary in the file named
   by ``--vocab``, ``champsim_tracer_vocab.cc``.  It fails on a word with
   no row there, and when it has nothing to check: a table missing or
   empty, or a file with no vocabulary row.  It writes nothing.

``sites_check.py``
   Checks that the tables cover the translators.  It lists the decode
   sites of each ``--target`` from the translator's own sources: the
   patterns of the ``.decode`` files on AArch64 and RISC-V, the opcode
   tables and the switch arms on x86, the switch arms and the
   ``.decode`` files on MIPS.  It fails on a site with no row in the
   words or the implicit table, on a row that names no site, and on a
   malformed or second row.  On RISC-V it also requires one decision
   for each CSR the emulator implements.  ``--list`` prints the sites
   and checks nothing.

``x86_facts_gen.py``
   Writes ``insn-facts-x86.c.inc``, which ``target/i386/tcg/translate.c``
   includes: a number for each decode site, and the words and registers
   of its rows as C.  It fails on a site with no row, a malformed cell,
   a switch arm without exactly one ``X86_FACTS_ARM()``, and a condition
   the tables name that the translator never raises.

``mips_facts_gen.py``
   Writes ``insn-facts-mips.c.inc``: macros that state the row of each
   arm of the MIPS opcode switches.  It fails on an arm with no row or
   without exactly one ``MIPS_FACTS_ARM()``, a malformed cell, and a row
   that names no arm.

The two gates are also build targets, ``champsim_tracer-vocab-check``
and ``champsim_tracer-sites-check``.  By hand, from the top of the tree:

.. code-block:: console

   $ cd contrib/plugins/champsim_tracer/tools
   $ python3 vocab_check.py --vocab ../champsim_tracer_vocab.cc --source-root ../../../.. \
         --target riscv64 --target x86_64 --target aarch64 --target mipsel
   $ python3 sites_check.py --source-root ../../../.. \
         --target riscv64 --target x86_64 --target aarch64 --target mipsel

Both print nothing and end with status 0 when all is in order.  With
the row for ``int.add`` taken out of a copy of the vocabulary:

.. code-block:: console

   $ python3 vocab_check.py --vocab vocab-short.cc --source-root ../../../.. --target riscv64
   vocab_check: target/riscv/insn-facts-words.tsv: word `int.add` of site trans_add has no row in the vocabulary
   vocab_check: target/riscv/insn-facts-words.tsv: word `int.add` of site trans_add_uw has no row in the vocabulary
   ...

What to do about a missing row is described in :doc:`extending`.
