Extending the tracer
====================

.. index::
   single: extending
   single: porting; ISA
   single: decode site
   single: build gate
   single: vocabulary

This page gives the steps of each kind of change, and for each the check that
catches a step left out.  Some steps have no such check, and the page says so.
:doc:`architecture` describes the parts that the steps name, and paths without
a directory are in ``contrib/plugins/champsim_tracer/``.

The two build gates
-------------------

What an instruction is, the target's own decode rules state.  A *decode site*
is one place where a target decodes: a ``trans_*`` function on AArch64 and
RISC-V, a table row or switch arm on x86, either of these on MIPS.  Each target
has tables that say what its sites state:

``insn-facts-words.tsv``
   the generic word of each site, such as ``int.add``;
``insn-facts-implicit.tsv``
   the registers a site reads and writes without naming them in the encoding,
   its immediate, and the decisions on system registers.  A site with none
   says ``none``;
``insn-facts-lanes.tsv``
   the vector geometry of a site, on AArch64 and MIPS.

They are in ``target/riscv/``, ``target/i386/``, ``target/arm/`` and
``target/mips/``.  Code generated from them states the facts during
translation; ``scripts/decodetree.py --help`` gives the syntax of a row.

Two scripts compare the tables with the source.  The build runs both, and
stops if either fails.

``tools/sites_check.py``
   finds the sites in the target's source.  It fails on a site with no row in
   the words table or the implicit table, on a row that names no site, on a
   second row for one site and on a row with an empty field.  On RISC-V it also
   requires one decision for every CSR in ``target/riscv/csr.c``.
``tools/vocab_check.py``
   fails on a word that has no row in the vocabulary.

Both fail as well when they have nothing to check, such as a missing or empty
words table.  They can be run by hand from the top of the source tree.  A gate
that passes prints nothing:

.. code-block:: sh

   python3 contrib/plugins/champsim_tracer/tools/sites_check.py --source-root . --target riscv64
   python3 contrib/plugins/champsim_tracer/tools/vocab_check.py --source-root . --target riscv64 --vocab contrib/plugins/champsim_tracer/champsim_tracer_vocab.cc

``--list`` prints the sites of a target and checks no table:

.. code-block:: sh

   python3 contrib/plugins/champsim_tracer/tools/sites_check.py --source-root . --target riscv64 --list

The gates see that a row exists, and not that it is right.  Two later checks
look at the content.

* At translation, ``insn_facts_finish()`` compares what a site stated with the
  operations the translator made.  A register read or written that the site
  did not state aborts the run and names the site, the register and the PC.
* After a run, ``tools/cst_referee.py`` decodes the recorded bytes of a trace
  with LLVM and with Capstone and scores the opcode class, the registers, the
  accesses and the branch kind.  It is an offline script.  Neither the plugin
  nor the emulator uses either library.

Adding a generic word
---------------------

A word says what an instruction does, as ``domain.operation``.  It does not
say that the instruction branches, calls or is conditional; the branch kind and
flags say that.

1. Use the word in the ``insn-facts-words.tsv`` of each target that needs it.
2. Give it a row in ``rows[]`` of ``champsim_tracer_vocab.cc``, with its opcode.
   The rows are sorted by the bytes of the word, because the lookup is a binary
   search.  A word in the ``atomic`` domain carries the atomic flag.

*Checks.*  ``tools/vocab_check.py`` catches a missing row.  It does not look at
the order: a row out of place can be missed by the lookup, and the run is then
refused with ``has no row in the vocabulary`` at the first instruction that
states the word.

Adding a generic opcode
-----------------------

1. Add the enumerator to ``GenericOpcode`` in ``champsim_tracer_vocab.h``, at
   the end.
2. Give it a name in ``OPCODES`` of ``champsim_tracer_encode_cst.cc``.
3. ``GEN_OP_VEC_ALU_LONG`` stands for the last opcode in the size of
   ``OPCODES``, in ``champsim_tracer_stats.h`` and in the loop of
   ``champsim_tracer_stats.cc``.  Put the added one in its place.
4. Point the words at it in ``champsim_tracer_vocab.cc``.
5. Add it to the mnemonic rules of ``tools/cst_referee.py`` for each ISA that
   has it, and to :ref:`generic-opcodes`.

*Checks.*  A ``static_assert`` fails the build when ``OPCODES`` and the last
opcode disagree.  An opcode added behind ``GEN_OP_VEC_ALU_LONG`` with neither
step 2 nor step 3 passes it; the reader then rejects the trace, because the
value has no entry in the ``opcode`` map.  The referee reports an instruction
whose class differs from its own rules.

Adding a register id
--------------------

A target names a register by role and number.  ``RegMap`` in
``champsim_tracer_vocab.cc`` maps the pair to a generic id.

A register that belongs to an existing id needs only its row:

* a register of a bank: the size of the bank, in the target's row of
  ``known[]``;
* a system register: a row in the target's table, ``riscv64_sys`` for example.
  One without a row is ``REG_SYS``.

An id of its own takes these steps.

1. Add it to ``GenericRegId`` in ``champsim_tracer_common.h``.  The ids fill
   one byte, so the space has to come from a bank with slots to spare.
2. Give it a row in ``REG_NAMES`` of ``champsim_tracer_encode_cst.cc``, or
   correct the count of the bank that gave up the slot.
3. Map the register to it in ``champsim_tracer_vocab.cc``.
4. Add it to the referee's names for the target, and to :ref:`registers`.

*Checks.*  A ``static_assert`` holds the number of ids at 255.  A number past
its bank is refused at the first instruction that names it.  A role that
``RegMap`` does not handle fails the build.  An id with no name is rejected by
the reader, as a value with no entry in the ``reg`` map.  Nothing but the
referee notices a system register left at ``REG_SYS``.

If the emulator does not declare the register, it has no value in the register
file or in ``regdata=1``.  The target declares its registers in the calls of
``insn_facts_regfile_role()`` and the functions beside it.

Adding a branch kind or flag
----------------------------

The kinds and flags are the emulator's to state: ``Kind`` and ``Flags`` in
``include/qemu/qemu-plugin.h``.

For a kind:

1. Add the enumerator to ``Kind``, and state it with ``insn_facts_branch()``
   where the target decodes the instruction.
2. In ``champsim_tracer_encode_cst.cc``, add a ``BranchType``, its name in
   ``BRANCH_TYPES`` and its arm in ``branch_type()``.
3. ``KIND_SELFLOOP`` stands for the last kind in ``champsim_tracer_stats.h``
   and ``champsim_tracer_stats.cc``.  Put the added one in its place.
4. Decide what the other side of the branch is: ``other_side()`` in
   ``champsim_tracer_wrongpath.cc`` for its wrong path, and ``untaken_side()``
   and ``successors()`` in ``champsim_tracer_static.cc`` for static templates.
5. Decide whether it is taken when it goes to its fall-through.
   ``direction_ok()`` in ``tools/cst_decode.cc`` checks the direction of each
   branch by its kind.
6. Add it to ``tools/cst_referee.py`` and to :ref:`branch-types`.

*Checks.*  The compiler warns of the missing arm in ``branch_type()``, and the
instruction would then be written as ``BRANCH_NONE``.  Every kind but
``KIND_NONE`` ends a block without a further step.  A kind left out of step 4
is treated as an unconditional branch, whose other side is its fall-through;
nothing reports it.

For a flag, add the bit to ``Flags``, an ``InsnFlag`` with its name in
``INSN_FLAGS``, and its line in ``insn_flags()``.  A reader ignores a flag bit
that it does not know, so nothing reports a missing name.

Adding a field to the record
----------------------------

The layout of the wire is frozen before the first release, and
:doc:`format` is its definition.  ``CST_MAGIC`` identifies the epoch of the
format.  A field that carries a fact of an execution can join without a change
of layout, because each record of a delta section begins with a field id that
the trace itself names.

1. Capture the fact: in ``Access`` or ``EntryInsn`` for an instruction, in
   ``Entry`` for a block.
2. In ``champsim_tracer_encode_cst.cc``, add the id.  A field with one value is
   a ``FieldId`` with a row in ``SINGLE_FIELDS``.  A field with one value for
   each access, register or operand is a ``SlotFamily`` with its name in
   ``SLOT_FAMILY_NAMES``.
3. Put its value into the list that ``stage()`` builds.  The comparison with
   the held value, the wrong path's layer and the IFRAME need no change.
4. In ``tools/cst_reader.h``, add the family to ``Fam`` and its name to
   ``fam_name()``, in the same order; ``fam_slotted()`` and ``fam_block()``
   test ranges of that enumeration, so the place matters.  Add it to what the
   reader hands to the tools, in ``insn_cells()`` or the functions it calls.
5. Print it in ``tools/cst_decode.cc``.
6. Define it in :doc:`format` and list it in :ref:`field-ids`.

*Checks.*  The reader rejects a field id that the ``field_id`` map does not
name.  A family that the writer names and the reader does not know is read and
skipped, as the format requires, so a missing step 4 shows only as a field
absent from the output.  A validator cell that reads the field is what catches
it.  ``cst_audit`` has a line for the bytes of each family the reader knows.

A field in a template's descriptor, in the header or in a body record of
another kind does change the layout.  Those structures carry no ids that a
reader could skip by.

Adding an option
----------------

1. Add the member to ``Options`` in ``champsim_tracer_window.h``, with its
   default.
2. Add a row to ``FLAG_FIELDS``, ``COUNT_FIELDS`` or ``TEXT_FIELDS`` in
   ``champsim_tracer.cc``.  An option with a range or a default taken from
   another option goes into ``set_special()``.
3. Refuse in ``check_install()`` the configurations it makes impossible.  A
   refusal goes through ``refuse()`` and says what the user has to change.
4. If a reader has to know the setting, state it in ``header_flags()`` of
   ``champsim_tracer_encode_cst.cc``.
5. Document it in :ref:`plugin-args`.

*Checks.*  An option with no row is refused as an ``unknown plugin argument``.
Nothing catches a missing refusal, a missing header flag or a missing entry in
the documentation.  Behaviour depends on options alone, and no environment
variable is read.

Adding a window mode
--------------------

1. Add the enumerator to ``WindowMode`` in ``champsim_tracer_window.h``.
2. In ``champsim_tracer.cc``, add the mode and its keys to ``MODES``, write the
   function that checks the keys and fills in their defaults, and call it from
   ``window_of()``.
3. In ``champsim_tracer_window.cc``, make ``arm_window()`` prepare it.  A mode
   that opens at a position fills the schedule, and ``count()`` opens and closes
   it with no further step.  A mode that opens at an event calls
   ``restart_clock()`` and ``open_segment()`` at that event, then
   ``record_mappings()`` with the lock let go.
4. If its segments are regions with names of their own, say so in
   ``scheduled()``.
5. Decide in ``check_install()`` whether system mode allows it.  System mode
   accepts only a marker window, because only a marker says whose instructions
   the clock counts.
6. Add its cells to the validator, and document it in :doc:`quickstart` and
   :doc:`reference`.

*Checks.*  A mode with no row in ``MODES`` is refused as an ``unknown window
mode``, and a key of another mode is refused by name.  The compiler warns of a
mode that ``window_of()`` does not handle.  A mode that never opens a segment
leaves no trace and raises no alarm; a cell has to look for it.

Adding a validator cell
-----------------------

A cell holds one property of a trace against what a model computed for the
program.  :doc:`validator` describes the harness.

1. In ``validator/champsim_tracer_validator/cells.py``, write a function that
   takes the context and the report.  It calls ``report.hold()`` with its name,
   the verdict and a text that says how much it compared, or ``report.none()``
   where the program or the ISA has no such subject.
2. Add it to ``CELLS``.
3. Make the verdict false when nothing was compared.
4. Give it a defect to find before trusting it: change a trace, a table or the
   plugin so that the property is broken, and see the cell fail.

.. code-block:: sh

   cd contrib/plugins/champsim_tracer/validator
   python3 -m champsim_tracer_validator all --isa riscv64 --seed 4242 --build-dir BUILD -o OUT

``BUILD`` is the build directory under test and ``OUT`` a directory for the
results.  The run ends with its count::

   [all] riscv64 seed 4242: 120 held, 0 failed, 10 n/a

*Checks.*  A cell that is not in ``CELLS`` does not run and nothing reports it;
the count above shows whether it did.  Properties that need a program or a
machine of their own have modules beside ``cells.py``, such as ``windows.py``
and ``memory_limit.py``, which are run by themselves.

Adding an ISA
-------------

The tracer covers x86-64, AArch64, RV64 and 32-bit little-endian MIPS.  A
further ISA needs work in the emulator's target first; what each piece is for
is in :doc:`qemu_modifications`.

In the target:

1. Write ``insn-facts-words.tsv`` and ``insn-facts-implicit.tsv``, and
   ``insn-facts-lanes.tsv`` if its vector sites need one.
2. Generate the statements from them in the target's ``meson.build``.  A target
   that decodes through decodetree passes ``--insn-facts-words`` and
   ``--insn-facts-implicit`` to ``scripts/decodetree.py``.  One that decodes in
   C needs a generator like ``tools/x86_facts_gen.py`` or
   ``tools/mips_facts_gen.py``.
3. State the branches with ``insn_facts_branch()``, and the accesses that a
   helper makes with ``insn_facts_helper_access()``.
4. Declare the register file with ``insn_facts_regfile_role()`` and the
   functions beside it.
5. Supply the target's hooks in ``TCGCPUOps``
   (``include/accel/tcg/cpu-ops.h``): ``exception_class`` in both modes,
   ``active_lanes`` for vectors, ``spec_slot_branch`` for delay slots, and for
   system mode ``plugin_state``, ``plugin_context``, ``vaddr_is_kernel``,
   ``probe_translate``, ``walk_page_tables`` and ``syscall_vector``, and
   ``debug_translate`` where a privilege can translate an address to another
   page than the level in force does.

In the plugin and its tools:

6. Add the target to ``TARGETS`` of ``tools/sites_check.py``, with a function
   that finds its sites, and to both gates in ``contrib/plugins/meson.build``
   with its tables as dependencies.
7. Add its row to ``known[]`` in ``champsim_tracer_vocab.cc``: the size of each
   bank, the numbers of the zero register, stack pointer, link register and
   frame pointer, and its system registers.
8. Add its START and END sequences to ``champsim_tracer_marker.h``, and its
   registers and system-call instruction to ``tools/cst_attach.cc``.
9. Give it a number in ``TraceISA`` and a row in ``isa_of()`` of
   ``champsim_tracer_encode_cst.cc``, and list it in :ref:`isa-ids`.  If it has
   an integer flags register, add its bits to ``metaflags()`` and the number to
   ``isa_has_flags()`` in ``tools/cst_reader.h``.
10. Add its rules to ``tools/cst_referee.py``, and a module of its name to
    ``validator/champsim_tracer_validator/``.  The module holds the instructions
    the generator uses, each with what it does on the model, and the facts the
    cells ask for, such as ``HAS_SLOT`` and ``HAS_FLAGS``.

*Checks.*

* The gates cover a target only once ``meson.build`` names it.  Until then
  nothing compares its tables with its source.
* A target with no row in ``known[]`` is refused at install as an ``unknown
  target``, and one with no marker sequence is refused under a marker window.
* A register that a site does not state aborts the translation.
* A CPU model with no root register is refused in system mode.
* A target missing from ``isa_of()`` gets the number 0 in the header, and
  nothing in the plugin reports it.  The validator's ``TRACE_ISA`` is compared
  with the header and does.

Start with the validator's one-thread program in user mode, then its two-thread
program, then system mode.  The referee should score a trace of each instruction
set extension the CPU model has.
