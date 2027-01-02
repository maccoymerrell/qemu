QEMU base modifications
=======================

ChampSim Tracer is a TCG plugin, and the facts it records come from the
emulator that runs it: what each instruction is, what each execution of it
did, which exceptions and context changes happened between two instructions,
and what a mispredicting frontend would have fetched and executed.  Upstream
QEMU's plugin interface answers a part of that.  This page describes every
change this tree makes to QEMU outside
``contrib/plugins/champsim_tracer/``, for a reader who knows upstream QEMU
and has to maintain, rebase or review the fork.

The base is upstream QEMU v10.0.8, commit ``fcaf5a461c``.  The complete set
of changed files is what this command lists:

.. code-block:: sh

   git diff --stat fcaf5a461c HEAD -- accel block contrib/plugins/meson.build \
       hw include linux-user plugins scripts semihosting stubs system target \
       tcg tests util

:ref:`qemu-mod-file-index` maps each of those files to the section that
describes it.  How the plugin uses what is described here is in
:doc:`architecture`; the bytes it writes are specified in :doc:`format`.

The changes fall into three classes:

* **the instrument**: statements, hooks, callbacks and entry points a plugin
  reads.  They act while a plugin is loaded;
* **containment**: the gates that keep a wrong-path session from the
  machine, and the holds that keep the plugin's own work out of guest time;
* **corrections**: places where upstream executes or decodes an instruction
  otherwise than a real processor does.  They hold with or without a plugin
  and are listed in :ref:`qemu-mod-corrections`.

.. _qemu-mod-plugin-api:

The plugin interface
--------------------

``include/qemu/qemu-plugin.h`` declares the public interface.
``QEMU_PLUGIN_VERSION`` is 5; upstream's is 4.  The additions stand in one
section at the end of the header, except for the few that extend an upstream
group and stand beside it.  They answer in the architecture's terms: an
instruction, a register by role and number, a privilege level, a virtual
address.  They are implemented in ``plugins/api.c``, with the parts that
exist in one mode only in ``plugins/api-system.c`` and
``plugins/api-user.c``.

An entry point that takes a ``vcpu_index`` answers for the vCPU that calls
it: ``plugin_asking_cpu()`` in ``plugins/api.c`` is the check.

Shared types
~~~~~~~~~~~~

``Kind``
   What an instruction does to control flow: ``KIND_NONE``,
   ``KIND_DIRECT``, ``KIND_INDIRECT``, ``KIND_SYSCALL``, ``KIND_ERET`` or
   ``KIND_SELFLOOP``.  Every kind but ``KIND_NONE`` ends a basic block.

``Flags``
   A bitset beside the kind: ``FLAG_CONDITIONAL``, ``FLAG_CALL``,
   ``FLAG_RETURN``.

``RegRef``
   One architectural register of an instruction: ``role`` (a ``RegRole``),
   ``arch_id`` (the target's own number within the role), ``width`` (bytes
   of the whole register) and ``extent`` (bytes of it this access covers).
   The roles are ``REG_ROLE_GPR``, ``REG_ROLE_FPR``, ``REG_ROLE_VEC``,
   ``REG_ROLE_PRED``, ``REG_ROLE_FLAGS``, ``REG_ROLE_FPCTRL``,
   ``REG_ROLE_VECCTRL``, ``REG_ROLE_THREADPTR``, ``REG_ROLE_SP``,
   ``REG_ROLE_PC``, ``REG_ROLE_LR`` and ``REG_ROLE_SYS``.

``Access``
   One memory access: direction, address, size, value up to
   ``QEMU_PLUGIN_VALUE_MAX`` (64) bytes, physical page where there is one,
   and ``absent`` for a read a session did not make.

``PRIV``
   A privilege level; ``PRIV_USER`` (0) is the least privileged.

What an instruction is
~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: c

   const InsnFacts *qemu_plugin_insn_facts(const struct qemu_plugin_insn *insn);
   int qemu_plugin_decode_at(unsigned int vcpu_index, uint64_t vaddr,
                             int max, InsnFacts *out);
   size_t qemu_plugin_tb_n_insns_uncut(const struct qemu_plugin_tb *tb);

``qemu_plugin_insn_facts()`` returns the static facts of one instruction.  It
is called inside the translation callback and aborts elsewhere.  An
``InsnFacts`` holds the PC, length and bytes; the generic ``word`` the decode
rule names (``QEMU_PLUGIN_WORD_UNDEFINED`` for bytes that decode to nothing);
the ``kind`` and ``flags``; ``static_target`` for a direct branch;
``delay_slot`` and ``slot_follows`` on MIPS; the immediate; every register
the architecture says the instruction may read and may write; the number of
memory positions it may fill; the dependency map and the vector geometry.

``InsnDep`` is the dependency map: for each destination, each load address,
each store address and each store's data, a mask whose bits index the
sources, then the load positions, then the immediate.  ``InsnVec`` is the
vector geometry: bytes per element, whether the operation works lane by lane,
the lane count of each operand, and which operand each memory position fills
or drains.

``qemu_plugin_decode_at()`` answers the same facts for the instructions at an
address, without executing them: it decodes up to ``max`` instructions and
stops after the first that ends a block, with its delay slot.  It returns
how many it wrote.  It is called outside a translation callback, and its
facts are valid until the vCPU's next call.

``qemu_plugin_tb_n_insns_uncut()`` is the number of instructions of the first
translation attempted for a block.  A block whose host code is too long is
translated again with half as many instructions, and how long the host code
is depends on what the loaded plugins register.  A plugin that has to count
in the same steps whatever it registers counts with this number.

What an execution did
~~~~~~~~~~~~~~~~~~~~~

.. code-block:: c

   void qemu_plugin_register_after_insn_cb(struct qemu_plugin_insn *insn,
                                           qemu_plugin_after_insn_cb_t cb,
                                           void *userdata);
   void qemu_plugin_after_insn_mark(struct qemu_plugin_insn *insn,
                                    enum qemu_plugin_after_mark mark);
   void qemu_plugin_after_set_level(unsigned int vcpu_index,
                                    enum qemu_plugin_after_level level);
   bool qemu_plugin_after_skipped(unsigned int vcpu_index,
                                  AfterSkipped *skipped);
   void qemu_plugin_register_vcpu_tb_exec_owed_cb(struct qemu_plugin_tb *tb,
                                                  qemu_plugin_vcpu_udata_cb_t cb,
                                                  enum qemu_plugin_cb_flags flags,
                                                  void *userdata);

``qemu_plugin_register_after_insn_cb()`` is called in the translation
callback.  Its callback runs once for each execution of the instruction, when
the instruction is complete and before the next one begins, with an
``InsnExec``:

* ``raised``, ``raise_kind`` and ``attempt``: the instruction did not retire,
  how (``RAISE_REEXEC``, ``RAISE_TRAP``, ``RAISE_IFETCH``), and the access
  that raised.  The attempt has the fault's direction, unless the instruction
  states no position in that direction and one in the other (``attempt_dir()``
  in ``accel/tcg/cpu-exec.c``): the emulator faults as for a write on an
  operation by address whose one position is a load, and on the alignment of
  a load-exclusive;
* ``has_outcome``, ``taken``, ``target``: where control went.
  ``has_target`` is false for a system call in user mode, whose handler is
  the host;
* ``vector``: the handler a conditional trap that did not fire would have
  entered;
* ``iteration``: which iteration of a self-loop this execution is, from 1;
* ``dst_values`` and ``dst_value_len``: the value of each stated destination
  after the instruction; a length of 0 says the value was not observable;
* ``absent``: the destinations fed by a read a session did not make;
* ``lanes``: the active lanes of each vector operand;
* ``changed`` and ``changed_values``: registers a system call served by the
  host changed beside the stated destinations.

A plugin that has work for few instructions sets a vCPU's level.  At
``QEMU_PLUGIN_AFTER_ALL``, the default, every registered instruction is
delivered; at ``QEMU_PLUGIN_AFTER_WATCHED`` those marked
``QEMU_PLUGIN_AFTER_WATCH``, with the delay slot that follows one; at
``QEMU_PLUGIN_AFTER_EVENTS`` neither.  At every level an instruction is
delivered that follows an event not yet drained, that raises, or that is
marked ``QEMU_PLUGIN_AFTER_ALWAYS``.  ``qemu_plugin_after_skipped()`` takes
what the instructions not delivered did to the vCPU's place in its block: how
many retired, whether a block was entered since, and the PC it began at.
``qemu_plugin_register_vcpu_tb_exec_owed_cb()`` registers a block-entry
callback that runs only where the vCPU's next instruction is delivered
whatever it is.

The memory callback is upstream's, ``qemu_plugin_register_vcpu_mem_cb()``.
Three functions read what upstream's handle has no name for:

.. code-block:: c

   uint32_t qemu_plugin_mem_size(qemu_plugin_meminfo_t info);
   int qemu_plugin_mem_get_bytes(qemu_plugin_meminfo_t info, uint8_t *buf);
   bool qemu_plugin_mem_is_address_only(qemu_plugin_meminfo_t info);

``qemu_plugin_mem_size()`` is the size of any access in bytes, 0 for an
operation by address.  ``qemu_plugin_mem_get_bytes()`` writes the datum of an
access the architecture makes whole and the emulator in pieces, and returns
its length; 0 says there is no value, and -1 that the value is the one
``qemu_plugin_mem_get_value()`` returns.
``qemu_plugin_mem_is_address_only()`` is true of a prefetch and of cache or
TLB maintenance by address, which move no datum.

Which events happened
~~~~~~~~~~~~~~~~~~~~~

.. code-block:: c

   void qemu_plugin_cpu_events_set(unsigned int vcpu_index, bool on);
   const Event *qemu_plugin_drain_cpu_events(unsigned int vcpu_index, size_t *n);

The first turns a vCPU's event queue on or off; the second returns, in
order, every event since the last drain.  The array is valid until the next
event or drain.  :ref:`qemu-mod-events` describes the events.

The state of the machine
~~~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: c

   PRIV qemu_plugin_priv_level(unsigned int vcpu_index);
   bool qemu_plugin_addr_space_root(unsigned int vcpu_index, uint64_t *root,
                                    const char **reason);
   bool qemu_plugin_paging_enabled(unsigned int vcpu_index);
   bool qemu_plugin_fetchable(unsigned int vcpu_index, uint64_t vaddr, PRIV priv);
   bool qemu_plugin_vaddr_is_kernel(unsigned int vcpu_index, uint64_t vaddr);
   bool qemu_plugin_phys_page(unsigned int vcpu_index, uint64_t vaddr,
                              uint64_t *ppage);
   bool qemu_plugin_mem_phys_page(unsigned int vcpu_index,
                                  qemu_plugin_meminfo_t info, uint64_t vaddr,
                                  uint64_t *ppage);
   void qemu_plugin_walk_mappings(unsigned int vcpu_index,
                                  qemu_plugin_mapping_cb_t cb, void *userdata);

These are called on the thread of the vCPU they name.

* ``qemu_plugin_addr_space_root()`` returns the page-table root in force.
  Where it returns false, ``reason`` is ``NULL`` if the guest has not
  programmed a root yet and a sentence if the core has no root register.
* ``qemu_plugin_fetchable()`` says whether an instruction fetch at a
  privilege would reach RAM or ROM.  It is decided from the page tables in
  force, never from a TLB or from the translations QEMU holds.
* ``qemu_plugin_phys_page()`` is false for a device and for an address with
  no translation.  ``qemu_plugin_mem_phys_page()`` answers for an access a
  memory callback reports, through the translation that access used, which is
  another than the executing privilege's for an unprivileged load.
* ``qemu_plugin_walk_mappings()`` calls back for each mapping of the address
  space with its size, its permissions (``QEMU_PLUGIN_PERM_R``,
  ``QEMU_PLUGIN_PERM_W``, ``QEMU_PLUGIN_PERM_X``, ``QEMU_PLUGIN_PERM_U``)
  and, where known, its physical page.

``qemu_plugin_get_registers()`` and ``qemu_plugin_read_register()`` keep
upstream's signatures and enumerate the register file the target declares
for its decode statements.  ``qemu_plugin_reg_descriptor`` carries the
register's ``role``, ``arch_id`` and ``width`` besides upstream's fields, so
a register found there and one named by a decode statement are matched
without its name.

The wrong path
~~~~~~~~~~~~~~

.. code-block:: c

   Session qemu_plugin_spec_begin(unsigned int vcpu_index);
   void qemu_plugin_spec_set_pc(Session session, uint64_t pc);
   Result qemu_plugin_spec_exec_block(Session session, uint64_t limit);
   void qemu_plugin_spec_end(Session session);

:ref:`qemu-mod-session` describes them.

The run
~~~~~~~

.. code-block:: c

   void qemu_plugin_register_nosplit_sequences(const uint8_t *patterns,
                                               size_t n, size_t len);
   void qemu_plugin_register_vm_shutdown_cb(qemu_plugin_id_t id,
                                            qemu_plugin_vm_event_cb_t cb);
   void qemu_plugin_register_vm_reset_cb(qemu_plugin_id_t id,
                                         qemu_plugin_vm_event_cb_t cb);
   void qemu_plugin_register_devio_cb(qemu_plugin_id_t id,
                                      qemu_plugin_devio_issue_cb_t issue_cb,
                                      qemu_plugin_devio_complete_cb_t complete_cb,
                                      qemu_plugin_devio_doorbell_cb_t doorbell_cb);
   uint64_t qemu_plugin_time_shift_ns(void);
   int qemu_plugin_hold_fd(int fd);
   int qemu_plugin_release_fd(int fd);

The first is described in :ref:`qemu-mod-nosplit`, the three registrations
after it in :ref:`qemu-mod-lifecycle`, and ``qemu_plugin_time_shift_ns()`` in
:ref:`qemu-mod-time`.  The descriptor pair is part of
:ref:`qemu-mod-user-pins`.

.. _qemu-mod-decode:

Decode statements
-----------------

A translator states what an instruction is at the place where it decodes it.
The statements go to a collector, ``InsnFactsCtx``, that hangs off
``TCGContext`` (``include/tcg/tcg.h``).  ``include/exec/insn-facts.h``
declares the interface and ``accel/tcg/insn-facts.c`` implements it.  No
second decoder takes part: an encoding QEMU refuses is an undefined one.

What a translator states
~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Function
     - Statement
   * - ``insn_facts_site()``, ``insn_facts_site_is()``
     - The decode site.  Called once per decode attempt; what an earlier
       attempt at the same instruction stated is dropped.  The second names a
       finer site and keeps what is stated.
   * - ``insn_facts_word()``
     - The generic word.  Exactly one per instruction; a second aborts.
   * - ``insn_facts_operands()``
     - Registers the instruction may read and may write.
   * - ``insn_facts_branch()``
     - Kind, flags and static target.  Without the call the kind is
       ``KIND_NONE``.
   * - ``insn_facts_delay_slot()``, ``insn_facts_slot_follows()``
     - This instruction is a delay slot; this branch has one.
   * - ``insn_facts_trap()``
     - The trap a conditional trap raises where it fires, by the target's
       own number for it.  It stays inside the emulator: an execution that
       does not fire asks the target's ``syscall_vector`` hook with it, and
       the answer is the ``vector`` of that execution.
   * - ``insn_facts_dep()``, ``insn_facts_only()``, ``insn_facts_rest()``
     - Dependencies the emitted operations do not show: a dependency to add
       (or, with empty sets, a destination that depends on nothing); the
       whole of a destination's dependencies; and what a result computed in
       a helper depends on.
   * - ``insn_facts_helper_access()``
     - One load or store position performed inside a helper: its width (0
       for an operation by address), the sources of its address and of its
       data.
   * - ``insn_facts_own_mem()``, ``insn_facts_own_deposit()``
     - Operations that are the emulator's way of performing the instruction
       and no access or operand of it.
   * - ``insn_facts_vec()``
     - The vector geometry.
   * - ``insn_facts_imm()``, ``insn_facts_imm_feeds()``,
       ``insn_facts_imm_feeds_all()``
     - The immediate and what it feeds.
   * - ``insn_facts_undefined()``
     - The site accepted the pattern and the machine has no such
       instruction.

``insn_facts_index()``, ``insn_facts_count()``, ``insn_facts_operand()``,
``insn_facts_stated()`` and ``insn_facts_scratch()`` read back what is stated
so far or keep bytes for one decode attempt.  ``tcg_gen_deposit_i32()`` and
``tcg_gen_deposit_i64()`` in ``tcg/tcg-op.c`` call
``insn_facts_own_deposit()`` for every translator, so that the merge of a
partial register write is not taken for a read.

The operands are the architecture's full set: both sources of a conditional
move, the zero register where the encoding names it, and an operand the
translator folds away are all stated.

The declared register file
~~~~~~~~~~~~~~~~~~~~~~~~~~

At start-up each target declares its registers with
``insn_facts_regfile_role()``: the offset in ``CPUArchState``, the role, the
number and the width.  ``insn_facts_regfile_zero()`` marks a register wired
to zero; ``insn_facts_regfile_reader()`` gives one that no single place in
the state holds (the x86 flags) a function that reads it;
``insn_facts_regfile_model()`` gives one that not every CPU model has a
function that says how many of its bytes this CPU has; and
``insn_facts_regfile_numbered()`` serves the system registers a target keeps
in a table of its own.

One declaration serves the walk over the operations, the values an execution
delivers, the register enumeration and the register files that travel with
events.

The walk over the operations
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``insn_facts_finish()`` runs at each instruction boundary of a translation
over the TCG operations of the instruction just translated.  It follows which
registers and which loads each temporary carries, and fills the dependency
map: a load from a declared offset names a register, a guest load opens a
load position, arithmetic joins its inputs, a guest store closes a store
position, and a store to a declared offset gives a destination its
dependencies.  Where an instruction stores to one destination more than once,
the destination depends on what every store carried, since a label or a
branch between them can make either the last; a store that covers the whole
destination, with no label or branch since the first, replaces what came
before it.  ``pop %rsp`` moves the stack pointer past the word and then
writes the word over it, and its stack pointer depends on the load alone.
The positions stated for helpers come after the walk's own.

The walk also checks the statement.  A register the operations read or write
and the statement does not name, a register whose value cannot be delivered
and an instruction with no word are statement gaps.  ``refuse_gap()`` prints
the target, the decode site, the register and the PC, and aborts: the
emulator and the statement disagree about the instruction, and no trace is
made from it.  Three cases are exempt: the read that merges a partial write,
a read whose value nothing uses, and the write of the PC that ends a
translation block.  A stated register the operations never touch is kept.

Decode without execution
~~~~~~~~~~~~~~~~~~~~~~~~

``qemu_plugin_decode_at()`` runs the target's own translator over the address
(``decode_block()`` in ``accel/tcg/insn-facts.c``) and discards the host
code.  A page is read only where a fetch at the vCPU's privilege would reach
it (``insn_facts_code_page()``, ``plugin_fetch_page()``), and the vCPU's TLB
and translations are left as they were.

The per-target tables
~~~~~~~~~~~~~~~~~~~~~

What a decode site states is written in tables beside the translator, one row
per site, tab-separated, with ``#`` starting a comment line.

``insn-facts-words.tsv``
   Site, then the generic word.  Words separated by commas carry tests, and
   the first whose tests hold is stated.  Rows of ``target/riscv``,
   ``target/i386`` and ``target/mips``:

   .. code-block:: text

      trans_addi	int.add
      decode_group9.cmpxchg16b#0:CMPXCHG16B	atomic.cas
      micromips_translate.c.inc:decode_micromips32_opc:POOL32A/LSA	int.addr

``insn-facts-implicit.tsv``
   Site, registers read, registers written, and the writability decisions.
   A cell is ``ROLE:NAME`` with an optional extent in bytes, mark and test;
   ``@field`` names a field of the encoding.  ``none`` is stated, never left
   out.  Rows of ``target/riscv``, ``target/arm`` and ``target/i386``:

   .. code-block:: text

      trans_ecall	none	GPR:a0?user	none
      trans_ADC	GPR:@rn,GPR:@rm,FLAGS:nzcv	GPR:@rd/4<<@sf	none
      opcodes_0F38_F0toFF#8:ANDN	none	FLAGS:eflags/8	none

   The last column says of each system register the row names whether
   software can write it at any time (``source``) or not (``fixed``), with
   the reason.  A fixed register is no source of an instruction that reads
   it.

``insn-facts-lanes.tsv``
   For ``target/arm`` and ``target/mips``: site, bytes of an element of the
   vector sources, bytes of an element of the destinations, whether the
   operation works lane by lane, the sources with an element size of their
   own, and, where the encoding selects lanes, the lanes selected.  ``x``
   says an operand is one element.  Rows of ``target/arm`` and
   ``target/mips``:

   .. code-block:: text

      trans_SHA512H2	8	8	0	none	rn=0:0:1
      trans_FNEG_s	x	x	1	none
      trans_FLOG2	1<<@df	1<<@df	1	none

   RISC-V and x86 take the element size from state or from the decode table's
   operand types, and state the geometry in their translators.

``python3 scripts/decodetree.py --help`` prints the grammar of all three.

From table to statement
~~~~~~~~~~~~~~~~~~~~~~~

``scripts/decodetree.py``
   For sites that are ``trans_*`` functions: every site of
   ``target/riscv``, the A64, SVE and SME decoders of ``target/arm``
   (``target/arm/tcg/meson.build``), and the ``rel6.decode``,
   ``msa.decode`` and ``vr54xx.decode`` decoders of ``target/mips``.  The
   options ``--insn-facts-words``, ``--insn-facts-implicit``,
   ``--insn-facts-lanes`` and ``--insn-facts-scope`` name the tables and the
   decode files whose sites they may hold.  The generated decoder states the
   operands before it calls a ``trans_*`` function and the word when the
   function accepts.  Generation fails for a pattern without a row and for a
   row without a pattern.  Without the options the output is upstream's.

``contrib/plugins/champsim_tracer/tools/x86_facts_gen.py``
   For x86, whose decoder is a set of C tables and two opcode switches.  It
   writes ``insn-facts-x86.c.inc``, which ``target/i386/tcg/translate.c``
   includes.  A site is ``table#index:NAME``; each table row of
   ``target/i386/tcg/decode-new.c.inc`` carries its site number by its source
   line, and an arm of a legacy switch states its own at
   ``X86_FACTS_ARM()``.  A test in a cell is a code generator's name, the
   build's mode, or an outcome the translator raises with
   ``x86_facts_outcome()``.  The word ``undefined`` alone marks a site that
   hands the encoding on.

``contrib/plugins/champsim_tracer/tools/mips_facts_gen.py``
   For the arms of the MIPS opcode switches.  It writes
   ``insn-facts-mips.c.inc``, included by ``target/mips/tcg/translate.c`` and
   ``target/mips/tcg/mxu_translate.c``.  A site is
   ``FILE:FUNCTION:LABELS``, and the arm states its row at
   ``MIPS_FACTS_ARM()``, where ``@NAME`` in a cell is a variable in scope.

Two build steps check the tables, for all four targets, whenever the plugin
is built.  ``tools/sites_check.py`` enumerates the decode sites from the
translators' sources and fails when a site has no row, when a row names no
site, and when there is nothing to check.  ``tools/vocab_check.py`` fails
when a word of ``insn-facts-words.tsv`` has no row in the tracer's
vocabulary.  :doc:`extending` describes adding an instruction.

The translators
~~~~~~~~~~~~~~~

The tables state the word and the operands an encoding names.  A translator
adds in C what its decode computes:

* the branch kind and target, at the translator's own branch emitters;
* helper accesses and what a helper's result depends on;
* the geometry of vector operands whose element or count is state.

A vector load or store states as many positions as it may make accesses, and
a template has room for 255 of a direction (:ref:`limits-bounds`).  One that
can make more states none, and no lane, never fewer than it can make.  RISC-V
counts by the most elements any ``vtype`` allows at the CPU's ``VLEN``
(``FactsVec.unplaced`` in ``target/riscv/translate.c``).  AArch64 counts by
the longest vector the CPU can be given and, where that does not fit, by the
lengths in force at the translation (``facts_zpositions()`` in
``target/arm/tcg/translate-a64.c``).  An x86 task switch states every access it
may make (``x86_facts_task()`` in ``target/i386/tcg/emit.c.inc``): the
registers it saves in the state segment of the task it leaves and loads from
the other's, the busy bit of each task's descriptor, the link back, and the
seven descriptor loads behind them.  The helper makes those accesses where
the plugin is told of them (``switch_tss_ra()`` in
``target/i386/tcg/seg_helper.c``).

In ``target/arm`` this is in ``translate-a64.c``, ``translate-sve.c`` and
``translate-sme.c`` under ``target/arm/tcg``; in ``target/i386`` in
``translate.c`` and ``emit.c.inc``; in ``target/mips`` in ``translate.c``,
``msa_translate.c`` and ``mxu_translate.c``; in ``target/riscv`` in
``translate.c`` and the ``trans_*.c.inc`` files under
``target/riscv/insn_trans``.

Several decoders keep decoding past a check that raises an exception.  An
instruction the CPU has and that traps for the state it runs in (a disabled
FPU, a privilege) is stated in full, as the instruction it is, and the code
after the raise never runs: ``state_trap`` on Arm, ``gen_NM_exception()`` and
``check_cpl0()`` on x86, ``gen_reserved_in_state()`` on MIPS.

``contrib/plugins/champsim_tracer/tools/cst_referee.py`` compares the result
with other decoders, offline and from a finished trace.  It is the only file
of the tree that uses Capstone for the tracer; neither QEMU nor the plugin
links or calls it.

.. _qemu-mod-delivery:

Execution delivery
------------------

The pending record
~~~~~~~~~~~~~~~~~~

``qemu_plugin_register_after_insn_cb()`` makes a ``struct qemu_plugin_after``
(``include/qemu/plugin.h``): the callback, the PC after the instruction, its
kind and mark, where each destination's value is read, the lanes the encoding
fixes, and which load positions feed which destination.  The facts themselves
are served in the translation callback only, so the record copies what a
delivery needs.

The translated code arms the record as the instruction starts, by storing its
address in ``CPUState::plugin_after`` (``gen_arm_after()`` in
``accel/tcg/plugin-gen.c``).  Whichever delivery point is reached first
disarms it, so one execution has one delivery.

A record belongs to the translation it was made for and is freed when
translations are flushed.  A system call in user mode is served between two
translation blocks, while another thread may ask for a flush.  The storage of
the records is therefore reference-counted: a record knows the array it is
kept in, a vCPU that leaves the execution loop with a record still owed holds
a reference to that array, and a flush drops only the table's own.

Delivery points
~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Point
     - Which instructions
   * - ``gen_after_insn()``, at the instruction's end
     - An instruction that does not leave the block, and a MIPS branch whose
       delay slot follows.
   * - ``plugin_gen_before_exit()``, called by ``tcg_gen_exit_tb()``,
       ``tcg_gen_goto_tb()`` and ``tcg_gen_lookup_and_goto_ptr()``
     - The instruction that ends the block, with its outcome.  A conditional
       branch emits two exits and runs one.
   * - ``plugin_deliver_raise()``, from ``cpu_exec_longjmp_cleanup()``
     - An instruction that left by an exception.
   * - ``plugin_trap_entered()``
     - A trap instruction of a system-mode guest, which retires into its
       handler.
   * - ``plugin_syscall_completed()``
     - A system call the emulator serves itself.
   * - ``plugin_after_at_exit()``
     - An instruction still pending when its block returned to the loop.

All are in ``accel/tcg/plugin-gen.c``, ``tcg/tcg-op.c`` and
``accel/tcg/cpu-exec.c``.  A vCPU whose level delivers little is *quiet*, and
the translated code itself skips and counts an unmarked instruction there
without a call.

The PC of a chained exit is a constant the block never stores.
``insn_facts_exit_pc()`` finds it among the operations after the
``goto_tb``, and an exit whose PC cannot be told aborts the translation.  A
branch whose two sides are one address still reports the side it took:
``plugin_gen_taken_side()`` marks it.

The two forms of a block
~~~~~~~~~~~~~~~~~~~~~~~~

A block is translated in two forms, told apart by ``CF_PLUGIN_QUIET`` among
its flags, and ``curr_cflags()`` asks for the one that fits the vCPU as it
is.  The loud form tests at the end of each unmarked instruction whether its
vCPU is quiet.  The quiet form makes that test once, ahead of each run of
instructions inside which nothing can turn the vCPU loud
(``insn_untested()``): an instruction with a lane rule, a helper call or a
callback of its own ends a run.  Inside a run an instruction is counted with
no test, and no memory callback is called for it.

A vCPU found loud at a run's test leaves the block there.
``helper_plugin_loud()`` puts its state at the run's first instruction and
asks the execution loop for the loud form of the instructions the block has
yet to run.  That form is marked ``CF_PLUGIN_ENTERED`` and takes no
block-entry callback (``tb_entry_made()`` in ``plugins/api.c``), since the
entry was made where the vCPU entered the block; no interrupt is taken ahead
of it, and it chains to no block.  Where it comes out shorter than it was
asked for, the rest is asked for in the same way
(``plugin_entered_rest()``).

The execution loop chains no block to one of the other form.  A vCPU that
turns quiet asks the chain it is in to end (``plugin_after_requiet()``); one
that turns loud asks nothing, since a quiet form tests ahead of what it leaves
untested.  A wrong-path step's block is of the loud form, and under
``-icount`` there is the loud form alone.

Values, lanes and iterations
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``plugin_after_make()`` reads each destination from the state at its declared
offset or through its reader.  x86 flags go through ``cc_op`` first.  The
active lanes start from what the encoding fixes; where the translator stated
a rule with ``plugin_gen_lanes()``, the target's ``active_lanes`` hook fills
them from the state the instruction ran with: the governing predicate on Arm,
the mask register and vector length on RISC-V, the mask operand on x86.  They
are read as the instruction starts, since it may overwrite its own mask.

A repeated string instruction and an AArch64 memory copy or set make one
iteration per execution while a plugin is loaded: ``do_gen_rep()`` in
``target/i386/tcg/translate.c`` ends the block after each, and the helpers in
``target/arm/tcg/helper-a64.c`` take a step limit (``mops_most()``).  Each
iteration is one delivery of kind ``KIND_SELFLOOP``, and ``taken`` says
whether another follows.

An instruction that raises
~~~~~~~~~~~~~~~~~~~~~~~~~~

The target's ``exception_class`` hook says how the instruction left: to be
executed again, into its own trap, or, with a negative answer, complete.  The
emulator's own reasons for abandoning an attempt (an atomic step, a
recompile) are reported as a raise to be executed again, so what the
abandoned attempt reported is not counted twice.  ``plugin_attempt()``
records the faulting access where it is found: in each target's MMU code, at a
guest's own watchpoint (``accel/tcg/watchpoint.c``) and, in user mode, in the
host's signal handler (``linux-user/signal.c``).

System calls the emulator serves
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

In user mode the host serves the call.  ``plugin_syscall_begins()`` takes a
snapshot of the declared registers before it, and
``plugin_syscall_completed()``, called by each ``cpu_loop.c`` of
``linux-user`` once the results are written, delivers the instruction with
every register the call changed.  The same pair serves semihosting and PSCI
calls (``semihosting/arm-compat-semi.c``, ``target/arm/tcg/psci.c``,
``target/mips/tcg/system/mips-semi.c``).

Memory accesses
~~~~~~~~~~~~~~~

Upstream reports an access per operation of the emulator.  The changes make
it one per access of the architecture:

* ``plugin_gen_address_only()`` reports the address of a prefetch or of a
  maintenance operation, with no datum;
* ``plugin_gen_access()`` reports an area a helper moves (a register-state
  save, a block zero) once, with its size;
* ``plugin_gen_store_unless()`` reports a store-exclusive's store only when
  it succeeded;
* ``plugin_gen_load_of()`` reports a load the operations perform otherwise;
* ``qemu_plugin_mem_hold()`` keeps the reports of an access made in pieces
  until all of it is known not to fault.

A memory callback runs only while the vCPU's level is
``QEMU_PLUGIN_AFTER_ALL``.  Bits of the ``qemu_plugin_meminfo_t`` say which
form an access has
(``QEMU_PLUGIN_MEMINFO_ADDRESS_ONLY``, ``QEMU_PLUGIN_MEMINFO_STATED``,
``QEMU_PLUGIN_MEMINFO_AREA``, ``QEMU_PLUGIN_MEMINFO_HELD``).

.. _qemu-mod-events:

Events
------

Each vCPU has a queue (``plugin_event_queue()`` in ``plugins/api.c``).  Its
one producer and one consumer are the vCPU's own thread, and it grows as
needed.  An event is stamped when it is made with the vCPU, the privilege and
the address-space root in force after it.  An event the instruction in flight
causes waits until that instruction's own delivery is made
(``cpu_plugin_event_follow()``), so the order a plugin drains is the
machine's.  An event waiting to be drained makes the next instruction's
delivery owed at every level.

A handler whose first instruction cannot be fetched is entered again with no
instruction between, so no delivery comes at which the entry queued would be
drained.  Where a fetch raises with an exception's or an interrupt's entry
last in the queue, ``plugin_deliver_raise()`` calls the callbacks registered
with ``qemu_plugin_register_vcpu_events_waiting_cb()``, on the vCPU's own
thread and outside a session, and a plugin drains there.  The queue of a
guest that takes fault after fault this way stays as short as one delivery.

.. code-block:: c

   void qemu_plugin_register_vcpu_events_waiting_cb(
       qemu_plugin_id_t id, qemu_plugin_vcpu_simple_cb_t cb);

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Event
     - What it carries
   * - ``EVENT_EXC_ENTER``
     - A synchronous exception entered its handler: ``RAISE_REEXEC`` or
       ``RAISE_TRAP``, the PC it resumes at, the user stack pointer when it
       came from user privilege, the register file departed and the registers
       the delivery changed.
   * - ``EVENT_EXC_RETURN``
     - An exception-return instruction completed: its target, the user stack
       pointer when it went to user privilege, and the register file.
   * - ``EVENT_INT_ENTER``
     - An asynchronous interrupt was taken: as an exception's entry, with the
       PC departed.
   * - ``EVENT_AS_CHANGE``
     - A write changed the address space in force; the root's value.
   * - ``EVENT_THREAD_CREATE``, ``EVENT_THREAD_EXIT``
     - User mode: a thread starts, with its register file, or ends.
   * - ``EVENT_SIGNAL``, ``EVENT_SIGRETURN``
     - User mode: a signal was delivered, or its frame restored: the target
       and every register the emulated OS changed.

``EventType`` also has ``EVENT_EXEC``, which no part of the emulator
produces.

Producers
~~~~~~~~~

A target calls ``plugin_exc_departs()`` as it begins to deliver an exception
and ``plugin_exc_entered()`` when the handler's state is in place, then
``plugin_exc_return()`` and ``plugin_as_change()`` where those happen
(``plugins/api-system.c``).

.. list-table::
   :header-rows: 1
   :widths: 14 32 28 26

   * - Target
     - Exception and interrupt entry
     - Exception return
     - Root
   * - x86
     - ``x86_cpu_do_interrupt()``, ``x86_cpu_exec_interrupt()``,
       ``helper_syscall()``, ``helper_sysenter()``, ``helper_vmrun()``
     - ``x86_exc_returned()``, ``helper_rsm()``
     - ``x86_root_was()``
   * - AArch64
     - ``arm_cpu_do_interrupt()``, with ``arm_excp_is_async()``
     - ``exception_return`` in ``helper-a64.c``
     - ``arm_plugin_root_was()``
   * - RISC-V
     - ``riscv_cpu_do_interrupt()``, ``riscv_do_nmi()``
     - ``helper_sret()``, ``helper_mret()``, ``helper_mnret()``
     - ``riscv_root_governs()``
   * - MIPS
     - ``mips_cpu_do_interrupt()``
     - ``exception_return()``, ``helper_deret()``
     - ``helper_mtc0_pwctl()``, ``helper_plugin_pwbase_written()``

No event tells a thread switch.  A kernel goes from one thread to the next by
loading the stack pointer, which is an instruction like any other: the plugin
sees it in the instruction's own decode statement and its ``after`` delivery,
and reads the stack pointer ahead of it with the stock
``qemu_plugin_register_vcpu_insn_exec_cb()``
(:doc:`architecture`, "Threads in system mode").

In user mode ``linux-user/signal.c`` produces the signal event,
``linux-user/syscall.c`` the thread events, and the ``signal.c`` or
``cpu_loop.c`` of each ISA the return from a signal.  A call into the x86
vsyscall page, which the emulated OS answers with no instruction executed, is
told as ``EVENT_SIGRETURN`` too.

.. _qemu-mod-hooks:

State view and target hooks
---------------------------

The state view and the deliveries ask the target through ``TCGCPUOps``
(``include/accel/tcg/cpu-ops.h``):

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Hook
     - What it answers
   * - ``plugin_state``
     - Privilege, root, whether the root is programmed, whether translation
       is on; a sentence where the core has no root register.
   * - ``plugin_context``
     - The PC the vCPU would resume at, its thread pointer and its stack
       pointer.
   * - ``vaddr_is_kernel``
     - The split of the virtual address space.
   * - ``probe_translate``, ``probe_translate_idx``
     - One walk of the page tables in force for a fetch or a load, at a
       privilege or at an MMU index, that sets no accessed bit, installs no
       TLB entry and raises nothing.
   * - ``debug_translate``
     - The page a debugger's look finds when it is made as from a privilege
       under the one in force: the same walk, stopped by no permission, no
       privilege and no accessed flag.  The tracer's own read asks it of
       every lower privilege before it looks from the level in force, so
       that a monitor, a hypervisor or RISC-V's machine mode reads the
       program it was called from and not its own regime.  Arm, RISC-V and
       MIPS supply it; x86's privilege levels share one translation.
   * - ``walk_page_tables``
     - Every leaf of the tables at a root.
   * - ``syscall_vector``
     - Where a trap goes from the present state, or the PC an exception
       return restores.
   * - ``exception_class``
     - How the instruction in flight left.
   * - ``active_lanes``
     - The active lanes of each vector operand.
   * - ``spec_slot_branch``
     - MIPS: where a branch goes whose delay slot raised in a session.
   * - ``spec_clock_resync``
     - What a target owes its clocks when the virtual clock goes on.

``plugins/api-system.c`` wraps them.  In user mode ``plugins/api-user.c``
answers with constants (user privilege, translation on, root 0) and takes
``qemu_plugin_fetchable()`` and the mappings from the guest's page flags
(``plugin_walk_user_mappings()`` in ``accel/tcg/user-exec.c``).

What each target answers for the root in force:

* **x86** (``x86_plugin_state()``, ``target/i386/tcg/tcg-cpu.c``): the base
  in ``CR3`` without the PCID; always programmed; translation is on with
  ``CR0.PG``.
* **AArch64** (``arm_plugin_state()``, ``target/arm/ptw.c``): the
  ``TTBR0`` of the regime in force and its ``SCTLR`` enable.
* **RISC-V** (``riscv_plugin_state()``, ``target/riscv/tcg/tcg-cpu.c``): the
  table ``satp`` names; programmed where its mode is not bare or the hart is
  in M-mode; translation is on outside M-mode where the mode is not bare.
* **MIPS** (``mips_plugin_state()``, ``target/mips/cpu.c``): ``PWBase``,
  while the hardware page walker is enabled in ``PWCtl``.  A core without a
  walker reports that it has no root register.

``qemu_plugin_read_memory_vaddr()`` is a debugger's read.  In system mode
(``plugin_read_guest()``) it reads RAM and ROM only, and restrictions the
guest places on its own privileged code do not apply to it: Arm's PAN and
the access flag (``ptw_is_checked()`` in ``target/arm/ptw.c``) and RISC-V's
``SUM``.  It tries the translations a fetch at each privilege uses before
the plain debug lookup, so code mapped for user privilege is read from the
kernel.

.. _qemu-mod-session:

The wrong-path session
----------------------

A session runs the guest's own code from a PC as a mispredicting processor
would before the squash, and leaves the machine as it was.  It is opened by a
vCPU's thread in a callback of its own execution; other vCPUs keep running.
A vCPU has one session at a time.

``qemu_plugin_spec_begin()``
   Returns ``NULL`` where address translation is off and where a session is
   already open.  Otherwise it saves the state and opens the session.  Behind
   a system call or an exception return the session starts from the state the
   instruction began in, kept by the ``plugin_spec_keep`` helper, so it runs
   at the privilege of the block it follows.

``qemu_plugin_spec_set_pc()``
   Sets where the session fetches next.

``qemu_plugin_spec_exec_block()``
   Runs until an instruction that ends a block retires, delivering each
   instruction as on the correct path, and returns a ``Result``: how many
   were delivered, and ``ended_by``:

   * ``SPEC_END_TERMINATOR``: the block ended;
   * ``SPEC_END_IFETCH_FAULT``: the next fetch faults;
   * ``SPEC_END_LIMIT``: ``limit`` instructions ran and the block has not
     ended;
   * ``SPEC_END_RERUN``: the code buffer was full.  The caller ends the
     session and runs it again.

``qemu_plugin_spec_end()``
   Restores the state and closes the session.

The implementation is in ``accel/tcg/cpu-exec.c``, with the store buffer in
``accel/tcg/plugin-spec.c`` and the per-vCPU fields in
``include/hw/core/cpu.h``.  ``cpu_plugin_spec_mode()`` is the test every gate
makes.

Save and restore
~~~~~~~~~~~~~~~~

``cpu_plugin_state_save()`` copies ``CPUArchState`` up to its
``end_reset_fields`` marker and ``cpu_plugin_state_restore()`` puts it back.
What the surrounding execution keeps beside the architectural state (the
exception index, the lanes, the reports held back) is saved by
``spec_outer_save()``.  A register kept past the marker is protected at its
writer.

``spec_open()`` and ``spec_close()`` hold the big QEMU lock, so a change of an
interrupt line from outside is either in the snapshot or set aside:
``cpu_plugin_spec_defer_line()`` queues a change another thread makes while a
session is open, and ``spec_lines_replay()`` makes it again at the end.

Steps
~~~~~

``cpu_plugin_exec_tb()`` runs one instruction per step, in a translation
block of its own with the flags of ``spec_cflags()``: ``CF_FORCE_SLOW``, no
chaining, no interrupt check and no instruction counting.  The block is
looked up by the physical page the PC translates to, never through the
vCPU's jump cache.  An atomic operation the emulator cannot perform in
parallel is made again as a serial step.

Loads and stores
~~~~~~~~~~~~~~~~

``CF_FORCE_SLOW`` makes the host backend branch to the slow path at every
access (``prepare_host_addr()`` in ``tcg/i386/tcg-target.c.inc``).  The
x86 host backend is the only one that honours the flag; in system mode the TLB
entries a session installs carry ``TLB_FORCE_SLOW`` besides.  The slow paths of
``accel/tcg/cputlb.c`` and ``accel/tcg/user-exec.c`` then go to the store
buffer, a table of 64-byte lines with a map of the bytes written:

* ``spec_store()`` writes a store to it;
* ``spec_load()`` overlays its bytes on what memory holds, so a later load
  of the session sees an earlier store.  An instruction fetch reads memory;
* ``spec_atomic()`` hands an atomic operation a line filled from memory.

``probe_access()`` and ``tlb_vaddr_to_host()`` give a helper no host pointer
in a session, so a helper that moves memory in bulk goes byte by byte through
the same paths.

The buffer has no limit of its own; the caller's instruction budget bounds
it.

Reads a session does not make
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A load from a device or from a page that does not translate, and a read that
draws entropy or acknowledges an interrupt, is not made.  The instruction
gets a stand-in, which is zero for a load; ``spec_loaded()`` marks its load
position absent, and the delivery's ``absent`` names every destination the
position feeds.

Raises, system calls and returns
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

An instruction that would raise is delivered with ``raised`` set
(``spec_deliver_raise()``), no handler runs and no signal is queued, and the
session goes on at the next instruction.  A fetch that faults ends the block.
Where a MIPS delay slot raises, ``spec_slot_branch`` completes its branch.

A system call, a trap and an exception return perform nothing.  In system
mode the target helper asks ``syscall_vector`` where the instruction goes and
the block ends there; whether that address can be fetched at the session's
privilege is the plugin's question to ``qemu_plugin_fetchable()``.  In user
mode the outcome has no target, and ``do_syscall()`` refuses a call that
reaches it with an error report.

The code buffer
~~~~~~~~~~~~~~~

A flush cannot be made while the block the session runs within is still
executing.  Each region of the code buffer keeps its last quarter in reserve
(``tcg_region_spec_reserve()`` in ``tcg/region.c``).  When a session's
translation finds the buffer full, ``plugin_spec_overflow()`` opens the
reserve, asks for a flush at the vCPU's next block boundary and ends the block
with ``SPEC_END_RERUN``; the session run again translates into the reserve.  A
reserve that is too small in its turn ends the run with a message that asks
for a larger ``tb-size``.

.. _qemu-mod-containment:

What keeps a session from the machine
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

A write to a register the snapshot covers takes effect for the session's
younger instructions and is rolled back.  Each gate below withholds the rest:
the part of an operation that reaches past the snapshot.

.. list-table::
   :header-rows: 1
   :widths: 12 36 52

   * - Target
     - What could leak
     - Gate and file
   * - All
     - A store or an atomic operation reaches memory
     - ``spec_store()``, ``spec_atomic()`` from the slow paths of
       ``accel/tcg/cputlb.c`` and ``accel/tcg/user-exec.c``
   * - All
     - The inline fast path of a load or store bypasses the slow path
     - ``CF_FORCE_SLOW`` in ``tcg/i386/tcg-target.c.inc``
   * - All
     - A helper writes through a host pointer
     - ``probe_access()``, ``probe_access_flags()``,
       ``tlb_vaddr_to_host()`` in ``accel/tcg/cputlb.c`` and
       ``accel/tcg/user-exec.c``
   * - All
     - A device is read or written
     - ``spec_data()`` in ``accel/tcg/cputlb.c``
   * - All
     - A TLB entry survives, or one of the correct path is lost
     - ``tlb_plugin_spec_open()``, which gives the session tables of its own,
       and ``tlb_plugin_spec_invalidate()``; a flush for every vCPU stays in
       the session's tables (``accel/tcg/cputlb.c``)
   * - All
     - The jump cache of the correct path is changed
     - ``tlb_spec_keeps_jmp_cache()`` in ``accel/tcg/cputlb.c``
   * - All
     - A watchpoint fires
     - ``mmu_watch_or_dirty()`` in ``accel/tcg/cputlb.c``
   * - All
     - An event is queued
     - ``plugin_event_queue()`` in ``plugins/api.c``
   * - All
     - A deadline is served, or the clock moves
     - ``qemu_clock_plugin_stall_set()``, ``cpu_plugin_vclock_pause()``
       (:ref:`qemu-mod-time`)
   * - User mode
     - The host serves a system call
     - The barrier in ``do_syscall()``, ``linux-user/syscall.c``
   * - User mode
     - A fault becomes a guest signal
     - ``cpu_loop_exit_sigsegv()``, ``cpu_loop_exit_sigbus()``,
       ``host_sigbus_handler()`` in ``linux-user/signal.c``
   * - User mode
     - A time read moves the process's counter
     - ``cpu_plugin_user_det_ticks()`` in ``accel/tcg/cpu-exec-common.c``
   * - x86
     - An exception is raised, or a double or triple fault taken
     - ``spec_raise()`` in ``target/i386/tcg/excp_helper.c``
   * - x86
     - Port I/O
     - ``helper_outb()``, ``helper_inb()`` and their kin in
       ``target/i386/tcg/system/misc_helper.c``
   * - x86
     - A write of ``CR0``, ``CR3``, ``CR4``, ``CR8``, ``EFER`` or ``PKRS``
       changes the mode, the TLB or the APIC
     - ``spec_write_cr()``, ``x86_spec_write()`` and ``x86_spec_read()``: the
       value is kept for the session's own reads (``target/i386/cpu.h``,
       ``misc_helper.c``)
   * - x86
     - A model-specific register kept past the snapshot, or a device's (MTRR,
       machine-check banks, APIC base, x2APIC)
     - ``spec_msr_unwritten()`` in ``misc_helper.c``
   * - x86
     - A segment load changes the mode the session runs in
     - ``cpu_x86_load_seg_cache()`` in ``target/i386/cpu.h``;
       ``x86_cpu_set_pc()`` in ``target/i386/cpu.c``
   * - x86
     - A far transfer, ``SYSCALL``, ``SYSENTER``, ``IRET`` or their returns
       change privilege, stack or task
     - ``x86_spec_redirect()``, ``spec_gate()``, ``spec_iret()``,
       ``spec_task()`` in ``target/i386/tcg/seg_helper.c``;
       ``helper_syscall()`` in ``target/i386/tcg/system/seg_helper.c``.
       A user-mode session reads its gate with the memory callbacks held
       (``spec_gate_user()``): the table is the emulator's own
   * - x86
     - ``VMRUN``, ``RSM`` and an intercept enter another world
     - ``x86_spec_refused()`` in ``seg_helper.c``; ``cpu_vmexit()`` in
       ``target/i386/tcg/system/svm_helper.c``
   * - x86
     - Accessed and dirty bits are written to a page table
     - ``ptw_setl()`` in ``target/i386/tcg/system/excp_helper.c``
   * - x86
     - A debug register arms a breakpoint
     - ``helper_set_dr()`` in ``target/i386/tcg/system/bpt_helper.c``
   * - x86
     - The FPU error line rises
     - ``fpu_check_raise_ferr_irq()`` in
       ``target/i386/tcg/system/fpu_helper.c``
   * - x86
     - ``HLT`` halts the vCPU
     - ``helper_hlt()`` in ``misc_helper.c``
   * - x86
     - ``RDRAND`` draws entropy
     - ``helper_rdrand()`` in ``target/i386/tcg/int_helper.c`` (absent)
   * - AArch64
     - A system register with a device behind it is written or read
     - ``spec_cp_reg_withheld()``, ``spec_cp_reg_absent()`` in
       ``target/arm/tcg/op_helper.c``
   * - AArch64
     - A trap instruction is taken; ``WFI`` halts
     - ``spec_trap_redirect()`` and the wait helpers in ``op_helper.c``
   * - AArch64
     - ``ERET`` changes the exception level
     - ``exception_return`` in ``target/arm/tcg/helper-a64.c``
   * - AArch64
     - A virtual interrupt or the timer line changes
     - ``arm_virq_request_follows()`` in ``target/arm/cpu.c``;
       ``gt_update_irq()``, ``gt_recalc_timer()``, ``pmu_update_irq()`` in
       ``target/arm/helper.c``
   * - AArch64
     - Watchpoints and breakpoints are armed
     - ``hw_watchpoint_update()``, ``hw_breakpoint_update()`` in
       ``target/arm/debug_helper.c``
   * - AArch64
     - Protection-region registers kept past the snapshot
     - ``pmsa_spec_withheld()`` in ``target/arm/helper.c``
   * - AArch64
     - The walker updates a descriptor
     - ``arm_casq_ptw()`` in ``target/arm/ptw.c``
   * - AArch64
     - Allocation tags are written
     - ``allocation_tag_mem_probe()`` in ``target/arm/tcg/mte_helper.c``
   * - AArch64
     - ``RNDR`` draws entropy
     - ``rndr_readfn()`` in ``target/arm/helper.c`` (absent)
   * - RISC-V
     - An interrupt line follows a write of a pending bit
     - ``riscv_cpu_interrupt()`` in ``target/riscv/cpu_helper.c``
   * - RISC-V
     - Accessed and dirty bits are written to a page table
     - ``get_physical_address()`` in ``cpu_helper.c``
   * - RISC-V
     - A write of ``satp`` changes translation
     - ``write_xatp()``, ``read_xatp()`` in ``target/riscv/csr.c``
   * - RISC-V
     - An interrupt is claimed; ``seed`` draws entropy
     - ``aia_ireg_rmw()``, ``rmw_seed()`` in ``csr.c`` (absent)
   * - RISC-V
     - ``ECALL``, ``SRET``, ``MRET`` and ``MNRET`` change privilege; ``WFI``
       halts
     - ``helper_raise_exception()``, ``helper_sret()``, ``helper_mret()``,
       ``helper_mnret()``, ``helper_wfi()`` in ``target/riscv/op_helper.c``
   * - RISC-V
     - The timer comparator or a counter's overflow timer moves
     - ``riscv_timer_write_timecmp()`` in ``target/riscv/time_helper.c``;
       ``riscv_pmu_setup_timer()`` in ``target/riscv/pmu.c``
   * - MIPS
     - An exception is raised
     - ``do_raise_exception_err()`` in ``target/mips/tcg/exception.c``
   * - MIPS
     - ``ERET`` and ``DERET`` change the mode
     - ``spec_returns()`` in
       ``target/mips/tcg/system/special_helper.c``
   * - MIPS
     - The software-managed TLB is written
     - ``spec_keeps_tlb()`` in ``target/mips/tcg/system/tlb_helper.c``
   * - MIPS
     - A write of the walker's registers changes translation
     - ``spec_pw_hold()`` in ``target/mips/tcg/system/cp0_helper.c`` and
       ``spec_pw_swap()`` in ``tlb_helper.c``
   * - MIPS
     - The Count/Compare timer is moved
     - ``cpu_mips_timer_update()`` in ``target/mips/system/cp0_timer.c``
   * - MIPS
     - An interrupt line follows a write of ``Cause``
     - ``cpu_mips_irq_request()`` in ``hw/mips/mips_int.c``
   * - MIPS
     - ``Random`` advances the emulator's generator
     - ``helper_mfc0_random()`` in ``cp0_helper.c`` (absent)
   * - MIPS
     - ``WAIT`` halts; a firmware call is served
     - ``helper_wait()`` in ``exception.c``; ``helper_pmon()`` in
       ``target/mips/tcg/op_helper.c``

An interrupt line another thread changes while a session is open is deferred
in ``arm_cpu_set_irq()``, ``cpu_mips_irq_request()``,
``riscv_cpu_set_irq()`` and ``riscv_cpu_update_mip()``.

.. _qemu-mod-time:

Time
----

A plugin is no part of the machine, and its work must not appear in guest
time.  This section concerns system mode; a user-mode guest's time is in
:ref:`qemu-mod-user-pins`.

Holding the clock
~~~~~~~~~~~~~~~~~

``cpu_plugin_vclock_pause()`` and ``cpu_plugin_vclock_resume()``
(``accel/tcg/cpu-exec.c``) hold the virtual clock still around the translation
callback, the callbacks at a block's entry and at an instruction, memory
callbacks, deliveries, the making of events and the lifecycle callbacks, and
from the beginning of a session to its end.  The holds nest per vCPU.
``cpu_ticks_plugin_freeze()`` and ``cpu_ticks_plugin_thaw()``
(``system/cpu-timers.c``) stop the machine's clock and tick counter with the
first hold of any vCPU and let them go on with the last.  The run state's own
stop is kept apart: a hold never starts a clock that ``vm_stop`` has stopped.

A vCPU whose every instruction is delivered holds the clock through its
translated code, not from one delivery to the next.  Carrying an instruction
to a plugin costs the host many times what the instruction does, and a clock
left to run between deliveries would run far ahead of the guest's
instructions.  A block that carries a delivery tests at its entry, in two
loads, whether its vCPU has every instruction delivered or holds the clock
yet, and calls ``helper_plugin_turn()`` (``accel/tcg/cpu-exec.c``) if so.
The first such block takes the hold, as the first level of the vCPU's nest.
Each later one lets the clock run for the length of one call
(``cpu_ticks_plugin_turn()``), so a block of delivered code costs the guest
one turn, whatever its instructions cost the host.
``cpu_plugin_vclock_block_leave()`` ends the hold where the vCPU returns from
translated code to its loop and where a raise lands: what the loop does
between blocks is timed as it is with no plugin, and a vCPU that waits, halts
or idles holds nothing.  A block entered inside a dispatch is a session's and
turns nothing.  ``system/cpu-timers.c`` counts the vCPUs inside such code and
those of them at a turn (``cpu_ticks_plugin_block()``).  The clock runs while
no dispatch holds it and either no vCPU is inside such code or one of them is
at its turn, so one vCPU's turn is guest time for every vCPU.  A dispatch
made from delivered code holds the clock as any other does, with a hold of
its own above the code's: no turn of another vCPU runs the clock under a
dispatch, nor under the session inside one.

The hold of a translation runs on past its callback.  ``plugin_gen_tb_end()``
(``accel/tcg/plugin-gen.c``) takes it ahead of the callback, where the plugins'
work on the block begins and their operations enter it, and
``setjmp_gen_code()`` (``accel/tcg/translate-all.c``) ends it when
the block's host code is written, or when the attempt is abandoned to be made
again.  The back end's work on such a block is held whole, because the
block's own operations and the plugins' are one stream there.  The
translator's reading of the guest's instructions, ahead of the callback, is in
the guest's time as it is with no plugin.  The block's part of
``qemu_plugin_tb`` (``include/qemu/plugin.h``) says a hold is open.

When a vCPU's outermost hold ends, at each turn, and where a dispatch ends
inside delivered code, the target's ``spec_clock_resync`` hook runs.  x86 and
RISC-V read their cycle counters from the emulator's tick
counter, whose source is another oscillator than the clock's.  Their hook
locks it to the virtual clock, at the ratio of the two host sources measured
since the emulator started (``cpu_ticks_follow_clock()``), so the two stop
and go on as one.  Arm and MIPS derive their counters from the virtual clock
and have no hook.  No timer has to be armed again on any target: deadlines are
kept against the clock that stood still.

A session also stops the evaluation of deadlines
(``qemu_clock_plugin_stall_set()`` in ``util/qemu-timer.c``).  While one is
open, the virtual clock's lists report no deadline and run no timer.  The
timers stay armed.  A deadline asked for and hidden is told again when the
last session ends, and the timer fires once, against the clock value it was
armed for.

Who evaluates deadlines
~~~~~~~~~~~~~~~~~~~~~~~

Upstream's main loop serves the timers of the host-derived virtual clock on
its own thread, at any moment of a vCPU's execution.  While a plugin is
loaded the vCPUs own that clock.  ``plugin_installed()`` in
``plugins/system.c`` arms this through ``vclock_agency_arm()``
(``system/cpus.c``), and
``vclock_agency_slice()`` in ``accel/tcg/cpu-exec.c`` serves due timers under
the big lock.  A vCPU's steps are counted in slices of 65535; a step is an
instruction or the delivery of an exception.  The end of a slice returns the
vCPU to its loop with the next block not yet run (``cpu_loop_exec_tb()``),
and the vCPU calls it there: the loop then passes over the vCPU's interrupts,
where one a timer raised is taken, and looks the next block up.  A deadline
is served within one slice of the guest's steps, and a stretch of steps
takes no more timer interrupts than it has slices, whatever its instructions
cost on the host.  The slice is not ended by a deadline: instructions that
are traced cost guest time, and a traced handler that outlasts the guest's
tick would meet the next tick as it returns.  The delivery of an exception
counts as a step (``vclock_agency_delivered()``), so a guest whose handler
cannot be fetched, and which is delivered to without a block being entered,
still has its timers served.  A session that hid a deadline ends its vCPU's
slice as it closes (``spec_close()``), and the deadline is read afresh
before the vCPU's next block.  No call stands between the lookup of a block
and its entry.  The main
loop serves the clock while every vCPU is parked (``vclock_agency_park()``,
``vclock_agency_unpark()``, called from ``accel/tcg/tcg-accel-ops-mttcg.c``
and ``accel/tcg/tcg-accel-ops-rr.c``).

With one thread for several vCPUs, the length of a turn is measured on the
host's clock while a plugin is loaded (``rr_kick_clock()``), since a turn of
held time would last many times as long.  The guest's RTC follows the virtual
clock unless the user names a clock with ``-rtc clock=``
(``rtc_follow_virtual_clock()`` in ``system/rtc.c``), so the two clocks a
guest compares agree.

Instruction-count time
~~~~~~~~~~~~~~~~~~~~~~

Under ``-icount`` guest time is a function of the instructions retired, and
the holds above have nothing to do.  A session settles the count as it
opens and marks it (``clock_mark``); its steps count no instruction, and
``spec_close()`` asserts that the count and the clock are what they were at
the mark.

The slice of an instruction count can end inside a never-split sequence.
``cpu_loop_exec_tb()`` then lends the block the instructions it is short of,
and they are counted as any others.

A timer that re-arms at its own time
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``timerlist_run_timers()`` reads the time once per pass.  A callback that arms
its timer for no later than the time it fired for would be run again in the
same pass, and with a clock that stands still, for ever.  Such a timer waits
for the next pass and the callback is named in a warning.
``hw/timer/mips_gictimer.c`` had such a callback and arms the next match a
whole wrap of the counter away.

How the shift is measured
~~~~~~~~~~~~~~~~~~~~~~~~~

``timers_hold()`` sums every interval over which a dispatch, or a vCPU's
delivered code, held a clock that would have run.  ``qemu_plugin_time_shift_ns()`` returns the sum in
nanoseconds: how much less time the guest has read than its host has spent
on this account.  It is 0 under ``-icount`` and in user mode.  The tracer
writes the part that falls within a segment to its statistics as
``time_shift_ns``.

.. _qemu-mod-nosplit:

Never-split sequences
---------------------

A marker is a sequence of instructions a plugin recognises in the bytes of a
translation block, so a block must not end inside one.
``qemu_plugin_register_nosplit_sequences()`` takes ``n`` patterns of ``len``
bytes each, back to back, with ``len`` at most
``QEMU_PLUGIN_NOSPLIT_MAX_LEN`` (64).  It is called once, at install; a
second call ends the run.

``translator_loop()`` in ``accel/tcg/translator.c`` watches the bytes it
translates.  Where a block would end at a page's end, at its instruction
limit or with a full operation buffer inside an occurrence of a pattern, it
continues through the pattern.  Where it cannot, it ends before the pattern's
first instruction, and the pattern opens the next block.  A pattern whose
rest is on a page that no fetch reaches is matched by the part that is
reached: the guest takes the fault first, and the pattern is whole in the
block translated once the page is mapped.  A block asked for as one
instruction can therefore hold several, and the test for a store into the
running block's own code counts its instructions (``tb_is_one_insn()`` in
``accel/tcg/tb-maint.c``).

A pattern is still cut where the guest's own state ends a block at every
instruction (an architectural single step, an instruction-count trigger, the
end of an interrupt shadow, told by ``arch_step`` in
``include/exec/translator.h``) and where the emulator limits a block for a
breakpoint or a debugger's step.

A block that is carried on through a pattern can reach the page behind its
own, and the emulator looks for breakpoints only where a block begins.  So
while patterns are registered, ``check_for_breakpoints_slow()`` in
``accel/tcg/cpu-exec.c`` counts a breakpoint on the page behind the block's
as one on its own page (``breakpoint_in_reach()``): the blocks of both pages
are then one instruction each, and the breakpoint is taken at its
instruction.

A pattern is also cut by an instruction that ends a block itself.  The
translator carries a block on only past an end of its own choosing, never
past a branch or a trap, so a pattern that holds one ends there, and a
pattern whose first instruction is the delay slot of a MIPS branch is cut
behind that instruction.  The tracer's markers are loads of a constant into
a register and hold neither; keeping a marker out of a delay slot is the
guest program's part (:doc:`quickstart`, *Where a marker is seen whole*).

.. _qemu-mod-lifecycle:

Lifecycle hooks
---------------

Shutdown and reset
~~~~~~~~~~~~~~~~~~

The callbacks of ``qemu_plugin_register_vm_shutdown_cb()`` and
``qemu_plugin_register_vm_reset_cb()`` run on a vCPU's thread, with every
other vCPU stopped in an exclusive section and the machine still readable.
``in_guest_insn`` says whether an instruction of that vCPU is in flight.

``system/runstate.c`` asks for the event where a shutdown or a reset is
requested and settles it before the machine goes.  A vCPU that asks is told
when its block is over; a request from outside the guest is told on the first
vCPU.  A device or a firmware call that ends the emulator on the spot calls
``qemu_plugin_vm_exits()`` first: ``hw/watchdog/watchdog.c``,
``semihosting/arm-compat-semi.c`` and
``target/mips/tcg/system/mips-semi.c``.  A reset is never told as a shutdown.

Device requests
~~~~~~~~~~~~~~~

``qemu_plugin_register_devio_cb()`` registers three callbacks:

* the *doorbell* runs on the vCPU whose store tells a storage device that
  work is published, with a number no other doorbell of the run has;
* the *issue* callback gets a ``DevioRequest`` as the block layer starts a
  request: its id, direction (``DEVIO_READ``, ``DEVIO_WRITE``,
  ``DEVIO_FLUSH``), bytes, 512-byte block number, and the number of the
  doorbell that published it;
* the *completion* callback gets the id.

The issue and completion callbacks run on the thread the device works on.
``has_doorbell`` is false where no doorbell was observed to have published the
request, or where one request serves several.

``block/block-backend.c`` tells reads, writes, flushes, write-zeroes and zone
appends of realized devices.  ``hw/virtio/virtio.c`` observes the ring of a
virtio storage queue (``virtio_queue_rung()``) and matches what the device
pops to the ring that reached past it; ``hw/block/virtio-blk.c`` and
``hw/scsi/virtio-scsi.c`` carry the publisher to the block layer.  A queue
whose notification the host kernel takes, or a vhost device, has no doorbell
here.  ``stubs/plugin-devio.c`` satisfies the block layer in the disk tools,
which load no plugin.

The flush callback
~~~~~~~~~~~~~~~~~~

``qemu_plugin_register_flush_cb()`` is upstream's: it runs when all
translations are dropped.  The tracer registers it to let go of what it holds
per translation.  Records of instructions still owed a delivery outlive the
flush, as :ref:`qemu-mod-delivery` describes.

.. _qemu-mod-user-pins:

User mode: what a guest reads
-----------------------------

A user-mode run can be repeated to the bit when what the guest reads from its
host is fixed.  :doc:`quickstart` has the command line; this is what QEMU
does for it.

``-seed``
   Upstream's option.  Here the ``getrandom`` system call too is served by
   the seeded generator, as ``AT_RANDOM`` is.

``-pid``
   ``-pid number`` (or ``QEMU_PID``) names the guest's threads from that
   number on, in the order they are created, and a number is never given
   twice.  Every system call that takes or returns an identifier translates
   it (the ``vpid_`` functions of ``linux-user/syscall.c``), as do signal
   information, core files (``linux-user/elfload.c``), netlink and signalfd
   messages (``linux-user/fd-trans.c``), terminal ioctls
   (``linux-user/ioctls.h``) and paths under ``/proc``.  The process leads
   its own group and session and has no parent and no child.  An identifier
   the guest was never given names nothing: the call answers ``ESRCH``, or
   ``EINVAL`` for a clock and ``ECHILD`` for a wait.

``mmap``
   A mapping the guest does not place is placed by ``mmap_find_vma()``
   (``linux-user/mmap.c``), from the guest's own sequence of maps and not
   from where the host has room.

Cycle and time counters
   While a plugin is loaded, ``cpu_plugin_user_det_ticks()``
   (``accel/tcg/cpu-exec-common.c``) serves x86 ``RDTSC`` and ``RDTSCP``, the
   AArch64 virtual counter and cycle counter, and the RISC-V ``cycle``,
   ``time`` and ``instret``.  It is one counter per process, shared by its
   threads, that advances by a fixed stride at every read.  A read made in a
   session does not move it.  MIPS reads its Count register, which is
   constant in user mode.  The ``clock_gettime`` family of system calls
   returns the host's time.

Translations
   ``tcg_cflags_set_pcrel()`` withholds ``CF_PCREL`` while a plugin is
   loaded, in both modes.  With it one translation would serve the same code
   at several virtual addresses, and the plugin's facts name one.

Descriptors
   In user mode the guest's file descriptors are the emulator's own.
   ``qemu_plugin_hold_fd()`` moves a plugin's descriptor to the highest free
   number and hides it from the guest: the guest gets the numbers it would
   have without the plugin and cannot close or replace what the plugin holds
   (``plugin_fd()``, ``close_guest_range()``).
   ``qemu_plugin_release_fd()`` closes it.

Processes
~~~~~~~~~

A thread is followed; a second process is not.  Tracing a program that
starts another process, by ``fork`` or by ``execve``, is unsupported.  Under
``-pid`` a ``fork`` ends the run with a message that names the option, since
one run of names serves one process.  Without the option the host performs
the call, and the child is a second emulator with a copy of the plugin's
state.

The tracer's identity of a marked program is the marker's bytes at their
address, so a second process that maps the same bytes at the same address is
picked up as well.  Do not run several marked programs at once, and do not
trace a program that makes a system call that may duplicate its process with
the marker at the same address.  :doc:`limitations` has the user-facing
rules.

.. _qemu-mod-corrections:

Corrections to upstream behaviour
---------------------------------

Each entry says what upstream does, what a real machine does, and where the
change is.  An instruction upstream accepts and the processor refuses is a
real difference to a trace: on the wrong path, bytes that are no instruction
are decoded all the time.

Common code
~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 38 38 24

   * - Upstream
     - A real machine, and this tree
     - File
   * - Reports an atomic operation to a plugin with the operand as the value
       stored and the result as the value read, and, for a guest of the other
       byte order, in the host's.
     - The value read is what memory held and the value stored is the result,
       as the guest has them.
     - ``accel/tcg/atomic_template.h``
   * - Gives plugin callbacks a constant vCPU number wherever translation is
       not parallel, which is wrong when one thread runs several vCPUs.
     - The number is the executing vCPU's (``one_vcpu_executes()``).
     - ``accel/tcg/plugin-gen.c``
   * - Runs a timer whose callback re-arms it at its own time again in the
       same pass, without end where the clock stands still.
     - The timer runs at the next pass, with a warning.
     - ``util/qemu-timer.c``, ``hw/timer/mips_gictimer.c``

User mode
~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 38 38 24

   * - Upstream
     - A real machine, and this tree
     - File
   * - Leaves ``RCX`` and ``R11`` as they were after an x86-64 ``SYSCALL``.
     - The instruction writes the return address and the flags to them.
     - ``linux-user/i386/cpu_loop.c``
   * - Gives the x86-64 user code segment a descriptor with the D bit set.
     - The bit is clear in a 64-bit code segment.
     - ``linux-user/i386/cpu_loop.c``
   * - Leaves the call's number in ``EAX`` when it refuses the frame of an x86
       signal return.
     - Linux answers a return it refuses with 0.
     - ``linux-user/i386/signal.c``
   * - Keeps a MIPS load-linked reservation across a system call and a trap.
     - The return from the kernel ends the link, and a store-conditional after
       it fails.
     - ``linux-user/mips/cpu_loop.c``
   * - Leaves the floating-point control register out of a MIPS signal frame.
     - Linux saves and restores it, and answers a restored cause whose
       exception is enabled with ``SIGFPE``.
     - ``linux-user/mips/signal.c``
   * - Marks ``TIOCGSID`` as written by the guest, which never gets the
       answer.
     - The terminal's session is read.
     - ``linux-user/ioctls.h``
   * - Lays out the two process ids of a 64-bit guest's ``msqid_ds`` as longs.
     - They are 32-bit.
     - ``linux-user/syscall.c``

x86
~~~

Encodings.  Unless another file is named, the change is in
``target/i386/tcg/decode-new.c.inc``.

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Upstream
     - The processor, and this tree
   * - Refuses ``CMPXCHG8B`` and ``CMPXCHG16B`` under a 66, F2 or F3 prefix.
     - Ignores the prefix.
   * - Takes the register of the immediate form of ``EXTRQ`` from the reg
       field.
     - It is in the r/m field.
   * - Accepts the vector-to-general ``MOVD`` and the store of ``VMOVLPS``
       with ``VEX.L`` set.
     - They are undefined.
   * - Accepts the SHA instructions, ``MOVNTI`` and ``0F 77`` under 66, F3 or
       F2, and ``0F 79`` without 66 or F2.
     - They are undefined.
   * - Accepts a ``VEX.vvvv`` operand in the load forms of ``VMOVSS`` and
       ``VMOVSD``, and clears only part of the register above a loaded double.
     - The operand is undefined; the load clears the whole upper part
       (``emit.c.inc``).
   * - Accepts register forms of ``MOVLPD`` and ``MOVHPD``, and of ``MOVNTQ``
       and ``MOVNTDQ``.
     - They have memory forms only.
   * - Does not tell a prefetch from the reserved no-operations of ``0F 18``,
       and forms an address for reserved no-operations.
     - A prefetch names an address; a reserved no-operation names none
       (``decode_0F18()``).
   * - Reads the escape bytes ``38`` and ``3A`` as escapes under a VEX prefix.
     - VEX names the opcode map itself; they are undefined.
   * - Refuses the second encoding of ``TEST`` (group 3, /1).
     - Executes it.
   * - Executes ``AAM``, ``AAD``, ``SALC`` and ``INTO`` in 64-bit mode.
     - They are undefined there.
   * - Refuses ``VEX.L`` in scalar forms.
     - Ignores it.
   * - Gives VEX forms to the SSE4a stores, to the blends by ``XMM0`` and to
       MMX forms, one of which runs into an assertion.
     - None has one.
   * - Accepts ``RORX`` with a ``VEX.vvvv`` operand.
     - It is undefined.
   * - Applies a REX prefix that a legacy prefix follows.
     - Ignores it: REX must immediately precede the opcode.
   * - Applies an ES, CS, SS or DS override in 64-bit mode.
     - Ignores it.

Execution:

.. list-table::
   :header-rows: 1
   :widths: 38 38 24

   * - Upstream
     - The processor, and this tree
     - File
   * - Loads a whole register's width for ``CVTDQ2PD``, scalar FMA, a vector
       shift's count and the masked loads.
     - The access has the operand's width; a masked load reads the selected
       elements.
     - ``decode_vector_mem()`` in ``decode-new.c.inc``; ``ops_sse.h``
   * - Enters MMX state for ``CVTPI2PS`` and ``CVTPI2PD`` with a memory
       operand.
     - Only the register form enters it.
     - ``target/i386/tcg/emit.c.inc``
   * - Leaves the x87 stack top as it was at ``EMMS``.
     - The top is 0.
     - ``target/i386/tcg/fpu_helper.c``
   * - Leaves ``OF``, ``SF`` and ``AF`` as they were at ``FCOMI`` and
       ``FUCOMI``.
     - They are cleared.
     - ``target/i386/tcg/fpu_helper.c``
   * - Takes the bounds directory's address from the wrong bits of the MPX
       configuration register.
     - Bits 63 to 12.
     - ``target/i386/tcg/mpx_helper.c``
   * - Checks twice the value of ``RAX`` in the register forms of ``BNDCL``,
       ``BNDCU`` and ``BNDCN``.
     - The value checked is that of the register the encoding names.
     - ``gen_bndck()`` in ``target/i386/tcg/translate.c``
   * - Returns to virtual-8086 mode at an ``IRET`` whose frame has the VM flag
       set, at any privilege and in long mode.
     - Only privilege level 0 outside long mode returns there; elsewhere the
       flag is not loaded.
     - ``target/i386/tcg/seg_helper.c``
   * - Lets a debug read pass over nested page tables and reserved bits.
     - The read is the machine's translation.
     - ``target/i386/helper.c``

AArch64
~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 38 38 24

   * - Upstream
     - The processor, and this tree
     - File
   * - Starts a user-mode program with the zero flag set.
     - The flags are clear.
     - ``target/arm/cpu.c``
   * - Ends a first-fault or non-fault SVE load early while a plugin watches
       memory.
     - The load ends where memory does.
     - ``target/arm/tcg/sve_helper.c``
   * - Skips a tag check on a page a plugin watches.
     - The check is made.
     - ``target/arm/tcg/mte_helper.c``
   * - Leaves the upper part of the vector register as it was at a load of a
       single structure element.
     - The load clears it.
     - ``target/arm/tcg/translate-a64.c``
   * - Reports the alignment fault of an atomic instruction as a write's,
       a load-exclusive's too, where the processor checks alignment within
       16 bytes (FEAT_LSE2).
     - Each of these instructions reads, and the read is checked first: the
       fault is a read's, and the syndrome's ``WnR`` is 0.
     - ``target/arm/tcg/translate-a64.c``
   * - Aborts the emulator when a user-mode program loads or stores the SME
       array while a plugin watches memory.
     - The elements are moved, one at a time.
     - ``target/arm/tcg/sme_helper.c``

RISC-V
~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 38 38 24

   * - Upstream
     - The processor, and this tree
     - File
   * - Counts the instruction-count trigger by a timer on the virtual clock,
       and compares the privilege wrongly.
     - The trigger counts instructions at the privileges it selects, whatever
       the clock; its pending bit is writable.  Tested by
       ``tests/tcg/riscv64/itrigger-priv.S``.
     - ``target/riscv/debug.c``
   * - Leaves the block by a path the trigger does not see after ``MNRET``,
       ``wrs.sto``, the compressed table jumps and pops, and a T-Head
       synchronisation.
     - Every instruction is counted.
     - ``target/riscv/insn_trans``
   * - Keeps bits 63 to 54 of a PMP address register on RV64.
     - They read as zero.
     - ``target/riscv/pmp.c``
   * - Derives the machine-mode counters from the host's cycle counter, which
       runs on while the machine is stopped.
     - They stand still when the machine does.
     - ``target/riscv/pmu.c``
   * - Ends a fault-only-first load at its first element while a plugin
       watches memory.
     - The load goes on to the first element that faults.
     - ``target/riscv/vector_helper.c``
   * - Decodes the prefetches of Zicbop as ``ORI``.
     - They are prefetches, and name an address.
     - ``target/riscv/insn32.decode``
   * - Accepts ``fmv_x_w`` and ``fmv_w_x`` under Zfinx.
     - They need the F extension.
     - ``target/riscv/insn_trans/trans_rvf.c.inc``
   * - Refuses a widening reduction whose scalar source lies inside its
       vector source's group.
     - The overlap is legal.
     - ``target/riscv/insn_trans/trans_rvv.c.inc``
   * - Asserts at a count of leading or trailing zeros with no form at the
       operand's length.
     - The instruction is illegal.
     - ``target/riscv/translate.c``
   * - Stops a debug read at the guest's own access restrictions.
     - The read is the debugger's.
     - ``target/riscv/cpu_helper.c``

MIPS
~~~~

.. list-table::
   :header-rows: 1
   :widths: 40 36 24

   * - Upstream
     - The processor, and this tree
     - File
   * - Enters a compressed instruction mode at an odd address on a core that
       has none.
     - The fetch is an address error.
     - ``target/mips/internal.h``
   * - Leaves a page readable whose entry inhibits reads.
     - The load raises.
     - ``target/mips/tcg/system/tlb_helper.c``
   * - Loads the hardware walker's tables through the TLB, as guest
       accesses, and finds an address for a debugger only in the TLB.
     - The walker reads physical memory; a debug read walks the tables.
     - ``tlb_helper.c``; ``target/mips/system/physaddr.c``
   * - Translates a branch its encoding makes never taken (a register compared
       with itself) as a no-operation, so the instruction after it is in no
       delay slot, and passes over the slot of the likely forms unseen.
     - It is a branch: the instruction after it is in its delay slot, and a
       likely form annuls it.
     - ``target/mips/tcg/translate.c``
   * - Links Release 6 ``BOVC`` and ``BNVC`` of ``$zero`` as the compact
       calls that share their opcode.
     - They link nothing.
     - ``translate.c``
   * - Aborts at an undefined condition of the Release 6 ``CMP.cond``.
     - The instruction is reserved.
     - ``translate.c``
   * - Drops a DSP operation whose destination is ``$zero``, with its effect
       on ``DSPControl``, and takes five bits for an accumulator's number.
     - The effect is made; the number has two bits.
     - ``translate.c``
   * - Takes reserved DSP numbers and MDMX for no-operations.
     - They are reserved.
     - ``translate.c``
   * - Writes ``MemoryMapID`` at ``MFC0`` and reads it at ``MTC0``.
     - ``MFC0`` reads the register and ``MTC0`` writes it.
     - ``translate.c``
   * - MXU: indexes out of its register array for a result sent to ``XR0``;
       shifts ``S32ALNI`` the wrong way; clears the accumulators of
       ``Q8ACCE`` and omits the constant of ``D8SUMC`` where the operands are
       zero.
     - ``XR0`` reads as zero and keeps nothing; the operations have their
       general meaning.
     - ``target/mips/tcg/mxu_translate.c``
   * - microMIPS: executes MIPS-3D encodings on Release 6, takes the function
       field into the offset of ``CACHE``, and performs ``SYNCI`` twice.
     - The encodings are reserved, the offset is the offset field, and the
       operation is made once.
     - ``target/mips/tcg/micromips_translate.c.inc``
   * - MIPS16: loads relative to the wrong base in the PC-relative loads.
     - The base is the instruction's own PC.
     - ``target/mips/tcg/mips16e_translate.c.inc``
   * - nanoMIPS: writes ``$ra`` and skips four bytes at a ``BNEC`` of a
       register with itself; never takes a ``BLTUC`` whose first operand is
       ``$zero``; takes the offset of ``BPOSGE32C`` as unsigned; omits
       a 48-bit load to ``$zero``.
     - The first falls through and links nothing; the second is taken where the
       other operand is not zero; the offset is signed; the load is made and
       can fault.
     - ``target/mips/tcg/nanomips_translate.c.inc``
   * - Passes a helper no variable where ``$zero`` is an operand of ``GINVT``
       or of the nanoMIPS ``PRECR_SRA`` forms, and an integer where ``XR0`` is
       one of MXU's ``S32MAX``, ``S32MIN`` and ``D8SUM``.
     - The operand reads as zero.
     - ``translate.c``, ``mxu_translate.c``,
       ``nanomips_translate.c.inc``
   * - nanoMIPS: calls the cache tag-store operation at a ``CACHEE`` on a
       processor without tag storage.
     - The instruction stores no tag.
     - ``target/mips/tcg/nanomips_translate.c.inc``

.. _qemu-mod-builds:

Builds without plugins, and user-mode builds
--------------------------------------------

**Without plugins** (``--disable-plugins``) ``CONFIG_PLUGIN`` is undefined.

* ``accel/tcg/plugin-gen.c``, ``accel/tcg/plugin-spec.c`` and
  ``stubs/plugin-devio.c`` are not compiled, nor is anything under
  ``plugins``.
* ``accel/tcg/insn-facts.c`` is compiled, and its functions are empty.  The
  translators call them unconditionally.
* ``include/exec/plugin-gen.h`` and ``include/qemu/plugin.h`` define inline
  functions that do nothing: ``qemu_plugin_loaded()`` and
  ``cpu_plugin_spec_mode()`` are false there, so the compiler drops the code
  behind a gate.
* The parts of ``accel/tcg/cpu-exec.c``, ``accel/tcg/cpu-exec-common.c`` and
  ``accel/tcg/translator.c`` that serve deliveries, sessions and never-split
  sequences are not compiled, and ``tcg_region_spec_reserve()`` keeps no
  reserve.
* The tables are still read: the decoders of Arm, MIPS and RISC-V are
  generated with their statements, and so are the two fragments for x86 and
  MIPS.
* The plugin, its tools and the two table checks are not built
  (``contrib/plugins/meson.build``).

The corrections of :ref:`qemu-mod-corrections` hold in every build.

**With user-mode targets only** nothing under ``system`` or ``hw`` is built
that this page names.  ``plugins/api-user.c`` and ``plugins/user.c`` stand in
place of ``plugins/api-system.c`` and ``plugins/system.c``, and
``CONFIG_USER_ONLY`` leaves out of ``accel/tcg/cpu-exec.c`` the holds of the
clock, the deadline evaluation, the interrupt events and the TLB of a
session.  ``spec_clock_resync`` is no member of ``TCGCPUOps`` there.

``contrib/plugins/meson.build`` builds ``libchampsim_tracer.so`` as a C++17
module with ``cst_decode``, ``cst_audit`` and ``cst_attach``, all part of the
``contrib-plugins`` target, on a host that is not Windows.

.. _qemu-mod-file-index:

File index
----------

Every changed file outside the tracer's own directory, and the section that
covers it.  A target's translator and helper files hold statements, gates and
corrections side by side; the row names the section that covers most of the
file.

.. list-table::
   :header-rows: 1
   :widths: 26 50 24

   * - Directory
     - Files
     - Section
   * - ``include/qemu``
     - ``qemu-plugin.h``, ``plugin-event.h``
     - :ref:`qemu-mod-plugin-api`
   * - ``plugins``
     - ``api.c``, ``api-user.c``, ``core.c``, ``loader.c``, ``plugin.h``,
       ``system.c``, ``user.c``
     - :ref:`qemu-mod-plugin-api`
   * - ``include/exec``
     - ``insn-facts.h``
     - :ref:`qemu-mod-decode`
   * - ``include/tcg``
     - ``tcg.h``
     - :ref:`qemu-mod-decode`
   * - ``accel/tcg``
     - ``insn-facts.c``
     - :ref:`qemu-mod-decode`
   * - ``scripts``
     - ``decodetree.py``
     - :ref:`qemu-mod-decode`
   * - ``target/arm``
     - ``insn-facts-words.tsv``, ``insn-facts-implicit.tsv``,
       ``insn-facts-lanes.tsv``, ``cpregs.h``
     - :ref:`qemu-mod-decode`
   * - ``target/arm/tcg``
     - ``a64.decode``, ``sve.decode``, ``sme.decode``, ``meson.build``,
       ``translate-a64.c``, ``translate-a64.h``, ``translate-sve.c``,
       ``translate-sme.c``, ``translate.c``, ``translate.h``, ``hflags.c``
     - :ref:`qemu-mod-decode`
   * - ``target/i386``
     - ``insn-facts-words.tsv``, ``insn-facts-implicit.tsv``, ``helper.h``
     - :ref:`qemu-mod-decode`
   * - ``target/i386/tcg``
     - ``translate.c``, ``emit.c.inc``, ``decode-new.h``, ``meson.build``,
       ``cc_helper.c``, ``ops_sse_header.h.inc``
     - :ref:`qemu-mod-decode`
   * - ``target/mips``
     - ``insn-facts-words.tsv``, ``insn-facts-implicit.tsv``,
       ``insn-facts-lanes.tsv``, ``cpu.h``
     - :ref:`qemu-mod-decode`
   * - ``target/mips/tcg``
     - ``translate.c``, ``translate.h``, ``msa_translate.c``,
       ``meson.build``, ``system_helper.h.inc``, ``tcg-internal.h``
     - :ref:`qemu-mod-decode`
   * - ``target/mips/system``
     - ``machine.c``
     - :ref:`qemu-mod-decode`
   * - ``target/riscv``
     - ``insn-facts-words.tsv``, ``insn-facts-implicit.tsv``,
       ``translate.c``, ``meson.build``, ``helper.h``, ``internals.h``,
       ``xthead.decode``
     - :ref:`qemu-mod-decode`
   * - ``target/riscv/insn_trans``
     - ``trans_privileged.c.inc``, ``trans_rva.c.inc``,
       ``trans_rvbf16.c.inc``, ``trans_rvd.c.inc``, ``trans_rvh.c.inc``,
       ``trans_rvi.c.inc``, ``trans_rvk.c.inc``, ``trans_rvvk.c.inc``,
       ``trans_rvzacas.c.inc``, ``trans_rvzawrs.c.inc``,
       ``trans_rvzce.c.inc``, ``trans_rvzfa.c.inc``, ``trans_rvzfh.c.inc``,
       ``trans_rvzicbo.c.inc``, ``trans_svinval.c.inc``,
       ``trans_xthead.c.inc``
     - :ref:`qemu-mod-decode`
   * - ``accel/tcg``
     - ``plugin-gen.c``, ``tcg-runtime.h``, ``watchpoint.c``
     - :ref:`qemu-mod-delivery`
   * - ``include/exec``
     - ``plugin-gen.h``
     - :ref:`qemu-mod-delivery`
   * - ``include/qemu``
     - ``plugin.h``
     - :ref:`qemu-mod-delivery`
   * - ``tcg``
     - ``tcg-op.c``
     - :ref:`qemu-mod-delivery`
   * - ``semihosting``
     - ``arm-compat-semi.c``
     - :ref:`qemu-mod-delivery`
   * - ``target/arm/tcg``
     - ``psci.c``, ``helper-a64.h``
     - :ref:`qemu-mod-delivery`
   * - ``target/i386/tcg``
     - ``access.c``
     - :ref:`qemu-mod-delivery`
   * - ``target/mips/tcg``
     - ``ldst_helper.c``
     - :ref:`qemu-mod-delivery`
   * - ``target/mips/tcg/system``
     - ``mips-semi.c``
     - :ref:`qemu-mod-delivery`
   * - ``linux-user/aarch64``
     - ``cpu_loop.c``
     - :ref:`qemu-mod-delivery`
   * - ``linux-user/riscv``
     - ``cpu_loop.c``
     - :ref:`qemu-mod-delivery`
   * - ``linux-user``
     - ``signal.c``
     - :ref:`qemu-mod-events`
   * - ``linux-user/aarch64``
     - ``signal.c``
     - :ref:`qemu-mod-events`
   * - ``linux-user/riscv``
     - ``signal.c``
     - :ref:`qemu-mod-events`
   * - ``target/i386/tcg/system``
     - ``smm_helper.c``
     - :ref:`qemu-mod-events`
   * - ``include/accel/tcg``
     - ``cpu-ops.h``
     - :ref:`qemu-mod-hooks`
   * - ``plugins``
     - ``api-system.c``
     - :ref:`qemu-mod-hooks`
   * - ``hw/core``
     - ``cpu-system.c``
     - :ref:`qemu-mod-hooks`
   * - ``target/i386/tcg``
     - ``tcg-cpu.c``, ``helper-tcg.h``
     - :ref:`qemu-mod-hooks`
   * - ``target/mips``
     - ``cpu.c``
     - :ref:`qemu-mod-hooks`
   * - ``target/riscv``
     - ``cpu.h``
     - :ref:`qemu-mod-hooks`
   * - ``target/riscv/tcg``
     - ``tcg-cpu.c``
     - :ref:`qemu-mod-hooks`
   * - ``accel/tcg``
     - ``cpu-exec.c``, ``cputlb.c``, ``plugin-spec.c``, ``user-exec.c``,
       ``translate-all.c``, ``meson.build``
     - :ref:`qemu-mod-session`
   * - ``include/exec``
     - ``cpu_ldst.h``, ``translation-block.h``
     - :ref:`qemu-mod-session`
   * - ``include/hw/core``
     - ``cpu.h``
     - :ref:`qemu-mod-session`
   * - ``tcg``
     - ``region.c``
     - :ref:`qemu-mod-session`
   * - ``tcg/i386``
     - ``tcg-target.c.inc``
     - :ref:`qemu-mod-session`
   * - ``hw/mips``
     - ``mips_int.c``
     - :ref:`qemu-mod-containment`
   * - ``target/arm``
     - ``cpu.h``, ``debug_helper.c``, ``helper.c``, ``internals.h``,
       ``ptw.c``
     - :ref:`qemu-mod-containment`
   * - ``target/arm/tcg``
     - ``helper-a64.c``, ``op_helper.c``, ``tlb-insns.c``, ``tlb_helper.c``
     - :ref:`qemu-mod-containment`
   * - ``target/i386``
     - ``cpu.c``, ``cpu.h``
     - :ref:`qemu-mod-containment`
   * - ``target/i386/tcg``
     - ``bpt_helper.c``, ``excp_helper.c``, ``int_helper.c``,
       ``seg_helper.c``
     - :ref:`qemu-mod-containment`
   * - ``target/i386/tcg/system``
     - ``bpt_helper.c``, ``excp_helper.c``, ``fpu_helper.c``,
       ``misc_helper.c``, ``seg_helper.c``, ``svm_helper.c``
     - :ref:`qemu-mod-containment`
   * - ``target/i386/tcg/user``
     - ``excp_helper.c``
     - :ref:`qemu-mod-containment`
   * - ``target/mips/system``
     - ``cp0_timer.c``
     - :ref:`qemu-mod-containment`
   * - ``target/mips/tcg``
     - ``exception.c``, ``op_helper.c``
     - :ref:`qemu-mod-containment`
   * - ``target/mips/tcg/system``
     - ``cp0_helper.c``, ``special_helper.c``, ``tlb_helper.c``
     - :ref:`qemu-mod-containment`
   * - ``target/riscv``
     - ``cpu.c``, ``cpu_helper.c``, ``csr.c``, ``op_helper.c``,
       ``time_helper.c``
     - :ref:`qemu-mod-containment`
   * - ``accel/tcg``
     - ``tcg-accel-ops-mttcg.c``, ``tcg-accel-ops-rr.c``
     - :ref:`qemu-mod-time`
   * - ``include/qemu``
     - ``timer.h``
     - :ref:`qemu-mod-time`
   * - ``include/system``
     - ``cpu-timers-internal.h``, ``cpu-timers.h``, ``cpus.h``, ``rtc.h``
     - :ref:`qemu-mod-time`
   * - ``system``
     - ``cpu-timers.c``, ``cpus.c``, ``rtc.c``
     - :ref:`qemu-mod-time`
   * - ``util``
     - ``qemu-timer.c``
     - :ref:`qemu-mod-time`
   * - ``accel/tcg``
     - ``translator.c``, ``tb-maint.c``
     - :ref:`qemu-mod-nosplit`
   * - ``include/exec``
     - ``translator.h``
     - :ref:`qemu-mod-nosplit`
   * - ``block``
     - ``block-backend.c``
     - :ref:`qemu-mod-lifecycle`
   * - ``hw/block``
     - ``virtio-blk.c``
     - :ref:`qemu-mod-lifecycle`
   * - ``hw/scsi``
     - ``virtio-scsi.c``
     - :ref:`qemu-mod-lifecycle`
   * - ``hw/virtio``
     - ``virtio.c``
     - :ref:`qemu-mod-lifecycle`
   * - ``hw/watchdog``
     - ``watchdog.c``
     - :ref:`qemu-mod-lifecycle`
   * - ``include/hw/virtio``
     - ``virtio.h``
     - :ref:`qemu-mod-lifecycle`
   * - ``stubs``
     - ``meson.build``, ``plugin-devio.c``
     - :ref:`qemu-mod-lifecycle`
   * - ``system``
     - ``runstate.c``
     - :ref:`qemu-mod-lifecycle`
   * - ``accel/tcg``
     - ``cpu-exec-common.c``
     - :ref:`qemu-mod-user-pins`
   * - ``linux-user``
     - ``elfload.c``, ``fd-trans.c``, ``ioctls.h``, ``main.c``, ``mmap.c``,
       ``syscall.c``, ``user-internals.h``
     - :ref:`qemu-mod-user-pins`
   * - ``accel/tcg``
     - ``atomic_template.h``
     - :ref:`qemu-mod-corrections`
   * - ``hw/timer``
     - ``mips_gictimer.c``
     - :ref:`qemu-mod-corrections`
   * - ``linux-user/i386``
     - ``cpu_loop.c``, ``signal.c``
     - :ref:`qemu-mod-corrections`
   * - ``linux-user/mips``
     - ``cpu_loop.c``, ``signal.c``
     - :ref:`qemu-mod-corrections`
   * - ``target/arm``
     - ``cpu.c``
     - :ref:`qemu-mod-corrections`
   * - ``target/arm/tcg``
     - ``mte_helper.c``, ``sme_helper.c``, ``sve_helper.c``
     - :ref:`qemu-mod-corrections`
   * - ``target/i386``
     - ``helper.c``, ``ops_sse.h``
     - :ref:`qemu-mod-corrections`
   * - ``target/i386/tcg``
     - ``decode-new.c.inc``, ``fpu_helper.c``, ``mpx_helper.c``
     - :ref:`qemu-mod-corrections`
   * - ``target/mips``
     - ``internal.h``
     - :ref:`qemu-mod-corrections`
   * - ``target/mips/system``
     - ``physaddr.c``
     - :ref:`qemu-mod-corrections`
   * - ``target/mips/tcg``
     - ``micromips_translate.c.inc``, ``mips16e_translate.c.inc``,
       ``mxu_translate.c``, ``nanomips_translate.c.inc``
     - :ref:`qemu-mod-corrections`
   * - ``target/riscv``
     - ``debug.c``, ``debug.h``, ``insn32.decode``, ``pmp.c``, ``pmu.c``,
       ``vector_helper.c``
     - :ref:`qemu-mod-corrections`
   * - ``target/riscv/insn_trans``
     - ``trans_rvf.c.inc``, ``trans_rvv.c.inc``
     - :ref:`qemu-mod-corrections`
   * - ``tests/tcg/riscv64``
     - ``Makefile.softmmu-target``, ``itrigger-priv.S``
     - :ref:`qemu-mod-corrections`
   * - ``contrib/plugins``
     - ``meson.build``
     - :ref:`qemu-mod-builds`
