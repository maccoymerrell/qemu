Reference: names, arguments and the statistics sidecar
======================================================

Opcodes, branch types, registers, flags, field ids and body tags travel in a
trace as integers, and the integers are the writer's choice: the encoding maps
in every trace's header give the name of each value, and a reader resolves every
value through them (:doc:`format`, "Encoding Maps").  This page is the
reference for the names: what each one means and when the tracer writes it.  It
gives no numbers, with one exception, the ISA byte of the header, which has no
map (:ref:`isa-ids`).

The page also lists every plugin argument, every line of the statistics
sidecar, and the conditions behind the close reasons and the alerts.

.. _generic-opcodes:

Generic opcodes
---------------

An instruction's opcode is a portable class.  It is reached in two steps:

1. The emulator's own decoder names a **word** for the instruction, such as
   ``int.add`` or ``mem.load``.  Each target has a table that gives every decode
   site its word: ``target/arm/insn-facts-words.tsv``,
   ``target/i386/insn-facts-words.tsv``, ``target/mips/insn-facts-words.tsv``
   and ``target/riscv/insn-facts-words.tsv``.  Where one site decodes several
   instructions, its row lists the words with the condition for each.
2. The vocabulary in ``champsim_tracer_vocab.cc`` maps the word to one
   ``GEN_OP_*`` name.  The vocabulary is one table for all four targets.

The build runs ``tools/vocab_check.py``, which fails when a target's table uses
a word the vocabulary has no row for, and ``tools/sites_check.py``, which fails
when a decode site has no row in its target's tables.

The opcode names the operation, not the memory traffic.  An x86-64
``mov (%rbx), %rax`` is a ``GEN_OP_MOV`` whose record carries one load; whether
an instruction loads or stores is read from its accesses, never from its
opcode.

.. list-table::
   :header-rows: 1
   :widths: 26 36 38

   * - Opcode
     - Operation
     - Words
   * - ``GEN_OP_UNKNOWN``
     - bytes the target does not decode to an instruction
     - ``undefined``
   * - ``GEN_OP_INT_ADD``
     - integer addition
     - ``int.add``, ``atomic.add``
   * - ``GEN_OP_INT_SUB``
     - integer subtraction
     - ``int.sub``, ``atomic.sub``
   * - ``GEN_OP_INT_MUL``
     - integer and carry-less multiplication
     - ``int.mul``, ``int.clmul``
   * - ``GEN_OP_INT_DIV``
     - integer division and remainder
     - ``int.div``
   * - ``GEN_OP_AND``
     - bitwise and
     - ``int.and``, ``atomic.and``
   * - ``GEN_OP_OR``
     - bitwise or
     - ``int.or``, ``atomic.or``
   * - ``GEN_OP_XOR``
     - bitwise exclusive or
     - ``int.xor``, ``atomic.xor``
   * - ``GEN_OP_NOT``
     - bitwise complement
     - ``int.not``, ``atomic.not``
   * - ``GEN_OP_SHL``
     - shift left
     - ``int.shl``
   * - ``GEN_OP_SHR``
     - shift right, logical or arithmetic
     - ``int.shr``
   * - ``GEN_OP_ROL``
     - rotate left
     - ``int.rol``
   * - ``GEN_OP_ROR``
     - rotate right
     - ``int.ror``
   * - ``GEN_OP_BITMANIP``
     - bit counts, field moves, byte reversal, scalar cryptography
     - ``int.bitmanip``, ``int.crypto``
   * - ``GEN_OP_MOV``
     - a move, including a move to or from a system register
     - ``int.mov``, ``sys.mov``
   * - ``GEN_OP_LOAD``
     - load to a register
     - ``mem.load``, ``atomic.load``
   * - ``GEN_OP_STORE``
     - store from a register
     - ``mem.store``, ``atomic.store``
   * - ``GEN_OP_PUSH``
     - push on the stack
     - ``mem.push``
   * - ``GEN_OP_POP``
     - pop from the stack
     - ``mem.pop``
   * - ``GEN_OP_LEA``
     - an address computed and not accessed
     - ``int.addr``
   * - ``GEN_OP_MOVSX``
     - move with sign extension
     - ``int.sext``
   * - ``GEN_OP_MOVZX``
     - move with zero extension
     - ``int.zext``
   * - ``GEN_OP_XCHG``
     - exchange, compare-and-exchange, atomic minimum and maximum
     - ``atomic.swap``, ``atomic.cas``, ``atomic.max``, ``atomic.min``
   * - ``GEN_OP_CMP``
     - compare
     - ``int.cmp``
   * - ``GEN_OP_TEST``
     - test bits
     - ``int.test``, ``atomic.test``
   * - ``GEN_OP_BRANCH``
     - a jump, call or conditional branch
     - ``branch``
   * - ``GEN_OP_RET``
     - a return, and an exception return
     - ``ret``, ``sys.ret``
   * - ``GEN_OP_FP_ADD``
     - floating-point addition
     - ``fp.add``
   * - ``GEN_OP_FP_SUB``
     - floating-point subtraction
     - ``fp.sub``
   * - ``GEN_OP_FP_MUL``
     - floating-point multiplication
     - ``fp.mul``
   * - ``GEN_OP_FP_DIV``
     - floating-point division, and the x87 elementary functions
     - ``fp.div``, ``fp.elementary``
   * - ``GEN_OP_FP_SQRT``
     - floating-point square root
     - ``fp.sqrt``
   * - ``GEN_OP_FP_MOV``
     - floating-point move
     - ``fp.mov``
   * - ``GEN_OP_FP_CVT``
     - conversion and rounding to an integral value
     - ``fp.cvt``, ``fp.round``
   * - ``GEN_OP_FP_CMP``
     - floating-point compare, classify, minimum and maximum
     - ``fp.cmp``, ``fp.class``, ``fp.max``, ``fp.min``
   * - ``GEN_OP_VEC_ADD``
     - vector addition and conversion
     - ``vec.add``, ``vec.cvt``
   * - ``GEN_OP_VEC_SUB``
     - vector subtraction, compare, minimum and maximum
     - ``vec.sub``, ``vec.cmp``, ``vec.max``, ``vec.min``
   * - ``GEN_OP_VEC_MUL``
     - vector multiplication, carry-less included
     - ``vec.mul``, ``vec.clmul``
   * - ``GEN_OP_VEC_DIV``
     - vector division
     - ``vec.div``
   * - ``GEN_OP_VEC_SQRT``
     - vector square root
     - ``vec.sqrt``
   * - ``GEN_OP_VEC_MOV``
     - vector move, element insert and extract
     - ``vec.mov``, ``vec.ext``
   * - ``GEN_OP_VEC_LOAD``
     - vector load
     - ``vec.load``
   * - ``GEN_OP_VEC_STORE``
     - vector store
     - ``vec.store``
   * - ``GEN_OP_VEC_SHUF``
     - vector permute
     - ``vec.shuf``
   * - ``GEN_OP_VEC_LOGIC``
     - vector logic, shifts, rotates, bit operations, classification and
       cryptography
     - ``vec.logic``, ``vec.shl``, ``vec.shr``, ``vec.rol``, ``vec.ror``,
       ``vec.bitmanip``, ``vec.class``, ``vec.crypto``
   * - ``GEN_OP_NOP``
     - no operation, and the instructions that wait for an event
     - ``nop``, ``sys.wait``
   * - ``GEN_OP_SYSCALL``
     - a system call or an unconditional or conditional trap
     - ``sys.call``
   * - ``GEN_OP_FENCE``
     - a memory or instruction barrier
     - ``fence``
   * - ``GEN_OP_CMOV``
     - conditional move and select, integer minimum and maximum
     - ``int.cmov``, ``int.max``, ``int.min``, ``fp.cmov``
   * - ``GEN_OP_SETCC``
     - a condition written to a register
     - ``int.setcond``
   * - ``GEN_OP_NEG``
     - integer negation
     - ``int.neg``, ``atomic.neg``
   * - ``GEN_OP_INC``
     - increment
     - ``int.inc``, ``atomic.inc``
   * - ``GEN_OP_DEC``
     - decrement
     - ``int.dec``, ``atomic.dec``
   * - ``GEN_OP_INT_MADD``
     - integer multiply-add
     - ``int.madd``
   * - ``GEN_OP_INT_MSUB``
     - integer multiply-subtract
     - ``int.msub``
   * - ``GEN_OP_FP_MADD``
     - floating-point multiply-add
     - ``fp.madd``
   * - ``GEN_OP_FP_MSUB``
     - floating-point multiply-subtract
     - ``fp.msub``
   * - ``GEN_OP_VEC_MADD``
     - vector multiply-add
     - ``vec.madd``
   * - ``GEN_OP_VEC_MSUB``
     - vector multiply-subtract
     - ``vec.msub``
   * - ``GEN_OP_PREFETCH``
     - software prefetch
     - ``mem.prefetch``
   * - ``GEN_OP_CACHE_FLUSH``
     - cache maintenance: clean, flush, invalidate
     - ``cache.clean``, ``cache.flush``, ``cache.inval``
   * - ``GEN_OP_TLB_FLUSH``
     - TLB maintenance
     - ``tlb.flush``
   * - ``GEN_OP_VEC_PREFETCH``
     - vector prefetch
     - ``vec.prefetch``
   * - ``GEN_OP_INT_ALU_SHORT``, ``GEN_OP_INT_ALU_LONG``,
       ``GEN_OP_FP_ALU_SHORT``, ``GEN_OP_FP_ALU_LONG``,
       ``GEN_OP_VEC_ALU_SHORT``, ``GEN_OP_VEC_ALU_LONG``
     - reserved latency classes, in the encoding map of every trace
     - none: no instruction has them

A software prefetch, and a cache or TLB maintenance operation by address,
carries an access of size 0 at the address it names, so that a model of the
memory system sees it in the order of the demand accesses.

.. _branch-types:

Branch types and flags
----------------------

Every instruction has one branch type and a set of flags.  Every type but
``BRANCH_NONE`` ends a basic block.

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Branch type
     - Meaning
   * - ``BRANCH_NONE``
     - the instruction does not end a block
   * - ``BRANCH_DIRECT``
     - the target is in the encoding
   * - ``BRANCH_INDIRECT``
     - the target comes from a register or from memory
   * - ``BRANCH_SYSCALL``
     - a system call or a trap: control goes to an exception handler
   * - ``BRANCH_ERET``
     - an exception return
   * - ``BRANCH_REP``
     - one iteration of an x86-64 ``REP`` string instruction or an AArch64
       memory copy or memory set instruction (:ref:`fanout-self-loop-bbs`)

Three instruction flags refine the type:

- ``CST_INSN_FLAG_BRANCH_COND``: the instruction may go either way.
- ``CST_INSN_FLAG_CALL``: it leaves a return address.
- ``CST_INSN_FLAG_RETURN``: it is a return by the architecture's own
  convention, which a frontend steers by its return-address stack.

.. list-table::
   :header-rows: 1
   :widths: 40 26 34

   * - Instruction
     - Type
     - Flags
   * - conditional branch
     - ``BRANCH_DIRECT``
     - conditional
   * - direct jump
     - ``BRANCH_DIRECT``
     - none
   * - direct call
     - ``BRANCH_DIRECT``
     - call; also conditional for a conditional MIPS call
   * - indirect jump
     - ``BRANCH_INDIRECT``
     - none
   * - indirect call
     - ``BRANCH_INDIRECT``
     - call
   * - return
     - ``BRANCH_INDIRECT``
     - return
   * - RISC-V ``jalr`` whose ``rd`` and ``rs1`` are both link registers and
       differ
     - ``BRANCH_INDIRECT``
     - return and call
   * - system call, breakpoint, unconditional trap
     - ``BRANCH_SYSCALL``
     - none
   * - conditional trap (MIPS ``teq`` and its family, x86 ``into`` and ``bound``)
     - ``BRANCH_SYSCALL``
     - conditional: taken when it fires
   * - exception return
     - ``BRANCH_ERET``
     - none

The direction and the target of each executed branch are in its record
(:doc:`format`, "Branch Outcome").

Instruction flags
-----------------

Besides the three branch flags an instruction of a template carries:

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Flag
     - Set when
   * - ``CST_INSN_FLAG_HAS_IMM``
     - the instruction has an immediate, which the template then holds
   * - ``CST_INSN_FLAG_ATOMIC``
     - the opcode rule below says so (:ref:`atomic-flag`)
   * - ``CST_INSN_FLAG_VEC``
     - the instruction has vector operands, so its records carry lane masks
   * - ``CST_INSN_FLAG_LANE_PARALLEL``
     - it has, and each lane of its result depends on that lane of its sources
       alone
   * - ``CST_INSN_FLAG_HAS_DEP_BLOCK``
     - the template states the instruction's dependency map; without it every
       destination and store is taken to depend on every source and load
   * - ``CST_INSN_FLAG_SYSTEM``
     - the block lies in the kernel's part of the address space

.. _atomic-flag:

Atomic flag
-----------

``CST_INSN_FLAG_ATOMIC`` is set by the word and the opcode, by one rule for all
targets (``Vocab::atomic`` in ``champsim_tracer_vocab.cc``): it is set for every
word of the ``atomic`` domain, and for every instruction whose opcode is
``GEN_OP_XCHG``, ``GEN_OP_FENCE``, ``GEN_OP_CACHE_FLUSH`` or
``GEN_OP_TLB_FLUSH``.  An x86-64 instruction with a ``LOCK`` prefix takes the
``atomic`` word of its operation, so a locked add is a ``GEN_OP_INT_ADD`` with
the flag and an unlocked one is a ``GEN_OP_INT_ADD`` without it.

.. _registers:

Register ids
------------

Registers are generic: one set of names serves the four targets.  The rule that
decides an architectural register's id is this: **two registers share one id
exactly when a consumer that orders an access to one against an access to the
other is right to do so, and have separate ids when it is not.**  A false
dependency costs a simulation as much as a missing one.

The emulator states each register an instruction names by its role and its
architectural number.  The register map in ``champsim_tracer_vocab.cc`` turns
the pair into an id.  A read or a write of a zero register is recorded, as
``REG_ZERO``.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Id
     - Registers
   * - ``REG_NONE``
     - no register; never written into a template
   * - ``REG_GPR0`` .. ``REG_GPR59``
     - general-purpose registers by architectural number, less those with an id
       of their own below
   * - ``REG_SP``
     - the stack pointer
   * - ``REG_FP_REG``
     - the frame pointer
   * - ``REG_LR``
     - the link register
   * - ``REG_ZERO``
     - the register that always reads zero
   * - ``REG_PC``
     - the program counter, where an instruction reads it as an operand
   * - ``REG_FLAGS``
     - the condition flags; on RISC-V, ``mstatus`` and its view ``sstatus``
   * - ``REG_FPR0`` .. ``REG_FPR63``
     - scalar floating-point registers that are no part of a vector register
   * - ``REG_VEC0`` .. ``REG_VEC63``
     - vector registers
   * - ``REG_PRED0`` .. ``REG_PRED31``
     - predicate registers and floating-point condition codes
   * - ``REG_FCSR``
     - floating-point control and status
   * - ``REG_VCTRL``
     - vector configuration
   * - ``REG_VSTART``
     - RISC-V ``vstart``
   * - ``REG_VCSR``
     - the vector unit's own control word: RISC-V ``vxsat``, ``vxrm`` and
       ``vcsr``; MIPS ``MSACSR``
   * - ``REG_ACC0`` .. ``REG_ACC3``, ``REG_ACCHI0`` .. ``REG_ACCHI3``
     - the low and the high halves of the MIPS accumulators
   * - ``REG_DSPCTRL``
     - MIPS ``DSPControl``
   * - ``REG_SEG0`` .. ``REG_SEG5``
     - x86-64 segment registers: cs, ds, es, fs, gs, ss
   * - ``REG_BOUND0`` .. ``REG_BOUND3``
     - x86-64 bound registers
   * - ``REG_CTRL``
     - x86-64 control registers; AArch64 ``SCTLR`` of each exception level
   * - ``REG_DEBUG``
     - x86-64 debug registers; AArch64 ``MDSCR_EL1``
   * - ``REG_TLS``
     - the per-thread pointer register, where it is no general register or
       segment
   * - ``REG_SYS``
     - every other system register
   * - ``REG_MATRIX``
     - a name for matrix registers that no target's map yields
       (:ref:`limits-modelling`)

How each target fills the banks:

.. list-table::
   :header-rows: 1
   :widths: 18 21 21 20 20

   * -
     - x86-64
     - AArch64
     - RISC-V
     - MIPS
   * - ``REG_GPR0`` and up
     - 16: the number in the encoding
     - ``x0`` .. ``x28``
     - ``x3`` and up, except ``x8``
     - ``$1`` .. ``$28``
   * - ``REG_SP``
     - ``rsp``
     - ``sp``
     - ``x2``
     - ``$29``
   * - ``REG_FP_REG``
     - ``rbp``
     - ``x29``
     - ``x8``
     - ``$30``
   * - ``REG_LR``
     - none
     - ``x30``
     - ``x1``
     - ``$31``
   * - ``REG_ZERO``
     - none
     - ``xzr``
     - ``x0``
     - ``$0`` and MXU ``XR0``
   * - ``REG_FPR0`` and up
     - 8: the x87 registers, which the MMX registers share
     - none: a floating-point register is the low part of its vector register
     - ``f0`` .. ``f31``
     - none: a floating-point register is the low half of its MSA register
   * - ``REG_VEC0`` and up
     - 16: ``xmm`` and ``ymm``
     - 32: ``v`` and ``z``
     - 32
     - 32 MSA registers, then the MXU registers
   * - ``REG_PRED0`` and up
     - none
     - ``p0`` .. ``p15``
     - none: the mask is ``v0``
     - the eight condition codes of the ``FCSR``
   * - ``REG_FCSR``
     - ``MXCSR`` and the x87 control word
     - ``FPCR`` and ``FPSR``
     - ``frm``, ``fflags``, ``fcsr``
     - ``FCSR``
   * - ``REG_VCTRL``
     - none
     - the vector length and ``FFR``
     - ``vl`` and ``vtype``
     - none
   * - the per-thread pointer
     - the fs segment, ``REG_SEG3``
     - ``TPIDR_EL0`` and ``TPIDRRO_EL0``, ``REG_TLS``
     - ``x4``, ``REG_GPR4``
     - ``UserLocal``, ``REG_TLS``

Three placements deserve a consumer's attention:

- The x86-64 direction flag and the x87 status word are ``REG_SYS``, apart from
  the condition flags and from the control word that arithmetic rounds by.
- A RISC-V instruction that writes a floating-point or vector register also
  names ``REG_FLAGS`` as a destination: it marks that state dirty in
  ``mstatus``.
- An access to part of a register names the whole register.

An x86-64 ``WRMSR`` states the value it wrote as ``EDX:EAX`` held it.  Where a
model-specific register has read-only bits, its content can differ.

.. _field-ids:

Field ids
---------

The fields of an entry are named by the ``field_id`` map.  :doc:`format`
("Field-Delta Sections") holds each field's meaning and encoding; this is the
list of the names the map has.

One id each:

- the branch outcome, ``CST_FID_BRANCH_TAKEN`` and ``CST_FID_BRANCH_TARGET``;
- the access counts, ``CST_FID_N_LOADS`` and ``CST_FID_N_STORES``;
- the canonical flags byte, ``CST_FID_METAFLAGS`` (:ref:`metaflags`);
- the fields of the whole block, ``CST_FID_BB_START``, ``CST_FID_BB_STOP``,
  ``CST_FID_BB_FLAGS``, ``CST_FID_BB_FAULT_DEPTH`` and ``CST_FID_BB_N_FAULTS``;
- names the map holds and no entry carries, since the template states the fact:
  ``CST_FID_INSN_BYTES_LO``, ``CST_FID_INSN_BYTES_HI``,
  ``CST_FID_INSN_OPCODE``, ``CST_FID_INSN_BRANCH_TYPE``,
  ``CST_FID_INSN_FLAGS``, ``CST_FID_INSN_IMMEDIATE``, ``CST_FID_INSN_SIZE`` and
  ``CST_FID_EXTENDED``.

One id for each of the 512 slots of a family (the slot number follows the
name):

.. list-table::
   :header-rows: 1
   :widths: 50 50

   * - Family
     - Written
   * - ``CST_FID_LOAD_ADDR``, ``CST_FID_STORE_ADDR``
     - for every access
   * - ``CST_FID_LOAD_SIZE``, ``CST_FID_STORE_SIZE``
     - for every access
   * - ``CST_FID_LOAD_DATA``, ``CST_FID_STORE_DATA``
     - with memory data captured, for an access that has a value
   * - ``CST_FID_LOAD_PPAGE``, ``CST_FID_STORE_PPAGE``
     - with ``physaddr=1`` in system mode, for an access that reaches memory
   * - ``CST_FID_DST_REG``, ``CST_FID_DST_REG_WIDTH``
     - with register data captured, for each destination that has a value
   * - ``CST_FID_SRC_LANE_MASK``, ``CST_FID_DST_LANE_MASK``
     - for each operand of a vector instruction
   * - ``CST_FID_LOAD_DATA_LANE_MASK``, ``CST_FID_STORE_DATA_LANE_MASK``
     - for each access of a vector instruction that fills or drains lanes
   * - ``CST_FID_BB_FAULT_INSN``
     - for each wrong-path instruction that raised, its position in the block

The block flags are ``CST_BB_FLAG_SYNTHETIC_FAULT`` (an instruction of the block
raised on a wrong path), ``CST_BB_FLAG_TRANSLATION_UNAVAIL`` and
``CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL`` (the next fetch of the wrong path, or
its first, would have faulted), ``CST_BB_FLAG_THREAD_END`` (the thread's last
entry) and ``CST_BB_FLAG_BRANCH_UNRESOLVED`` (the branch retired and where it
went was not observed).

.. _metaflags:

Canonical integer-flags byte
----------------------------

With register data captured, an instruction that writes the condition flags
carries them a second time in one form for every ISA, ``CST_FID_METAFLAGS``.
The byte is derived from the recorded value of ``REG_FLAGS``.

.. list-table::
   :header-rows: 1
   :widths: 30 26 22 22

   * - Bit
     - Meaning
     - x86-64 ``EFLAGS``
     - AArch64 ``NZCV``
   * - ``CST_METAFLAGS_Z``
     - zero
     - bit 6
     - bit 30
   * - ``CST_METAFLAGS_N``
     - negative
     - bit 7
     - bit 31
   * - ``CST_METAFLAGS_C``
     - carry
     - bit 0
     - bit 29
   * - ``CST_METAFLAGS_V``
     - overflow
     - bit 11
     - bit 28
   * - ``CST_METAFLAGS_P``
     - parity
     - bit 2
     - none: reads 0

Each bit is the architecture's own, copied: after a subtraction the x86-64
carry is a borrow and the AArch64 carry is its complement.  RISC-V and MIPS have
no integer flags register, and their traces carry no such byte.

.. _mem-access-pattern:

Access-pattern classes
----------------------

A template's profile gives each instruction that accessed memory one class for
its correct path and one for its wrong path.  The encoder follows the distances
between the addresses of successive accesses of that instruction, then the
differences between those distances, four levels in all:

.. list-table::
   :header-rows: 1
   :widths: 28 72

   * - Class
     - An access is counted here when
   * - ``CST_PAT_NONE``
     - the instruction made no access on that path
   * - ``CST_PAT_REGULAR``
     - its distance from the access before it is the one seen last; the first
       two accesses of an instruction count here
   * - ``CST_PAT_IRREGULAR``
     - a deeper level repeats, or a level grows by a constant factor
   * - ``CST_PAT_RANDOM``
     - none of these holds

The class written is the one most accesses fell in, and the more regular of two
that tie.  Two bits beside the class, ``CST_PROFILE_ADDR_CP`` and
``CST_PROFILE_ADDR_WP``, say that a value the instruction moved lies in a page
the correct path had accessed, which suggests a pointer; they are found only
with memory data captured.  The profile is a summary for a reader's
convenience, and a consumer may ignore it.

.. _isa-ids:

ISA identifiers
---------------

The ISA byte of the header has fixed numbers:

.. list-table::
   :header-rows: 1
   :widths: 14 40 46

   * - Value
     - Name
     - Target
   * - 0
     - ``TRACE_ISA_UNKNOWN``
     - none; the tracer refuses a target it has no register map for
   * - 1
     - ``TRACE_ISA_X86``
     - ``x86_64``
   * - 2
     - ``TRACE_ISA_AARCH64``
     - ``aarch64``
   * - 3
     - ``TRACE_ISA_RISCV``
     - ``riscv64``
   * - 4
     - ``TRACE_ISA_MIPS``
     - ``mipsel``

Header flags
------------

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Flag
     - Set when
   * - ``CST_FLAG_MEM_DATA``
     - ``memdata=1``, or ``wp_memdata=1`` with the wrong path on
   * - ``CST_FLAG_REG_DATA``
     - ``regdata=1``, or ``wp_regdata=1`` with the wrong path on
   * - ``CST_FLAG_PROFILE``
     - the templates carry profile blocks
   * - ``CST_FLAG_WP``
     - ``wp=1``: every entry has a wrong-path section
   * - ``CST_FLAG_FAULT``
     - a block of the trace ran inside an exception handler
   * - ``CST_FLAG_PHYSADDR``
     - ``physaddr=1`` in system mode

Body tags
---------

Each record of the body begins with a tag.  :doc:`format` ("Body Stream") gives
each record's layout.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Tag
     - Record
   * - ``BODY_TAG_ENTRY``
     - one execution of a block, or of part of it, with its wrong path
   * - ``BODY_TAG_THREAD_SWITCH``
     - the entries that follow are another thread's
   * - ``BODY_TAG_SPACE_SWITCH``
     - the entries that follow ran in another address space
   * - ``BODY_TAG_REGFILE``
     - registers of a thread, all of them or those that changed with no
       instruction to show it
   * - ``BODY_TAG_IFRAME``
     - the entry before it once more, stated in full, for a reader to check its
       own state by; ``iframe_rate`` says how often
   * - ``BODY_TAG_DEVIO_START``, ``BODY_TAG_DEVIO_STOP``
     - a block-device request was issued, or completed; the map has the two
       names only in a system-mode trace with ``devio=1``
   * - ``BODY_TAG_END``
     - the end of the body, with the number of entries

.. _ref-stats-sidecar:

The statistics sidecar
----------------------

Each trace ``<name>.cst`` has a text file beside it, ``<name>.stats.log``,
written when the segment closes.  Every line is a name and what it is, separated
by a space.  A sidecar that could not be written whole is reported on standard
error.

Close reasons
~~~~~~~~~~~~~

The ``close`` line says why the segment ended.  Four of the reasons leave it
incomplete: ``complete`` then says ``no``, and the run exits with a failure
status and a message that names the cause.

.. list-table::
   :header-rows: 1
   :widths: 20 14 66

   * - ``close``
     - ``complete``
     - The segment closed because
   * - ``BUDGET``
     - yes
     - the window's instructions are recorded; the last block is whole
   * - ``END``
     - yes
     - an END marker closed the last latched window
   * - ``EXIT``
     - yes
     - the program exited (user mode)
   * - ``IDLE``
     - yes
     - no traced context ran for ``latch_idle_insns`` instructions or
       ``latch_timeout`` milliseconds
   * - ``SHUTDOWN``
     - no
     - the machine shut down with a window open
   * - ``RESET``
     - no
     - the machine was reset with a window open
   * - ``CEILING``
     - no
     - the traced program's clock stood still for more than
       ``stall_ceiling_any`` instructions
   * - ``WRITE_ERROR``
     - no
     - bytes of the trace did not reach its file

``WRITE_ERROR`` replaces any other reason, and the sidecar then has a
``write_error`` line that says what failed.  The container of such a trace is
not closed, and ``cst_decode`` refuses it.

Times
~~~~~

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Name
     - Meaning
   * - ``run_ns``
     - host nanoseconds from the segment's opening to its close
   * - ``close_ns``
     - host nanoseconds the close took
   * - ``time_shift_ns``
     - how long the tracer held the guest's clock still during the segment;
       0 in user mode and under ``-icount``

Counters
~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Name
     - Counts
   * - ``access_overflows``
     - accesses an instruction made past the 512 of one direction that a
       record carries (:ref:`limits-bounds`); the first in a run is also
       named on standard error
   * - ``excluded_handlers``
     - interrupt handlers left out under ``interrupts=0``, and fault handlers
       left out under ``faults=0``
   * - ``returns_without_level``
     - exception returns made with no recorded exception to return from
   * - ``entries_held``, ``entries_released``
     - entries held back while their wrong path ran, and those of them settled
       since; equal in a trace that lost none
   * - ``closes_awaited``
     - budget closes that waited for held entries
   * - ``unopened_regions``
     - scheduled regions the run ended before; their names go to standard error
   * - ``static_skips``
     - blocks ``static_templates`` did not decode: a fetch would have faulted,
       or the block has no end within its bound
   * - ``rerun_sessions``
     - wrong paths begun again from their start because the emulator had to
       empty its translation cache; nothing of the abandoned attempt is recorded
   * - ``templates_wp_bytes``
     - bytes of memory held at the close by templates first made on a wrong path
   * - ``templates_wp_freed``
     - such templates whose content the memory limit freed
       (``wp_template_limit``)
   * - ``templates_wp_restored``
     - freed templates whose block was met again and kept its id
   * - ``decoded_insns``, ``decoded_insns_freed``
     - decoded instructions the run holds, and those it has freed
   * - ``devio_requests``, ``devio_unowned``
     - block-device requests issued in the segment, and those with no owner

Alerts
~~~~~~

An alert marks a place where the architecture did not tell the guest's threads
apart.  The tracer goes on.  The first in a segment prints one line to standard
error, ``champsim_tracer: ALERT:`` and the condition, and the sidecar counts
them all.  They occur in system mode.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Name
     - Raised when
   * - ``resume_without_switch``
     - a return to user resumes a thread other than the one that entered the
       kernel, no load of the stack pointer since the entry showed a switch,
       and the traced program was involved on either side
   * - ``thread_on_two_vcpus``
     - a return to user is made at the stack pointer of a thread, or the kernel
       loads the stack pointer a thread was left at, while another vCPU is
       still running that thread; the work here stays the thread's it was, or
       is given another

What executed
~~~~~~~~~~~~~

The rest of the sidecar counts what the segment recorded, once with the prefix
``cp_`` for the correct path and once with ``wp_`` for the wrong path:

- ``insns``, ``loads`` and ``stores``: always present;
- ``branch_``, ``opcode_``, ``src_`` and ``dst_`` followed by a branch type, an
  opcode or a register id: one line for each that occurred.

With ``histogram=N`` the same table follows a second time with the prefix
``histogram_`` and one column for each slice of the segment.
``histogram_interval`` is the width of a slice in correct-path instructions and
``histogram_slices`` the number of slices.  A wrong path is counted in the slice
of the entry that carries it.

These lines are from two runs of a small loop, the first with its wrong path and
the second with ``histogram=2,wp=0``:

.. code-block:: text

   close EXIT
   complete yes
   ...
   cp_insns 29
   cp_loads 4
   cp_stores 4
   cp_branch_BRANCH_DIRECT 4
   cp_branch_BRANCH_SYSCALL 1
   cp_opcode_GEN_OP_INT_ADD 8
   ...
   wp_insns 75
   wp_loads 11
   wp_stores 11
   ...

.. code-block:: text

   ...
   histogram_cp_opcode_GEN_OP_MOV 7 3
   histogram_cp_opcode_GEN_OP_LEA 1 0
   histogram_cp_opcode_GEN_OP_BRANCH 3 1
   ...

.. _plugin-args:

Plugin arguments
----------------

Arguments follow the plugin's path, separated by commas, each as ``key=value``.
A *flag* takes ``0`` or ``1``, or the emulator's own spellings such as ``on`` and
``off``.  A *count* is a decimal number.  In the modes column "both" means user
and system mode.

Every refusal is made before the guest runs, prints
``champsim_tracer: refused:`` and the cause to standard error, and exits with a
failure status.  An unknown key and a value that is not of its form are refused
for every argument; the last column names what else is.  The emulator hands a
bare ``memdata`` to the plugin as ``memdata=on``, so a flag may be given by its
name alone.

.. list-table::
   :header-rows: 1
   :widths: 21 12 14 10 43

   * - Argument
     - Value
     - Default
     - Modes
     - Meaning and refusals
   * - ``outfile``
     - path
     - ``champsim_tracer_out``
     - both
     - the trace is ``<outfile>.cst``; a ``.cst`` the value ends in is taken
       off.  Refused: an empty name; an existing file that is not a regular one
   * - ``compress``
     - command
     - none
     - both
     - a shell command that compresses each member of the container from standard
       input to standard output.  Refused: a program other than ``zstd``,
       ``xz``, ``gzip``, ``bzip2`` or ``lz4``
   * - ``memdata``
     - flag
     - 0
     - both
     - record the value of each correct-path access
   * - ``regdata``
     - flag
     - 0
     - both
     - record the value of each correct-path destination register
   * - ``wp``
     - flag
     - 1
     - both
     - record wrong paths
   * - ``wpdepth``
     - count
     - 64
     - both
     - instructions after which a wrong path begins no further block; the block
       in flight runs on to its end.  Refused: 0 with ``wp=1``
   * - ``wpprune``
     - 0, 1, 2
     - 0
     - both
     - omit wrong paths.  1: of a direct branch not yet seen taken, and of an
       indirect branch seen going to one target.  2: also of a conditional
       branch seen going one way.  Refused: a value past 2
   * - ``wp_memdata``
     - flag
     - as ``memdata``
     - both
     - record the values of wrong-path accesses
   * - ``wp_regdata``
     - flag
     - as ``regdata``
     - both
     - record the values of wrong-path destination registers
   * - ``wp_template_limit``
     - count
     - 268435456
     - both
     - bytes of templates first made on a wrong path that a segment may hold;
       past it their memory is freed when the emulator empties its translation
       cache.  Nothing in the trace changes.  0: no limit
   * - ``static_templates``
     - flag
     - 0
     - both
     - also write templates for blocks a branch could have gone to and that never
       ran; no entry names one
   * - ``static_depth``
     - count
     - 4
     - both
     - how many blocks deep the successors of such a block are followed
   * - ``faults``
     - flag
     - 1
     - system
     - record the handler of a fault that runs its instruction again; 0 leaves
       it out as an interrupt's is
   * - ``interrupts``
     - flag
     - 0
     - system
     - record interrupt handlers, one nesting level deeper in the interrupted
       thread
   * - ``devio``
     - flag
     - 1
     - system
     - record block-device requests
   * - ``physaddr``
     - flag
     - 0
     - system
     - record the physical page of each access; in user mode no page is recorded
   * - ``latch_idle_insns``
     - count
     - 0
     - system
     - close the segment as ``IDLE`` when no traced context has run for more than
       this many instructions of the whole guest.  0: never
   * - ``latch_timeout``
     - count
     - 0
     - system
     - the same by host milliseconds, which makes the trace depend on the host's
       speed.  0: never
   * - ``stall_ceiling_any``
     - count
     - 2000000000
     - system
     - end the run as ``CEILING`` when the traced program's clock has stood still
       for more than this many instructions of the whole guest.  0: never;
       refused with ``latch_idle_insns`` and ``latch_timeout`` both 0, since the
       capture could not end
   * - ``histogram``
     - count
     - 0
     - both
     - slices of the sidecar's histogram.  0: none.  Refused: more than 4096
   * - ``iframe_rate``
     - count
     - 100000
     - both
     - at each multiple of this many executions of a template, write the entry
       once more in full, for a reader to check itself by.  0: never
   * - ``program``
     - text
     - empty
     - both
     - stamped into the header
   * - ``comment``
     - text
     - empty
     - both
     - stamped into the header
   * - ``trace_window``
     - ``mode:keys``
     - the whole run
     - both
     - what part of the run is traced (:ref:`ref-window-keys`).  Refused:
       system mode with no marker window

.. _ref-window-keys:

Window modes and their keys
~~~~~~~~~~~~~~~~~~~~~~~~~~~

``trace_window`` takes one mode, a colon, and the mode's keys as ``key=value``
separated by ``+``; ``;`` separates them too, where the shell lets it through.
Counts are positions on the traced program's instruction clock
(:doc:`quickstart`).  An unknown mode, a key of another mode and a key given
twice are refused.

.. list-table::
   :header-rows: 1
   :widths: 14 18 18 50

   * - Mode
     - Key
     - Default
     - Meaning and refusals
   * - ``icount``
     - ``start``
     - 0
     - the position the window opens past.  User mode only, as are ``symbol`` and
       ``simpoint``
   * -
     - ``stop``
     - none
     - the position it closes at.  Refused: not past ``start``
   * - ``symbol``
     - ``name``
     - required
     - the symbol whose entry opens the window
   * -
     - ``occurrence``
     - 1
     - which entry of it does.  Refused: 0
   * -
     - ``simulation``
     - 0
     - instructions the window holds; 0: to the end of the run
   * - ``simpoint``
     - ``file``
     - required
     - the schedule: a line for each region, ``<interval> [<cluster>]``.  Each
       region is a trace of its own.  Refused: a file that cannot be read, that
       has a line of another form, names an interval twice, or names none
   * -
     - ``interval``
     - 100000000
     - instructions in an interval of the schedule.  Refused: 0
   * -
     - ``warmup``
     - 0
     - instructions recorded ahead of each region
   * -
     - ``simulation``
     - 0
     - instructions a region holds; 0: one interval
   * - ``marker``
     - ``simulation``
     - 1000000
     - instructions the window holds after START, or with ``simpoints`` each
       region holds.  Refused: 0
   * -
     - ``policy``
     - ``latch``
     - ``latch``: trace what maps a latched marker; ``trace-all``: trace every
       context from the first START on.  Refused: any other word
   * -
     - ``simpoints``
     - none
     - a schedule placed on the clock that starts at START.  System mode only;
       refused with ``policy=trace-all``
   * -
     - ``interval``, ``warmup``
     - 100000000, 0
     - as for ``simpoint``.  Refused without ``simpoints``

.. _env-knobs:

Environment variables
---------------------

No environment variable changes what the tracer does: neither the plugin nor its
tools read one (no source file under ``contrib/plugins/champsim_tracer`` calls
``getenv``), and the validator checks its traces from runs it gives an empty
environment (``trace()`` in
``contrib/plugins/champsim_tracer/validator/champsim_tracer_validator/run.py``).  The
environment is an input of two other things: the compressor command inherits it,
and under ``qemu-<target>`` the guest program does, whose stack it moves
(:ref:`limits-reproducibility`).
