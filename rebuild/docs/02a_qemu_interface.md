# ChampSim Tracer — Layer 2a: what the instrument must expose

*This is the instrument side of Layer 2. `02_shape.md` derives the tracer's parts from reality and
the intent. This tab states **what those parts need QEMU to expose, at which moment, and why**. It
then accounts for **every existing base-QEMU modification** against those needs. Nothing is dropped
silently. A modification that serves a need is kept or reshaped. One that only served a workaround
the derived design no longer has is removed, with the reason. A need nothing meets yet is a new
interface.*

*Each need is weighed on four counts, stated separately: **REALITY** (what the processor or system
physically does), **INTENT** (which Layer 1 requirement it serves), **CORRECTNESS** (what makes the
exposed fact the right one), and **ACCURACY** (the right moment and extent, with nothing fabricated,
stale or lost). Evidence is in `research/R9a_qemu_data_path.md`, `research/R9b_qemu_wp_time_system.md`
and the dossiers cited per need. The golden is evidence, never the template.*

*Receipts: `[§n]` Layer 1; `[02 X]` a part of `02_shape.md`; `[R9a §n]`, `[R9b Wn/Tn/Sn/Ln]`
research entries; `[git:sha]` a commit; `[src file:line]` a source line; `[hdr]`
`include/qemu/qemu-plugin.h`; `[qm]` `qemu_modifications.rst`; `[ruling …]` a maintainer ruling;
`[ledger #n]` the archived task ledger.*

---

## 0. The boundary

The intended architecture `[ruling 2026-09-24, memory project_intended_architecture]`: "This was
meant to be achieved in TWO PARTS: (1) a speculative execution extension of base QEMU, and (2)
widening the plugin window to properly classify each instruction. A further extension was supposed to
be simple: EXPOSE THE EMULATION STEPS THEMSELVES TO THE PLUGIN, and the plugin determines the
instruction's memops, regops, etc. — all instruction information from its behavior itself."

QEMU's part therefore has two jobs:
- the **speculative-execution engine**: a contained, zero-time wrong path;
- a **narrow, read-only exposure** of what it emulates: the op stream, decode-site-only facts,
  retirements, accesses, events and context.

**Derivation lives in the plugin.** The memory record of that ruling places "the insn-dataflow
statement layer, per-target statement calls, helper notes, fan pools" inside the translators "on the
WRONG side of the boundary".

QEMU also carries changes that are neither part: determinism pins, lifecycle notification, and
upstream defect fixes. They are accounted for in §1 L, §1 Tm and §4. The clean-rewrite licence
applies throughout: change the interface wherever that simplifies the plugin side
`[§4.5][ruling 2026-11-01T22:42]`.

**Moments:**

| Moment | When |
| --- | --- |
| **T** | translation |
| **R** | an instruction's retirement |
| **A** | a memory access |
| **I** | inside an instruction (a helper) |
| **E** | an exception, context change or async event, at its instant |
| **B** | the cpu loop, immediately after a TB returns |
| **L** | machine lifecycle |

**Fork base.** Upstream tag `v10.0.8`. Outside the plugin directory and the repository's own files
(`.github/`, `.gitignore`, `CLAUDE.md`), the fork's diff `git diff --shortstat v10.0.8 champsim-trace`
touches 245 files, +45,266/−3,687.

---

## 1. The needs

### T — what an instruction is  (serves `[02 B]`, `[02 C]`, `[02 G]`)

**T.1 Expose the pre-optimisation op stream.** For each instruction, QEMU exposes its ops in order,
each op's outputs and inputs, the identity of every temp, and the instruction boundaries. "Identity"
means which guest register a global temp is, and an id for each constant temp, so that a link-address
constant can be bound to its consumer.
- REALITY: The machine's own register reads and writes and its dependency structure are exactly what
  the ops implement.
- INTENT: Facts are derived from QEMU's behaviour, with no second decoder `[§3.1][§4.2]`.
- CORRECTNESS: Ops are read **before `tcg_optimize`**, because dead-store elimination removes
  architecturally real writes. A `movcond` destination is a write whether or not the condition fires
  `[git:83aafea3cf][R1 L1]`.
- ACCURACY: The stream is exposed per instruction, at T, once per translation.
- TODAY: The walk runs inside QEMU (`accel/tcg/insn-dataflow.c`, 2,913 lines) and hands the plugin
  derived sets `[R9a §5.1]`.
- CHANGE: **RESHAPE.** QEMU exposes the ops, and the plugin derives sets, provenance and transfer
  shape.

**T.2 Expose each helper's effects, statically and once per helper.** For each helper, QEMU states
which guest registers and env fields it reads and writes, and which guest memory it may access and in
what shape. The declaration sits with the helper, once, on all four ISAs.
- REALITY: A helper is part of the instruction's behaviour, but its body is C, not ops. TCG knows
  only its argument list and the coarse no-read/no-write-globals flags `[R1 §4.3 item 7]`.
- INTENT: "we instrument the helpers. no objections." `[ruling 2026-07-28]`. Static template facts
  need these effects at T `[02 B]`.
- CORRECTNESS: A declaration is exposure of the helper's behaviour, stated once where the helper is
  defined. It is not a per-decode-site derivation. Its truth is **verified**, not trusted: the
  behavioural oracle's runtime boundary diff (state diff = lower bound, IR = upper bound) checks every
  declaration in validation, because a state diff cannot be the tracer's own source at a 300–475×
  in-window cost `[R9a §5.12][memory project_behavioral_oracle]`.
- ACCURACY: Declarations are read at T. Runtime accesses arrive through R.2 with the instruction's
  identity.
- TODAY: Hand-adjudicated helper-usage tables exist for i386 and arm (1,252 lines). riscv and mips
  have none, so every result of their env-pointer helpers is unbounded `[R1 §4.3][R9a §5.1]`.
- CHANGE: **RESHAPE.** Per-helper declarations for all four ISAs, oracle-verified.
  - **Where it is written:** next to the helper's definition, once.
  - **Where QEMU attaches it to the translation:** at `tcg_gen_callN`, where the call is emitted and
    the instruction is known. Wrapping the `DEF_HELPER` macro instead would move the helper's body
    into another frame and break its `GETPC()` return-address unwinding.

**T.3 State the decode rule that accepted the bytes, on every decode path.**
- REALITY: Rule identity exists only at the decode site.
- INTENT: Every reachable instruction is classified `[§0]`. The plugin's vocabulary maps
  (ISA, rule) to a class `[02 B]`.
- CORRECTNESS: QEMU states identity only. The generic word (the class) is the plugin's.
- ACCURACY: The rule is stated per instruction, at T.
- TODAY: Decodetree emits rule names. x86 and MIPS stamp generated generic words inside QEMU. These
  decode paths state nothing `[R1 §4.6][R9a §5.1]`:
  - MIPS: MSA, TX79, VR54xx, Octeon, Loongson, LCSR, microMIPS, MIPS16e, nanoMIPS, MXU; MIPS DSP has
    no rule at all;
  - aarch64: SYS/MRS/MSR/TLBI/ZVA and CPY*;
  - x86: `multi0F`, 3DNow, RSM, UD.
- CHANGE: **RESHAPE.** QEMU states the rule only, generically: once in the decodetree emitter, once
  per hand-written decoder. The word tables move to the plugin. **ADD** coverage on every in-scope
  decode path. MIPS Release 6 is out of the rebuild's scope until the rebuild succeeds
  `[§3.6][ruling 8, 2026-10-28]`.

**T.4 State the decode-site-only facts.** These are:
- folded immediates and displacements;
- a lane selector folded into an offset;
- whether contiguous lowered accesses are one architectural access or many;
- no-access EA parts (base, index·scale/extend, displacement);
- vector element size and operand width where expansion loses them;
- the zero register;
- atomicity.

Weights and today's state:
- REALITY: The decoder knows each of these; no op carries them `[R1 §2]`.
- INTENT: Opcode, deps, lanes and synthetic EAs `[§3.3][§3.4]`.
- CORRECTNESS: Only facts that cannot survive into ops are stated. Anything an exposed op or helper
  declaration shows is not re-stated.
- ACCURACY: Each fact is stated where it arises, generically where possible (vector shape once in
  the gvec expander).
- TODAY: 28 statement verbs at 378+ per-target sites `[R9a §5.1]`.
- CHANGE: **RESHAPE** (§2.1 lists what goes).

**T.5 Translate on demand, in a stated decode mode.** A full buffer declines instead of flushing, and
the declines are counted.
- REALITY: The decoded shape of code the guest has not reached.
- INTENT: Never-executed coverage, and tails of runs `[02 C, G]`.
- CORRECTNESS: QEMU's own decode, in the mode the target address would execute in.
- ACCURACY: The translation is translate-only, with no execution. A decline is counted and declared,
  never silent. **It has no side effect on the guest:** its code fetch uses the W.2 walk with a
  non-installing fill, so it sets no page-table Accessed bit and installs no TLB entry. A real core
  that has not fetched a page has not marked it accessed.
- TODAY: `qemu_plugin_translate_at` and `decode_only_nobuf` (v24) `[git:9936716463]`. They use the
  current vCPU mode `[hdr:2273-2276]`, and their fetch goes through the ordinary fill, which can
  write A bits.
- CHANGE: **KEEP**, add the mode parameter, and route the fetch through W.2.

**T.6 Never split a registered byte sequence across TBs.**
- REALITY: A marker is a property of bytes `[git:b6a76f51cc]`.
- INTENT: A marker must never be missed `[§3.7][ruling 2026-08-01]`.
- CORRECTNESS: The whole sequence is in one TB. That TB is keyed by every physical page it covers, so
  a translate-time decision cannot carry one address space's predecessor page into another's. This
  is the case the 2026-08-01 design's page-straddle exception guarded `[memory project_marker_detection]`.
- ACCURACY: Detection is valid only on correct-path translations, never wrong-path or on-demand ones
  `[src champsim_tracer.cc:10500-10505][02 A]`. So a translation made on the wrong path or on demand
  is keyed apart from correct-path translations (its own cflags, as W.9 already gives wrong-path
  translations), and the correct path never executes a translation it did not scan. Otherwise a
  marker first translated on the wrong path would be reused unscanned. The cost of the duplicate
  translations is measured in Layer 3.
- TODAY: `register_nosplit_code_sequences`, with continue-through and retreat `[R9b S13]`.
- CHANGE: **KEEP.** The retreat stays maintainer-vetoable.

**T.7 The static branch target** of every direct branch, including never-taken encodings, masked to
the operand size.
- REALITY: The translator resolves it to chain TBs.
- INTENT: "the branch target must come from QEMU's exposed branch-target plumbing" `[ruling 17]`.
- CORRECTNESS: It is the target the instruction encodes.
- ACCURACY: Stated at T.
- TODAY: `qemu_plugin_insn_branch_target_pc` `[git:9feaade8ec]`. Defects: the x86 target lacks the
  16/32-bit EIP mask; MIPS never-taken encodings publish no target; `BLTZAL $0` records its
  fall-through `[R9a §5.2]`.
- CHANGE: **KEEP** and fix all three.

**T.8 The per-instruction delay-slot property.** Slot width, branch-likely annulment, and none for
ERET/DERET.
- REALITY: QEMU knows it (`BDS16/BDS32` hflags) `[R3 §4.3 gap 1]`.
- INTENT: Delay slots keep true execution order `[git:8ea8880799]`.
- CORRECTNESS: It is the decoder's own fact.
- ACCURACY: Stated at T. An annulled slot must never look executed. While the wrong path is on, the
  translator **ends the TB between a branch-likely and its slot**. The excursion for a taken likely
  branch then launches (W.4) before the slot has run or stored anything, which is the state the
  not-taken side needs `[02 F]`. QEMU already starts TBs inside a delay slot (the branch state rides
  in hflags and `btarget`), so this needs no new translation state.
- TODAY: Not exposed. The plugin string-matches rule names `[R1 U4]`. QEMU emits a not-taken
  branch-likely exit *after* the slot's plugin callbacks `[src target/mips/tcg/translate.c:15892-15899]`.
- CHANGE: **ADD**, with the TB break above. R6 forbidden slots are deferred with R6.

**T.9 The reason a TB ended.** Transfer, page, budget, MMIO, halving, hflag change, or never-split
retreat.
- REALITY: True blocks end only at transfers. TBs end for many other reasons `[R3 §4.1]`.
- INTENT: True basic blocks `[§3.2]`.
- CORRECTNESS: It separates a block end from a translation artefact.
- ACCURACY: Stated at T.
- TODAY: Not exposed `[R3 §4.3 gap 3]`.
- CHANGE: **ADD.**

**T.10 One register identity, for dependency and for value.**
- REALITY: An architectural register is one thing.
- INTENT: Generic IDs shared exactly when ordering one against the other is right `[§3.4]`.
- CORRECTNESS: One spelling per register. The split produced the R9, R10 and R11 contradictions
  `[R1 §5.4]`.
- ACCURACY: The same handle names the dependency at T and the value at R.
- TODAY: TCG globals and `declare_regfile` serve identity; the gdbstub serves values. They are joined
  by two generated tables per ISA. MIPS needed gdb XML for values at all `[git:cc98689631]`.
- CHANGE: **RESHAPE.**

**T.11 The virtual PC in TB identity while a plugin instruments** (no `CF_PCREL`).
- REALITY: An instruction's address is the executing mapping's.
- INTENT: Correct attribution `[§3.6]`.
- CORRECTNESS: A per-mapping fact minted at T must not answer for another mapping
  `[git:968348d80a]`.
- ACCURACY: Identity is fixed at TB creation.
- TODAY: `tcg_cflags_set_pcrel` withholds `CF_PCREL`.
- CHANGE: **KEEP.** This fixes a latent upstream plugin defect.

**T.12 An illegal-instruction translation states its architectural length,** on every target.
- REALITY: A decoder delimits bytes even when it cannot execute them.
- INTENT: Every reachable instruction is classified, undecodable bytes included (ILLEGAL on the wrong
  path) `[02 F]`.
- CORRECTNESS: Where the architecture defines the length, it is the architecture's, not QEMU's
  partial-decode position.
- ACCURACY: Stated at T. Where the architecture defines none (some x86 byte sequences), QEMU states
  the length its decoder consumed before raising, marked as QEMU's. That delimitation is the
  emulator's own: it is where the next instruction would start if execution continued. So it is a
  stated fact, not a guess `[02 F]`.
- TODAY: Fixes exist only on unmerged commits:
  - `[git:082a999443]`: an unimplemented x86 opcode still has a length;
  - `[git:06c6cf6186]`: unimplemented MIPS MDMX raises RI, not a silent nop;
  - `[git:acb8e9b3e0]`: EXTRQ /0.

  All three are on `refs/arc3/monster-tip` (a ref, not a branch) only, **not on `champsim-trace`**.
- CHANGE: **ADD**, carrying those fixes.

### R — what an instruction did  (serves `[02 D]`, `[02 A]`)

**R.1 Post-retirement delivery at every retirement path.** Each delivery carries:
- the instruction's identity;
- its committed destination values (when register capture is on);
- that it retired;
- its direction (conditional branches);
- its successor PC.

Weights and today's state:
- REALITY: Results commit at retirement. Upstream: "We can't instrument after instructions that
  change control flow" `[src accel/tcg/translator.c:457-467]`.
- INTENT: Values, outcomes and extents are taken when they are produced
  `[§3.5][§4.7][ruling 2026-11-02T00:53]`.
- CORRECTNESS: The values are the ones the instruction committed, attributed to that instruction.
- ACCURACY: No later read of a single-slot "last value" field.
- TODAY: Nothing runs after an instruction (`plugin_gen_insn_end` is dead code after exits,
  `[src plugin-gen.c:335-340]`). Direction is a per-vCPU stamp read one dispatch late
  `[git:59f8101261]`.
- CHANGE: **ADD.** The points:

| Path | Point |
| --- | --- |
| Instruction followed by another in the same TB | the next instruction's pre-execution point, which is exact and already exists |
| Instruction ending the TB | on **each exit arm**, before `goto_tb` / `exit_tb` / `lookup_and_goto_ptr`, through a translator hook the targets call per exit. The successor is a translation-time constant for direct exits and the PC for indirect ones. Common code at `tcg_gen_goto_tb` knows neither the arm nor the next PC `[review 2026-11-02 round 2, finding 2]`. Under `!CF_PCREL` the PC must be materialized before `goto_tb`, and MIPS today has only the after-ordering. Precedent: `59f8101261`'s per-arm stamp. |
| Helper completes the instruction, then `cpu_loop_exit` (hlt, mwait, pause, WFI, WFE, YIELD, RISC-V WFI, MIPS WAIT, single-step) | in the helper, before the exit |
| User-mode syscall | after `cpu_loop` writes the result and before `process_pending_signals`. Today `syscall_ret_cb` fires before the writeback. |
| `exit` / `exit_group` | at syscall entry |
| ERESTARTSYS (user mode) | **retired**, as an advancing trap: the syscall instruction trapped and the kernel ran. Its successor is its own PC, because the kernel rewound it, or the signal handler when a signal is delivered first (E.1). At the same point as any user-mode syscall |
| ESIGRETURN | retires with the restored registers |
| User-mode fault that raises a signal (SIGSEGV/SIGILL/SIGBUS/SIGFPE); user-mode trap (int3, INTO → SIGTRAP) | at `cpu_loop`'s signal queueing, classified by cause: a re-executing fault does not retire, an advancing trap does. Signal delivery and `sigreturn` are user-mode entry/return events (E.1, E.2). |
| System-mode advancing trap (svc, ecall, syscall, `int n`, MIPS syscall/break) | at exception delivery, classified by cause. x86 system `SYSCALL` raises no exception, so its inline helper needs the point. |
| Re-executing fault (system) | not retired; E.1 |
| Mid-TB end without an exception | R.6 |
| REP/MOPS iteration | R.3 |
| Wrong-path step | the same delivery, inside the speculative step (W.3) |

**R.2 Access delivery with the instruction's identity and the static row it realizes.** Each
delivery carries:
- address, size and direction;
- the value (≤ `MO_128`, otherwise declared absent);
- the physical page;
- the ordering class.

Weights and today's state:
- REALITY: Each access is performed by one instruction and realizes one of its architectural
  accesses.
- INTENT: Addresses, sizes and data on every memop `[§3.3]`.
- CORRECTNESS: Attribution is exact.
- ACCURACY: Delivered at A. A value wider than the read-back bound is `ABSENT`, never zero
  `[§3.10]`.
- TODAY: Matching is positional, because `qemu_plugin_meminfo_t` carries no row `[R9a G9]`. Wider
  values read as `VALUE_INVALID` `[src plugins/api.c:881-896]`.
- CHANGE: **RESHAPE:** add identity, row and ordering class.

**R.3 Per-iteration REP/MOPS retirement,** with coherent registers and the architectural count.
- REALITY: These instructions are interruptible, and "the register file will be changing
  per-iteration" `[ruling AC-22]`.
- INTENT: One iteration per body entry `[§3.3][02 §3.2]`.
- CORRECTNESS: The count comes from the count register `[git:ffc26a76b8]`.
- ACCURACY: Each iteration's registers are its own.
- TODAY: Six `qemu_plugin_rep_*` last-value fields, read late with a PC compare. They have no
  changelog entry and got no version bump. MOPS registers are rewritten per piece `[R9a §5.5]`.
- CHANGE: **RESHAPE.** The facts are kept; delivery becomes per iteration.

**R.4 An exact retired-instruction count, correct path only,** cheap enough for fast-forward, and
attributable per context and per privilege. It can be read at every context switch (E.3, E.4) and at
every exception entry and return (E.1, E.2), so the system-mode clock counts only user-privilege
instructions of gated contexts `[02 A]`.
- REALITY: The program's position is the instructions it retired.
- INTENT: SimPoint positioning `[§3.7]`, independent of the wrong path `[ruling R-1016-C]`.
- CORRECTNESS: Never wrong-path instructions; never dispatched-but-not-retired ones.
- ACCURACY: Exact at every retirement.
- TODAY: None. The plugin composes it from per-instruction inline adds, with a one-dispatch lag,
  credits, and a WP save/restore `[R6 §4.2]`.
- CHANGE: **ADD.**

**R.5 Architecturally materialized x86 flags at retirement.**
- REALITY: Every ALU op writes EFLAGS. Laziness is a QEMU optimization `[ruling 2026-07-28]`.
- INTENT: Register data `[§0]`.
- CORRECTNESS: The value is the architectural flags.
- ACCURACY: Computed at the retirement read.
- TODAY: `cpu_compute_eflags` on the gdbstub read, plus `gen_update_cc_op` at every instruction start
  under a plugin `[git:8f972f09c6, 6866ffae5d]`. That is an upstream defect fix.
- CHANGE: **KEEP**, and drop the obsolete "KNOWN LIMITATION" comment.

**R.6 An extent fact when a TB is abandoned without an exception.** The cases are
`cpu_io_recompile`, SMC on the current TB, a watchpoint, `page_unprotect`, a serial re-run of an
atomic, and chunk re-entry.
- REALITY: A dispatched TB is not proof that it ran `[git:a07df2d053]`.
- INTENT: The executed range `[§3.2]`.
- CORRECTNESS: The count is the number of instructions that retired.
- ACCURACY: Delivered at the moment of abandonment.
- TODAY: No event; the plugin infers it.
- CHANGE: **ADD.** QEMU computes it in `cpu_restore_state`.

**R.7 Helper and bulk accesses in the architectural shape.** DC ZVA and CBO.ZERO are one block
write. FXSAVE/XSAVE areas, LDn/STn element fans, MOPS per unit and RVV unit-stride accesses each
carry their datum register. x86 INS is one store: QEMU's dummy restartable write
`[src target/i386/tcg/translate.c:1504-1516]` is tagged as an emulation artifact and is not
published.
- REALITY: A real machine performs one block write, or one store `[R1 §3 item 5]`.
- INTENT: Every access is visible `[§3.3]`.
- CORRECTNESS: The shape is the architecture's, identical across user mode, system mode, CP and WP.
- ACCURACY: Delivered at A, attributed by R.2.
- TODAY: `arm_plugin_bulk_mem_cb` pieces of ≤16 B; CBO.ZERO as 64 one-byte stores; mode-dependent
  ZVA shapes `[R9a §5.6]`.
- CHANGE: **RESHAPE.** **KEEP** the visibility fix: user-mode `probe_access` returns NULL under memory
  callbacks `[git:c9d01eb874]`, which fixes an upstream defect.

### E — where and whose  (serves `[02 E]`, `[02 A]`)

**E.1 Exception entry, delivered synchronously.** Each delivery carries:
- the cause class (re-executing fault, advancing exception, or async);
- the handler PC;
- the fault address;
- the resume PC;
- the **attempted access** (vaddr, size, direction and static row) when the cause is a memory fault;
- the context at that instant.

User mode delivers the same at signal queueing and delivery.

Weights and today's state:
- REALITY: Faults nest per task and keep program order. The faulting attempt reached the MMU, even
  though the instruction did not retire `[R5 §1.5]`.
- INTENT: Synchronous kernel work, recorded at its depth `[§3.6]`.
- CORRECTNESS: The cause class decides re-execute versus advance. On riscv and mips only the cause can
  decide it `[R2 §1.2]`.
- ACCURACY: Delivered at E. Today's deliveries come late, at the next TB.
- TODAY:
  - A per-vCPU fault stack, pushed only for re-executing faults.
  - A queued event drained at the next TB entry `[R9b S4, S6]`.
  - No cause, no handler PC, no attempted access.
  - Advance-past exceptions raise nothing.
  - x86 MCE is pushed as a synchronous fault `[R5 F23]`.
  - User mode reads zero.
- CHANGE: **RESHAPE** to synchronous delivery. The plugin keeps nesting per thread; a per-vCPU stack
  is the wrong unit. Candidate to backport: the upstream discontinuity callbacks, which carry an
  exception's from/to PC. They first shipped in v10.2.0, absent from v10.1.0, while upstream's
  constant still read 5; upstream's later version 6 notes list them `[src include/qemu/qemu-plugin.h
  @v10.2.0:79,166-187][src include/plugins/qemu-plugin.h @origin/master:77-87]`. No upstream PR is
  involved `[ledger #179]`.

**E.2 Exception return, delivered synchronously for every return,** with its target. In user mode,
`sigreturn` counts as a return.
- REALITY: Fixups, emulation, signals and nested-EXL return elsewhere `[R5 §3 item 6]`.
- INTENT: Nesting depth `[§3.6]`.
- CORRECTNESS: The nesting follows the architecture's own return contexts.
  - **A frame is pushed only when the hardware creates a return context.** That is every exception
    entry on x86, aarch64 and riscv. On MIPS it is an entry with EXL clear: an exception taken with
    EXL already set saves no EPC and creates no new return context. x86 `SYSCALL` (RCX/R11) and
    `SYSENTER` create one, so their inline helpers deliver an E.1 entry.
  - **Every exception return pops the top frame, last in, first out, whatever its target.** A
    return elsewhere still pops its frame: a fixup, emulation, a `SYSCALL` left by `IRET`, or an
    interrupt from user mode returning into a signal handler. Matching by target would leave such a
    frame open forever, and the thread's later code would be lost.
  - A return with no frame open is recorded as such, never ignored.
- ACCURACY: Delivered at E.
- TODAY: A pop happens only on an exact resume-PC match. These returns never pop: x86 real-mode
  `iret`, AArch32 `eret`, riscv `mnret`, MIPS `deret`. x86 pushes a linear PC but compares `eip`
  `[R5 F24]`.
- CHANGE: **RESHAPE**, and cover every return.

**E.3 Writes to the architectural per-thread registers, and the user SP at endpoints**: derived in
the plugin, with no new QEMU event.
- REALITY: The hardware has no notion of a thread `[R11 §3, §4]`. Architecturally, it offers:
  - the psABI thread pointer (`FS` base, `TPIDR_EL0`, riscv `tp`, MIPS `UserLocal`);
  - the registers an OS may use to keep per-thread state (aarch64 `SP_EL0`/`TPIDR_EL1`/`TPIDRRO_EL0`,
    riscv `sscratch`, MIPS KScratch, x86 GS base and `KERNEL_GS_BASE`);
  - the user SP, at exception entry from user and at the return to user.

  No architectural event marks an in-kernel thread switch. Several of these writes are inline, with
  no single choke point `[review 02a B9]`.
- INTENT: Thread identity from architectural state only `[01 §4a][ruling 2026-11-02]`; never a join
  `[02 E]`.
- CORRECTNESS: The plugin needs three things:
  - **the retirement of every write to those registers**, identified by T.1 (the ops writing them)
    and T.2 (helper or cpreg writes), and delivered by R.1;
  - **their values at the instant**, through T.10's register identity;
  - **the user SP at the E.1 entry from user and at the E.2 return to user.**

  The plugin never interprets a value as "the current task". No OS structure, no per-image offset,
  and no memory location is read as identity.
- ACCURACY: Taken at the retirement instant, so attribution is never quantized to a TB.
- TODAY: Polled per TB through `get_thread_ptr`/`thread_ptr_tracks_current`. The per-ISA hooks fall
  back to Linux's `current` conventions: `SP_EL0` "iff it holds a kernel VA", `$28`, riscv
  task-derived identity, and `set_current_task_offset` (`curtask_off`) for x86-64 `[git:2039b02485,
  dce04fe6e9][R11 §1.2 D, §2]`.
- CHANGE: **RESHAPE** to derived-at-retirement. **REMOVE** every Linux-specific source:
  `set_current_task_offset`/`curtask_off`, the kernel-VA tests, and the `current` fallbacks. They are
  a tie to Linux, which is prohibited (01 §4a).

**E.4 Complete address-space-change coverage,** synchronous, with the label reporting the real ASID.
- REALITY: Every OS switches address space through privileged writes.
- INTENT: Refresh the content gate at every committed change `[§3.6]`.
- CORRECTNESS: Every write that changes the translation context is covered.
- ACCURACY: Delivered at E.
- TODAY: `register_asid_write_cb`, plus an event. Missing: MIPS `tlbr`, `mttc0` and MMID; aarch64
  TTBR1 and the TCR.A1 ASID (the label reports TTBR0 only) `[R5 F25]`.
- CHANGE: **KEEP**, and fill the gaps.

**E.5 Debug reads through a live context,** not subject to PAN or SUM, and seeing what the walker
would refill (MIPS HTW).
- REALITY: A debug read is not an architectural access.
- INTENT: Content-at-vaddr identity `[§3.6]`.
- CORRECTNESS: "Unreadable" must not masquerade as "foreign" `[R5 L13]`.
- ACCURACY: The read happens at the gate's moment, on the owning vCPU.
- TODAY: `read_memory_vaddr`, with the PAN fix `[git:1ea6a3af21]`, the SUM fix `[git:517e1cd9d3]` and
  the HTW fix `[git:3282e2983c]`.
- CHANGE: **KEEP.**

**E.6 Run on a specific vCPU's thread** at its next safe point.
- REALITY: Memory is read through that vCPU's own address space.
- INTENT: The content gate `[§3.6]`.
- CORRECTNESS: No cross-thread read of live vCPU state.
- ACCURACY: The work runs at the next safe point.
- TODAY: `async_run_on_vcpu` (v23).
- CHANGE: **KEEP.**

**E.7 Privilege, address-space label, translation on/off.**
- REALITY: These are the hardware's current mode.
- INTENT: `(thread_id, asid)` and `SYSTEM` `[§3.6]`.
- CORRECTNESS: The ASID is a label, never an identity.
- ACCURACY: Sampled at the instant of the record.
- TODAY: The `get_plugin_state` hooks `[R9b S1]`.
- CHANGE: **KEEP.**

**E.8 Disk-I/O ownership,** stated per request by QEMU: the guest store that published the request
to the device.
- REALITY: A device request is published by one guest store in one thread. Depending on the device,
  that store is:
  - the virtio doorbell, with or without ioeventfd: either way it is a vCPU store, and ioeventfd only
    changes which host thread later runs the device;
  - the IDE/AHCI command-register write;
  - under notification suppression, the ring-descriptor publish that the device consumes with no
    doorbell.
- INTENT: The consumer models thread blocking on I/O `[02 E]`.
- CORRECTNESS: The owner is the thread whose store published the request. The device records, per
  queue, the publishing store's context at that store. A request then carries its owner to
  DEVIO START, whichever host thread runs the device.
- ACCURACY: Resolved at the publishing instruction. A request that no observed store published is
  `UNRESOLVED`, never positional.
- TODAY: `register_devio_cb` sees the doorbell only on the vCPU-context virtio path. Everything else
  falls back to positional attribution, `attr=pos`, "a guess otherwise" by golden's own docs
  `[docs quickstart.rst:979-992]`. Its v13 change inserted an argument rather than appending it.
- CHANGE: **RESHAPE**: per-request owners on every publish path; positional attribution removed.

**E.9 Async delivery, recorded on the interrupted thread.** The delivery carries the departure PC
and the context at that instant. The async window is a frame on the **interrupted guest thread's**
nesting (E.1).
- **It closes** at the exception return that pops that frame (E.2).
- **A context switch inside the handler suspends it.** The frame stays on the departed thread. When
  that thread is switched back in, often still inside the interrupt-exit path that preempted it, its
  window is still open. The rest of its handler is excluded until the exception return that pops
  its frame.
- REALITY: An interrupt is delivered to one CPU at an instruction boundary `[R5 §1.6]`. The handler
  runs on the interrupted task's kernel stack. If it preempts, the task resumes later, possibly on
  another CPU, inside that same handler's exit path. The handler belongs to the interrupt, not to the
  task's program, until it returns `[R5 §1.6]`.
- INTENT: Async exclusion `[§3.6]`; depth is per guest thread.
- CORRECTNESS: The window belongs to the thread that was interrupted, so the resumed thread's handler
  tail is never traced as synchronous work. The interrupted thread's block was already emitted at
  delivery, with the departure PC as its successor.
- ACCURACY: Delivered at E, just outside the BQL that `cpu_exec_interrupt` holds (W.14).
- TODAY: The window is per vCPU and inert unless the event queue is enabled. It closes at a main-loop
  lookup by PC match, with tp and root discriminators, and needs a reset API `[R9b S5]`. The root
  discriminator exists because two no-TLS processes running one static image share a thread-pointer
  value, so a twin resuming at the same VA passed the (pc, tp) test `[git:75f8e8f987]`.
- CHANGE: **RESHAPE.** The close is an event on a per-thread frame, not a PC match. The twin case
  cannot arise: a twin is a different thread, with its own nesting, so its returns pop its own
  frames. No PC, thread-pointer or root comparison is made.

### W — a contained, zero-effect wrong path  (serves `[02 F]`)

**W.1 The speculative session, and exactly what it snapshots.** The snapshot is **exactly the state
the wrong path can write and that no device or peer can write**:
- **the renamed register state**, which follows real cores and not QEMU's struct layout `[02 §3.4]`:
  - x86: GPRs, RIP, RFLAGS, the segment registers with their descriptor caches, the x87 stack with
    its control, status and tag words and FIP/FDP/FOP, MXCSR, the XMM/YMM/ZMM and mask registers,
    and `FS`/`GS` base;
  - aarch64: X0–X30, SP, PC, PSTATE (NZCV, BTYPE, SPSel, TCO and the other fields an instruction
    can write), the V/Z/P/FFR registers, FPCR, FPSR and `TPIDR_EL0`;
  - riscv: x1–x31, the PC, the F and V registers, `fcsr`/`frm`/`fflags`, `vl`, `vtype`, `vstart`,
    `vxrm` and `vxsat`;
  - mips: GPRs, the PC, HI/LO and the DSP accumulators, the FPRs with FCSR, and the MSA registers with
    MSACSR;
- the LL/SC monitors: arm `exclusive_addr/val`, riscv `load_res/val`, mips `lladdr/llval`;
- the softfloat status;
- QEMU's own emulation state: `cc_op`, the hflags caches, MIPS `btarget`/`bcond`,
  `cflags_next_tb`, and the exception staging fields that fault detection writes before delivery
  (`exception_index`, `env->exception.*` on Arm, `badaddr` on riscv, `error_code` and
  `old_exception` on x86).

These renamed control and status registers (FPCR/FPSR, `fcsr`, MXCSR, `TPIDR_EL0` and the rest
above) are written in place on the wrong path and restored from the snapshot. They are never in
the register shadow, which holds only commit-time registers. Layer 3 completes the per-ISA list, and
the whole-state diff test (W.6) proves it.

**Never in the snapshot** is state that a device, a timer or a peer writes: riscv `mip`, MIPS
`Cause.IP`, aarch64 `CNTV_CTL.ISTATUS`, and every comparator status bit. Rolling such bits back
erased real interrupts and, under a live host timer, caused the aarch64 storm `[memory
project_sysmode_aarch64_storm_solved][git:9cd08d33aa][git:76a7eca0bd]`. The wrong path does not
write them (W.6). Nor is any commit-time register in it (system and control registers, CP0, UserLocal
written by `mtc0`): the wrong path writes those only into the register shadow (W.6), which is
discarded at the close.

**The one mixed case** is MIPS MT. A peer VPE's move-to-thread instructions (`mttgpr`, and the
`mttr` forms for HI/LO, the DSP accumulators and the FPRs) write this CPU's renamed state. Such a
cross-CPU write is ordered against the target's excursion bracket (W.16), so the restore can never
erase it. A peer's `mttc0` writes CP0, which is outside the snapshot, so it needs no order: an IPI it
raises in `Cause.IP` survives the excursion untouched `[R10 §7.2(b)]`.
- REALITY: A squashed path leaves no register effect, and device state is not the path's.
- INTENT: Zero architectural effect `[§3.5]`; no event lost `[ruling 2026-08-19]`.
- CORRECTNESS: Both halves of the definition are stated and enumerated, so neither escape class
  recurs. Each field excluded because "the wrong path cannot write it" is proved so per field,
  because a field written by both would need a merge `[R10 §7.2(b) item 1]`.
- ACCURACY: The snapshot is taken at the branch's retirement, inside the bracket. For MIPS
  branch-likely the TB break (T.8) puts that point before the slot.
- TODAY: On the four ISAs, a memcpy of `CPUArchState` up to `end_reset_fields`, which today includes
  `mip` `[R9b W1][review 02a B5]`.
- CHANGE: **RESHAPE.**

**W.2 A side-effect-free "would this instruction fetch fault" query,** per mode, covering every byte
fetched, including page 2 of a straddling instruction.
- REALITY: A frontend stops only when a fetch would fault. Inside a present, executable page it
  decodes whatever is there.
- INTENT: The three stop reasons. "THIS SHOULD NEVER BE CONFLATED WITH THE TLB … THE QEMU TRANSLATION
  BUFFER"; "identify which pages are code pages, effectively which would 'fault' or not for the given
  address space" `[ruling 2026-11-01T21:43]`.
- CORRECTNESS: The answer comes from the mode's real mapping state:
  - User mode: the process's PROT_EXEC map, `page_get_flags & PAGE_EXEC`, tested in
    `probe_access_internal` `[src accel/tcg/user-exec.c:889-929]`.
  - System mode: a debug-mode walk for `MMU_INST_FETCH` at the wrong path's privilege and regime.
    x86 needs a debug mode added to `mmu_translate`. a64, riscv and mips need a public fetch entry over
    their internal walkers `[R9b §4.1]`.
  - Translation off: the physical map and PMP.
  - **MIPS.** Whether a fetch would fault depends on whether the core walks page tables itself.
    - Where the core has a hardware walker (HTW, described by PWBase, PWField and PWSize), a TLB
      miss is serviced by the walker, as on other cores. The query walks the tables through E.5's
      HTW-aware debug translation, as well as the CP0 TLB. The question is whether the page is
      mapped executable in this address space, never whether it is in the TLB `[ruling
      2026-11-01T21:43]`.
    - Where it does not (cores without a hardware walker, such as malta's 24Kf and 34Kf), the walk
      after a miss is the OS's refill handler. A wrong-path fetch that misses the CP0 TLB would trap
      into the kernel, so it would fault, and a context switch into the kernel is inbound anyway.
      There the CP0 TLB is the only architectural mapping state, and it is the criterion `[ruling
      2026-11-02]`. It is the architectural CP0 TLB, never QEMU's softmmu TLB.
- ACCURACY: Every byte fetched is covered. **A fetch that would fault produces no instruction**, and
  placeholder bytes are never instruction bytes. The query has no side effects: it installs no TLB
  entry.
- TODAY: User mode is right, but not exposed. System mode answers through the softmmu TLB, walks on a
  miss and installs an entry, and never checks page 2. Placeholder bytes are then decoded as
  instructions `[R9b F1]` — not fixed in golden.
- CHANGE: **ADD.**

**W.3 A speculative step with a structured outcome.** The outcome gives:
- the instructions retired;
- the raising instruction and its class: fetch fault, commit-time redirect, execution fault, or none;
- the architectural next PC.

QEMU continues at the fall-through itself. Wrong-path retirements and accesses are delivered as on
the correct path.
- REALITY: The frontend knows what it fetched and where it stopped.
- INTENT: The same content as the correct path; stop reasons recorded `[§3.5]`.
- CORRECTNESS: QEMU states what happened. The plugin infers nothing.
- ACCURACY: The outcome arrives at the end of the step.
- TODAY: `qemu_plugin_exec_tb` returns a bare `bool`. Exceptions longjmp out of the whole TB, and
  `spec_clear_exception` plus PC arithmetic reconstruct what happened `[R9b W3, W13]`.
- CHANGE: **RESHAPE.**

**W.4 Run the excursion immediately after the correct-path TB returns,** before
`cpu_handle_interrupt`/`cpu_handle_exception`. The TB that retired the branch is made to exit by
setting `icount_decr.u16.high`, not `exit_request`, which would leave `cpu_exec` for the iothread.
- REALITY: The wrong path starts from the state at the branch, not from an interrupt vector.
- INTENT: The entry state is the state just after the branch `[02 F]`.
- CORRECTNESS: No correct-path host code is live, so nothing is nested inside a callback.
- ACCURACY: A pending interrupt is delivered after the excursion, exactly where it would have been.
  TB starts are already interrupt-check points, so no new check point is introduced.
  `cpu_handle_interrupt`, which runs next, clears `u16.high` and reads the request levels itself
  `[src v10.0.8 accel/tcg/cpu-exec.c:798-878]`. So a kick that lands during the excursion simply waits for
  it: nothing is deferred and nothing is re-armed. `cflags_next_tb`, which a correct-path event may
  have set (for example `CF_NOIRQ` after an I/O recompile), is emulation state carried across the
  excursion, never consumed by it `[02 §5.2: the cflags_next_tb leak]`. When it carries `CF_NOIRQ`,
  `cpu_handle_interrupt` returns early without clearing `u16.high` `[src
  accel/tcg/cpu-exec.c:3207-3213]`. The next TB is `CF_NOIRQ` and does not poll, and the following
  loop iteration clears it. So no kick is lost and no TB is cut.
- TODAY: The excursion runs nested inside the next correct-path TB's exec callback `[R9b W3]`.
- CHANGE: **RESHAPE.** The point is placed after the TB return in `cpu_exec_loop`. It is not the
  `plugin_flush_pending` point, which sits inside the interrupt-handling loop `[src
  cpu-exec.c:3535-3555][review 02a B7]`.

**W.5 One host-independent sandbox route for every wrong-path memory access.** This covers:
- the store buffer, which holds **every** wrong-path store, to RAM and device addresses alike. It
  forwards its data to every younger wrong-path load of those bytes **in memory**;
- the atomic shadow;
- host-pointer helpers, gated;
- MMIO and port loads: **never performed and never forwarded**, value `ABSENT`. A device register
  is not memory. The value a load returns is the device's, not the bytes last stored, and real cores
  neither perform device loads speculatively nor forward stores into them `[R10 §1.1, C-read]`.
  Forwarding there would fabricate a value. A device never sees a wrong-path access;
- instruction fetch, which **never** forwards from the store buffer: a store is not visible to fetch
  before it commits, so a wrong-path fetch decodes memory as it is;
- MTE allocation-tag memory, routed through the sandbox or gated.

The store buffer is sized by `wpdepth` × the maximum store bytes per instruction, so it cannot
overflow.
- REALITY: A wrong-path store never reaches memory `[R8 H4]`, and its data is forwarded to younger
  loads: "load-store forwarding is important … its written data must be forwarded to any future
  wrong-path instruction that may read that data" `[ruling 2026-11-02]`.
- INTENT: Zero effect `[§3.5]`.
- CORRECTNESS: One route, on every host and in both modes.
- ACCURACY: Applied at A. Store-to-load forwarding is exact, so the D1/D2 holes are closed.
- TODAY: Two routings exist. `CF_FORCE_SLOW` works only in the i386 backend. `TLB_FORCE_SLOW` works
  only in softmmu, and needs a full TLB flush per excursion, a capability gate, and `_exit(1)` for
  user-mode WP on non-x86 hosts `[R9b §4.2]`. Past the hard cap, stores are silently not forwarded.
  Tag memory goes ungated beyond its own gates.
- CHANGE: **RESHAPE** into one lowering in generic code generation. It is a **pass over the op list
  after exposure (T.1)**, so the reader sees the guest memops and not their sandbox form. Precedent:
  upstream's post-translation plugin injection pass over the op list (`plugin_gen_inject`). The
  memop helper lowering in `tcg-op-ldst.c` happens at emission, so it is a precedent for the helper
  form only, not for the placement.

**W.6 A wrong-path write to a commit-time register is held and forwarded; its effect is never
performed.**
- **The register shadow.** QEMU keeps a per-vCPU **speculative register shadow**, the register
  analogue of the W.5 store buffer. A wrong-path write to a commit-time register puts into the shadow
  **every architecturally readable value the write changes**, computed by the register's own write
  semantics (write masks, WARL legalization). That covers the register itself and its views and
  derived fields:
  - MIPS `mtc0 Compare` also clears `Cause.TI`;
  - an aarch64 TVAL write sets CVAL;
  - riscv `sstatus` is a view of `mstatus`, and `sip` a view of `mip`.

  The write's **effect** is not performed: no line drive, no timer re-arm, no TLB change, no flush,
  no device action.
- **What the shadow does not reach.** A commit-time mode write (`mstatus.FS`, CPACR, CR0) takes
  effect at commit. Younger wrong-path instructions were fetched and decoded under the architectural
  mode, so their translation and legality use it, not the shadow. Only explicit reads see the
  shadowed value.
- **Reads.** Every wrong-path read of a commit-time register looks in the shadow first.
  - Found: it returns the forwarded value, with no effect.
  - Partly found (a register with both software-written and device-driven bits, such as `mip` or
    MIPS `Cause`): each bit has one owner. A bit whose readable value an older wrong-path write
    changed comes from the shadow. That includes a device-driven bit the write clears, such as
    `Cause.TI` after `mtc0 Compare`. Every other device-driven bit comes from the entry view (W.16).
    So the wrong path sees one instant, plus its own writes.
  - Not found: a pure read returns the value at the excursion's instant. That is the frozen time for
    a time-derived register, the entry view for device-, timer- or peer-written state, and the
    register's value otherwise. QEMU-internal side effects of a pure read (the lazy MIPS Count expiry
    in `cpu_mips_get_count`) are suppressed and the value is returned. An architecturally
    side-effecting read is not performed (`ABSENT`).
- **Lifetime.** The shadow is discarded at the bracket's close (W.16). It is sized by `wpdepth` ×
  the most such registers one instruction writes, so it cannot overflow.
- **Every access reaches the shadow, after exposure.** Many system-register accesses are inline
  loads and stores of `env` with no helper: aarch64 `fieldoffset` cpregs in `handle_sys`, and most
  MIPS CP0 moves. The routing is therefore done in the **same post-exposure pass as W.5**, never at
  translation. The pass rewrites a load or store of `env` at an offset in the per-target
  commit-time-register table into a call to one generic shadow helper. The plugin reads the same op
  stream for an instruction on both paths (T.1, W.3, R.7). Only the lowering differs.
- **Instructions with both kinds of write.** An instruction that makes both a renamed-register write
  and a commit-time write does both speculatively and keeps back only the effect:
  - `csrrw` on a commit-time CSR: `rd` gets the old value (from the shadow if present), and the new
    value goes to the shadow;
  - MIPS `mtc0 Compare`: Compare goes to the shadow, and neither the timer re-arm nor the
    timer-interrupt clear happens.
- **A speculative TLB or translation-regime write** (x86 CR3, riscv `satp`, aarch64 TTBRn/TCR, the
  MIPS ASID) is in the shadow for an explicit read only. A real one takes effect at commit, so
  younger wrong-path fetches and accesses translate through the architectural mappings.

The gate sits **at the writing helper**, and it is decided by
**where the write comes from**. A shared funnel that a device also drives (an interrupt-line or
pending-bit setter such as `riscv_cpu_interrupt` or `cpu_mips_irq_request`) never consults the
speculation flag, so a device raise during an excursion is never suppressed `[R10 §5, §8.4 item 4]`.
The writer classes:
- system and control registers, including **inline-translated system-register writes**, which the
  wrong-path translation routes through their helpers into the shadow;
- TLB writes;
- device MMIO and PIO;
- interrupt lines and pending bits;
- timer compares;
- PMU and instret counters;
- page-table A/D writeback, and demand paging;
- maintenance effects;
- **architecturally side-effecting reads**: interrupt acknowledge and claim (ICC_IAR, PLIC claim,
  the IMSIC `*TOPEI` claim, the i8259 acknowledge), and device-register reads that pop or latch
  (UART RX, PIT latch). They are not performed, and the value is `ABSENT`. The golden's IMSIC gate
  returns a fabricated 0 instead `[src hw/intc/riscv_imsic.c:206-221]`;
- **writes QEMU makes outside a writing helper**, each of which is a commit-time write:
  - exception-entry state written while a fault is detected: x86 CR2 in `x86_cpu_tlb_fill`; MIPS
    BadVAddr, Context, XContext and EntryHi in `raise_mmu_exception` and on misalignment; aarch64
    FAR/ESR; riscv `stval`/`scause`. On the wrong path the detecting path writes none of them and
    reports the outcome (W.3) `[src target/mips/tcg/system/tlb_helper.c:529-603][src
    target/mips/tcg/ldst_helper.c:32-45]`;
  - MIPS `CP0_LLAddr`, written by every LL, goes to the shadow;
  - the x86 IGNNE flag written by an x87 state load is this vCPU's own hidden flag, which is
    emulation state in the snapshot (W.1) since `[git:d8531a8492]`. Before that fix it was a write to
    vCPU 0;
- debug watchpoint and breakpoint host objects (x86 DR, Arm debug);
- MIPS IOCSR/ITC;
- **process-global host state consumed on the wrong path**: the guest entropy pool behind
  RDRAND/RNDR/IRG/riscv `seed`. It is not advanced, and the value read is `ABSENT`;
- **MIPS `Random`**, a free-running architectural counter, not an entropy source. Its QEMU per-read LCG
  step is an emulation detail. A wrong-path read peeks the current value without advancing it, and
  the value is returned;
- **instruction-count debug triggers** (riscv `icount` in `helper_itrigger_match`, which runs per
  instruction whatever the TB's flags `[src target/riscv/debug.c:740-765]`). A trigger counts retired
  instructions, and the wrong path retires none: no decrement of `tdata1`, and no debug trap.

Weights and today's state:
- REALITY: On a real machine these effects take place at commit. Many system-register writes
  serialize, so their younger instructions would be fetched but not yet executed. The forwarding of
  written data to younger wrong-path readers follows the ruling, and records what their execution
  would compute `[02 §3.4][ruling 2026-11-02]`.
- INTENT: Zero effect; determinism `[§3.5][§3.9]`.
- CORRECTNESS: One rule, applied per writer class, with a **whole-state diff test**, because
  enumerated-channel zeros are survivorship bias `[R8 H22]`.
- ACCURACY: The gates act at I. Forwarding covers every architecturally readable value an older
  wrong-path write changed (the register, its views and its derived fields), so no younger
  wrong-path read sees a stale one. The per-register list of derived fields is a Layer-3 enumeration
  and is proved by a differential test: each write is performed with and without speculation and the
  readable state is compared.
- TODAY: An enumerated, per-target gate list. That includes the device, cr8/MSR, `ARM_CP_IO`, RISC-V
  lines/timecmp/PMU and MIPS Count/Compare/VPE/Random gates; MTRR/MCE; PMSA/SAU; MIPS TLB writes; A/D;
  x86 RDRAND and MTE IRG; and `stgm`. On top of the list sit the Arm regime freeze, interrupt replay
  and an unconditional timer resync, which repair what memcpy rollback broke
  `[R9b W17–W20, T6, T13][review 02a B3]`. x86 CR3 and RISC-V `satp` wrong-path writes are not
  frozen.
- CHANGE: **RESHAPE**, and **ADD** the register shadow. Interrupt replay (T13) and the unconditional
  resync (T6) are removed: nothing
  the wrong path can change requires them. That removal also removes the MIPS and RISC-V timer
  re-phase, which is not fixed in golden `[git:a53b5951c0, d3deb654f9]`. **Pure** reads are performed and
  return the current value (the frozen time for time-derived registers). The `ARM_CP_IO`-wide read suppression, which
  returns a fabricated 0 for CNTVCT and the rest, is removed for a per-register purity fact: QEMU
  states, per system register, whether a read has a side effect `[R10 C-read]`. The x86 device-read
  0s become `ABSENT` `[src target/i386/tcg/system/misc_helper.c:52-58, 651-662]`.

**W.7 Exception returns gated on the wrong path** (`iret`, `sysret`, `sysexit`, `eret`, `sret`, `mret`,
`mnret`, `deret`). They are not performed, and the walk falls through.
- REALITY: A commit-time redirect.
- INTENT: Commit-time redirects fall through on the wrong path `[ruling 2026-09-25 lens]`.
- CORRECTNESS: No speculative privilege drop.
- ACCURACY: Gated at I.
- TODAY: Not gated. Privilege drops speculatively, and a VA check then stops the walk
  `[R4 §4.2 gap 8]`.
- CHANGE: **ADD.**

**W.8 Per-unit REP/MOPS on the wrong path.** A dedicated one-iteration translation meaning, and MOPS
helpers that yield per unit under speculation.
- REALITY: These instructions are interruptible.
- INTENT: Every iteration is one entry, charged to the budget. The monolithic-hang hazard is bounded
  per unit, never by a clamp `[ruling GAP-2]`.
- CORRECTNESS: The CP and WP shapes are identical.
- ACCURACY: Every iteration is charged.
- TODAY: A borrowed gdb `CF_SINGLE_STEP` (it imports TF semantics and breaks MIPS page discipline),
  and `MOPS_SPEC_MAX_BYTES = 256` (it truncates the access stream and fabricates register results).
  Neither is fixed in golden `[R2 §5.3][R9b W10]`.
- CHANGE: **RESHAPE**, after the off-branch precedent `CF_SINGLE_ITER` `[git:7c9f44eb03]`. The clamp
  is **removed**.

**W.9 Translate at most the remaining budget** on the wrong path. Wrong-path translations carry a
**dedicated cflags bit**, so they never collide with a correct-path translation. That matters under
`-icount` in particular, where the correct path mints exact-count TBs. They also carry:
- `CF_NOIRQ` and no icount billing (W.16);
- **`CF_NO_GOTO_TB | CF_NO_GOTO_PTR`**. A wrong-path TB never chains, and an indirect branch never
  resolves through `helper_lookup_tb_ptr`, which looks up with the current cflags and would land in
  a correct-path TB whose stores reach RAM `[src accel/tcg/cpu-exec.c:396-414][src
  accel/tcg/cpu-exec-common.c:86-104]`. Every TB returns to the step loop, so one step is one TB and
  the budget is charged per step. The golden bounds its steps the same way `[src
  accel/tcg/cpu-exec.c:882]`;
- an instruction count rounded **down to a power of two** of the remaining budget, so one block has
  at most log2(`wpdepth`)+1 wrong-path translations.
- REALITY: Nothing past the budget is fetched by the modeled frontend.
- INTENT: The budget is the bound `[§3.5]`.
- CORRECTNESS: No attribution past `wpdepth`.
- ACCURACY: Per step.
- TODAY: Full TBs: 250–512 instructions translated where at most 64 are used `[ledger #501]`.
- CHANGE: **ADD.**

**W.10 Wrong-path syscalls are fetched, never performed,** with a counter that must read 0.
- REALITY: A commit-time redirect.
- INTENT: `[ruling 2026-09-25]`.
- CORRECTNESS: No syscall reaches the host by any route. That includes the omission route behind golden
  bug F2/F6.
- ACCURACY: Reported as the W.3 outcome.
- TODAY: The `do_syscall` barrier, and the x86 system `syscall`/`sysenter` unwind `[R9b W16]`.
- CHANGE: **KEEP**, folded into W.3.

**W.11 No guest signal from a wrong-path fault** (linux-user), and no host kill from a code-fetch
SIGBUS.
- REALITY: A squashed path takes no exception.
- INTENT: Zero effect.
- CORRECTNESS: The outcome is reported, not delivered.
- ACCURACY: At I.
- TODAY: `cpu_loop_exit_sigsegv/_sigbus` longjmp under speculation, and the `host_sigbus_handler`
  code-fetch exemption, which fixes an upstream defect `[R9b W11]`.
- CHANGE: **KEEP.**

**W.12 x86 `raise_interrupt2` is stopped before double-fault escalation and SVM intercept** under
speculation.
- REALITY: A squashed path never vectors. A fault on it is a fact about the instruction, not an event
  the machine takes.
- INTENT: Zero effect `[§3.5]`; the walk continues past a back-end fault `[ruling 2026-07-12]`.
- CORRECTNESS: Escalation to #DF and an SVM intercept are machine state changes (exception nesting,
  a VM exit). Performing them would change the correct path.
- ACCURACY: The raising instruction and its class are reported by W.3, at the instruction.
- TODAY: Present `[R9b W14]`.
- CHANGE: **KEEP.**

**W.13 Code-buffer capacity, by construction.** Each step translates at most the remaining budget
(W.9), and every step charges at least one unit. A helper-raised exception can end a TB early, and
the walk then continues at the fall-through and translates the rest again. So the worst case for
one excursion is `wpdepth`·(`wpdepth`+1)/2 instructions translated: 2,080 at the default 64. The
reserve is sized in **host code bytes**: that count times the largest host code TCG emits for one
guest instruction, plus per-TB overhead. An overflow at generation would flush and leave the loop,
so the bound must be in bytes. A reserve sized that way always holds an excursion, so a wrong path is never cut for buffer
reasons. The flush is deferred until after the excursion.
- REALITY: Host capacity is not a fetch reason.
- INTENT: The walk never stops for a host-instrument limit `[§3.5]`.
- CORRECTNESS: Under MTTCG, `tb_flush` outside serial context is deferred through
  `async_safe_run_on_cpu` and runs only after the vCPU leaves `cpu_exec` `[src
  accel/tcg/tb-maint.c:840-852][review 02a B6]`. So even between TBs a mid-excursion flush cannot be
  synchronous. The bound makes one unnecessary.
- ACCURACY: The reserve is sized by construction and a "must be 0" counter proves it.
- TODAY: A reserve of up to 2 MiB with a deferred flush. It is cut when exhausted: 299 truncations a
  run under chaining. That is golden bug F12, not fixed in golden `[R9b W21]`.
- CHANGE: **RESHAPE.** The reserve is sized by the W.9 bound.

**W.14 Wrong-path translation never blocks on, aborts on, or leaks page locks.** The lock order:
1. the excursion bracket (W.16) and the plugin's serialization lock;
2. the BQL;
3. the page locks;
4. the plugin's leaf locks (record data, translation data). Nothing that holds a leaf lock acquires
   any other lock.

A translation-time callback takes only leaf locks. In particular **no translation-time work takes
the BQL**: the instrument time of translation is absorbed by Tm.4, which is BQL-free. No plugin
callback ever acquires the BQL. Where QEMU itself holds the BQL at a delivery moment, the delivery
moves to just outside it:
Every QEMU context that holds the BQL at a delivery moment is enumerated, and each gets one rule:
**capture the fact at its instant into a per-source slot, under a leaf lock only, and deliver it to
the plugin when the BQL is released.** The fact and its context are taken at the instant. Only the
plugin's processing waits, and it waits less than one guest instruction.
- **E.1 and E.9.** `do_interrupt` and `cpu_exec_interrupt` run under the BQL `[src v10.0.8
  accel/tcg/cpu-exec.c:745, 802]`. The pre-vector payload (cause, resume PC, attempted access,
  context) goes into a one-slot hand-off. It is delivered at the BQL release, before the handler's
  first instruction executes.
- **E.6.** `async_run_on_vcpu` work runs in `process_queued_cpu_work` with the BQL held `[src
  cpu-common.c:361-375]`. The plugin's work item takes only leaf locks, and anything heavier is
  queued to the vCPU's next safe point outside the BQL. This is the shape of the
  `[git:13c24d8c4e]` deadlock, so it is the rule, not a convention.
- **E.8.** The doorbell store is an MMIO write under the BQL `[src hw/virtio/virtio.c:2514-2530]`. The
  owner is recorded in device state at the store (E.8), and DEVIO START/STOP, which fire on the main
  loop under the BQL, go into a per-device slot under a leaf lock. The plugin drains the slots
  outside the BQL.
- **L.1.** A guest-poweroff request is made inside a device write, and "releasing it mid-handler
  would publish a half-updated device" `[git:13c24d8c4e]`. So the shutdown is recorded there and
  dispatched **after the device write completes**, when the BQL is released, on the vCPU that made
  the write. That route is owed today (L.1).

Under the x86 hold (W.15), wrong-path callbacks run with the BQL held, by ruling. They take only leaf
locks, so the order holds.
- REALITY: Host locking is the instrument's concern, never the guest's. Contention is not a fetch
  reason, so it can never cut a wrong path `[ruling 2026-11-01T21:43]`.
- INTENT: No stall from the instrument `[§3.8]`; exactly three stop reasons `[§3.5]`.
- CORRECTNESS: A cross-vCPU BQL↔page-lock inversion froze x86 `-smp 2` in 3 of 9 runs. Its cause was
  `vclock_pause` taking the BQL inside a translation-time callback while page locks were held, against
  the x86 excursion's BQL hold `[git:2c260268b8][src cpu-exec.c:2896-2898]`. The golden fix made the
  wrong-path page lock a trylock that **aborts the speculative translation on contention**. That is a
  host-timing stop, which the three-stop rule forbids and P9 (content independent of host timing)
  rules out. With the BQL out of translation-time work, the inversion cannot form, so the trylock is
  not needed.
- ACCURACY: The order is checked by a lock-order assertion test, and a "wrong-path translation
  aborted" counter must read 0.
- TODAY: The trylock-abort, and the page-lock release in the landing pad on a faulting speculative
  fetch `[git:2c260268b8]`.
- CHANGE: **RESHAPE.** The trylock-abort is removed. The release-on-unwind is kept: any unwind out of
  translation releases what it holds.

**W.15 The x86 BQL is held across every wrong-path excursion.**
- REALITY: The hold is instrument locking. It serializes the iothread against the excursion and
  suppresses bottom halves while held `[R10 §8.4 item 6]`.
- INTENT: The ruling stands: "x86 BQL hold during wrong-path excursions: KEEP for now, POST-REBUILD
  follow-up" `[ruling 2026-10-28, memory project_rulings_2026_10_28]`.
- CORRECTNESS: It is kept as a ruling, not as a correctness requirement: its original reasons are paid
  off `[git:620cc7a01c]`. Under the W.14 order it holds the BQL above the page locks, which is
  consistent.
- ACCURACY: It brackets exactly the excursion (W.16).
- TODAY: Present `[src cpu-exec.c:2580-2677]`.
- CHANGE: **KEEP**, until after the rebuild.

**W.16 One bracket per excursion.**
- **Opening.** The bracket opens before the snapshot. It takes the **entry view**: the value of
  every **pure read of device- or peer-driven interrupt state** the wrong path could make.
  - That covers CPU-held state: riscv `mip`, the MIPS `Cause` IP2–IP7 bits, the peer-writable CP0
    fields on MIPS MT, and `cs->interrupt_request` behind aarch64 `ISR_EL1` `[src
    target/arm/helper.c:1857-1897]`.
  - It also covers state held in the interrupt controller and read through a CPU register: the GIC
    CPU interface's `ICC_HPPIR*` and `ICC_RPR` (`GICv3CPUState`), the x2APIC IRR/ISR/PPR through
    `apic_msr_read` `[src target/i386/tcg/system/misc_helper.c:648-664]`, riscv `mtopi`/`stopi`, and
    the IMSIC's pure indirect reads.
  - It is captured **once, under the BQL**, the lock all their writers hold, by calling each
    register's own pure read function. A multi-field controller state is therefore never torn into a
    value that never existed.
  - The capture costs one BQL acquisition per excursion, which the golden already paid at
    `spec_vtime_pause`. Layer 3 enumerates the per-target list and measures the cost.
  - Comparator status is not copied: it is computed from the frozen counter (Tm.10).
  - The golden held the BQL for the whole bracket to keep device raises out of a rollback window,
    and that window no longer exists. x86 holds the BQL across the excursion by ruling (W.15).
- **Closing.** The bracket closes after the restore, discarding the store buffer, the shadow and the
  entry view. Every exit route, normal or longjmp, runs the same close.
- **Inside it:**
  - the vCPU is never non-speculative (no fault-skip gap);
  - guest time is frozen and stalled (Tm.1);
  - the wrong path reads device-written state only through the entry view.
- **Kicks and budgets.** Wrong-path TBs are translated `CF_NOIRQ` and without icount or slice
  billing (W.9), so they never poll `u16.high` and never decrement `u16.low`.
  - A kick that lands during the excursion stays set, and `cpu_handle_interrupt` serves it right
    after (W.4). None is fabricated, none is lost, and no deferral or re-arm exists.
  - No budget is consumed, so none is saved or restored (Tm.3).
- **Peer writes.** A per-vCPU bracket lock orders the cross-CPU writers of renamed state (MIPS MT
  `mttgpr` and the other `mttr` forms into another VPE) against the target's bracket. The writer
  takes the target's bracket lock first, holding nothing else (W.14), so it waits while the target is
  in an excursion. The wrong path never writes a peer, so no bracket ever waits on another.
- REALITY: The excursion is one guest instant. What the wrong path reads is the machine at that
  instant. Real events that arrive meanwhile follow the instant in guest time, so the machine keeps
  them and the wrong path does not see them `[R10 C-bracket, C-mttcg]`.
- INTENT: Zero time and zero effect `[§3.5][§3.8]`; no fabricated or lost events `[ruling
  2026-08-19]`; wrong-path content independent of host timing (P9).
- CORRECTNESS: The entry view makes P9 hold for CPU status. A peer's write to renamed state is ordered
  so the restore never erases it. The golden's kick deferral existed only because its excursion ran
  nested inside a correct-path TB callback, where a kick would cut the walk `[src
  cpu-exec.c:963-979]`.
- ACCURACY: Every excursion, every exit route.
- TODAY: The open and close are spread across `spec_vtime_pause`/`_resume`, the kick deferral and its
  re-arm `[src cpu-exec.c:963-979, 2808-2843]`, with a fault-skip gap. No peer write is ordered: the
  golden gates only the wrong-path writer `[src target/mips/tcg/cp0_helper.c:1809-1821]`.
- CHANGE: **RESHAPE** into one bracket. **ADD** the entry view and the peer-write order. **REMOVE**
  the kick deferral and re-arm.

### Tm — guest time  (serves `[02 §3.4]`)

**Tm.1 Guest time does not advance during an excursion.** During any vCPU's excursion the
machine's virtual clock is frozen outright, one balanced reference on every exit route (P3). A
**processing stall** keeps VIRTUAL deadlines from being processed for the whole excursion.
- REALITY: A squashed path takes no time the program can observe. The tracer is not part of the
  machine `[§3.8]`.
- INTENT: "A wrong path consumes **exactly zero guest time**" `[§3.8]`; time is never the cause.
- CORRECTNESS: Freezing a clock's value is not freezing time. Deadline processing must also stop
  `[git:e33fdc7e58]`. The stall is scoped to excursions only: wired to the correct path's windows it
  was measured red `[R10 H16]`. Under MTTCG the freeze stops peers' guest time too, a stated
  consequence.
- ACCURACY: For the whole excursion, balanced, every exit route (W.16).
- TODAY: `spec_vtime_pause/_resume`, a ticks freeze, and `qemu_clock_plugin_stall_set` `[R9b T2,
  T4]`.
- CHANGE: **KEEP**, as the W.16 bracket's freeze. This is the tested shape `[R10 §6.1]`, and it is
  kept unchanged because time across excursions "took FOREVER to resolve".

**Tm.2 One time base.**
- REALITY: One machine has one time base per domain, and one freeze must stop all of it.
- INTENT: Zero time.
- CORRECTNESS: "Two oscillators cannot be frozen together" `[git:c1657092ce]`.
- ACCURACY: The x86 TSC is affine in the virtual clock.
- TODAY: The tick counter is locked to vclock only on x86, armed by the first excursion's resync
  call `[src target/i386/tcg/tcg-cpu.c:377]`. Elsewhere `cpu_get_ticks()` keeps its host source, so
  riscv `mcycle` reads host cycles `[src target/riscv/csr.c:1280-1294][src system/cpu-timers.c:45-51]`.
- CHANGE: **RESHAPE**: the lock is armed at install, machine-wide, for every target, at a **declared**
  rate. The rate is the guest-visible frequency the model defines (x86 the TSC frequency it
  advertises, riscv the platform timebase). Where the architecture defines none (riscv `mcycle`), it
  is a fixed rate stated in the header. Today's slope is a host ratio self-calibrated over about
  0.2 s `[src target/i386/tcg/tcg-cpu.c:340-380]`, which makes the guest's counter rate a host
  fact.

**Tm.3 The wrong path consumes nothing from any guest budget, by construction.** Wrong-path TBs are
translated without icount or slice billing and `CF_NOIRQ` (W.9, W.16). So they decrement neither
`u16.low` nor the icount, poll no exit request, and fire no instruction trigger. PMU counting is off
inside the bracket.
- REALITY: In icount mode, time is the count of retired instructions. Under agency, the slice is the
  delivery bound of guest events, in guest instructions. A squashed path retires nothing.
- INTENT: Zero time; positioning independent of the wrong path `[§3.8][ruling R-1016-C]`.
- CORRECTNESS: A budget that is never consumed needs no save and no restore. The golden billed its
  wrong-path TBs and then repaired the counts:
  - `IcountFreeze` `[git:800106129c]`, without which icount over-counted 11–27×;
  - the slice save/restore in `util/cst_bqslice.c`;
  - the off-branch attempt `ade04795e1`, which moved the CP's own quantum, leaked time, and was held
    `[ledger #504, #507]`.
- ACCURACY: Per excursion. The correct path's own quantum is untouched, and the walk is never
  truncated by it.
- TODAY: Billed, then frozen and restored `[src include/qemu/cst_bqslice.h]`.
- CHANGE: **RESHAPE** to no billing. `IcountFreeze` and the slice save/restore go.

**Tm.4 Correct-path instrument time is never guest time.** That covers plugin callbacks (in-TB and
per-instruction) and the plugin's share of translation: its translation callbacks, and the op
exposure done for it inside `tb_gen_code`. With a plugin, `tb_gen_code` cost 63.5 µs per block,
against 13.2 µs unplugged `[git:81f5d4da58]`. The difference is the tracer's. QEMU's own base
translation time is a separate question (below). Excursions are Tm.1's. The text being served:
"correct-path instrumentation and the entire wrong-path excursion run with the guest virtual clock
frozen" `[§3.8]`.
- REALITY: The tracer is not part of the machine. A guest's timers measure guest time per guest
  instruction.
- INTENT: As quoted.
- CORRECTNESS:
  - **Under `-icount`** with a fixed shift, this holds by construction: the instrument retires
    nothing.
  - **On the virtual clock with one vCPU,** the clock stands still exactly while the vCPU is inside
    correct-path instrumentation. That is exact.
  - **Under MTTCG,** one machine clock serves N running vCPUs, and no rule is exact.
    - Freezing whenever *any* vCPU instruments shrinks every vCPU's guest time per instruction by
      about (1−f)^(N−1): roughly 1000× at f = 0.9 and N = 4.
    - Freezing only when *all* instrument charges most instrument time.
    - The rule that preserves guest time per guest instruction is that **the clock advances at
      (N−k)/N**, where k vCPUs are inside correct-path instrumentation. With equal load it is
      exact. With unequal load the error is proportional to the imbalance, and it is reported.
  - **Implementation.** (N−k)/N integrates to clock = raw − (1/N)·Σᵢ Iᵢ(t), where Iᵢ(t) is vCPU i's
    cumulative correct-path instrument time. So nothing is shared on the hot path:
    - each vCPU keeps its own Iᵢ and an "inside since" stamp, under a per-vCPU seqcount that only
      that vCPU writes;
    - a reader of the clock sums the N pairs. It takes an in-progress interval to "now", and it
      runs only on guest clock reads and deadline evaluation, which are far rarer than callbacks;
    - a per-machine atomic maximum of the last value returned keeps the reader monotone across the
      slightly different instants of the N reads.
  - **Where QEMU stamps.** QEMU mediates every point:
    - plugin-gen emits each callback as a call through a QEMU trampoline, which stamps entry and
      exit around the plugin's function `[src accel/tcg/plugin-gen.c:128-135]`;
    - translation-time callbacks are called from QEMU code (`plugin_gen_tb_end` → the plugin's
      translation callback), which stamps them;
    - the op exposure done for the plugin inside `tb_gen_code` stamps its own entry and exit.

    The plugin does not stamp itself. On one vCPU this reduces to raw time minus that vCPU's
    instrument time, which is exact.
- ACCURACY: Updated at every entry and exit, so there is no lag. The cost per callback (a host clock
  read and two atomics) is a measured Layer-3 item against the rate bar.
- TODAY: In-TB callbacks are charged `[ledger #122]`. Translation-time work takes the BQL through
  `vclock_pause` `[src cpu-exec.c:2896-2898]`. A first attempt at not charging the guest was reverted
  `[git:81f5d4da58, faf1e1aff7]`. The correct-path bracket edge leaks up to 2.13 ms per window
  `[ledger #117]`.
- CHANGE: **ADD** the rule. **RESHAPE** the translation-time `vclock_pause` into it.
- **QEMU's base translation time is not decided here.** Excluding it, so that guest time runs only
  inside translated guest code, was landed once and reverted `[git:81f5d4da58, faf1e1aff7]`. It had
  been offered as the cause of a stall, and tracer cost is never a cause. The revert also says it is
  legitimate "on its own argument, as emulation hygiene, with its own trace-content decision taken
  deliberately", because it changes the guest's interrupt and scheduling interleaving. That decision
  is the maintainer's (02 §6). It is the same lever that would make the MIPS Compare rescue (Tm.8)
  unreachable.

**Tm.5 Every guest clock source is on the one base.**
- REALITY: Every clock the guest can read belongs to the machine and moves together. A real RTC and a
  real cycle counter do not disagree about how much time passed.
- INTENT: Zero time `[§3.8]`: a freeze must stop every clock the guest can read.
- CORRECTNESS: The RTC moves with the virtual clock, as the tick counter does (Tm.2). riscv `mcycle`
  reads the tick counter `[git:d969a14bec]`, which is on the base only once Tm.2 arms the lock on
  riscv. A counter of retired instructions counts retired instructions: riscv `minstret` reads ticks
  today, a fabrication, and it must read the exact retired count (R.4), correct path only. A clock on
  the host base would run through every freeze.
- ACCURACY: From install to exit.
- TODAY: `rtc_adopt_vm_clock_for_plugin` `[git:de9a3c59ce]`.
- CHANGE: **KEEP.**

**Tm.6 Guest-readable counters are deterministic, and a wrong-path read returns the frozen value.**
- REALITY: A user-mode program has no guest clock, and the host oscillator is outside the trace. On
  the wrong path no guest time passes, so a squashed read sees the time at entry and leaves nothing
  behind.
- INTENT: Bit-determinism with the wrong path included `[§3.9]`; zero time `[§3.8]`.
- CORRECTNESS: `plugin_det_ticks` advances by 0x40 per read. Today it sits in `CPUState`, outside the
  snapshot, so **wrong-path reads advance the correct path's tick**, and correct-path RDTSC, CNTVCT and
  rdcycle values depend on `wp`/`wpdepth` on x86 and riscv `[src accel/tcg/cpu-exec-common.c:46-49][src
  include/hw/core/cpu.h:692][review 02a B11]`. That is a golden bug, **not fixed in golden**. On
  aarch64 a wrong-path CNTVCT read never reaches the tick: the `ARM_CP_IO` gate returns a fabricated
  0, which is a separate golden bug (W.6).
- ACCURACY: A wrong-path read returns the tick's current value and does not advance it, the same rule
  as every pure counter (W.6). So the tick needs no place in the snapshot.
- TODAY: `[git:e693a93374, 08d4c0d1b3, 2cfd5f1544, 4938b22858]`.
- CHANGE: **RESHAPE.**

**Tm.7 No host-side agent evaluates guest deadlines while the plugin instruments.** This applies to
system mode without icount.
- REALITY: "A real core has no such second agent: it is the sole, synchronous evaluator of its own
  pending events" `[qm:1165-1169]`.
- INTENT: Zero time; no stall `[§3.8]`.
- CORRECTNESS: The vCPU class is the only consumer of VIRTUAL deadlines. That fixed #106
  `[git:34e55de9fc]`.
- ACCURACY: Evaluation happens at slice breakouts.
- TODAY: `util/vclock-agency.c`, with its delivery bound, the guest-instruction slice of
  `util/cst_bqslice.c` (65,535 instructions, the u16 cadence icount itself uses) `[src
  include/qemu/cst_bqslice.h]`.
- CHANGE: **KEEP** both. The slice's wrong-path save/restore goes, since wrong-path TBs are not billed
  (Tm.3). The 5
  tripwires, the unconsumed witness and the `CST_BUDGET_QUANTUM` override move out of the base
  (§2.4).

**Tm.8 A frozen clock must not wedge a legal guest.**
- REALITY: A device timer that re-arms at "now" is legal guest programming.
- INTENT: Time is never the cause `[§3.8]`.
- CORRECTNESS: These are upstream defects that a frozen clock makes fatal. They are fixed on the fork
  with proof tests: MIPS GIC clamp `[git:964fbeb09a, 2bb3b88946]`; `timerlist_run_timers` re-arm
  bound `[git:4f01146454 …]`; RISC-V itrigger `[git:346910c7c5, aad4c7800d]`.
- **Not one of these:** the MIPS R4K "Compare behind Count" rescue `[git:fb1cbca1bb, 1746348e32]`.
  - It re-arms 2^24 ticks out instead of a full wrap. When that fires, `cpu_mips_timer_expire` sets
    TI and raises the line while Count ≠ Compare `[src target/mips/system/cp0_timer.c:105-116,
    207-213]`. That is a **fabricated interrupt**, which the standards forbid.
  - Its own message names the cause: under cold TCG "the guest's read-Count-write-Compare window
    costs more virtual time than the clockevent's minimum delta". That is emulator work charged to
    guest time, a window of a few cycles on silicon. It wedged pristine upstream SMP boots.
  - `-icount` removes that cause by construction. On the virtual clock, removing it means excluding
    QEMU's base translation time from guest time, which is a trace-content decision for the
    maintainer (Tm.4).
  - Whether the rescue can then go is measured, not argued. Until then it is kept as a **declared,
    counted deviation**, reported in the run's statistics. It is flagged for the maintainer
    (02 §6).
- ACCURACY: At device evaluation.
- CHANGE: **KEEP**, with their tests.

**Tm.9 The tracer runs under QEMU record/replay.**
- REALITY: Replay is the strongest determinism instrument there is.
- INTENT: Determinism; icount as the "determinism/rr foundation" `[ruling 2026-08-17][ledger #139]`.
- CORRECTNESS: A wrong-path excursion consumes no replay events and no icount (Tm.3). The freeze and
  stall are consistent with the replay log.
- ACCURACY: Every excursion.
- TODAY: The plugin crashes under record/replay `[ledger #139]`.
- CHANGE: **ADD.**

**Both guest clocks are supported** `[ruling 2026-11-02]`: the host-derived virtual clock with agency
(Tm.4, Tm.7) and `-icount` (Tm.3). Every Tm need holds on each, and validation runs both. Under
MTTCG, `cpu_ticks_enabled` is machine-global, so a freeze stops guest time for peers that are really
executing. That consequence is stated `[R9b §3 item 8]`.

**Tm.10 Comparator status and its interrupt line move together.** These are ISTATUS, Sstc STIP,
MTIP and MIPS TI.
- REALITY: Hardware computes comparator status continuously, and drives the interrupt line from it.
- INTENT: Register data is the architectural value `[§0]`.
- CORRECTNESS: QEMU stores the status lazily, when a host timer fires. So a correct-path guest can
  read "counter past compare, status clear" for up to a slice under agency, a state no real machine
  is in `[R10 C-status]`. Computing only the bit on read would create the opposite unreal state:
  status set with no line raised and nothing pending. So:
  - **on the correct path**, a read of comparator status first runs the device's own recalc at the
    read instant (`gt_recalc_timer`, the riscv timecmp update, the MIPS Count/Compare check), which
    sets status and line together;
  - **on the wrong path**, the recalc is an effect and is not run (W.6). The read returns the status
    the recalc would compute at the frozen time, with no line change.
- **The status function is each architecture's own.**
  - Arm ISTATUS and riscv STIP/MTIP are level comparisons (counter ≥ compare).
  - MIPS TI is a **latch**, not a comparison. It sets when Count *equals* Compare, Count being a
    32-bit counter that wraps, and only a Compare write clears it. So the MIPS recalc sets TI when
    Count has passed Compare since the last evaluation, and leaves it set otherwise.
  - On the wrong path the clock is frozen, so no crossing occurs inside an excursion. TI therefore
    reads its entry-view value, unless an older wrong-path `mtc0 Compare` cleared it (the shadow
    owns it then, W.6).
- ACCURACY: At the read. Interrupt *delivery* keeps the agency bound, which is stated `[02 §3.4]`.
- TODAY: Stored bits.
- CHANGE: **ADD.**

### L — lifecycle and contract  (serves `[02 A]`, `[02 I]`)

**L.1 Shutdown and reset notification,** delivered on a vCPU while the machine is still readable,
with the origin and whether a guest instruction is in flight.
- REALITY: A machine powers off or resets.
- INTENT: A run must be able to end; a reset's new world is never recorded `[§3.7]`.
- CORRECTNESS: The trace closes while the machine can still be read.
- ACCURACY: `in_guest_insn` is inferred from `current_cpu` plus the BQL, and that is stated.
- TODAY: `register_vm_shutdown_cb` (v16, reshaped at v20/v21) and `register_vm_reset_cb` (v22)
  `[R9b L1, L2]`. Dispatch drops the BQL on every route except the guest-poweroff direct route, which
  `[git:13c24d8c4e]` marks as the open case.
- CHANGE: **KEEP**, and close the poweroff route: record the request in the device write and
  dispatch after the write completes, outside the BQL (owed, W.14).

**L.2 One enforced version contract** (§3).
- REALITY: A plugin and the QEMU it loads into are built separately. A stale plugin reads shifted
  fields as data `[git:375ccacbe7]`.
- INTENT: Every interface above means what it says `[§4.5]`.
- CORRECTNESS: Every change moves a version the loader checks, in a namespace that cannot collide
  with upstream's.
- ACCURACY: Checked at load, before any callback runs.
- TODAY: One constant at 25, colliding with upstream from v5, with eleven unbumped changes (§3).
- CHANGE: **RESHAPE.**

**L.3 Install information, the linux-user loader pull-in, and symbol export from every public header.**
- REALITY: The plugin must know the machine it is loaded into (target, mode, vCPU count) before it
  can refuse a configuration `[02 A]`.
- INTENT: Refusals at install, never mid-run `[§3.7]`.
- CORRECTNESS: The information is QEMU's, not inferred. Every public API symbol is exported in both
  modes, so a plugin that loads in system mode loads in user mode.
- ACCURACY: At install.
- TODAY: Upstream's `qemu_info_t` at install, plus the fork's linux-user `plugin-api.c` pull-in and
  the header exports `[R9a lines 369, 553]`.
- CHANGE: **KEEP.**

**L.4 User-mode determinism pins.**
- REALITY: Guest-visible pid, entropy and addresses are inputs.
- INTENT: `[§3.9]`.
- CORRECTNESS: The `-pid` vpid bijection and `getrandom` from `-seed` `[git:07fb07507f]`; non-fixed
  mmap placed by QEMU `[git:89ef914bae]`; the `do_fork` stack fallback `[git:1a87be9109]`, with a
  static-TLS build guard.
- ACCURACY: Whole run.
- CHANGE: **KEEP.**

**L.5 Build hygiene.** The `--disable-plugins` build break fixed in `[git:cf2d71ace6]`.
- REALITY: The fork must still build as plain QEMU.
- INTENT: The fork's base changes stay contained `[§4.5]`.
- CORRECTNESS: Every base change compiles out cleanly without plugins.
- ACCURACY: Checked by a build of each configuration.
- CHANGE: **KEEP.**

---

## 2. Accounting for every existing modification

The verdicts:
- **KEEP**: it meets a need above as it stands.
- **RESHAPE → need**: the need stays and is met differently.
- **REMOVE**: it served only a workaround the design no longer has.

Every verdict is weighed against the need it serves. The reality, correctness and accuracy reasons
are in that need's entry in §1, and the reason in this table is the INTENT-side summary.

### 2.1 Data-path family `[R9a §5]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| Op-walk reader (`accel/tcg/insn-dataflow.c`) | RESHAPE → T.1 | The exposure stays; the derivation moves to the plugin |
| Dataflow statement ABI (`qemu-plugin-dataflow.h`, 23 exports, DATAFLOW_VERSION 8) | RESHAPE → T.1–T.4 | Its lessons are kept: size-versioned structs, no arrays in structs, refuse rather than truncate, exact counts past caps. Its defects: the `abi_ok` handshake is never called; `EA_EXT_BITOFF` was added without a bump; DATAFLOW_VERSION 1 names two ABIs; `reg_kills` has zero consumers and `insn_df_const` zero producers; the 5th immediate is dropped silently; stale comments |
| Statement verbs that compensate for a reader inside QEMU: `window_*`, `borrow_*`, `note_preserve_read`, `block_stop`, `note_split_access` + `note_element_accesses`, the wide-field and fan pools, `INSN_DF_EA_EXT_FOLDED` | REMOVE | With ops exposed and derivation in the plugin, the plugin sees the lowering. The facts they protected are carried by T.4/T.8 or derived plugin-side |
| Decodetree `!word=`; `insn-df-words.tsv` ×2; `scripts/insn-df-words.py`, `mips-df-ident.py`; `insn-dataflow-words.h` | RESHAPE → T.3 | QEMU states rule identity only |
| Helper-usage TSVs (i386, arm), `declare_helper_usage`, and their scripts (`scripts/insn-df-usage.py`, `scripts/insn-df-arm-fpst-rows.py`) | RESHAPE → T.2 | Per-helper declarations for all four ISAs, oracle-verified |
| `declare_regfile`; `scripts/cst-regmap.py`; regmap/gdbmap TSVs; MIPS gdb XML | RESHAPE → T.10 | One identity. The both-direction refusal is kept |
| Static branch-target plumbing | KEEP (T.7) + fix | EIP mask; MIPS never-taken targets; `BLTZAL $0` |
| Conditional-direction stamp (v25) | RESHAPE → R.1 | It becomes the retirement record. Coverage for MIPS branch-likely and nanoMIPS is owed (R6 compact is deferred). The never-cleared slot goes |
| `qemu_plugin_rep_*` and the REP/MOPS CPUState fields | RESHAPE → R.3 | |
| `do_gen_rep` trailing-pass removal `[git:5a6cb09d0a]` | KEEP | An upstream defect, fixed at source |
| Bulk-memory reporting (`arm_plugin_bulk_mem_cb`, `a64_note_zva_stores`, `note_cbo_zero_stores`) | RESHAPE → R.7 | Architectural shape |
| ARM by-VA cache-maintenance address classified per cpreg `[git:d57d200283]` | RESHAPE → T.4 | A no-access EA is a decode-site fact; the per-cpreg statement stays, in T.4's generic form |
| `CPUState.plugin_mops_report`, the per-vCPU MOPS reporting-normalization pointer `[src include/hw/core/cpu.h:780-788]` | RESHAPE → R.3, R.7 | The per-unit MOPS facts are delivered per iteration; the pointer's only job was to carry them to a late read |
| `tlb_vaddr_lookup_flags`, a side-effect-free TLB-flags lookup used to recognise device memory for MOPS reporting `[src include/exec/cpu_ldst.h:359-368][src target/arm/tcg/helper-a64.c:1191]` | RESHAPE → R.7 | Whether an access is MMIO is a fact of the memory region, not of a TLB entry: R.7 classifies by the region the access reaches. A cold TLB must not change the answer |
| PPC `ppc_plugin_block_zero_cb` and its test | REMOVE | Not a target ISA (ruling 9) |
| User-mode `probe_access` → NULL under memory callbacks `[git:c9d01eb874]` | KEEP | Upstream defect |
| x86 lazy flags readable | KEEP (R.5) | Upstream defect. The flags *write* path's lazy-state loss is noted for any wrong-path register write |
| No `CF_PCREL` under plugins | KEEP (T.11) | |
| `translate_at`, `decode_only_nobuf` | KEEP (T.5) | |
| Memory-value API returning `VALUE_INVALID` past 16 B | KEEP | The declared bound; the record marks the value `ABSENT` |
| Determinism pins | KEEP (Tm.6, L.4) | |
| ELF build attributes (`include/elf.h` +41; `linux-user/plugin-api.c` include; `champsim_tracer_elf_attrs.h`) | REMOVE | No consumer, and the wrong source: the ISA is the CPU model QEMU emulates `[R9a §5.3]` |
| Behavioural oracle (`accel/tcg/oracle.c`, `CF_ORACLE`, `tests/oracle/*`, `--enable-oracle`) | KEEP, as **validation apparatus** | It verifies the T.2 declarations and the T.1 derivation. It is not a tracer input. Its tests are in no build system today; the validation layer wires them |
| MSA register-name overflow `[git:e5038f35bd]` | KEEP | Upstream defect (§4) |
| Unimplemented-opcode length, MDMX reserved, EXTRQ /0 `[git:082a999443, 06c6cf6186, acb8e9b3e0]` | ADD → T.12 | Fixed only on `refs/arc3/monster-tip` (a ref, not a branch), not on `champsim-trace`. Carried |
| Capstone residue in docs | REMOVE (docs) | The code was retired at `[git:053215a43a, ad93fb6e5f]` |

### 2.2 Wrong-path family `[R9b §5A]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| W1 state save/restore (memcpy up to `end_reset_fields`) | RESHAPE → W.1 | The defined snapshot |
| `end_reset_fields` markers added to non-target `cpu.h` files (alpha, avr, tricore, xtensa, loongarch, …) `[git:11709a7cc3]` | REMOVE | They sized the memcpy. The snapshot is enumerated per field (W.1) |
| riscv IMSIC wrong-path gate returning 0 `[src hw/intc/riscv_imsic.c:206-221]` | RESHAPE → W.6 | A `*TOPEI` claim is a side-effecting read: not performed, value `ABSENT`, never 0 |
| `contrib/plugins/wptrace_tests/*` (per-ISA wrong-path assembly tests) | KEEP, as validation apparatus | They exercise wrong-path faults on every ISA. The validation layer wires them |
| W2 `set_pc/get_pc` | KEEP (W.3, W.4) | The plugin names the excursion's start PC, the direction it derives `[02 F]`, and reads the PC back |
| W2 `qemu_plugin_write_register`, and the `gdb_write_register` export it needed (`gdbstub/gdbstub.c`) | REMOVE | Zero consumers |
| W3 `exec_tb` nested in a callback; `tcg_ctx_drop_gen_tb` | RESHAPE → W.3, W.4 | |
| W3 `qemu_plugin_exec_inline_insn` | REMOVE | Zero consumers |
| W4 `spec_mode_begin/_end`, `in_spec_mode` | KEEP (W.1) | |
| W5 spec store buffer and forwarding | KEEP (W.5) | Sized by construction. The soft-budget **stop** goes |
| W6 atomic shadow | KEEP (W.5) | Required as a guarantee. The wrong path keeps CP atomic semantics |
| W7 `CF_FORCE_SLOW` | RESHAPE → W.5 | |
| W8 `TLB_FORCE_SLOW`, entry flush, `spec_mode_supported`, `_exit(1)` | REMOVE | They existed only because W7 was per host backend |
| W9 TLB-install log, victim-promotion denial, large-page save | RESHAPE | The obligation covers every entry the wrong path installs, **fetch or data**: the wrong path's own translations install code entries. No such entry may change correct-path behaviour. Layer 3 chooses non-installing fills or the log. Never a full flush at excursion end `[ruling 2026-08-13]` |
| W10 host-pointer denial | KEEP (W.5) | |
| W10 MOPS 256-byte clamp `[git:12e6f61f33]` | REMOVE → W.8 | It truncates content and fabricates results |
| W11 linux-user signal routing; sigbus code-fetch exemption | KEEP (W.11) | |
| W12 placeholder for wrong-path data faults | RESHAPE | QEMU may continue on an internal placeholder. The access is reported `ABSENT` and taint propagates plugin-side. **Never for instruction fetches** (W.2) |
| W13 `spec_clear_exception` | REMOVE → W.3 | |
| W14 x86 `raise_interrupt2` gate | KEEP (W.12) | |
| W15 halt / SVM / SMM aborts | RESHAPE → W.3 | Reported as a commit-time redirect; the walk continues |
| W16 wrong-path syscall barrier and counter | KEEP (W.10) | |
| W17–W20 device/global gates, Arm regime freeze, MTRR/MCE/PMSA gates, A/D suppression, MIPS TLB-write gates; x86 RDRAND / MTE IRG / `stgm` gates `[src target/i386/tcg/int_helper.c:447ff][src target/arm/tcg/mte_helper.c:234ff]` | RESHAPE → W.6 | One rule per writer class, with whole-state verification. The existing gates are its first enumeration. Inline system-register writes, x86 CR3 and RISC-V `satp` become covered |
| W21 code-buffer spec reserve and deferred flush | RESHAPE → W.13 | Sized by construction; never cuts |
| W22 `qemu_plugin_request_tb_flush` + `tb_flush_deferred` | REMOVE | It let the plugin force a flush to free its wrong-path-minted templates. The design's facts store is freed at QEMU's own flush, through upstream's flush callback, and is bounded by the code buffer `[02 C]`. The plugin never needs to request one |
| W23 `translate_at` | KEEP (T.5) | |
| W24 x86 BQL hold across every excursion | KEEP (W.15) | By ruling, until after the rebuild |
| W25 `paging_enabled` launch gate | REMOVE | Reality continues to the budget with translation off. The runaway it prevented came from run-on past the budget, which the wrong path does not have, and from unbounded tail discovery, which is bounded `[02 C]`. `paging_enabled` stays as state (E.7) |
| W26 `vaddr_is_kernel` | REMOVE | It was a VA-range proxy for a stop, wrong on MIPS and on x86 without SMEP. Template sharing is by content |
| W27 wrong-path kick deferral and re-arm | REMOVE → W.4, W.16 | Wrong-path TBs are `CF_NOIRQ`, so a kick stays set and `cpu_handle_interrupt` serves it after the excursion. The deferral existed only for the nested launch |
| `[git:2c260268b8]` part 1: the wrong-path page-lock trylock that aborts the speculative translation on contention | REMOVE → W.14 | A host-timing stop. With no BQL in translation-time work the inversion it broke cannot form |
| `[git:2c260268b8]` part 2: page-lock release in the landing pad on an unwind out of translation | KEEP (W.14) | Release-on-unwind |
| `util/cst_bqslice.c`, `include/qemu/cst_bqslice.h`: the guest-instruction slice on the default clock | KEEP (Tm.7) | It is agency's delivery bound. Its wrong-path save/restore goes, since wrong-path TBs are not billed (Tm.3). The `CST_BUDGET_QUANTUM` override goes (§2.4) |

### 2.3 System context and events `[R9b §5C]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| S1 `get_plugin_state` | KEEP (E.7) | |
| S2 ASID-write events and callback | KEEP + gaps (E.4) | |
| S3 thread identity: `get_thread_ptr`, `thread_ptr_tracks_current`, `set_current_task_offset` (`curtask_off`), and the per-ISA Linux `current` fallbacks | RESHAPE → E.3; REMOVE the Linux-specific sources | Identity from architectural state only (01 §4a, 2026-11-02) |
| S4 per-vCPU fault stack, and `plugin_fault_depth` / `qemu_plugin_fault_depth()` `[src include/hw/core/cpu.h:967-978, 1106-1111]` | RESHAPE → E.1, E.2 | Depth is per guest thread and kept in the plugin from synchronous entry and return events; a per-vCPU counter is the wrong unit `[02 E]` |
| S5 async window | RESHAPE → E.9 | The root discriminator and the reset API go |
| S6 event queue + `pending_slot` + `stats` | REMOVE (shape) | Synchronous delivery |
| S7 `async_run_on_vcpu` | KEEP (E.6) | |
| S8 `current_vcpu_index` | KEEP (L.1) | A shutdown can be carried on a borrowed vCPU that did not cause it `[git:820ee716af]` |
| S9 no `CF_PCREL` | KEEP (T.11) | |
| S10 MIPS HTW debug translation | KEEP (E.5, W.2) | |
| S11 PAN/SUM skipped for debug reads | KEEP (E.5) | |
| S12 devio | KEEP (E.8) | |
| S13 never-split | KEEP (T.6) | |
| S15 MIPS MT `evp_owner` `[git:bf7a505c97]`; malta per-CPU MVPControl `[git:cf2d71ace6]`; DVPE/EVPE atomic `[git:e7df2be670]` | KEEP | Upstream defects (§4). The `-smp 4` wedge that remains is owed |
| x87 FABS/FCHS clear C1 `[git:be9ca3ce9b]`; MIPS odd PC without an ISA-mode ASE `[git:d2ccb70eb4]` | KEEP (§4) | Upstream defects |
| x86 CR3 bit 63 (PCID NOFLUSH) masked in the address-space report `[git:6db5eeaa47]` | KEEP (E.7) | The label must not change on a NOFLUSH write. It is unobservable under TCG today, and correct when PCID appears |
| `contrib/plugins/meson.build` (the plugin, tools and tests build) and the `disas/disas-target.c` residue | RESHAPE | The build is rewritten for the rebuild's parts. The disas residue goes with Capstone's removal |
| S15 `MIPS_MVP_DEBUG` | REMOVE | Diagnostic |

### 2.4 Time and lifecycle `[R9b §5B, §5D]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| T1 CP vclock pause | RESHAPE → Tm.4 | Its BQL-taking form formed the page-lock inversion (W.14). Correct-path instrument time is excluded by the per-vCPU instrument-time rule instead |
| T2 WP vtime pause | RESHAPE → W.16, Tm.1 | It becomes the one bracket's freeze and stall |
| T3 `qemu_plugin_vclock_ns` | REMOVE | Nothing in the design reads guest time. Stall detection uses architectural denominators, the retired count `[02 A]` |
| T3 `qemu_plugin_icount_enabled` | REMOVE | Zero consumers |
| T4 processing stall | KEEP (Tm.1) | |
| T5 IcountFreeze | REMOVE → Tm.3 | Wrong-path TBs are not billed, so nothing needs freezing |
| T6 `spec_clock_resync` (unconditional) and every per-target resync body | REMOVE → W.6 | Nothing a timer depends on is rolled back. It re-phased MIPS and RISC-V timer interrupts `[git:a53b5951c0, d3deb654f9, both on no branch, pinned at refs/evidence]`. The x86 body only arms the tick lock, which is armed at install instead (Tm.2) |
| T6x TSC lock | KEEP (Tm.2) | |
| T7–T9 device fixes | KEEP (Tm.8) | Upstream defects a frozen clock makes fatal (§4) |
| T10 vclock agency | KEEP (Tm.7) | The cure of #106 `[git:34e55de9fc]` |
| T11 det ticks | RESHAPE (Tm.6) | |
| T12 RTC | KEEP (Tm.5) | |
| T13 interrupt replay, the device-owned masks, the line carries and the exit reconciles | REMOVE → W.1, W.6 | Pending bits are outside the snapshot and device raises are never suppressed |
| riscv `wfi` ends its TB `[git:07149706e6]` | REMOVE | Its reason was the idle resync reading the virtual clock inside a helper under icount, and the resync goes. `wfi` retires in its helper (R.1) |
| MIPS Count and Cause upstream fixes `[git:053a0cc9b4 (with `machine.c`), 5b9ecaec94]`; their corrected comments `[git:f5747e0d43]` | KEEP (Tm.8, §4) | Upstream defects. The `cpu-exec.c` comment of f5747e0d43 goes with the resync |
| The MIPS Compare-behind-Count rescue `[git:1746348e32, fb1cbca1bb]` | KEEP, as a declared, counted deviation (Tm.8) | It fabricates an interrupt. It cures a wedge whose cause is emulator time charged to the guest. Removing that cause on the virtual clock is a maintainer decision (Tm.4, 02 §6) |
| x86 IGNNE written on vCPU 0 by any vCPU's x87 load `[git:d8531a8492]` | KEEP (§4) | Upstream defect; it also kept the write off a peer on the wrong path |
| L1 shutdown, L2 reset | KEEP (L.1) | |
| L3 per-entry-point version gates | REMOVE → §3 | |
| L4 determinism pins | KEEP (L.4) | |
| Tests that prove KEPT fixes: `tests/plugin-shutdown/*`, `tests/tcg/riscv64/itrigger-priv.S`, the riscv sigbus code-fetch test, `tests/unit/test-timer-rearm-bound.c` | KEEP | Each proves a KEPT fix |
| Diagnostic levers in base QEMU: the 18 `CST_*` names in `accel/tcg/cpu-exec.c` (wprot, sdiff, tlbsave, clkeq, clkaudit, clkprobe, fetchgate, specescape, `CST_NO_BQLHOLD`, `CST_RUNTIMERS`, `CST_WP_FULLFLUSH` …); `CST_TIMER_DIAG` (riscv `time_helper.c` ×3, `cpu_helper.c:2376`, `csr.c:1673`, `op_helper.c:606`, `riscv_aclint.c` ×2); `CST_IRQ_DIAG` (riscv `cpu_helper.c:654`, mips `tlb_helper.c:1585`); `CST_ILL_DIAG`; `CST_TICK_DIAG`; `plugins/core.c` `CST_ASYNC_NOGATE` (an A/B lever) and `CST_ASYNCPROD_DIAG`; `plugins/api.c` `CST_SPEC_ESCAPE_DIAG` | REMOVE | Instruments of past hunts. Diagnostics live in the plugin and in tests |

---

## 3. The version contract

**Facts** `[R9a §6]`:
- **The constant is 25.** At the fork base, upstream ended at v4 (`read_memory_vaddr`,
  `[git:595cd9ce2e]`).
- **The fork's v5–v25 collide with upstream.** Upstream has since defined its own v5 and v6. Its v6
  adds the discontinuity callbacks, `set_pc`, a `bool` `write_register` and a syscall filter.
- **Eleven changes shipped without a correct bump.** These include:
  - two regressions: 7→6 at `[git:cc98689631]` and 14→12 at `[git:54374acde6]`;
  - six `rep_*` APIs with no changelog entry;
  - the Capstone APIs, removed at v24 with their changelog line deleted;
  - the dataflow ABI, landed at v23 with no changelog entry.
- **26 fork APIs have no changelog entry at all.**
- `qemu_modifications.rst` still says 12.

**Rule** (L.2):
1. Every addition, removal, or change to a signature or its meaning moves a version that the loader
   checks.
2. Structs are versioned by size and append-only.
3. The handshake is mandatory.
4. The fork's numbering is a namespace that cannot collide with upstream's: a fork-specific version
   symbol.
5. Enforcement is mechanical: a build check that the changelog and the exported symbol set agree.

---

## 4. Upstream defects fixed on the fork

These are kept through any reshape and labelled as upstream defects with their fixes. All fixes stay on
the fork, with no upstream pull requests `[ledger #179]`.

| Defect | Fix |
| --- | --- |
| User-mode `probe_access` ignores memory callbacks: FXSAVE/XSAVE/CBO.ZERO memops lost | `[git:c9d01eb874]` |
| `host_sigbus_handler` kills a guest code fetch past EOF | `[git:a6afde0d48]` |
| Stale x86 EFLAGS in plugin reads | `[git:8f972f09c6, 6866ffae5d]` |
| `CF_PCREL` reports another mapping's vaddrs to plugins | `[git:968348d80a]` |
| Host-pointer helpers bypass memory callbacks (MOPS, DC ZVA) | `[git:9ec96a86b3, 25c9c41cb7]` |
| REP single-iteration trailing pass | `[git:5a6cb09d0a]` |
| A host mmap race places the 64-bit guest stack nondeterministically | `[git:89ef914bae]` |
| `do_fork` refuses a stack the host will not place | `[git:1a87be9109]` |
| A debug read applies PAN (aarch64) or SUM (riscv), or fails on an evicted HTW entry (MIPS) | `[git:1ea6a3af21, 517e1cd9d3, 3282e2983c]` |
| A MIPS GIC timer re-armed at "now" never lets go | `[git:964fbeb09a, 2bb3b88946]` |
| A MIPS R4K Compare at or behind Count is armed a wrap away, after emulator time pushed it behind | `[git:1746348e32, fb1cbca1bb]` — kept as a **declared, counted deviation**: its re-arm fabricates an interrupt (Tm.8) |
| MIPS VPEs of one processor read different Counts | `[git:053a0cc9b4]` |
| A guest write of MIPS Cause overwrites the bits hardware owns | `[git:5b9ecaec94]` |
| An x87 state load on any vCPU clears vCPU 0's IGNNE | `[git:d8531a8492]` |
| x87 FABS and FCHS leave C1 set | `[git:be9ca3ce9b]` |
| An odd MIPS PC enters MIPS16 mode on a CPU without the ASE | `[git:d2ccb70eb4]` |
| riscv `minstret` (and `mcycle` off x86) read host ticks; the tick counter is locked to the virtual clock only on x86 | **not fixed** — owed (Tm.2, Tm.5) `[src target/riscv/csr.c:1280-1294][src system/cpu-timers.c:45-51]` |
| Malta `-smp 4` MT bring-up: DVPE/EVPE made single read-modify-writes and `helper_mtc0_mvpcontrol` a compare-exchange `[git:e7df2be670]`, which closes the non-atomic residual of `[git:cf2d71ace6]` | fixed. The remaining `-smp 4` wedge (26 of 41 boots) is **not fixed** — owed |
| `timerlist_run_timers` has no re-arm progress bound | `[git:4f01146454, 78cec2d8b6, ae3255a211, df63f5ddde, 5a5d5d8ef4]` |
| RISC-V itrigger (four defects) | `[git:346910c7c5, aad4c7800d]` |
| MIPS MT: the VPE that disabled the processor is disabled | `[git:bf7a505c97]` |
| Malta shares one MVPControl context across CPUs (15/32 pristine boots wedge); `--disable-plugins` build break | `[git:cf2d71ace6]`; residual about 5% (non-atomic RMW) |
| A six-character MSA register name overflows | `[git:e5038f35bd]` |
| An unimplemented x86 opcode has no length; MIPS MDMX is a silent nop; EXTRQ /0 decodes wrong | `[git:082a999443, 06c6cf6186, acb8e9b3e0]` — **not on `champsim-trace`**; carried (T.12) |
| x86 FLDENV passes `MMU_DATA_STORE` (a spurious #PF on a read-only page) | **not fixed** — owed `[src target/i386/tcg/fpu_helper.c:2562]` |
| x86 MCE delivered as a synchronous fault | **not fixed** — owed (E.1) |

---

## 5. The anti-drop ledger

Each row is a standing check for the validation layer: drop the interface on the left and the failure
on the right returns.

| If this is dropped… | …this breaks |
| --- | --- |
| T.1 op exposure / T.2 helper declarations | classification falls back to a second decoder or to guesses; helper results depend on everything |
| T.3 rule identity on every decode path | reachable instructions go unclassified (MIPS DSP TBs refused, MSA unclassified) |
| T.4 decode-site-only facts | folded immediates, lane selectors, access granule and no-access EAs are lost |
| T.7 static target | the taken edge is guessed |
| T.8 delay-slot fact | slot attribution by string match; annulled slots published as executed |
| T.10 one register identity | identity and value maps disagree |
| T.11 no `CF_PCREL` | instructions on shared pages are reported at another process's addresses |
| T.12 illegal-instruction length | the wrong path continues at a wrong fall-through after undecodable bytes |
| R.1 retirement delivery | the deferral returns: closes drop the last instruction, outcomes go stale, the clock lags |
| R.2 access identity and row | positional attribution, with its rescan and straggler machinery |
| R.3 per-iteration REP/MOPS | iterations collapse, or carry another iteration's registers |
| R.4 retired count | position-clock reconciliation; the wrong path leaks into positioning |
| R.6 abandoned-TB extent | instructions duplicated on the wire |
| R.7 architectural access shape | mode-dependent ZVA templates; byte-store CBO.ZERO; INS shown as two stores |
| E.1/E.2 synchronous entry and every return | nesting stuck at +1; fixups invisible; per-vCPU depth corrupted across task switches; no faulting-attempt record |
| E.3 thread commit at retirement | kernel strands braid between task switches |
| E.4 complete ASID coverage | gate refresh misses MIPS `tlbr`/MMID and aarch64 TTBR1 changes |
| E.5 debug reads without PAN/SUM | about 1 boot in 16 silently traces about 5% of its instructions |
| W.1 the defined snapshot | LL/SC monitors or emulation state leak across the excursion, or device bits are rolled back under live timers (the aarch64 storm), or a peer's IPI is erased |
| W.2 fetchability query | the wrong path stops on TLB or translation-buffer state; placeholder bytes become instructions |
| W.3 structured outcome | outcome inference, PC arithmetic, silent bails |
| W.4 launch after the TB returns | spec reserve cuts, re-runs, kick deferral; a wrong path starting from a vectored state |
| W.5 one sandbox route | wrong-path stores reach RAM or a device on some host or mode (the softmmu storm); younger wrong-path loads miss older stores' data |
| W.6 commit-time-effect rule and register shadow | the wrong path rewrites device, MTRR, PMSA, TLB, timer, entropy or tag state; interrupts lost; timers re-phased; a younger wrong-path read sees a stale register value |
| W.7 exception-return gates | speculative privilege drops; walks end by a VA proxy |
| W.8 per-unit REP/MOPS on the wrong path | gdb single-step semantics; MOPS truncation; monolithic hang |
| W.13 code-buffer bound | a wrong path cut at a host-dependent depth |
| W.14 page-lock discipline | a cross-vCPU freeze, or a wrong path cut by lock contention |
| W.16 one bracket | the wrong path sees host-timed device events; a peer's register write is rolled back |
| W.9 dedicated cflags bit, `CF_NOIRQ`, no billing | wrong-path and correct-path TBs collide; a kick truncates the walk; the wrong path drains the CP slice |
| Tm.10 status computed on read | a guest reads counter past compare with status clear |
| Tm.1–Tm.9 | guest time drifts or runs backward; the #106 stall returns; timers wedge; the wrong path is cut by the CP's slice; wrong-path values depend on host time or on `wp`; replay crashes |
| L.1 shutdown/reset | a system run never finalizes; a reset's world is recorded |
| §3 version contract | a stale plugin reads shifted fields as data |

---

## 6. What Layer 3 enumerates

1. **Per target:** every exit emitter that calls the R.1 hook; every runtime retirement site; the R.6
   extent sites; the user-mode fault and signal sites.
2. **Per target:** the W.2 fetch-walker entry; the W.1 renamed-register list and its whole-state
   diff; the W.6 writer classes, including the inline system-register writes, the side-effecting
   reads, the split instructions, and the per-system-register purity fact; the W.7 return gates; the E.1/E.2 sites with their cause classes; the E.3
   thread-pointer registers and the instructions that write them; the E.4 address-space writers.
3. **Formats:** T.1 op exposure; T.2 helper declarations (and the oracle check that verifies them);
   the T.4 statement set, generic sites first.
4. **The W.5 lowering point** relative to op exposure; the W.13 reserve size; the W.6 register
   shadow: its key per ISA, the write semantics each register needs without its effect, and the
   helper routing of inline system-register accesses in the wrong-path translation.
5. **The Tm.4 instrument-time rule: its trampoline, its reader, its cost per callback, and its error under unequal MTTCG load;** the Tm.3 budget list;
   the Tm.9 replay protocol; the W.16 bracket lock and entry view.
6. **The version namespace and its build-time check.**
