# ChampSim Tracer — Layer 2a: what the instrument must expose

*This is the instrument side of Layer 2. `02_shape.md` derives the tracer's parts from reality and
the intent. This tab states **what those parts need QEMU to expose, at which moment, and why**. It
then accounts for **every existing base-QEMU modification** against those needs. Nothing is dropped
silently. A modification that serves a need is kept or reshaped. One that only served a workaround
the derived design no longer has is removed, with the reason. A need nothing meets yet is a new
interface.*

*Every need is weighed on the same four counts as the parts it serves: REALITY, INTENT, CORRECTNESS,
ACCURACY. The evidence is in `research/R9a_qemu_data_path.md` and `research/R9b_qemu_wp_time_system.md`,
together with the dossiers cited per row. The golden is evidence, never the template.*

*Receipts:*
- *`[02 X]`: a part of `02_shape.md`.*
- *`[R9a §n]`, `[R9b Wn/Tn/Sn/Ln]`: research entries.*
- *`[git:sha]`: a commit.*
- *`[src file:line]`: a source line.*
- *`[hdr]`: `include/qemu/qemu-plugin.h`.*
- *`[qm]`: `contrib/plugins/champsim_tracer/docs/qemu_modifications.rst`.*

---

## 0. The boundary

**The intended architecture** `[ruling 2026-09-24]`: "This was meant to be achieved in TWO PARTS: (1)
a speculative execution extension of base QEMU, and (2) widening the plugin window to properly
classify each instruction. A further extension was supposed to be simple: EXPOSE THE EMULATION
STEPS THEMSELVES TO THE PLUGIN, and the plugin determines the instruction's memops, regops, etc. —
all instruction information from its behavior itself."

So QEMU carries exactly two things:
1. **the speculative-execution engine**: a contained, zero-time wrong path;
2. **a narrow, read-only exposure of what it emulates**: the op stream, decode-site-only facts,
   retirements, accesses, events and context.

**All derivation lives in the plugin.** Derivation inside QEMU's translators is on the wrong side of
the boundary. That includes the insn-dataflow statement layer, per-target statement calls, helper
notes, fan pools, and word tables. Its ~43K QEMU-side lines are "both the bloat and the instability".
The clean-rewrite licence applies throughout: **change the interface wherever that simplifies the
plugin side** `[§4.5][ruling 2026-11-01T22:42]`.

**Moments** used below:
- **T**: translation;
- **R**: an instruction's retirement;
- **A**: a memory access;
- **E**: an exception, context or async event, at its instant;
- **B**: the cpu loop's between-TB point, where no guest code is live;
- **L**: machine lifecycle.

**Fork base.** Upstream tag `v10.0.8`. The fork's diff is `git diff v10.0.8 champsim-trace`: 246
non-plugin files, +45,272/−3,687 `[R9b header]`.

---

## 1. The needs, derived from the parts

Each need names the part of `02_shape.md` it serves, the reality behind it, the moment, today's
state, and what changes.

### T — what an instruction is (serves `[02 B]`, `[02 C]`, `[02 G]`)

| # | Need | Reality / why | Moment | Today | Change |
| --- | --- | --- | --- | --- | --- |
| T.1 | **Expose the pre-optimisation op stream** of each instruction, with each op's outputs and inputs, the identity of every temp (which guest register a global is; constant temps with an id), and the instruction boundaries. | The machine's own register reads/writes and dependency structure are in the ops QEMU emits. Ops must be read before `tcg_optimize`, because dead-store elimination removes architecturally real writes `[R1 L1][git:83aafea3cf]`. | T | The op walk runs **inside QEMU** (`accel/tcg/insn-dataflow.c`, 2913 lines) and hands the plugin derived sets `[R9a §5.1]`. | **RESHAPE**: QEMU exposes the ops; the plugin derives the sets, provenance and transfer shape. The reader is genuine exposure; deriving on QEMU's side is the boundary violation. |
| T.2 | **Expose helper-call boundaries**, with argument directions and the helper's internal guest-register and guest-memory effects. | A helper is part of the instruction's behaviour. "we instrument the helpers. no objections." `[ruling 2026-07-28]`. Today helpers are opaque: every result depends on every argument, and riscv/mips have no helper-usage table at all `[R1 §4.3]`. | T (shape); A/R (effects) | Two hand-adjudicated helper-usage TSVs (i386, arm; 1,252 lines), and none for riscv or mips `[R9a §5.1]`. | **RESHAPE**: a generic exposure at the call boundary (the choke point is `tcg_gen_callN`, not the `DEF_HELPER` macro, because of the GETPC hazard `[R1; behavioral-oracle memory]`) replaces the per-ISA tables. |
| T.3 | **Expose the decode rule that accepted the bytes**, for every decode path of every target. | Rule identity exists only at the decode site. The plugin's vocabulary maps (ISA, rule) to a class `[02 B]`. | T | Decodetree emits rule names. x86 and MIPS carry generated TSVs that also stamp a **generic word** in QEMU. Many decode paths state nothing (MSA, R6, microMIPS, nanoMIPS, MIPS16e, MXU, Octeon, Loongson, LCSR; x86 `multi0F`/3DNow/RSM/UD; MIPS DSP has no rule) `[R1 §4.6][R9a §5.1]`. | **RESHAPE**: QEMU states the rule only, generically (once in the decodetree emitter; once per hand-written decoder). The **word tables move to the plugin**. **ADD**: coverage on every decode path. |
| T.4 | **State the decode-site-only facts**: folded immediates and displacements; a lane selector folded into an offset; whether contiguous lowered accesses are one architectural access or many; no-access EA parts (base, index·scale/extend, displacement); vector element size and operand width where expansion loses them; the zero register; atomicity. | No op carries these `[R1 §2 tension]`. | T | 28 statement verbs at 378+ per-target sites, plus generators `[R9a §5.1]`. | **RESHAPE**: keep only the facts that cannot survive into ops, stated generically where they arise (e.g. vector shape once in the gvec expander). Everything an exposed op or helper boundary shows is no longer re-stated. Statements that only compensate for a reader inside QEMU are removed (§2.1). |
| T.5 | **Translate-on-demand**, in a stated decode mode, declining instead of flushing on a full buffer. | QEMU's own decode for code the guest has not reached (never-executed coverage; tails of runs) `[02 C, G]`. | from a callback | `qemu_plugin_translate_at` + `decode_only_nobuf` (v24) `[git:9936716463]`. It uses the current vCPU mode `[hdr:2273-2276]`. | **KEEP**, plus a stated-mode parameter. |
| T.6 | **Never split a registered byte sequence across TBs.** | A marker is a property of bytes in one translation `[git:b6a76f51cc]`. | T | `register_nosplit_code_sequences` (continue-through and retreat) `[R9b S13]`. | **KEEP**. The retreat stays maintainer-vetoable, as recorded. |
| T.7 | **Static branch target** of every direct branch, including never-taken encodings, masked to the operand size. | The translator resolves it to chain TBs. Ruling 17: "the branch target must come from QEMU's exposed branch-target plumbing". | T | `qemu_plugin_insn_branch_target_pc` `[git:9feaade8ec]`. Defects: the x86 target lacks the 16/32-bit EIP mask; MIPS never-taken encodings publish no target; `BLTZAL $0` records the fall-through `[R9a §5.2]`. | **KEEP** + **fix** the defects. |
| T.8 | **Per-instruction delay-slot property** (slot width, branch-likely, forbidden slot, none for ERET/DERET). | QEMU knows it (`BDS16/BDS32/FBNSLOT`) `[R3 §4.3 gap 1]`. | T | Not exposed. The plugin string-matches rule names `[R1 U4]`. | **ADD**. |
| T.9 | **The reason a TB ended**: transfer, page, budget, MMIO, halving, hflag change, or never-split retreat. | True-BB assembly across translations `[02 C]`. | T | Not exposed `[R3 §4.3 gap 3]`. | **ADD**. |
| T.10 | **One register identity for dependency and for value.** | One architectural register must not reach the plugin under two spellings `[R9a §5.8]`. | T and R | TCG globals and `declare_regfile` for identity; gdbstub for values; two generated tables per ISA. MIPS needed gdb XML for values at all `[git:cc98689631]`. | **RESHAPE** into one identity; the per-ISA two-table join is removed. |
| T.11 | **The virtual PC in TB identity** while a plugin instruments (no `CF_PCREL`). | An instruction's vaddr is the executing mapping's `[git:968348d80a]`. | realize | `tcg_cflags_set_pcrel` withholds it. | **KEEP**. This is a latent upstream plugin defect, fixed on the fork. |

### R — what an instruction did (serves `[02 D]`, `[02 A]`)

| # | Need | Reality / why | Moment | Today | Change |
| --- | --- | --- | --- | --- | --- |
| R.1 | **Post-retirement delivery at every retirement path.** It carries the instruction's identity, its committed destination values (when register capture is on), whether it retired, its direction (conditional), and its successor PC. | Results commit at retirement. Upstream: "We can't instrument after instructions that change control flow" `[src accel/tcg/translator.c:457-467]`, so a TB's last instruction has no moment today `[R2 §4.4]`. | R | Nothing after an instruction (`plugin_gen_insn_end` is dead code after exits) `[src plugin-gen.c:335-340]`. The direction is a per-vCPU stamp read one dispatch late `[git:59f8101261]`. Values for the TB's tail are read at the next TB. | **ADD**. The delivery points are listed in the next table. |
| R.2 | **Access delivery with the instruction's identity and the static row it realizes.** Address, size, direction, value (≤ `MO_128`, else declared absent), physical page, ordering class. | Exact attribution. Today matching is positional: `qemu_plugin_meminfo_t` carries no row `[R9a G9]`. | A | Upstream memory callbacks. A value wider than 16 B reads as `VALUE_INVALID` `[src plugins/api.c:881-896]`. | **RESHAPE**: add identity and row. Keep the `MO_128` bound as a declared limit `[§3.10]`. |
| R.3 | **Per-iteration REP/MOPS retirement** with coherent registers and the architectural count. | REP/MOPS are interruptible, and "the register file will be changing per-iteration" `[ruling AC-22]`. | R | Six `qemu_plugin_rep_*` APIs as last-value CPUState fields read late, with a PC compare (no changelog entry, no version bump). MOPS registers are rewritten per piece (`mops_plugin_progress`) `[R9a §5.5]`. | **RESHAPE**: the facts are kept (the count comes from the count register itself `[git:ffc26a76b8]`); they are delivered per iteration. |
| R.4 | **An exact retired-instruction count, correct path only**, cheap enough for fast-forward, attributable per context at context switches. | The position clock counts retired instructions `[02 A]`. | inline | None. The plugin composes it from per-instruction inline adds with a one-dispatch lag, credits, and a WP save/restore of the counter `[R6 §4.2]`. | **ADD**. |
| R.5 | **Architecturally materialised x86 flags** at retirement. | Every ALU op writes EFLAGS; laziness is a QEMU optimisation `[ruling 2026-07-28]`. | R | `cpu_compute_eflags` in the gdbstub read, plus `gen_update_cc_op` at every insn start under a plugin `[git:8f972f09c6, 6866ffae5d]`. This is an upstream defect (stale plugin EFLAGS). | **KEEP** the correctness. The retirement read computes the value. The obsolete "KNOWN LIMITATION" comment goes. |
| R.6 | **An extent fact when a TB is abandoned without an exception**: `cpu_io_recompile`, SMC on the current TB, watchpoint, `page_unprotect`, serial re-run of an atomic, chunk re-entry. | A dispatched TB is not proof it ran `[git:a07df2d053]`. | R | No event; the plugin infers it from its own counter `[R2 §4.2 R14]`. | **ADD** (QEMU computes it in `cpu_restore_state`). |
| R.7 | **Bulk and helper accesses delivered in the architectural shape**: DC ZVA and CBO.ZERO as one block write; FXSAVE/XSAVE areas; LDn/STn element fans; MOPS per unit; RVV unit-stride. Each carries its datum register. | A real machine performs one block write or one store `[R1 §3 item 5]`. | A | `arm_plugin_bulk_mem_cb` pieces ≤16 B; CBO.ZERO as 64 one-byte stores; mode-dependent ZVA shapes `[R9a §5.6]`. | **RESHAPE** to the architectural shape. **KEEP** the visibility fixes (user-mode `probe_access` → NULL under memory callbacks, an upstream defect `[git:c9d01eb874]`). |

**R.1 delivery points.** These cover every path in `[R2 §4.2 R1–R18]`:

| Path | Point |
| --- | --- |
| Instruction followed by another in the same TB | its retirement is exact at the next instruction's pre-execution point (exists); delivered there |
| Instruction that ends the TB | **on each exit arm, immediately before `goto_tb` / `exit_tb` / `lookup_and_goto_ptr`**. A translator hook that the targets call per exit carries the successor: a translation-time constant for direct exits, the PC for indirect ones. Common code at `tcg_gen_goto_tb` cannot know the arm or the next PC `[review round 2, finding 2]`. Under `!CF_PCREL` the PC must be materialised before `goto_tb`; MIPS has only the after-ordering today. 59f8101261's per-arm stamp is the precedent. |
| Helper completes the instruction, then `cpu_loop_exit` (hlt, mwait, pause; WFI/WFE/YIELD; RISC-V WFI; MIPS WAIT; single-step) | in the helper, before the exit |
| User-mode syscall | **after** `cpu_loop` writes the result register and **before** `process_pending_signals`. Today `syscall_ret_cb` fires before the writeback, and a signal frame can overwrite registers before the next TB. |
| `exit` / `exit_group` | at syscall entry (no return follows) |
| ERESTARTSYS | not retired (it re-executes) |
| ESIGRETURN | retires with the restored registers |
| System-mode advancing trap (svc, ecall, syscall, `int n`, MIPS syscall/break) | at exception delivery, classified by cause. x86 system `SYSCALL` raises no exception, so its inline helper needs the point. |
| Re-executing fault | not retired; the synchronous exception-entry event (E.1) |
| Mid-TB end without an exception | the extent fact (R.6) |
| REP/MOPS iteration | per iteration (R.3) |
| Wrong-path step | the same delivery inside the speculative step (W.3) |

### E — where and whose (serves `[02 E]`, `[02 A]`)

| # | Need | Reality / why | Moment | Today | Change |
| --- | --- | --- | --- | --- | --- |
| E.1 | **Exception entry, delivered synchronously**, with cause class (re-executing fault / advancing exception / async), handler PC, fault address, resume PC, and the context at the instant. | Per-thread nesting and fault program order `[02 E]`. Today there is no cause and no handler PC; advance-past exceptions raise no event; and events are seen only at the next TB `[R5 G1, G2]`. | E | A per-vCPU fault stack (push only for re-executing faults), plus a queued event drained at the next TB entry `[R9b S4, S6]`. x86 MCE is pushed as a sync fault `[R5 F23]`. | **RESHAPE**: synchronous delivery to the plugin, which keeps per-thread nesting. A per-vCPU stack is the wrong unit (nesting is per task) `[R5 §1.5]`. The upstream 10.1 discontinuity API (from/to PC) is a candidate to backport, without an upstream PR. |
| E.2 | **Exception return**, delivered synchronously **for every return**, with its target. | A fixup, an emulation, a signal or nested-EXL must end observably `[R5 §3 item 6]`. | E | Pops only on an exact resume-PC match. There are no pops at all for x86 real-mode `iret`, AArch32 `eret`, riscv `mnret` or MIPS `deret`. x86 pushes a linear PC but compares `eip` `[R5 F24]`. | **RESHAPE** + coverage. |
| E.3 | **A thread-pointer commit event.** | Retags a strand at a kernel task switch, at the instant `[R5 G5]`. | E | Polled per TB through `get_thread_ptr` / `thread_ptr_tracks_current`; `set_current_task_offset` for x86-64 `[R9b S3]`. | **ADD** the event. **KEEP** the per-ISA sources (Linux-aware by ruling 7 until the rebuild succeeds). |
| E.4 | **Complete address-space-change coverage**, synchronous; the label reports the real ASID. | The content-gate refresh at every committed change `[§3.6]`. | E | `register_asid_write_cb` + event. Missing: MIPS `tlbr`, `mttc0`, MMID; aarch64 TTBR1 and the TCR.A1 ASID (the label is TTBR0 only) `[R5 F25]`. | **KEEP** + fill the gaps. |
| E.5 | **Debug reads through a live context**, not subject to PAN/SUM, seeing what the walker would refill (MIPS HTW). | "Unreadable" must not masquerade as "foreign" `[R5 L13]`. | any | `read_memory_vaddr`. PAN skip `[git:1ea6a3af21]`, SUM skip `[git:517e1cd9d3]` and the MIPS HTW debug walk `[git:3282e2983c]` are upstream defects fixed on the fork. | **KEEP**. |
| E.6 | **Run on a specific vCPU's thread** at its next safe point. | The gate reads memory through *that* vCPU's address space. | any | `async_run_on_vcpu` (v23). | **KEEP**. |
| E.7 | **Privilege, address-space label, translation-on state.** | `(thread_id, asid)`, `SYSTEM`, and the fetch rule with translation off. | any | `get_plugin_state` hooks `[R9b S1]`. | **KEEP** (the ASID is a label; pinning is superseded). |
| E.8 | **Disk-I/O ownership** through the doorbell. | A device request is caused by a guest store in a thread. | E | `register_devio_cb` (with the inserted-argument trap of v13). | **KEEP** (`devio=1`). |
| E.9 | **Async delivery** with the departure PC and context at the instant, and a close at the return to it for *that* context. | Async exclusion `[02 E]`. | E | The window is inert unless the event queue is enabled; it closes at a main-loop TB lookup by PC match plus tp/root discriminators; an abandoned window needs a reset API `[R9b S5]`. | **RESHAPE**: synchronous delivery; the close is the return event (E.2) or a context switch. |

### W — a contained, zero-effect wrong path (serves `[02 F]`)

| # | Need | Reality / why | Moment | Today | Change |
| --- | --- | --- | --- | --- | --- |
| W.1 | **A speculative session**: snapshot and restore of the register file the wrong path can write; redirect the PC; leave and restore. | A squashed path leaves no register effect. | B | `cpu_state_save/_restore` as a memcpy of `CPUArchState` up to `end_reset_fields`; `set_pc/get_pc`; `spec_mode_begin/_end` `[R9b W1, W2, W4]`. | **RESHAPE**: the snapshot covers the register file. Every other state is never written on the WP (W.6), which ends the escape classes the memcpy-prefix model created. |
| W.2 | **A side-effect-free "would this instruction fetch fault"** query, per mode, covering every byte fetched (page 2 of a straddler included). | The maintainer's stop reasons 2 and 3: "THIS SHOULD NEVER BE CONFLATED WITH THE TLB … THE QEMU TRANSLATION BUFFER" `[ruling 2026-11-01T21:43]`. | B / T | User: QEMU knows it exactly (`page_get_flags & PAGE_EXEC`, `user-exec.c:328`) but does not expose it. System: `probe_access_flags` answers through the softmmu TLB, walks on a miss, **installs a TLB entry**, and never checks page 2. Placeholder bytes are then decoded as instructions `[R9b §4.1, F1]`. | **ADD**. User: export the PROT_EXEC map. System: a debug-mode walk for `MMU_INST_FETCH` at the given privilege and regime. x86 needs a debug mode in `mmu_translate`. a64, riscv and mips need a public fetch entry over their internal walkers. On MIPS non-HTW cores, the **architectural** CP0 TLB is the real mapping state. With translation off: the physical map and PMP. **A fetch that would fault yields no instruction.** |
| W.3 | **A speculative step returning a structured outcome**: instructions retired; the raising instruction and its class (fetch fault / commit-time redirect / execution fault / none); the architectural next PC. QEMU continues at the fall-through itself. WP retirements and accesses are delivered as on the CP. | The plugin must not infer what happened `[R4 §4.2 gaps 1–3]`. | B | `qemu_plugin_exec_tb` returns a bare `bool`. Exceptions longjmp out of the whole TB. `spec_clear_exception` plus PC arithmetic reconstruct the rest `[R9b W3, W13]`. | **RESHAPE**. |
| W.4 | **Run the excursion at the between-TB moment**: the CP TB that retired the branch exits to the loop, and QEMU runs the pending excursion there. | No CP host code is live, so a flush is legal and nothing is nested `[02 F]`. | B | The WP runs nested inside the next CP TB's exec callback `[R9b W3]`. | **RESHAPE**. The cpu loop already honours plugin-pending work at that point `[src cpu-exec.c:3541-3555]`. |
| W.5 | **One host-independent sandbox route for every WP memory access**: store buffer with forwarding, atomic shadow, host-pointer helpers gated, MMIO loads not performed. | A WP store must never reach memory by any route `[R8 H4]`. | T/A | Two routings: `CF_FORCE_SLOW` (i386 backend only) and `TLB_FORCE_SLOW` (softmmu only, with a full TLB flush at every excursion entry, a capability gate, and `_exit(1)` for user-mode WP on non-x86 hosts) `[R9b §4.2]`. | **RESHAPE** into one lowering in generic code generation, **after** the op stream is exposed (otherwise WP memops are hidden from T.1). Precedent: upstream's helper lowering in `tcg-op-ldst.c`. |
| W.6 | **Commit-time effects are not performed on the WP.** That covers: system and control registers; TLB writes; device MMIO and PIO; interrupt lines and pending bits; timer compares; PMU and instret; page-table A/D writeback; demand paging; maintenance effects. | On a real machine these take effect at commit. The only speculative effects are register-file and memory writes `[02 §3.4]`. | I | An enumerated, per-target gate list (device, cr8/MSR, `ARM_CP_IO`, RISC-V lines/timecmp/PMU, MIPS Count/Compare/VPE/Random, MTRR/MCE, PMSA/SAU, MIPS TLB writes, A/D), plus the Arm regime freeze, plus interrupt replay and an unconditional timer resync that repair what memcpy rollback broke `[R9b W17–W20, T6, T13]`. | **RESHAPE** into one rule applied per writer class, with a **whole-state diff test**. Interrupt replay (T13) and the unconditional resync (T6) are removed: nothing the WP could change requires them. That also removes the MIPS re-phase bug, which is not fixed in golden. |
| W.7 | **Exception returns gated on the WP** (`iret`/`sysret`/`sysexit`/`eret`/`sret`/`mret`/`mnret`/`deret`): not performed; fall through. | Commit-time redirect `[ruling 2026-09-25 lens]`. | I | Not gated. The privilege drops speculatively, and the plugin's VA domain check then stops the walk `[R4 §4.2 gap 8]`. | **ADD**. |
| W.8 | **Per-unit REP/MOPS on the WP**: a dedicated one-iteration translation meaning; MOPS helpers yielding per unit under spec. | "Every iteration … one ENTRY", charged to the budget. The monolithic-hang hazard is bounded per unit, never by a clamp `[ruling GAP-2]`. | T/I | The borrowed gdb `CF_SINGLE_STEP` (it imports TF semantics and breaks MIPS page discipline; not fixed in golden). `MOPS_SPEC_MAX_BYTES = 256` (truncates the access stream and fabricates register results; not fixed in golden) `[R2 §5.3][R9b W10]`. | **RESHAPE** (precedent off branch `[git:7c9f44eb03]` `CF_SINGLE_ITER`); the clamp is **removed**. |
| W.9 | **Translate at most the remaining budget** on the WP. | Nothing past `wpdepth` is attributed; executing far beyond it is wasted cost (250–512 instructions translated for ≤64 used `[ledger #501]`). | T | Full TBs. | **ADD** (a cflag count). |
| W.10 | **WP syscalls fetched, never performed**, with a must-be-0 counter. | Commit-time redirect `[ruling 2026-09-25]`. | I | The user-mode `do_syscall` barrier; the x86 system `syscall`/`sysenter` unwind `[R9b W16]`. | **KEEP**, folded into W.3's outcome. |
| W.11 | **No guest signal from a WP fault** (linux-user), and no host kill from a code-fetch SIGBUS. | A squashed path takes no exception. | I | `cpu_loop_exit_sigsegv/_sigbus` longjmp under spec; `host_sigbus_handler` code-fetch exemption (an upstream defect) `[R9b W11]`. | **KEEP**. |
| W.12 | **x86 `raise_interrupt2` stopped before double-fault escalation and SVM intercept** under spec. | A squashed path never vectors. | I | Present `[R9b W14]`. | **KEEP**, folded into W.3. |

### Tm — guest time (serves `[02 §3.4]`)

| # | Need | Today | Change |
| --- | --- | --- | --- |
| Tm.1 | A value freeze **and** a processing stall for the whole excursion. | `spec_vtime_pause/_resume`; `qemu_clock_plugin_stall_set` + ticks freeze `[R9b T2, T4]` | **KEEP** |
| Tm.2 | One time base | x86 TSC locked to the virtual clock `[git:c1657092ce]` | **KEEP** |
| Tm.3 | icount checkpointed and restored across the WP | `IcountFreeze` `[git:800106129c]` | **KEEP** |
| Tm.4 | CP instrumentation cost never charged, **including in-TB callbacks** | A value freeze around translation and emission; in-TB per-insn and memory callbacks are still charged `[ledger #122, open]` | **KEEP + close the gap** |
| Tm.5 | RTC on the virtual clock under plugins | `rtc_adopt_vm_clock_for_plugin` `[git:de9a3c59ce]` | **KEEP** |
| Tm.6 | Deterministic user-mode cycle/time reads, gated on a loaded plugin | `plugin_det_ticks` for x86 RDTSC/RDTSCP, aarch64 CNTVCT/PMCCNTR, riscv rdcycle/rdtime/rdinstret `[git:e693a93374, 08d4c0d1b3, 2cfd5f1544, 4938b22858]` | **KEEP**. A WP RNG read returning a constant 0 (riscv `seed` CSR) is a fabricated value → `ABSENT` |
| Tm.7 | Event-evaluation agency in non-icount system mode (the vCPU class is the sole VIRTUAL consumer) | `util/vclock-agency.c` `[git:34e55de9fc]`; fixed #106 | **KEEP**, origin stated. The WP-dispatch own-quantum and save/restore parts go with W.4. The tripwires and the unconsumed witness move out of the base (§2.4) |
| Tm.8 | Upstream device defects exposed by a frozen clock | MIPS GIC clamp `[git:964fbeb09a, 2bb3b88946]`; `timerlist_run_timers` re-arm bound `[git:4f01146454 …]`; RISC-V itrigger (four defects) `[git:346910c7c5, aad4c7800d]` | **KEEP** (upstream defects fixed on the fork) |

The `cpu_ticks_enabled` freeze is machine-global. Under MTTCG it stops guest time for peers that are
really executing. That consequence is stated, and `-icount` is the deterministic alternative
`[R9b §3 item 8]`.

### L — lifecycle and the contract (serves `[02 A]`, `[02 I]`)

| # | Need | Today | Change |
| --- | --- | --- | --- |
| L.1 | Shutdown and reset notification on a vCPU while the machine is readable, with origin and whether a guest instruction is in flight | `register_vm_shutdown_cb` (v16; reshaped at v20/v21), `register_vm_reset_cb` (v22) `[R9b L1, L2]`. `in_guest_insn` is inferred | **KEEP**. State the inference |
| L.2 | **One enforced version contract** | See §3 | **RESHAPE** |
| L.3 | Install information; the linux-user loader pull-in; symbol export from every public header | present | **KEEP** |
| L.4 | User-mode determinism pins | `-pid`/`QEMU_PID` vpid bijection and `getrandom` from `-seed` `[git:07fb07507f]`; non-fixed mmap placed by QEMU `[git:89ef914bae]`; `do_fork` stack fallback `[git:1a87be9109]` (with a static-TLS guard in the build) | **KEEP** |

---

## 2. Accounting for every existing modification

Verdicts:
- **KEEP**: it meets a need above as it stands.
- **RESHAPE → need**: the need stays, met differently.
- **REMOVE**: it served only a workaround the design no longer has.

### 2.1 Data-path family `[R9a §5]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| Op-walk reader (`accel/tcg/insn-dataflow.c`) | RESHAPE → T.1 | The exposure stays; the derivation moves to the plugin |
| Dataflow statement ABI (`qemu-plugin-dataflow.h`, 23 exports, DATAFLOW_VERSION 8) | RESHAPE → T.1–T.4 | Kept: its lessons (size-versioned structs, no arrays in structs, refuse rather than truncate, exact counts past caps). Defects: the handshake `abi_ok` is never called; `EA_EXT_BITOFF` was added without a bump; DATAFLOW_VERSION 1 names two ABIs; `reg_kills` has zero consumers and `insn_df_const` zero producers; the 5th immediate is silently dropped; stale comments ("five verbs", "NO DECODE SITE REFUSES") |
| Statement verbs that compensate for an in-QEMU reader: `window_*` (epilogue brackets), `borrow_*` (MIPS slot ops), `note_preserve_read`, `block_stop`, `note_split_access` + `note_element_accesses` (un-folding to fit row caps), wide-field and fan pools, `INSN_DF_EA_EXT_FOLDED` | REMOVE | With ops exposed and derivation in the plugin, the plugin sees the lowering directly. The *facts* they protect (delay-slot attribution, merge reads that are not inputs, epilogue PC writes, architectural access granule) are carried by T.4 and T.8 or derived plugin-side |
| Decodetree `!word=` emission; `insn-df-words.tsv` ×2; `scripts/insn-df-words.py`, `mips-df-ident.py`; `insn-dataflow-words.h` | RESHAPE → T.3 | QEMU states rule identity only; the vocabulary moves to the plugin |
| Helper-usage TSVs (i386, arm) and `declare_helper_usage` | RESHAPE → T.2 | Replaced by generic helper-boundary exposure for all four ISAs |
| `declare_regfile`; `scripts/cst-regmap.py`; regmap/gdbmap TSVs; MIPS gdb XML | RESHAPE → T.10 | One register identity. The both-direction refusal discipline is kept |
| Static branch-target plumbing (`plugin_gen_record_branch_target`, `qemu_plugin_insn_branch_target_pc`) | KEEP (T.7) + fix | EIP mask; MIPS never-taken targets |
| Conditional-direction stamp (`translator_plugin_cond_branch`, `qemu_plugin_cond_branch_taken/_pc`, v25) | RESHAPE → R.1 | The per-arm placement becomes the retirement record. Coverage is owed for MIPS branch-likely, R6 compact and nanoMIPS. The never-cleared slot ("reads zero" is false) goes |
| `qemu_plugin_rep_*` (six; no changelog entry) and REP/MOPS CPUState fields | RESHAPE → R.3 | The facts are kept; delivery is per iteration. Stale header comments go |
| `do_gen_rep` trailing-pass removal `[git:5a6cb09d0a]` | KEEP | An upstream defect fixed at source; labelled as such |
| Bulk-memory reporting (`arm_plugin_bulk_mem_cb`, `a64_note_zva_stores`, `note_cbo_zero_stores`) | RESHAPE → R.7 | Architectural shape |
| PPC `ppc_plugin_block_zero_cb` + test | REMOVE | Not a target ISA (ruling 9, confirmed dropped) |
| User-mode `probe_access` → NULL under memory callbacks `[git:c9d01eb874]` | KEEP | An upstream defect: correct-path FXSAVE/XRSTOR/CBO.ZERO memops were unreported |
| x86 lazy flags readable (`gdbstub.c` + `gen_update_cc_op`) | KEEP (R.5) | An upstream defect. The obsolete comment goes; the flags *write* path's lazy-state loss is noted for WP register writes |
| No `CF_PCREL` under plugins | KEEP (T.11) | |
| `qemu_plugin_translate_at`, `decode_only_nobuf` | KEEP (T.5) | |
| Plugin memory-value API returning `VALUE_INVALID` past 16 B (instead of upstream's assert) | KEEP | The declared bound `[§3.10]`; the record marks the value `ABSENT` |
| Determinism pins (det tick; `-pid`; `getrandom`; mmap placement; `do_fork` fallback; static-TLS guard) | KEEP (Tm.6, L.4) | |
| ELF build attributes (`include/elf.h` +48 lines; `linux-user/plugin-api.c` include; `champsim_tracer_elf_attrs.h`) | REMOVE | No consumer, and the wrong source: the ISA is the CPU model QEMU emulates, not what the ELF was built for `[R9a §5.3]` |
| Behavioural oracle (`accel/tcg/oracle.c`, `CF_ORACLE`, `tests/oracle/*`, `--enable-oracle`) | REMOVE from the tracer's shape | Verification apparatus, not a tracer input. Its "bracket" (state diff = lower bound, IR = upper bound) is a validation technique for the validation layer to adopt or drop with its reason. Its tests are in no build system |
| Capstone residue in docs (`qemu_modifications.rst` Disassembly sections, `segment_id`/`sysreg_class`, "the right Capstone dependency") | REMOVE (docs) | The code was retired at `[git:053215a43a, ad93fb6e5f]` |

### 2.2 Wrong-path family `[R9b §5A]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| W1 state save/restore (memcpy up to `end_reset_fields`) | RESHAPE → W.1 | Register-file scope. The escape classes it created end under W.6 |
| W2 `set_pc/get_pc` | KEEP | |
| W2 `qemu_plugin_write_register` | REMOVE | Zero consumers. It also returns `int`, where upstream v6 returns `bool` |
| W3 `exec_tb` nested in a callback; `tcg_ctx_drop_gen_tb` cleanup | RESHAPE → W.3, W.4 | Between-TB launch and structured outcome |
| W3 `qemu_plugin_exec_inline_insn` | REMOVE | Zero consumers |
| W4 `spec_mode_begin/_end`, `in_spec_mode` | KEEP (W.1) | |
| W5 spec store buffer and forwarding | KEEP (W.5) | Fix: past the hard cap, stores are not forwarded, a silent value loss. It must refuse or declare. The soft-budget **stop** is removed; the budget bounds the walk |
| W6 atomic shadow | KEEP (W.5) | Required as a guarantee. Reachable only when the WP keeps CP atomic semantics (today CF_PARALLEL is cleared on WP TBs) |
| W7 `CF_FORCE_SLOW` (i386 backend) | RESHAPE → W.5 | One host-independent lowering |
| W8 `TLB_FORCE_SLOW` stamp, entry flush, `spec_mode_supported`, `_exit(1)` | REMOVE | They existed only because W7 was per host backend |
| W9 WP TLB-install log, victim-promotion denial, large-page save | RESHAPE | The fetch probe no longer fills the TLB (W.2). WP *data* fills must still leave no instrument-cache state that changes CP behaviour. Layer 3 chooses non-installing fills or the install log. Never a full flush at excursion end `[ruling 2026-08-13]` |
| W10 host-pointer denial (`probe_access*`, `tlb_vaddr_to_host`, DC ZVA, `access_prepare_mmu`) | KEEP (W.5) | Every host-pointer helper is a containment obligation |
| W10 MOPS 256-byte clamp `[git:12e6f61f33]` | REMOVE → W.8 | It truncates content and fabricates results. Its justification ("indistinguishable to any consumer") is false |
| W11 linux-user signal routing and sigbus code-fetch exemption | KEEP (W.11) | The sigbus exemption is an upstream defect |
| W12 placeholder for WP data faults (`plugin_spec_absent`, garbage fill, `spec_mem_faulted_take`) | RESHAPE | QEMU may continue on an internal placeholder, but the access is reported `ABSENT` and taint propagates plugin-side. **The same branches must never serve instruction fetches**: F1, the placeholder-byte ifetch, not fixed in golden |
| W13 `spec_clear_exception` | REMOVE → W.3 | QEMU continues at the fall-through itself |
| W14 x86 `raise_interrupt2` gate | KEEP (W.12) | |
| W15 halt family / SVM / SMM aborts | RESHAPE → W.3 | The class is reported as a commit-time redirect; the walk continues at the fall-through. The doc's "stops there" is stale |
| W16 WP syscall barrier and counter; x86 system unwind | KEEP (W.10) | |
| W17 device and global side-effect gates; W17r Arm regime freeze; W18 MTRR/MCE and PMSA gates; W19 A/D suppression; W20 MIPS TLB-write gates | RESHAPE → W.6 | One rule, per writer class, with a whole-state verification. The existing gates are its first enumeration. x86 CR3 and RISC-V satp WP writes, not frozen today, become covered |
| W21 code-buffer spec reserve; deferred flush; `spec_reserve_opens/_exhausted` | REMOVE | A flush is legal between TBs (W.4). The reserve cut a WP at a host-dependent depth (F12, not fixed in golden) |
| W22 `qemu_plugin_request_tb_flush` + `tb_flush_deferred` | REMOVE | It freed WP-minted per-translation templates. The design keeps no per-translation payload `[02 C]` |
| W23 `translate_at` | KEEP (T.5) | |
| W24 x86 BQL held across every excursion | REMOVE | Residual. Both original reasons are paid off elsewhere `[src cpu-exec.c:2658-2664]`; the A/B owed is a Layer 3 check |
| W25 `paging_enabled` launch gate | REMOVE | Reality continues to the budget with translation off. The runaway it prevented came from run-on past the budget, which the design does not have. `paging_enabled` stays as state (E.7) |
| W26 `vaddr_is_kernel` as a WP stop and a template-sharing classifier | REMOVE | The stop is a VA-range proxy, wrong on MIPS and on x86 without SMEP. Template sharing is by content `[02 C]` |
| W27 WP kick deferral and re-arm | REMOVE | The excursion is no longer nested under the live loop's exit protocol (W.4). The rule "no fabricated kick" stands |

### 2.3 System context and events `[R9b §5C]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| S1 `get_plugin_state` (priv, asid, paging) | KEEP (E.7) | The ASID is a label |
| S2 ASID-write events and callback | KEEP + fill gaps (E.4) | |
| S3 thread identity (`get_thread_ptr`, `thread_ptr_tracks_current`, `set_current_task_offset`) | KEEP + event (E.3) | |
| S4 synchronous fault stack (per vCPU, exact-match pop) | RESHAPE → E.1, E.2 | Per-thread nesting in the plugin, from synchronous entry/return events |
| S5 async window (`in_async_int`, departure pc/tp/root, `async_int_reset`) | RESHAPE → E.9 | The root-equality discriminator and the reset API go |
| S6 ordered event queue + `pending_slot` + `stats` | REMOVE (shape) | Events are delivered synchronously (E.1–E.4). Producing events at the instant is kept |
| S7 `async_run_on_vcpu` | KEEP (E.6) | |
| S8 `current_vcpu_index` | KEEP | |
| S9 no `CF_PCREL` | KEEP (T.11) | |
| S10 MIPS HTW debug translation | KEEP (E.5) | Also a side-effect-free walk for W.2 on HTW cores |
| S11 PAN/SUM skipped for debug reads | KEEP (E.5) | Upstream defects |
| S12 devio | KEEP (E.8) | |
| S13 never-split sequences | KEEP (T.6) | |
| S15 MIPS MT `evp_owner` fix | KEEP | An upstream defect, reproducible on a stock build (30/40 boots) |
| S15 `MIPS_MVP_DEBUG` | REMOVE | A diagnostic in base QEMU |

### 2.4 Time and lifecycle `[R9b §5B, §5D]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| T1 CP vclock pause | KEEP (Tm.4) + close #122 | |
| T2 WP vtime pause | KEEP (Tm.1) | |
| T3 `qemu_plugin_vclock_ns` | KEEP only if a Layer 3 stall detector needs it | It is an input to wedge detection today |
| T3 `qemu_plugin_icount_enabled` | REMOVE | Zero consumers; its header advice is stale |
| T4 processing stall | KEEP (Tm.1) | |
| T5 IcountFreeze | KEEP (Tm.3) | |
| T6 `spec_clock_resync` per target (unconditional) | REMOVE → W.6 | Nothing the WP can change requires it. It caused the MIPS re-phase (not fixed in golden) |
| T6x TSC lock | KEEP (Tm.2) | |
| T7–T9 MIPS GIC clamp, timer re-arm bound, RISC-V itrigger | KEEP (Tm.8) | Upstream defects |
| T10 vclock agency | KEEP (Tm.7) | The WP-quantum parts go with W.4. The 5 tripwires, the unconsumed witness slot and `CST_BUDGET_QUANTUM` move out of the base |
| T11 det ticks | KEEP (Tm.6) | |
| T12 RTC on the virtual clock | KEEP (Tm.5) | |
| T13 interrupt replay across rollback | REMOVE → W.6 | Pending bits are never rolled back |
| L1 shutdown, L2 reset | KEEP (L.1) | |
| L3 per-entry-point version gates | REMOVE → §3 | They existed only because signatures changed without a bump |
| L4 user determinism pins | KEEP (L.4) | |
| Diagnostic levers in base QEMU's hot paths (17 `getenv("CST_…")` in `accel/tcg/cpu-exec.c`: wprot, sdiff, tlbsave, clkeq, clkaudit, clkprobe, fetchgate, specescape, `CST_NO_BQLHOLD`, `CST_RUNTIMERS`, `CST_WP_FULLFLUSH`) | REMOVE | Instruments of past hunts. Diagnostics live in the plugin and in tests |

---

## 3. The version contract

**Facts** `[R9a §6]`:
- **Versions.** The constant is **25**. Upstream ends at **v4** (`read_memory_vaddr`,
  `[git:595cd9ce2e]`), so v5–v25 are fork additions. They **collide** with upstream's own v5 and v6,
  which have different content (upstream v6 adds the discontinuity callbacks, `set_pc`, and a `bool`
  `write_register`).
- **Unbumped changes.** **Eleven** ABI changes or omissions shipped without a correct bump,
  including:
  - two **regressions**: 7→6 at `[git:cc98689631]` and 14→12 at `[git:54374acde6]`;
  - six `rep_*` APIs with no changelog entry;
  - the Capstone APIs, removed at v24 with their changelog line deleted;
  - the whole dataflow ABI, landed at v23 with no entry.
- **No changelog entry at all.** 26 fork APIs.
- **The doc is stale.** `qemu_modifications.rst` still says 12.

**Rule** (L.2):
- **Every** addition, removal or signature/meaning change moves a version that the loader checks.
- Structs are versioned by size and are append-only.
- The ABI handshake is mandatory.
- The fork's numbering is a namespace that **cannot collide** with upstream's: a fork-specific
  version symbol, not reuse of `QEMU_PLUGIN_VERSION` values.
- The contract is enforced mechanically: a build-time check that the changelog and the exported
  symbol set agree. It is never left to changelog prose.

---

## 4. Upstream defects fixed on the fork

These are kept through any reshape and labelled as upstream defects with their fix. All fixes stay on
the fork; there are no upstream pull requests `[ruling #179]`.

| Defect | Fix |
| --- | --- |
| User-mode `probe_access` ignores memory callbacks, so FXSAVE/XSAVE/CBO.ZERO memops are lost | `[git:c9d01eb874]` |
| `host_sigbus_handler` kills a guest code fetch past EOF | `[git:a6afde0d48]` |
| Stale x86 EFLAGS in plugin reads | `[git:8f972f09c6, 6866ffae5d]` |
| `CF_PCREL` reports another mapping's vaddrs to plugins | `[git:968348d80a]` |
| Helpers using host pointers bypass memory callbacks (MOPS, DC ZVA) | `[git:9ec96a86b3, 25c9c41cb7]` |
| REP single-iteration trailing pass (EIP on the REP, RF set; TF/icount off by one) | `[git:5a6cb09d0a]` |
| A host mmap race places the 64-bit guest stack nondeterministically | `[git:89ef914bae]` |
| `do_fork` refuses a thread stack the host will not place | `[git:1a87be9109]` |
| A debug read applies PAN (aarch64), SUM (riscv), or fails on an evicted HTW entry (MIPS) | `[git:1ea6a3af21, 517e1cd9d3, 3282e2983c]` |
| A MIPS GIC/R4K timer that re-arms at "now" never lets go | `[git:964fbeb09a, 2bb3b88946]` |
| `timerlist_run_timers` has no re-arm progress bound | `[git:4f01146454, 78cec2d8b6, ae3255a211, df63f5ddde, 5a5d5d8ef4]` |
| RISC-V itrigger (four defects) | `[git:346910c7c5, aad4c7800d]` |
| MIPS MT: the VPE that disabled the processor is disabled | `[git:bf7a505c97]` |
| x86 FLDENV passes `MMU_DATA_STORE` (a spurious #PF on a read-only page) | **not fixed**: owed `[src target/i386/tcg/fpu_helper.c:2562]` |
| x86 MCE delivered as a synchronous fault | **not fixed**: owed (E.1) |

---

## 5. The anti-drop ledger

Every row is a standing check for the validation layer: drop the row's interface, and the failure
comes back.

| If this is dropped… | …this breaks |
| --- | --- |
| T.1 op exposure / T.2 helper boundary | classification falls back to a second decoder or to guesses; helper results depend on everything |
| T.3 rule identity on every decode path | reachable instructions go unclassified (MIPS DSP TBs refused, MSA unclassified) |
| T.4 decode-site-only facts | folded immediates, lane selectors, access granule and no-access EAs are lost |
| T.7 static target | the taken edge is guessed (raw immediate; fall-through as taken) |
| T.8 delay-slot fact | slot attribution by string match; branch-likely slots published as executed |
| T.10 one register identity | identity and value maps disagree (`fs_base`, x87 status, MIPS FCSR) |
| T.11 no `CF_PCREL` | shared-page instructions are reported at another process's addresses |
| R.1 retirement delivery | the deferral returns: closes drop the last instruction, outcomes go stale, the clock lags |
| R.2 access identity and row | positional attribution and its rescan and straggler machinery |
| R.3 per-iteration REP/MOPS | iterations collapse or carry another iteration's registers |
| R.4 retired count | position clock reconciliation; WP leaking into positioning |
| R.6 abandoned-TB extent | instructions duplicated on the wire |
| R.7 architectural access shape | mode-dependent ZVA templates; byte-store CBO.ZERO |
| E.1/E.2 synchronous entry and every return | nesting stuck at +1; fixups invisible; per-vCPU depth corrupted across task switches |
| E.3 thread-pointer event | kernel strands braid between task switches |
| E.4 complete ASID coverage | gate refresh misses MIPS `tlbr`/MMID and aarch64 TTBR1 changes |
| E.5 debug reads without PAN/SUM | about 1 boot in 16 silently traces about 5% of its instructions |
| W.2 fetchability query | WP stops on TLB or translation-buffer state; placeholder bytes become instructions |
| W.3 structured outcome | outcome inference, PC arithmetic, silent bails |
| W.4 between-TB launch | spec reserve, deferred flush, re-runs, kick deferral, BQL hold |
| W.5 one sandbox route | WP stores reach RAM on some host or mode (the softmmu storm) |
| W.6 commit-time-effect rule | WP rewrites device, MTRR, PMSA, TLB or timer state; interrupts lost; timers re-phased |
| W.7 exception-return gates | privilege drops speculatively; walks end by a VA proxy |
| W.8 per-unit REP/MOPS on WP | gdb single-step semantics; MOPS truncation; monolithic hang |
| Tm.1–Tm.8 | guest time drifts; the #106 stall returns; timers wedge; WP values depend on host time |
| L.1 shutdown/reset | a system run never finalizes; a reset world is recorded |
| §3 version contract | a stale plugin reads shifted fields as data |

---

## 6. What Layer 3 enumerates

1. **Per target:** every exit emitter that calls the R.1 hook; every runtime retirement site; the
   R.6 extent sites.
2. **Per target:** the W.2 fetch walker entry; the W.6 writer classes; the W.7 return gates; the E.1
   and E.2 entry and return sites, with cause classes.
3. **The T.1 op-exposure format and the T.2 helper-boundary format**, and the T.4 statement set,
   generic sites first.
4. **The W.5 lowering point** relative to op exposure.
5. **The version namespace and the build-time contract check.**
