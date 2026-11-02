# ChampSim Tracer — Layer 2a: what the instrument must expose

*Companion tab to Layer 2 (`02_shape.md`), governed by its §H. QEMU is the
instrument the tracer reads reality through `[§1]`. This tab starts from the
seven things the recorder must learn from it (§H.1–§H.7), each derived from a
stage of `02_shape`. Under each need it lists the base interfaces that already
meet it on this fork, which are the evidence the need can be met and the record
of fixes that must not be lost, plus the one interface that has to be added
(§H.2). None of the existing surface is optional. Every entry is something that
was broken once, and dropping it breaks it again.*

Receipts: `[qm …]` = a section of
`contrib/plugins/champsim_tracer/docs/qemu_modifications.rst`; `[hdr vN]` = the
`QEMU_PLUGIN_VERSION` changelog in `include/qemu/qemu-plugin.h`; `[§n]` = Layer 1;
`[shape X]` = a stage of `02_shape.md`; `[git:sha]` = a commit; `[src file:line]` =
a source line read to ground the claim.

---

## 0. The boundary, and the version contract

**The boundary.** QEMU states facts and the plugin derives everything else from
them. A derivation placed inside the translators breaks this boundary, and
removing such derivations is the reason for the rebuild `[§4.2]`. The exposure is
wide in what QEMU *states* (decode facts, provenance, resolved control flow,
context, path events). It is empty in what the plugin computes from a second
decoder, because the tracer consults no Capstone at runtime `[§3.1][qm
Plugin-API-additions]`. The clean-rewrite licence applies here too: the rebuild
**changes a QEMU interface wherever that simplifies the plugin side** `[§4.5]`.
§H.2 uses that licence.

**The version contract.** There is one advertised constant,
`QEMU_PLUGIN_VERSION`, currently **25** `[src include/qemu/qemu-plugin.h:271]`;
versions 4–25 are fork additions. The history records **four** times a
signature changed while the constant stood still, so one number named two
incompatible ABIs: 5→6 (`spec_mode_begin` gained `@saved_state`), 12→13
(`register_devio_cb` gained an *inserted* `@doorbell_cb`), 19→20
(`vm_shutdown_cb_t` gained `@in_guest_insn`), and 20→21 (the shutdown
`@vcpu_index` changed meaning) `[hdr v6,v13,v20,v21]`. The rebuild's rule: **any
signature or meaning change moves the constant in the same commit**, and the
entry point refuses a plugin that declares an ambiguous version.

---

## H.1 What the instruction IS — stated by QEMU at translation

*Serves `[shape B.1, B.2, B.5, C, D]`.* A real decoder knows an
instruction's identity, operands, and dependency structure before it runs. QEMU's
translator is that decoder, so these facts come from its decode rules, at
translation, once per translated block.

| Interface | What it states, and why reality needs it | Verdict |
| --- | --- | --- |
| **Dataflow statement ABI** (`qemu-plugin-dataflow.h`): per-insn src/dst register sets; per-access address and data provenance (`qemu_plugin_insn_memop_addr_prov` / `_data_prov`); **per-destination provenance**, the set of inputs QEMU's own ops read to produce each written register; fold notes (`insn_dataflow_note_folded_reg`) | The registers, memops, and intra-instruction dependencies of `[§0]`, taken from the emulator that executes them. Per-destination provenance is "strictly finer than a per-opcode refiner: it is the set QEMU's own ops read" `[src champsim_tracer_qdep.cc:935-947]`. An **empty** provenance is a fact (a zeroing idiom), not a missing statement | **KEEP**. This is the zero-Capstone backbone `[§3.1,§3.4][qm Plugin-API-additions]` |
| **Generic word on the decode rule**, joined by one vocabulary table | The portable opcode/branch type. The table infers nothing from operands and refuses a word this build cannot read `[arch: vocabulary]` | **KEEP** |
| **Static branch-target plumbing**: `qemu_plugin_insn_branch_target_pc()` + `plugin_gen_record_branch_target()` | The direct taken edge as the translator resolved it (PC-relative forms, delay slots, the Thumb bit, RISC-V immediate splits) `[hdr v7][qm Static-branch-target-plumbing]` | **KEEP** |
| **Synthetic-EA statement**: `insn_dataflow_note_synthetic_ea()` at the decode site | Prefetch, cache-line, TLB-shootdown, `DC ZVA`/`CBO.ZERO`/`DC CVAU` lower to TCG no-ops or helper loops, so the address a cache model must see has to be *stated* (`ea = base + index·scale + disp`) and computed at execution (§H.3) `[qm Disassembly-and-target-metadata]` | **KEEP** |
| **Operand metadata extras**: `segment_id` (x86 segment override), `sysreg_class`, synthesized `.access` for AArch64 sysops and RISC-V CSRs | Address inputs and system-register roles the dataflow sets need. The Capstone *workarounds* that once sat at this boundary now belong to the offline referee, never to the wire | **KEEP** `[qm Disassembly-and-target-metadata]` |
| **Register identity sources**: AArch64 `insn_dataflow_declare_regfile()`, RISC-V `csr_ops` (371 CSRs), MIPS GDB-XML build wiring → the generated `regmap`/`gdbmap` join to generic IDs | Feeds the generic-register-ID space of `[shape B.2]`. The generator refuses in both directions, so a control register without an adjudicated row fails the build `[arch: system-and-control-registers]` | **KEEP** |
| **ELF build attributes** (`include/elf.h`: RVC/RVV/TSO from the guest ELF) | The ISA variant the decode is valid for | **KEEP** `[qm Build-wiring]` |
| **Translate-without-executing**: `qemu_plugin_translate_at(pc)` + `qemu_plugin_decode_only_nobuf()` | QEMU's own answer for code the guest has not reached. These facts are keyed on `(tb, idx)` and readable at no other moment `[src qemu-plugin.h:2257-2267]`. Serves the optional never-executed coverage of `[shape D]`. The decline counter is that coverage's completeness witness | **KEEP** `[hdr v24]`. *(Missing from the earlier draft of this tab.)* |
| **VA TB identity under plugins**: `tcg_cflags_set_pcrel` withholds `CF_PCREL` while a plugin is loaded | With `CF_PCREL` a TB is not keyed by its virtual PC, so one translation serves every mapping of a shared page, and a record minted under one mapping is reported at another process's addresses `[shape D, F]` | **KEEP** `[qm Virtual-address-TB-identity]` |
| **Flush on demand**: `qemu_plugin_request_tb_flush()` | A state change that gates translation-time instrumentation (window open, gate flip) must reach every later TB | **KEEP** `[hdr v8]` |

---

## H.2 What the instruction DID to registers and control flow — delivered at retirement

*Serves `[shape B.4, E]`. This is where the one new interface goes.* A real
machine has an instruction's committed register results and its resolved
control-flow edge when that instruction retires. The recorder needs them at the
same point.

**What exists today:**

| Interface | What it delivers | Verdict |
| --- | --- | --- |
| **Resolved conditional direction**: `qemu_plugin_cond_branch_taken()` / `_pc()`. Each target's conditional translation stamps a constant on each arm "right before that arm's `goto_tb`" via `translator_plugin_cond_branch()` (x86 Jcc/JCXZ/LOOPcc; aarch64 CBZ/TBZ/B.cond; riscv `gen_branch`; mips post-delay-slot transfer) | QEMU's own resolved outcome. It is the only honest direction for a coincident-edge branch, where every inference from the successor PC collapses to not-taken `[git:59f8101261][git:572102ab1b][hdr v25]` | **KEEP**. It is also the proof that a per-instruction effect *can* be emitted after an instruction's semantics and before its TB exits |
| **Register reads**: `qemu_plugin_read_register()` (+ `current_vcpu_index()`, v21) | The read surface for committed values | **KEEP** |
| **x86 lazy-flags resolution for plugin reads**: `cpu_compute_eflags()` on the gdbstub `IDX_FLAGS_REG` path + `gen_update_cc_op()` at `i386_tr_insn_start` under `plugin_enabled` | QEMU keeps CF/PF/AF/ZF/SF/OF in a lazy `cc_op` shadow. Without this, a plugin reading `eflags` mid-TB gets stale bits, and every flag-writing x86 arithmetic op's metaflags would be wrong | **KEEP**, a golden-class correctness fix `[qm x86-lazy-flags]` |

**What is missing, and why the golden needed a deferral.** QEMU can instrument at
an instruction's *start* but not after an instruction that changes control flow.
Upstream says so at the hook: *"We can't instrument after instructions that change
control flow"* — `plugin_gen_insn_end()` becomes dead code after a branch,
because the branch has already emitted its TB exit `[src
accel/tcg/translator.c:457-467]`. As a result, a TB's last instruction has no
point at which its committed results can be handed over. The golden therefore
reads two facts one dispatch late. The tail instruction's post-write registers
are read from the register file before the next TB runs. The executed fragment
and the branch outcome are resolved from the *successor's* inline `current_pc`
store `[arch: cp-flow, lines 884-893]`. The PathBuilder's pending-seal slot owns
that lag. The same lag bills the user-instruction clock one dispatch late `[arch
line 1704]`.

The lag produced two trace-invalidating fabrications: **#79**, a close-drained
block published register values read from vCPU state at close; and **#81**, an
unresolved terminal branch published the *previous* block's direction and target
`[ledger rows 98,100][git:6494135e39]`. Both are **fixed in golden** (epoch 0x1E,
`[git:08bf21bb52][git:fb18a05fc6]`). A close now excludes the tail it never
observed, and a terminator whose outcome was never observed is flagged
`CST_BB_FLAG_BRANCH_UNRESOLVED` `[src docs/format.rst:1203-1206]`. The fix is honest, but it
loses information: at every close the trace drops the last retired instruction's
results and that branch's outcome, even though the machine produced both. That
violates `[§4.6]` no-information-loss, and the cause is in the instrument, not
the plugin.

**The new interface: post-retirement delivery.** QEMU hands the plugin each
instruction's retirement **at that instruction**: the committed values of its
destination registers, the fact that it retired, and its own next PC. That next
PC is the resolved target of an indirect branch. QEMU owns the delivery at
exactly three kinds of point, and together they cover every way an instruction
can retire:

1. **After a non-exiting instruction**: the existing `plugin_gen_insn_end()`
   point, which is live code whenever the instruction did not end the TB.
2. **At every TB-exit emission for the instruction that ends the TB**: emitted
   by the translator in common code at the exit emitters (`goto_tb` / `exit_tb` /
   `lookup_and_goto_ptr`), immediately before each exit. This is the per-arm
   placement `59f8101261` already uses for direction, moved from per-target code
   into one translator-owned site.
3. **Where the runtime, not TCG, completes the instruction**: the user-mode
   syscall result is written by the host-side syscall emulation and already
   passes the `record_syscall_return()` chokepoint `[src
   linux-user/syscall.c:14354]`. In system mode, a synchronous exception's entry
   state is written at QEMU's exception-entry chokepoint, where the fault stack
   is already pushed (§H.4).

An instruction that faults **without retiring** has no retirement delivery. It is
already reported in order by the `FAULT_ENTER` path event (§H.4).

**Answer to the open question the earlier draft deferred** ("does this remove the
pending-seal slot entirely, or only the register half?"): **entirely.** The
pending-seal exists only for the tail registers and the fragment/branch
resolution `[arch 884-893]`. The executed fragment is *the last instruction that
retired*. The branch outcome is that instruction's own direction (existing) and
next PC (new). The tail registers are its committed values (new). No fact waits
for a successor dispatch, so the slot and its lag go away. With them goes the
apparatus that existed only to carry facts across the lag: label-stamp-at-promote,
the emit-label and fault-depth transfer registers, and the one-dispatch clock lag
`[shape B.4, F]`. Layer 3 still has to *enumerate* the exit emitters and
exception-entry sites per target. That list is implementation detail, and the
answer above does not depend on it.

**Scope:** the same delivery runs inside `exec_tb` on the wrong path, so CP and
WP use one mechanism. Today the WP side falls back to a live post-fragment read
for the trailing instruction `[arch 1395-1401]`. **Cost:** one delivery per
retired instruction, and only while register data is on.

---

## H.3 What the instruction did to MEMORY — at execution

*Serves `[shape B.4, B.5, E-bulk]`.* A real machine issues each memory access
with an address, a size, and (for data capture) a value.

| Interface | What it delivers | Verdict |
| --- | --- | --- |
| **Per-access memory callbacks + value read-back** (upstream `register_vcpu_mem_cb`, value API), bounded at `MO_128` | Address, size, and value of each access, one callback per access. That is why REP iterations and MOPS accesses arrive individually, and why the per-access unroll of `[shape E]` is a plugin-side shape | **KEEP**, with the `MO_128` bound held as a declared contract `[§3.10]` |
| **Synthetic-EA computed at execution** (the read-back half of the H.1 statement) | The address of an op QEMU lowers to no memop | **KEEP** |
| **User-mode `probe_access` → NULL / `tlb_vaddr_to_host` → NULL routing** | Fixes an **upstream** defect: correct-path FXSAVE/XRSTOR/CBO.ZERO memops were **unreported** because the fast host pointer bypassed the slow path. This is a *correct-path* data need first. §H.5 reuses the same routing for containment | **KEEP**, upstream defect fixed on the fork, no upstream PR `[qm Speculative-execution-slow-path-routing]` |
| **Guest-memory read for the plugin**: `qemu_plugin_read_memory_vaddr()` | Reads guest bytes, used for the content gate (§H.4) and for data | **KEEP** `[hdr v4]` |

---

## H.4 WHERE and WHOSE — context at execution

*Serves `[shape A, F]`.* A real machine runs threads in address spaces at
privilege levels, and takes synchronous faults and asynchronous interrupts. Each
record has to carry that context, and the order of those events has to be
recoverable.

| Interface | What it delivers | Verdict |
| --- | --- | --- |
| **System introspection**: `get_plugin_state` → `get_priv_level` / `get_addr_space_id` / `paging_enabled` | The privilege ordinal, the address-space value (a **label**, never an identity), and MMU-on | **KEEP** `[qm Plugin-API-additions]` |
| **Thread identity**: `get_thread_ptr` (v10), `thread_ptr_tracks_current` (v13, per-sampling-context since v14), `set_current_task_offset` (v15, x86-64 `current` behind GS), `vaddr_is_kernel` (v11) | Guest-thread identity independent of the vCPU, sampled at every privilege where the target vouches for it. A task switch that happens inside the kernel therefore retags the strand | **KEEP** `[§3.6][hdr v10-v15]` |
| **Content gate plumbing**: `register_nosplit_code_sequences` (v23, + `translator.c` continue-through/retreat), `register_asid_write_cb` (v9), `async_run_on_vcpu` (v23), `in_spec_mode` | The marker TB is never split, so detection is one `memcmp` at translation. The ASID-write callback fires at every committed address-space change, even with the event queue off. `async_run_on_vcpu` reads a vCPU's live context on that vCPU's own thread | **KEEP** `[qm Never-split-code-sequences][§3.6 content-at-vaddr]` |
| **AArch64 PAN debug-read exemption**: `get_S1prot` skips PAN/PAN3/EPAN when `ptw->in_debug` | The gate reads marker bytes through `cpu_memory_rw_debug`. With `PSTATE.PAN` set, a kernel-side read of a user VA failed and gated the process off silently. Measured: "recorded 19 of its 384 user instructions … one boot in sixteen" `[qm AArch64-PAN]` | **KEEP**, a measured golden bug |
| **Path-event queue**: `plugin_evq` (FAULT_ENTER/RETURN, ASYNC_ENTER/RETURN, each stamped with asid, priv, and since v14 the thread pointer at the event instant), `cpu_events_set/drain/stats`, `cpu_events_pending_slot` (v17) | Causality delivered as ordered events, not sampled state. The pending slot makes "a drain is owed" testable from the JIT, which bounds the queue. The queue is grow-only, never drops, and is suppressed during speculation | **KEEP** `[qm Path-event-delivery][hdr v14,v17]` |
| **Synchronous-fault stack**: `cpu_plugin_fault_push` / `pop` (exact resume-PC match), `plugin_fault_depth` | QEMU owns the resume-PC LIFO because it sees every fault entry and return. This is also §H.2's exception-entry retirement site | **KEEP** |
| **Async-interrupt window**: `plugin_in_async_int` / `async_int_reset`, `plugin_async_departure_pc` | Brackets an asynchronous handler so it can be excluded by default `[§3.6]` | **KEEP** |
| **Disk-I/O ownership**: `register_devio_cb` with the doorbell hook (v12/13) | Exact `(owner_thread, owner_asid)` for disk records under the canonical virtio-blk config | **KEEP** (system mode, `devio=1`) |
| **MIPS MT** (a disabled processor keeps one VPE running) and **guest threads in user mode** (one `CPUState` per `clone`) | `thread_id` means a guest thread on every target | **KEEP** `[qm MIPS-MT; Guest-threads-in-user-mode]` |

---

## H.5 A WRONG PATH with no architectural effect

*Serves `[shape E]`.* A real mispredicted path is fetched and executed down the
resolved-wrong direction, then squashed, leaving no trace in memory, devices,
time, or the correct path's state. The instrument has to support executing it in
exactly that contained way.

| Interface | What it does | Verdict |
| --- | --- | --- |
| **Spec-mode session**: `cpu_state_save` / `_restore` / `_free`, `spec_mode_begin` / `_end`, `set_pc` / `get_pc`, `exec_tb`, `exec_inline_insn`, `write_register`, `spec_store_overflowed` | Enter a side-effect-suppressed mode at the wrong target, run one TB at a time with the full callback surface, and roll back at chain end | **KEEP** `[hdr v5,v6][qm Speculative-execution-support]` |
| **`end_reset_fields` marker** in `CPUArchState` (RISC-V + 7 targets) | Bounds the rollback region, so exactly the architectural state a WP writes is restored | **KEEP** |
| **Containment**: `CF_FORCE_SLOW` (x86 host backend) + portable `TLB_FORCE_SLOW` (softmmu) + the §H.3 user-mode routing; capability gate `cpu_plugin_spec_mode_supported` | Every speculative load or store goes to the slow helpers where the store buffer and load overlay live. The one configuration that cannot be contained (user-mode WP on a non-x86 host) refuses loudly | **KEEP**. *Open assessment:* unify the two paths behind one portable mechanism |
| **Spec store buffer + atomic shadow**: per-vCPU line table (`PluginSpecLine`), `spec_atomic_shadow`, soft and hard caps | Store-to-load forwarding on the discarded path. An atomic is never given the real host pointer | **KEEP** |
| **No speculation without paging**: `paging_enabled()` checked before a walk | With paging off, a real fetch into data is an unbounded NOP sled that never faults | **KEEP** `[qm Bounding-wrong-path]` |
| **Device / global side-effect suppression** (x86 port-IO / cr8 / wrmsr, Arm `ARM_CP_IO`, RISC-V interrupt / timecmp, MIPS timer / VPE / `mfc0 $Random`) + MTRR/MCE and PMSA/SAU past-marker gating | A privileged WP instruction's device write, or a register write that lands outside the snapshot, would otherwise escape the rollback. `$Random`/MTRR/PMSA are reality-forced: advancing them would change the correct path | **KEEP** |
| **Unsandboxable aborts**: halt family, x86 SVM/SMM, `raise_interrupt2` | A real wrong path would not retire far past these either | **KEEP** |
| **WP syscalls fetched, never performed**: user-mode unwind to the `exec_tb` landing pad + `do_syscall()` barrier; x86 system-mode `SYSCALL`/`SYSENTER` `cpu_loop_exit_restore` | The walk continues past a syscall at its fall-through, and the call itself never runs. Witness: `WP host syscalls blocked` must be 0 | **KEEP** `[§3.5]` |
| **MOPS spec clamp**: `MOPS_SPEC_MAX_BYTES`=256 | A MOPS helper loops inside one helper call, so a garbage size register on the wrong path would otherwise run billions of iterations | **KEEP** |
| **Spec reserve + deferred flush**: `tcg_region` reserve, `plugin_flush_pending`, deferred `request_tb_flush`; counters `spec_reserve_opens` / `_exhausted` (v20) | A code-buffer overflow mid-walk must not reset the buffer under the nested CP TB. The counters let the plugin tell a host-buffer cut from code the guest really lacks. Witness: `WP chain cut by code-buffer` must be 0 | **KEEP** `[hdr v20]` |
| **WP TLB-install log**: `plugin_spec_tlb_log` | Invalidates only the pages an excursion installed, avoiding a full TLB flush per exit | **KEEP** |
| **Host SIGBUS/SIGSEGV spec routing** + `host_sigbus_handler` `MMU_INST_FETCH` guard | A speculative fault must not queue a guest signal. The guard is an upstream fix carried on the fork | **KEEP** |
| **Interrupt replay across rollback**: Arm `irq_line_state`, RISC-V externally-caused `mip` delta, MIPS `Cause.IP7..2` | An interrupt asserted mid-excursion survives the rollback; a guest-caused write does not. Fixed WP leaks: RISC-V `MIP_MSIP` erase, mipsel `CP0_Cause` loss | **KEEP** `[qm Interrupt-replay-across-the-wrong-path-rollback]` |

---

## H.6 ZERO guest time, and DETERMINISTIC guest-visible values

*Serves `[shape E]`, `[§3.8, §3.9]`.* The tracer is an instrument, not part of the
machine, so its host cost must never reach a guest clock. Anything the guest can
read must be the same from run to run.

| Interface | What it does | Verdict |
| --- | --- | --- |
| **vclock freeze**: `vclock_pause` / `_resume`, `spec_vtime_pause` / `_resume` | The guest clock is frozen during instrumentation and for the whole WP excursion | **KEEP** `[qm Guest-time-transparency]` |
| **Processing-half stall**: `qemu_clock_plugin_stall_set`, `spec_ticks_freeze` / `_thaw` + `IcountFreeze` | Also stops deadline evaluation against the frozen value. Armed timers fire once at thaw | **KEEP** |
| **`spec_clock_resync`** (per target) + **x86 TSC locked to vclock** | Counters, timers, and interrupt lines are reconciled to the frozen time on exit. On x86 the second oscillator is removed rather than reconciled | **KEEP** |
| **vclock agency**: slice bounding, consumption at slice breakout, the VIRTUAL exclusion, the halt rule | While a plugin instruments, the vCPU class is the only consumer of `QEMU_CLOCK_VIRTUAL`. This is the productized #106/#147 stall fix | **KEEP**. Regressing to the default clock shape brings the stall back `[qm Event-evaluation-agency]` |
| **Device-timer re-arm bound** + MIPS GIC/R4K clamp + RISC-V itrigger module | Upstream defects that a frozen clock turns into hard wedges. Fixed on the fork with proof tests | **KEEP**, upstream defects fixed locally |
| **Deterministic user-mode cycle/time reads**: `plugin_det_ticks` + read-site gates (x86 RDTSC/RDTSCP, aarch64 CNTVCT/PMCCNTR, riscv rdcycle/rdtime/rdinstret), gated on `qemu_plugin_any_loaded()` | A guest counter read stays inside the determinism pin. QEMU advances a synthetic per-vCPU tick, and both paths read it `[git:08d4c0d1b3][git:2cfd5f1544][git:4938b22858]` | **KEEP** |
| **Deterministic guest input** (linux-user) | Pins input the guest can observe | **KEEP** `[qm Deterministic-guest-input]` |

---

## H.7 The RUN's lifecycle

*Serves `[shape A]`.* A run has to end with its trace finalized while the machine
still exists.

- **Machine shutdown / reset notification**: `register_vm_shutdown_cb` (v16;
  shapes fixed at v20/v21) and `register_vm_reset_cb` (v22). The segment closes
  while the machine is assembled. A reset that tears the machine down inside the
  same process ends every open capture. **KEEP** `[hdr v16,v20-v22]`.
- **The version contract** of §0. **KEEP**, with the bump-with-every-change rule.
- **Loader wiring**: `linux-user/plugin-api.c` pull-in. **KEEP** `[qm Build-wiring]`.
- *Retired, with no consumers:* the identity-interning APIs of v18/v19, removed
  when the content-at-vaddr gate replaced stored identity `[hdr v18]`. Not to be
  revived `[§3.6]`.

---

## The anti-drop ledger

Every row is a standing check for the validation doc: if the interface is
dropped, the listed failure comes back.

| If this is dropped… | …this breaks again |
| --- | --- |
| H.1 dataflow ABI / per-destination provenance | classification falls back to a second decoder, or dependencies to per-opcode guesses |
| H.1 branch-target plumbing | the direct taken edge is re-derived outside the translator |
| H.1 synthetic-EA statement | prefetch/cache/TLB/`DC ZVA`/`CBO.ZERO` carry no address, so prefetcher research is blind |
| H.1 `translate_at` | never-executed coverage needs a second decoder |
| H.1 no-`CF_PCREL` | shared-page blocks are attributed to the wrong process |
| H.2 resolved direction | coincident-edge branches get a fabricated direction |
| H.2 post-retirement delivery (new) | the deferral returns: closes drop the last retired instruction and its branch outcome, and the clock lags |
| H.2 x86 lazy flags | metaflags of every flag-writing x86 arithmetic op are wrong |
| H.3 user-mode `probe_access` routing | correct-path FXSAVE/XRSTOR/CBO.ZERO memops go unreported |
| H.4 PAN debug read | about 1 boot in 16 silently traces ~5% of its instructions and closes clean |
| H.4 path-event queue / fault stack | fault and async causality become sampled, and fault-split program order cannot be recovered |
| H.4 thread-pointer identity | kernel strands braid together and per-thread attribution collapses |
| H.5 containment / store buffer | speculative stores leak into guest memory |
| H.5 no-speculation-without-paging | early-boot WP becomes a NOP sled until OOM |
| H.5 device/global suppression | a discarded WP permanently rewrites MTRR/PMSA/device/TLB-replacement state |
| H.5 interrupt replay | RISC-V MIP / mipsel CP0_Cause interrupts are dropped across every excursion |
| H.5 spec reserve | a mid-walk buffer reset crashes the JIT under the nested CP TB |
| H.6 resync / vclock agency | guest time drifts and the #106 machine-wide stall returns |
| H.6 timer re-arm bound / itrigger | a legal guest timer program wedges the machine |
| H.6 deterministic ticks | WP values drift from run to run (raw host TSC) |
| H.7 shutdown/reset notification | a system run never finalizes its trace |
| §0 version-bump rule | a fifth ambiguous ABI ships |

---

## Golden-bug cross-references (for the lessons and validation docs)

QEMU-side modifications that were themselves **bug fixes**. The lessons doc
carries each with its receipt and its status *in the golden tree*:

- **Upstream QEMU, fixed on the fork (no upstream PR, per the standing
  ruling):** user-mode `probe_access` dropping correct-path memops (H.3);
  `host_sigbus_handler` `MMU_INST_FETCH` guard (H.5); the device-timer re-arm
  wedge and MIPS GIC/R4K clamp, the RISC-V itrigger module, and the x86 TSC /
  VIRTUAL two-oscillator drift (H.6); the post-control-flow instrumentation gap
  at `translator.c:457`, which §H.2 closes.
- **Content gate / identity:** AArch64 PAN debug read (H.4).
- **WP state leaks:** RISC-V `MIP_MSIP`, mipsel `CP0_Cause` (H.5); WP rdtsc
  nondeterminism (H.6, `[git:08d4c0d1b3][git:2cfd5f1544][git:4938b22858]`).
- **Data path:** x86 lazy flags (H.2); coincident-edge direction (H.2,
  `[git:59f8101261]`/`[git:572102ab1b]`).
- **Deferral fabrications #79/#81:** fixed in golden by exclusion
  (`[git:08bf21bb52][git:fb18a05fc6]`). The rebuild removes their cause (H.2)
  rather than carrying the exclusion.
