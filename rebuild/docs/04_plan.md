# ChampSim Tracer — Layer 4: PLAN

*Layer 4 of the design of record. 03 names every part, its data and its procedures. This layer
names the files, the functions and the steps inside each, and the order the work lands in, so that
an implementer with only Layers 1–4 and the QEMU tree produces the tracer 02 describes. It adds no
behaviour: every function here implements a numbered step of 03, and a step of 03 that is not
reached by a function here is a gap in this layer, to be filled here. Data structures are 03's and
are not restated; a field named here is a field 03 declares.*

*Receipts: `03 Tn.k` is procedure step k of part Tn; `02 §x` and `02a §x` as before; `format` is
`contrib/plugins/champsim_tracer/docs/format.rst`.*

---

## 0. How this layer is used

### 0.1 The one source

The implementer reads 01, 02, 02a, 03, this layer, `format.rst`, and the QEMU tree. The golden
tracer's code is closed (01 §4.8): nothing under `contrib/plugins/champsim_tracer/` as it stands on
`champsim-trace` — plugin sources, headers, offline-tool sources, scripts, generated tables — is
opened by anyone writing the plugin. The golden's docs remain readable. The QEMU base is the
**instrument**, not the golden: its current plugin-facing code (`plugins/`, `accel/tcg/`,
`include/qemu/qemu-plugin*.h`, `include/exec/insn-dataflow*.h`, the per-target translators and
helpers) is read and reshaped to the interfaces of 03 §2, because that code is being edited, and
editing requires reading. Two walls keep the phases apart: an agent working on the plugin never
opens QEMU's plugin implementation to learn what the golden did, and no logic that lives on the
QEMU side today is moved into the plugin by copying it. A felt need to look at golden plugin code is
a gap in Layers 3–4 and is filled there first.

### 0.2 The tree

Work lands on `tracer-rebuild`. The plugin is rebuilt in place: the first milestone removes every
golden source file under `contrib/plugins/champsim_tracer/` except `docs/`, `tools/`, `validator/`,
`regmap/` and the specification PDFs, and the new sources are created under the names of §1. The
offline tools and the validator (03 T11) are consumers of the container and are updated for the
wire's planned changes in their own milestone (§7, M7) by an agent whose brief is the decoder
alone.

### 0.3 The loop every function goes through

Write the function to its steps; build (`ninja -C build contrib-plugins`, under Slurm as CLAUDE.md
requires); run the check named for its milestone; land it. A check that cannot fail is not a check
(CLAUDE.md, standards of evidence). Every run carries `ulimit -v` and `timeout`; every output goes
under `/mnt/md0/QEMU/cst_runs/`.

### 0.4 Code conventions

C++17, one translation unit per part, no C TUs beyond QEMU's own, no `extern "C"` wrappers beyond
the plugin entry point `qemu_plugin_install`. No exceptions across the plugin boundary; no RTTI
needed. Hot-path allocation only from per-vCPU arenas. Every refusal (install, START) goes through
one function that prints the cause and exits non-zero. No environment variable changes behaviour
(02 §8.6, 02a §10).

---

## 1. Files

### 1.1 Plugin (`contrib/plugins/champsim_tracer/`)

| File | Part | Holds |
| --- | --- | --- |
| `champsim_tracer.cc` | entry | `qemu_plugin_install`, option parsing, install refusals, callback registration, the per-vCPU table |
| `champsim_tracer_common.h` | §1 of 03 | `Kind`, `Flags`, `Access`, `RegRef`, generic register ids, `PRIV` helpers, the refusal function |
| `champsim_tracer_vocab.{h,cc}` | T1 | `Vocab` table and lookup; `RegMap` (role, arch id) → generic id per ISA |
| `champsim_tracer_template.{h,cc}` | T2, T5 | `Insn`, `Template`, `TemplateStore`, `VcpuDecode`, `translate`, the history update |
| `champsim_tracer_entry.{h,cc}` | T3 | `Entry`, `VcpuBuild`, `after`, `mem`, `Seal` |
| `champsim_tracer_context.{h,cc}` | T4 | `Thread`, `ThreadTable`, `SpaceTable`, `Context`, `Exclusion`, `PendingSpan`, `LatchSet`, `refresh`, `apply`, return-to-user, mint |
| `champsim_tracer_wrongpath.{h,cc}` | T6 | `choose`, `run` |
| `champsim_tracer_window.{h,cc}` | T7 | `PositionClock`, `Window`, `Segment`, `Schedule`, tick, open/close, markers, SimPoint, closes, finalize |
| `champsim_tracer_static.{h,cc}` | T8 | the static-template minter |
| `champsim_tracer_emit.{h,cc}` | T9 emitter | commit-order queue, template-first-reference, context-change detection |
| `champsim_tracer_encode.h` | T9 encoder interface | `Encoder` abstract: one method per fact row of 03 T9's table |
| `champsim_tracer_encode_cst.{h,cc}` | T9 backend 1 | the `.cst` encoder: field deltas, tags, maps, header, templates, mappings member, profile sums, IFRAME |
| `champsim_tracer_writer.{h,cc}` | T9 writer | bounded queue, writer thread, container (ustar) assembly, compressor |
| `champsim_tracer_stats.{h,cc}` | T10 | counters, alerts, the stats sidecar |
| `champsim_tracer_marker.h` | T7 | the START/END byte sequences per ISA (the same encodings `cst_attach` writes) |

### 1.2 QEMU (the instrument)

| File | Part | Holds |
| --- | --- | --- |
| `include/qemu/qemu-plugin.h` | P1–P9 | the public interface: `InsnFacts`, `InsnExec`, `Event`, the state view, the session, hooks; `QEMU_PLUGIN_VERSION` bumped once for the rebuild |
| `include/exec/insn-dataflow.h`, `accel/tcg/insn-dataflow.c` | P1 | the decode-statement collector: per-translation scratch, the op-walk that derives register sets and the dependency map, the statement entry points the translators call |
| `accel/tcg/plugin-gen.c`, `include/exec/plugin-gen.h` | P1, P2 | emission of the `after` call at every instruction end and before every block exit; the memory callback emission (existing) |
| `tcg/tcg-op.c` | P2 | the three block-exit emitters (`tcg_gen_exit_tb`, `tcg_gen_goto_tb`, `tcg_gen_lookup_and_goto_ptr`) call `plugin_gen_before_exit()` when a plugin `after` is pending |
| `accel/tcg/translator.c` | P7 | the never-split continue-through (existing) |
| `accel/tcg/cpu-exec.c`, `accel/tcg/cpu-exec-common.c` | P2, P5, P6 | raise delivery into the pending `after`; the session loop; the clock freeze; the deterministic per-process tick |
| `plugins/core.c`, `plugins/api.c`, `plugins/api-system.c`, `plugins/api-user.c` | P3, P4, P5, P8 | the event queue, the state view, the session entry points, the lifecycle hooks |
| `include/hw/core/cpu.h` | P3, P5 | the per-vCPU plugin fields: pending `after`, event queue, session, store buffer, TLB log, deferred lines |
| `include/accel/tcg/cpu-ops.h` | P4, P6 | `TCGCPUOps` hooks each target fills: `plugin_state` (priv, root, programmed, paging), `probe_fetch`, `walk_page_tables`, `vaddr_is_kernel`, `exception_class`, `spec_clock_resync`, `syscall_vector`, `thread_ptr_write` sites |
| `target/i386/tcg/{translate.c,decode-new.c.inc,emit.c.inc,seg_helper.c,excp_helper.c,misc_helper.c,system/*}` | P1–P6 | x86 statements and hooks |
| `target/arm/tcg/{translate-a64.c,translate.c,helper-a64.c,op_helper.c}`, `target/arm/{helper.c,ptw.c,cpu.c}` | P1–P6 | AArch64 statements and hooks |
| `target/riscv/{translate.c,insn_trans/*.c.inc,cpu_helper.c,csr.c,op_helper.c,time_helper.c}` | P1–P6 | RISC-V statements and hooks |
| `target/mips/tcg/{translate.c,*_translate.c*,system/*}`, `target/mips/{cpu.c,system/physaddr.c}` | P1–P6 | MIPS statements and hooks |
| `linux-user/{syscall.c,signal.c,main.c,mmap.c,<arch>/cpu_loop.c}` | P2, P3, P9 | user-mode syscall completion, the user-mode events, the pins |
| `contrib/plugins/meson.build` | build | the plugin's sources and the tools |

---

## 2. The instrument, function by function

Every function here is `static` to its file unless it is a plugin entry point (`QEMU_PLUGIN_API`)
or a `TCGCPUOps` hook. Names of existing upstream functions are the upstream names.

### 2.1 P1 — decode statements

**Scratch.** `InsnDfCtx` hangs off `TCGContext` (allocated on first translation, reused, never a
thread-local). It holds, for the instruction being translated: the statement fields a decode site
wrote (`word`, `kind`, `flags`, `static_target`, `delay_slot`, the helper-access positions, the
vector geometry), the op-walk tables (which TCG temporaries derive from which `env` offsets and
which load positions), and the `InsnFacts` being filled.

**Statement entry points** (called by the translators; each a no-op when `plugin_enabled` is off):

- `insn_df_word(ctx, const char *word)` — the generic word. Exactly one per instruction; a second
  call is a translator bug and aborts.
- `insn_df_branch(ctx, Kind kind, Flags flags, uint64_t static_target, bool has_static)` — the
  kind, flags and, for a DIRECT kind, the target the translator computed for its own block
  chaining (03 P1). The default when never called is `kind = NONE, flags = 0`.
- `insn_df_delay_slot(ctx)` — MIPS: this instruction is the preceding branch's slot.
- `insn_df_helper_access(ctx, dir, width, src_terms, data_terms, ea_ext)` — one load or store
  position the instruction performs inside a helper, invisible to the op-walk (bulk memory, state
  saves, atomics under `CF_PARALLEL`, address-only operations with `width = 0`): the registers its
  address depends on (`src_terms`, a bitset over the instruction's sources, with the folded-PC and
  bit-offset transforms as flags) and, for a store, the registers and loads its data depends on.
- `insn_df_vec(ctx, elem_width, lanes_per_operand[], pos_operand[], lane_parallel)` — the vector
  geometry.
- `insn_df_regfile_role(env_offset, role, arch_id, width)` — called once at target init for every
  architectural register the target keeps in `env`, so the op-walk can name a register from an
  `env` offset and give it its role (03 P1 `RegRef`). A write to an `env` offset with no
  declaration is an emulator-internal temporary and is not an operand (02 §1.1).

**The op-walk** `insn_df_finish(ctx)` runs at each `insn_start` boundary over the ops of the
instruction just translated:
1. Walk the ops in order. A `ld_i32/i64` from `env` at a declared offset makes the result
   temporary carry that register as a source term; a `qemu_ld` op opens load position `L` (in
   order) and its result carries the term "load L"; arithmetic propagates the union of its
   inputs' terms; a `qemu_st` op closes store position `S` with `store_addr_dep[S]` = the address
   temporary's register terms and `store_data_dep[S]` = the data temporary's terms (registers and
   loads); a `st_i32/i64` to `env` at a declared offset records a destination with
   `dst_dep[d]` = the stored temporary's terms and the write's width and extent (a sub-word store
   is a partial write of the whole register: `extent` = the stored bytes, the register listed once).
2. Add the helper-stated positions after the op-walk's positions (their order is the order of the
   statements). `n_loads`, `n_stores` are the totals.
3. A read of a register by the op-walk that is only the merge read of a partial write (a
   `ld` from an offset the same instruction `st`s with a narrower extent, feeding only that `st`)
   is dropped from `src` (02 §1.1); every other read is a source.
4. Drop the PC-update `st` that ends a translated block (the translator's epilogue), and every
   `env` offset that is not a declared register.
5. Order `src` and `dst` by first appearance; fill `InsnFacts` (`pc`, `len`, `bytes`, `word`,
   `kind`, `flags`, `static_target`, `delay_slot`, `src`, `dst`, `imm`, `n_loads`, `n_stores`,
   `dep`, `vec`). An instruction whose decode produced no ops but an exception raise (an
   undefined encoding) gets `word = UNDEFINED` with its length.

**Accessor.** `const InsnFacts *qemu_plugin_insn_facts(const struct qemu_plugin_insn *)`, valid
inside the translation callback; `qemu_plugin_decode_at(vcpu, vaddr, max, out[])` (P4) runs the
same translator in decode-only mode (`CF_NO_GOTO_TB`, no code generation retained, no execution) and
returns the facts up to and including the first `kind != NONE` instruction and, on MIPS, its slot.

**Per-ISA statement rules** (the kind/flags table of 02 §2 and 03 P1 applied at the decode sites;
the word tables already present in each target, `insn-df-words.tsv`, are kept as the source of
`word`):

| ISA | DIRECT / DIRECT\|CONDITIONAL | DIRECT\|CALL | INDIRECT | INDIRECT\|CALL | INDIRECT\|RETURN | SYSCALL | SYSCALL\|CONDITIONAL | ERET | SELFLOOP | delay slot |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| x86-64 | `JMP rel`, `Jcc`, `JCXZ`, `LOOPcc` (`gen_conditional_jump_labels`, `gen_JMP`) | `CALL rel` | `JMP r/m` | `CALL r/m` | `RET`, `RETF` | `SYSCALL`, `SYSENTER`, `INT n`, `INT3`, `UD2`, `VMCALL` (`HLT` is NONE, 02 §1.8) | `INTO`, `BOUND` | `IRET`, `SYSRET`, `SYSEXIT` | `REP*` string ops (`do_gen_rep`) | — |
| AArch64 | `B`, `B.cond`, `CBZ/CBNZ`, `TBZ/TBNZ` | `BL` | `BR`, `BRAA*` | `BLR`, `BLRAA*` | `RET`, `RETAA/RETAB` | `SVC`, `HVC`, `SMC`, `BRK` | — | `ERET`, `ERETAA/AB` | `CPY*`, `SET*` (MOPS, every member of a triple) | — |
| RISC-V | `JAL rd=x0`, `Bcc` | `JAL rd≠x0` | `JALR rd=x0, rs1 ∉ {x1,x5}` | `JALR rd∈{x1,x5}, rs1 ∉ {x1,x5}` | `JALR rd=x0, rs1∈{x1,x5}`; `rd,rs1 ∈ {x1,x5}, rd≠rs1` → RETURN\|CALL; `rd = rs1 ∈ {x1,x5}` → CALL | `ECALL`, `EBREAK` | — | `SRET`, `MRET`, `DRET` | — | — |
| MIPS | `J`, `B*` (incl. likely) | `JAL`, `BAL`, `B*AL` | `JR rs≠$31`, `JALR rd=$0` | `JALR rd≠$0` | `JR $31` | `SYSCALL`, `BREAK` | `TEQ/TNE/TLT/TLTU/TGE/TGEU` and immediate forms | `ERET`, `DERET` | — | every branch and jump except the compact (R6) forms; `SYSCALL`/`BREAK`/`T*`/`ERET` have none |

The RISC-V link-register rule is the spec's return-address-stack hint over `rd`/`rs1` (02 §2). The
return flag never comes from a mnemonic alias.

### 2.2 P2 — execution delivery

**Pending `after`.** `CPUState` gains `plugin_after` { `const InsnFacts *facts`, `void *udata`,
`cb`, `bool armed`, `MemAccess last_access` }. `plugin_gen_insn_start` arms it (a helper call
emitted at each instruction's start writes the record). Two emission points deliver it, and
whichever runs first disarms it so it delivers once:
- `plugin_gen_insn_end`, after the instruction's own ops — the ordinary instruction, and a MIPS
  branch whose slot follows (its translation emits no exit; the exit comes after the slot);
- `plugin_gen_before_exit()`, called by the three block-exit emitters in `tcg/tcg-op.c`
  (`tcg_gen_exit_tb`, `tcg_gen_goto_tb`, `tcg_gen_lookup_and_goto_ptr`) when `plugin_after.armed`:
  the instruction whose translation ends the block — the terminator on every ISA without delay
  slots, the slot on MIPS, and a not-taken branch-likely whose annulled slot is skipped. A
  conditional branch emits two exits and gets two calls; one runs.

The `outcome` rides the delivery made at the exit: it is the block's outcome, and T3.5 reads it
from whichever instruction's `exec` carries it (the terminator's, or its slot's). A `REP`/MOPS
instruction is translated under a plugin as one iteration ending in an exit to its own PC, so each
iteration is one block execution with one `after` (03 P2); the BBV plugin's count under the same
instrumented emulator sees the same shape, which is what 02 §8.2 requires.

**`helper_plugin_after(env)`** (the emitted call):
1. `dst_values[i]` = the current value of `facts->dst[i]` read from `env` at its declared offset,
   up to 64 bytes.
2. `lanes` = the active-lane state the target reports for this instruction's vector operands
   (`TCGCPUOps::active_lanes`: SVE predicate bits, AVX-512 mask, RVV `vl`), when `facts->vec`.
3. `outcome` when delivered at an exit: `target` = the PC now in `env` (every exit emitter is
   reached after the target wrote the PC), `taken = (target != the block's fall-through PC)`;
   `vector` for a `SYSCALL|CONDITIONAL` that did not fire = the target's trap vector for that
   trap. `iteration` for `SELFLOOP` = the count register's own decrement, as the target's repeat
   helper publishes it.
4. `raise = none`; `absent` = the session's absent bitset for this instruction (P5), empty outside a
   session.
5. Call `cb(vcpu, &exec, udata)`.

**A raise.** Every path that leaves a translated instruction by exception (`cpu_loop_exit*`,
`raise_exception*`, the softmmu `tlb_fill` fault paths, `cpu_loop_exit_sigsegv/sigbus` in user
mode) lands in `cpu_exec`'s `sigsetjmp` frame. There, `plugin_deliver_raise(cpu)`: if
`plugin_after.armed`, fill `exec.raise = { kind = TCGCPUOps::exception_class(cpu) ∈ {REEXEC, TRAP,
IFETCH}, attempt = last_access if the faulting access was a data access }`, `dst_values` absent,
and call the callback; disarm. `exception_class` is per target: a page fault / TLB refill /
alignment / illegal instruction on the current PC is `REEXEC`; a syscall-type or firing trap is
`TRAP`; a fault whose address is the instruction fetch is `IFETCH`.

**User-mode syscall completion.** Each `linux-user/<arch>/cpu_loop.c` calls
`plugin_syscall_completed(cpu)` after `do_syscall` returns and the result registers are written:
it fires the pending `after` of the syscall instruction with `dst_values` = every register whose
value differs from a snapshot taken before `do_syscall` (the snapshot is the declared regfile,
taken only when a plugin `after` is armed), `outcome = { taken = false, target = NONE }`.

**Memory callback.** Existing `qemu_plugin_register_vcpu_mem_cb` emission; the callback receives
`Access { dir, addr, size, value (≤ 64 bytes: the `qemu_plugin_mem_value` for ≤ 16 bytes, else a
read-back of the bytes just transferred), phys_page? }`. Address-only operations fire one callback
with `size = 0` at the synthesized address (the target computes it where it stated the position:
prefetch, cache and TLB maintenance by address). A bulk-memory instruction reports one iteration
per `after` (the repeat helpers' existing per-iteration shape).

### 2.3 P3 — events

**Queue.** The existing per-vCPU grow-only queue (`cpu_plugin_evq_push`) carries 03 P3's `Event`
with its stamp `{ vcpu, priv, root }` read at the push through `TCGCPUOps::plugin_state`. Pushes
are suppressed inside a session (P5). `qemu_plugin_cpu_events_set`, `qemu_plugin_drain_cpu_events`
as in 03.

**Producers** (each a one-line call at the site named):

| Event | Site |
| --- | --- |
| `EXC_ENTER {kind, resume_pc, user_sp?}` | each target's synchronous exception delivery (x86 `do_interrupt_all` for faults/traps, Arm `arm_cpu_do_interrupt` synchronous classes, RISC-V `riscv_cpu_do_interrupt` non-interrupt causes, MIPS `mips_cpu_do_interrupt` non-interrupt codes); `kind` by `exception_class`; `user_sp` = the user stack pointer register when the entering privilege was `PRIV_USER` |
| `EXC_RETURN {target_pc, user_sp?}` | each target's exception-return instruction helper (`helper_iret_protected`/`helper_sysret`/`helper_sysexit`, `helper_exception_return`, `helper_sret`/`helper_mret`, `helper_eret`) after the new state is in place; `user_sp` when the new privilege is `PRIV_USER` |
| `INT_ENTER {departure_pc, user_sp?}` | the same delivery functions for asynchronous classes (the existing async-window sites) |
| `INT_RETURN {}` | `cpu_exec`'s fetch of the departure PC in the departed context (existing comparison of PC, thread pointer and root) |
| `AS_CHANGE {new_root}` | the committed root write: x86 `cpu_x86_update_cr3`; Arm `TTBR0_EL1` write (`vmsa_ttbr_write`) and `TTBCR`/`TCR` where the root in force changes; RISC-V `satp` write; MIPS `PWBase` write while the walker is on and `PWCtl.PWEn` rising (existing sites) |
| `TP_WRITE {new_value}` | at kernel privilege: x86 `FS_BASE` write (`wrmsr`, `wrfsbase`); Arm `TPIDR_EL0` write; RISC-V a GPR write to `x4` (`tp`) emitted by the translator at S/M privilege, excluding the `csrrw tp, sscratch, tp` trap-entry/exit swap (the same instruction reads and writes `tp` with `sscratch`); MIPS `mtc0 UserLocal`. Pushed only when the new value differs |
| `THREAD_CREATE/EXIT`, `EXEC` | `linux-user/syscall.c`: `do_fork` with `CLONE_VM` (new thread), `exit`/`exit_group`, successful `execve` |
| `SIGNAL {target_pc, changed}` | `linux-user/signal.c` `handle_pending_signal` after `setup_frame`/`setup_rt_frame`: `changed` = registers differing from the pre-delivery snapshot |
| `SIGRETURN {target_pc, changed}` | `do_sigreturn`/`do_rt_sigreturn` after the restore |

### 2.4 P4 — state view

One `TCGCPUOps` hook per fact; `plugins/api.c` wraps each into the `qemu_plugin_*` function of 03
P4, returning user-mode constants where the hook is absent (`priv = PRIV_USER`, `paging = true`,
`root = 0`, programmed).

- `plugin_state(cpu, &priv, &root, &programmed, &paging)`: x86 `CPL`, `CR3` (PCID bits kept, bit 63
  masked), always programmed, `CR0.PG`; Arm current EL, `TTBR0_EL1` (the root of the regime in
  force), programmed, `SCTLR_EL1.M`; RISC-V `priv`, `satp.PPN << 12`, programmed = `satp.MODE != 0`
  or `priv == M`, paging = `satp.MODE != 0 && priv != M`; MIPS `KSU`, `PWBase` when
  `Config3.PW && PWCtl.PWEn` (else not programmed), paging = the walker on. A core without
  `Config3.PW` reports "no root register" at install (`qemu_plugin_addr_space_root` returns false
  with `programmed = false` and a static reason), which T7 refuses (02 §5.4).
- `probe_fetch(cpu, vaddr, priv, &paddr, &prot)`: a side-effect-free walk of the real page tables
  for an instruction fetch at the `mmu_idx` of `priv` — each target's own translate function
  (`get_physical_address` on x86/RISC-V/MIPS, `get_phys_addr` on Arm) called with a flag that
  forbids accessed/dirty writeback and TLB install (the `in_debug`-style flag each already has or
  gains). `qemu_plugin_fetchable` = the walk succeeds, `prot & PAGE_EXEC`, and
  `address_space_translate` of `paddr` lands in a RAM or ROM `MemoryRegion`
  (`memory_region_is_ram || memory_region_is_romd`). User mode: `page_get_flags(vaddr) & PAGE_EXEC`.
- `vaddr_is_kernel(cpu, vaddr)`: existing per-target split.
- `phys_page(cpu, vaddr)`: the data walk for a read at the current privilege; false on a device or
  no translation.
- `read_memory_debug`: `cpu_memory_rw_debug`; the Arm `in_debug` PAN exemption stays.
- `walk_page_tables(cpu, root, cb)`: per target, a leaf walk of the tables at `root` (x86 4/5
  level, Arm stage-1 of the regime, RISC-V Sv39/48/57 by `satp.MODE`, MIPS the walker's tables)
  calling `cb(vaddr, size, perms, ppage)` per leaf; user mode: `walk_memory_regions` with page
  flags and no `ppage`.
- `read_registers(cpu, cb)`: the declared regfile (P1's `insn_df_regfile_role` table) read from
  `env`, `cb(RegRef, value)` each.

### 2.5 P5 — the session

Existing machinery kept where it already delivers 02a §5 (the store buffer with line forwarding,
the atomic redirect, `CF_FORCE_SLOW` / `TLB_FORCE_SLOW` routing, the TLB-install log, the
per-target device gates, the A/D writeback gates, the interrupt-line replay, `end_reset_fields`,
the flush reserve, the user-mode signal suppression and `tlb_vaddr_to_host` gate). Reworked:

- `qemu_plugin_spec_begin(vcpu)`: refuse if `!paging`; save the architectural state
  (`end_reset_fields`); mark the clock (P6); set `plugin_spec_mode`; return the session.
- `qemu_plugin_spec_set_pc(s, pc)`: write the PC.
- `qemu_plugin_spec_exec_block(s)`: loop `cpu_plugin_exec_tb` (one translation block per step,
  `CF_FORCE_SLOW | CF_NO_GOTO_TB | CF_SINGLE_STEP`-shaped cflags so each step ends at the
  instruction boundary the plugin needs) until one of: the `after` of a `kind != NONE` instruction
  delivered (`TERMINATOR`); a translation-time fetch fault (`IFETCH_FAULT`); the code buffer
  overflowed into the reserve and a flush is owed (`RERUN`). `insns_executed` counts delivered
  `after`s (one per bulk-memory iteration).
- Raises inside the session (`plugin_deliver_raise` with `plugin_spec_mode`): the `after` is
  delivered with `raise` and `dst_values` absent, then execution **continues at `pc + len`** by
  writing the PC and looping — nothing is delivered to the guest, no signal is queued, no handler
  entered (02a §5). An `IFETCH` raise ends the block instead.
- A `SYSCALL`/`ERET` instruction inside the session: the target's syscall/trap/return helper, under
  `plugin_spec_mode`, performs nothing and sets the PC to the evaluated target
  (`TCGCPUOps::syscall_vector(cpu, insn)` in system mode: the handler address for that trap at the
  current privilege and mode — x86 the IDT gate target / `LSTAR` / `SYSENTER_EIP`, Arm `VBAR_ELx`
  + the synchronous offset, RISC-V `stvec`/`mtvec` by delegation, MIPS `EBase + 0x180`; for an
  exception-return the restored PC), then exits the block so the `after` delivers the outcome. In
  user mode the target is `NONE`.
- Absent reads: a load that would reach a device (`memory_region_is_ram` false and not ROM), an
  interrupt acknowledge, an entropy read, or an unmapped page: no access is performed, the value
  0 is supplied, and the load position is recorded in the session's `absent_loads` for this
  instruction; `helper_plugin_after` turns it into `exec.absent` = every `dst[d]` whose
  `dep.dst_dep[d]` names that load position.
- The halt family, SVM/SMM mode switches, and every other instruction the base aborted the walk
  for become ordinary instructions or raises: `hlt`/`wfi`/`wait` set no `halted` under
  `plugin_spec_mode` and retire; a mode switch is a raise of kind `TRAP` with its outcome the
  evaluated target. No stuck-PC guard, no store soft budget, no MOPS clamp (03 §6).
- `qemu_plugin_spec_end(s)`: restore state; invalidate the logged TLB entries; discard the store
  buffer; thaw the clock and run the resync hook (P6); replay deferred interrupt-line changes;
  clear `plugin_spec_mode`.

### 2.6 P6 — time

Existing: the correct-path callback freeze, the session freeze with processing stall, the
`-icount` checkpoint, `spec_clock_resync` per target, the vCPU-owned deadline agency, the timer
re-arm bound, the MIPS Compare rescue (counted). Reworked: the user-mode deterministic tick is one
counter per process (shared by its threads under the existing `clone_lock`), advancing on every
read.

### 2.7 P7–P9

P7 existing (`qemu_plugin_register_nosplit_sequences`). P8 existing hooks with 03's signatures;
the devio issue callback carries `doorbell_vcpu?` from the per-vCPU doorbell FIFO and nothing
positional. P9 existing (`-seed`, `-pid`, guest-driven `mmap`).

---

## 3. The plugin, function by function

### 3.1 Entry and options (`champsim_tracer.cc`)

**`qemu_plugin_install(id, info, argc, argv)`**:
1. Parse options into `Options` (the golden's surface, 02 §8.6; names, defaults and value forms as
   `reference.rst` "Plugin arguments" lists them, minus `smc_revisions` and `curtask_off`). An
   unknown key, a malformed value, a window key from another mode → refuse.
2. Install refusals (03 T7): system mode without `marker`; `icount`/`symbol`/bare `simpoint` under
   system mode; a composed schedule under user mode; `trace-all` with a schedule; a system capture
   with `stall_ceiling_any=0` and neither dead latch; `qemu_plugin_addr_space_root` reporting no
   root register (MIPS without a walker); `wpdepth <= 0` with `wp=1`.
3. Build `Vocab` and `RegMap` for `info->target_name` (T1); refuse an unknown target.
4. Register: `vcpu_init` (allocate the per-vCPU record: `VcpuDecode`, `VcpuBuild`, `Context`,
   `Exclusion`, the access buffer), `vcpu_tb_trans` (T2.translate + T7.tick registration),
   `atexit`/`vm_shutdown`/`vm_reset` (T7 closes), devio (T9), nosplit sequences (T7 markers,
   system mode or `marker` window), `cpu_events_set(on)` per vCPU at init.
5. Open the first `Segment` when the window is "whole run" (no `trace_window`); otherwise the
   window opens by T7.

### 3.2 T1 vocabulary (`champsim_tracer_vocab.cc`)

- `Vocab::lookup(word_id) → opcode`: a sorted static table of `(word, GenericOpcode)` rows
  (reference.rst "Generic opcodes" is the opcode set); a word with no row **fails the build**: the
  build step runs `tools/vocab_check.py`, which diffs every target's `insn-df-words.tsv` against
  the table and exits non-zero on a missing row (CLAUDE.md: a check without a subject must fail —
  the script also fails when a words file is missing).
- `RegMap::generic(RegRef) → id`: per ISA, by `role`: `GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS
  `$zero`, AArch64 `xzr` → `REG_ZERO`; the architected `SP`, `LR`, frame pointer → their
  singletons), `FPR n → REG_FPR{n}`, `VEC n → REG_VEC{n}`, `PRED n → REG_PRED{n}`, `FLAGS →
  REG_FLAGS`, `FPCTRL → REG_FCSR`, `VECCTRL → REG_VCTRL`, `THREADPTR → REG_TLS`, `PC → REG_PC`,
  x86 segments → `REG_SEG{n}`, MIPS `HI/LO n → REG_ACCHI{n}/REG_ACC{n}`, `DSPControl → REG_DSPCTRL`,
  RISC-V `vstart → REG_VSTART`, `vcsr`/MSACSR → `REG_VCSR`, every other `SYS → REG_SYS`. The rule
  deciding a new register's home is 01 §3.4 (shared id exactly when ordering one against the other
  is right); reference.rst "Register IDs" records the standing decisions.

### 3.3 T2 templates (`champsim_tracer_template.cc`)

- `TemplateStore::find_or_create(start_pc, bytes_at_pc, origin) → Template*` (03 T2.2): look up
  `by_start[start_pc]`; compare `bytes` against each revision's `insns` bytes (or `hash` when the
  content was dropped); return the match, else create `Template{ id = next_id++, start_pc,
  origin }`, push front, index `by_id`.
- `translate(vcpu, tb)` — the translation callback, 03 T2.1–T2.7 step for step. Step 4 registers
  on the instruction: the `after` callback (T3.after) and the memory callback (T3.mem) with
  `udata = &template->insns[index]` (the `Insn` carries a back-pointer to its template, so the key
  `(template, index)` is one pointer). Step 6 compares the block's bytes against the START and END
  sequences of `champsim_tracer_marker.h` and, on a whole match ending at instruction `k`, records
  `(template, k, which)` for T7. Step 7 applies the memory limit.
- `Template::complete()`, `fall_through_pc()`, `terminator()` (the last insn with `kind != NONE`),
  `next_pc()` as 03 defines them.
- `history_update(entry)` (T5): `t.runs++`, `t.targets[entry.outcome.target]++` (insertion order
  kept: `targets` is a small vector of `(pc, count)`).
- `history_sum(pc) → H` (03 T6): the sum of `targets` over `by_terminator[pc]`.

### 3.4 T3 entries (`champsim_tracer_entry.cc`)

- `mem(vcpu, Access a, udata)`: push `a` onto the vCPU's access buffer (per-vCPU vector, cleared by
  `after`); under `physaddr=1` and system mode, `a.phys_page = qemu_plugin_phys_page(a.addr)`.
- `after(vcpu, const InsnExec *exec, udata)` — 03 T3.1–T3.5 step for step. Details that 03 leaves to
  this layer:
  - Step 1 drains and applies events before anything else; an applied `AS_CHANGE` may ungate the
    context, in which case the rest of `after` returns after recording the clock (T7.tick already
    ran at block entry).
  - Step 2: the ungated case (`!ctx.gated`) returns after step 1.
  - Step 3: `open.insn[i]` is appended (the entry's `insn` vector is indexed by `i - first`).
  - Step 5: the self-loop template for `iteration.index > 1` is `find_or_create(insn.pc, insn
    bytes, origin of the entering entry)`; its single `Insn` is a copy of the entering block's
    instruction with the same callbacks (the `udata` back-pointer stays the entering one; the
    iteration index disambiguates).
- `seal(vcpu, how)` (03 Seal): compute `thread_end` as 03 says; hand to `emit::push(entry)` or to
  the `PendingSpan`.
- In session (`VcpuBuild.session` present) every step is the same with the two differences 03
  states (T3.4 wrong-path raise; no history, no events, no clock).

### 3.5 T4 context (`champsim_tracer_context.cc`)

- `refresh(vcpu)` (03 T4): the debug read of `len(START)` bytes at each latched vaddr;
  `gated` as defined; called from `apply(AS_CHANGE)`, from T7 on every latch change (via
  `qemu_plugin_async_run_on_vcpu` so the read goes through that vCPU's own context), and at vCPU
  start.
- `apply(vcpu, const Event *e)`: the per-type arms of 03 T4.apply, in that order, each one block
  of code. `EXC_ENTER` with `faults=0` and `INT_ENTER` with `interrupts=0` set `Exclusion`.
- `return_to_user(vcpu, sp, target_pc)`: 03's four steps; `by_entry` is a hash map keyed by
  `(space, sp)`.
- `mint_thread(vcpu, space) → Thread*`: `next_id++`, `qemu_plugin_read_registers` → `emit::regfile
  (thread, full)`.
- Alerts (03 T4) each increment a counter (T10) and print one line per segment.

### 3.6 T6 wrong path (`champsim_tracer_wrongpath.cc`)

- `choose(entry, insn, outcome) → PC | NONE`: 03 T6.choose, one arm per bullet, evaluated in the
  order written (the `NONE` conditions first).
- `run(vcpu, entry, start)`: 03 T6.run step for step; between steps 3 and 4 the per-vCPU access
  buffer is cleared, and the vCPU's `VcpuDecode.open` is saved and restored around the session
  (a session translates wrong-path code and must not extend a correct-path open template; the
  wrong-path templates are built in their own `VcpuDecode`).

### 3.7 T7 clock, windows, markers, segments (`champsim_tracer_window.cc`)

- `tick(vcpu, tb)` — the `vcpu_tb_exec` callback registered per translation block with `udata =
  n_insns`: 03 "Clock tick", then "Window open/close", then the `CEILING`/`IDLE` sweeps. First
  version: a plain callback on every block. Performance step (M6): an inline add on a per-vCPU
  scoreboard plus a conditional callback at the next boundary, in user mode; system mode keeps the
  plain callback (the gate decides whether the count advances).
- `marker_start(vcpu, template, k)`, `marker_end(...)`: invoked from T3.after when the instruction
  `(template, k)` recorded by T2.6 retires on the correct path with `exec.key.index == k` and the
  block was entered at its first instruction (03 T7 markers).
- `open_segment(window)`, `close_segment(reason)`, `finalize(segment)` as 03; `close_segment` with
  no boundary coming (SHUTDOWN/RESET/CEILING) seals every vCPU's `open` as CUT first.
- `schedule_load(path, interval, warmup, simulation)`: regions sorted; `segment_name(position)` =
  `<basename>-<positionB>.cst` with `_` for the decimal point (02 §8.6).

### 3.8 T8 static templates (`champsim_tracer_static.cc`)

- `mint_untaken(vcpu, entry)`: 03 T8; `decode_at` through P4; recursion to `static_depth` with a
  visited set per call; a `fetchable` false → counter.

### 3.9 T9 emitter (`champsim_tracer_emit.cc`)

- `push(entry)`: lock the encoder; if `!entry.template.written` → `encoder.template(t)`, mark
  written (and for each block in `wrong_path.blocks` likewise); if `entry.ctx.space != last_space`
  → `encoder.space_switch(space, root if first sighting)`; if `entry.ctx.thread != last_thread` →
  `encoder.thread_switch(thread)`; `encoder.entry(entry)`; `entries++`; every `iframe_rate`-th
  observation of a template → `encoder.iframe(entry)`.
- `regfile(thread, regs)`, `devio_start(req, owner?)`, `devio_stop(id)`: straight through.
- Order: entries arrive from each vCPU's thread in its commit order; the lock serialises the
  stream; no reordering across vCPUs is attempted (02 §5.2: no order across threads is claimed).

### 3.10 T9 encoder interface and backend 1 (`champsim_tracer_encode*.{h,cc}`)

`Encoder` has one virtual method per row of 03 T9's table: `header(segment, options, command)`,
`template(t)`, `entry(e)`, `iframe(e)`, `thread_switch`, `space_switch`, `regfile`, `devio_start`,
`devio_stop`, `mappings(list)`, `end(entries)`, `finish()`. Backend 1 (`CstEncoder`) implements
`format.rst` Part II with the planned changes (f)–(k):

- **Containers and members** (format §1): three members, body (`body.cst[.codec]`) streamed from
  the first entry, templates (`templates.cst[.codec]`, planned change (f)) streamed as templates
  are first referenced, header (`header.cst[.codec]`) written at `finish` with the encoding maps,
  the header fields and the templates-section trailer (counts); a fourth member for the page
  mappings (planned change (h)). Each member is handed to the writer as a stream.
- **Encoding maps** (format §3.1): emitted from the plugin's own enums; `insn_flag` gains `CALL`,
  `RETURN` (g); `body_tag` carries `SPACE_SWITCH` (k); `branch_type` carries `ERET` (g).
- **`template(t)`** (format Step 4.3–4.5): the header fields from `t`; per insn `pc_delta`,
  `opcode`, `branch_type = kind` (SELFLOOP written as `REP`), `flags` (`BRANCH_COND` from
  `CONDITIONAL`, `CALL`, `RETURN`, `HAS_IMM`, `ATOMIC` from the opcode class, `VEC`, `LANE_PARALLEL`,
  `HAS_DEP_BLOCK` when any dep bit is set, `SYSTEM` from `t.system`), `n_src/n_dst` and the generic
  ids through `RegMap`, `max_dep_loads = n_loads`, `max_dep_stores = n_stores`, `immediate`,
  `insn_size`, `insn_bytes`, `dep_block` from `dep`. `target_pc[]` and the profile block are written
  at `finish` in the templates trailer (they are sums), keyed by `template_id`.
- **`entry(e)`** (format §4.2, §5): `template_id` delta; the cp delta section: per position the
  field families from `e.insn[i]` through the delta state (`N_LOADS`, `N_STORES`, `*_ADDR{k}`,
  `*_SIZE{k}`, `*_DATA{k}` under memdata, `DST_REG{k}`/`DST_REG_WIDTH{k}` under regdata,
  `METAFLAGS` from the `FLAGS`-role destination's value by the per-ISA bit map of reference.rst
  "Canonical integer-flags byte", the lane-mask families from `lanes`, `*_PPAGE{k}` under
  physaddr); block position: `BB_START`/`BB_STOP` when the range is partial, `BB_FLAGS`,
  `BB_FAULT_DEPTH = ctx.depth`, `BB_FAULT_INSN{k}` = the raised positions (j); the terminator
  position: `BRANCH_TAKEN`, `BRANCH_TARGET` when `outcome` is present, else `BRANCH_UNRESOLVED` when
  the range includes the terminator; `THREAD_END` when `thread_end`. Then the wp chain section
  (format §4.3) under `CST_FLAG_WP`: each block as an entry against the wrong-path overlay (tester
  (c)), `WP_FIRST_TARGET_UNAVAIL` / `TRANSLATION_UNAVAIL` from `fetch_faulted` as 03 T9 says.
- **Delta state** (format §5): one table per field id for the correct path, one overlay for the
  wrong path, lookup `wp → cp → default`, the overlay cleared per chain (tester (c)); an `IFRAME`
  re-encodes against fresh scratch tables and advances nothing (format §4.5).
- **Profile sums** (format §6 "Template profile block"): per template `exec_cp/wp`, per target
  `taken/nottaken` from `t.targets` and the wrong-path outcomes it encodes, per insn `memops_*`,
  `lo/hi_addr_*`, `pat_flags` by the access-pattern classifier of reference.rst (a writer-side
  heuristic; the classes are the wire's). Kept in the encoder, written at `finish`.
- **`header`** (format §3): `isa`, `CST_FLAG_*` from the options, `start_insn`, `warmup_insns`,
  `total_target_insns`, `simpoint_weight` from the segment's window, `command` (the QEMU command
  line with the plugin option string), `datetime`, `comment`, `target_name`, the maps,
  `warmup_end_trace_insn_idx` counted by the encoder as the correct-path instruction count
  emitted before the clock crossed `warmup_insns`.
- **`mappings(list)`**: the page-table-like member of 02 §9.6: a sorted run-length list of
  `(vaddr, size, perms, ppage?)` leaves.
- Field ids as `format` §5.1, branch singletons in the low range (tester (a)).

### 3.11 T9 writer (`champsim_tracer_writer.cc`)

- One writer thread per segment; a bounded SPSC queue of buffers; `push(member, buf)` blocks when
  full (02 §8.6: a slow sink slows the run).
- The container is a ustar archive written to `<name>.cst`: for each member the writer reserves
  the 512-byte header, streams the (compressed) bytes, and at `finish` seeks back to patch the
  size and checksum; members are written in the order body, templates, header, mappings. `outfile`
  must therefore be a seekable file; a pipe is refused at install.
- `compress=<cmd>`: one `popen` per member; the command's exit status is checked at `finish`; a
  non-zero status or a short write closes the segment with the write error as its reason and the
  run exits non-zero (02 §8.6).

### 3.12 T10 statistics (`champsim_tracer_stats.cc`)

One counter per "counted" in 02 (overflowed access slots, excluded handlers, alerts, unopened
regions, static-template skips, rerun sessions, …) and per close reason; written to
`<name>.stats.log` at finalize with the segment's `close`, run time and close time reported
separately (01 §3.12).

---

## 4. Checks

Each milestone's check is named with it in §7. The instruments:

- **Build gates:** `tools/vocab_check.py` (every stated word has a row); the plugin API version
  check (`QEMU_PLUGIN_VERSION` as declared by the plugin equals the base's).
- **Decoder round trip:** `cst_decode` (updated, M7) decodes every trace a check produces;
  `cst_audit` rolls up to 100 %.
- **Validator cells** (`validator/`, existing harness, cells added per milestone): correct-path
  attribution, memop counts, branch outcome consistency (`--verify-branch`), REP/MOPS one entry per
  iteration (02 §1.4), metaflags reconstruction, multi-thread isolation, SMC revisions, SimPoint
  per-region identity (a region traced alone equals the same region traced as one of N, 02 §8.3),
  determinism (two seeded single-vCPU runs byte-identical, wrong path included, 02 §9.5).
- **Referee:** `tools/cst_referee.py` over each ISA's corpus (01 §3.11).
- **System-mode cells:** a marked guest process under each `*-softmmu` target: content gate,
  thread naming across `clone`/`exec`/signals, fault continuations, `interrupts=0/1`, devio
  owners, wrong path from kernel blocks, `fetchable` stops, timer agreement after excursions
  (02 §7.1: the guest's own clock reads before and after a dense-excursion region agree with
  `wp=0` within the measured shift; no lost tick in `dmesg`).
- **Performance:** 20M instructions in a few minutes per ISA, run and close reported separately
  (01 §3.12), measured at M6 and kept as a regression number.

---

## 5. Per-ISA inventory for P1–P5 (where the statements and hooks go)

| | x86-64 | AArch64 | RISC-V | MIPS |
| --- | --- | --- | --- | --- |
| words / kind / flags | `decode-new.c.inc` table rows and `emit.c.inc` emitters; `translate.c` legacy decoder | `translate-a64.c` `trans_*` | `insn_trans/*.c.inc` `trans_*` | `translate.c`, `*_translate.c*` by opcode switch |
| static target | `gen_conditional_jump_labels`, `gen_JMP`/`gen_CALL` | `trans_B/BL/CBZ/TBZ/B_cond` | `gen_jal`, `gen_branch` | every static `ctx->btarget` |
| delay slot | — | — | — | the slot instruction after a `BS_*` branch state |
| helper accesses | `FXSAVE`/`XSAVE` family, locked RMW under `CF_PARALLEL`, string ops | MOPS steps, `DC ZVA`, LSE atomics | `CBO.ZERO`, AMOs | `LL/SC`, unaligned families |
| `after` exits | `gen_eob*`, `gen_jmp_rel`, `gen_jr` | `gen_goto_tb`, `lookup_and_goto_ptr` sites | `gen_goto_tb`, `lookup_and_goto_ptr` | `gen_goto_tb`, `tcg_gen_lookup_and_goto_ptr` (all through `tcg-op.c`) |
| exception class | `excp_helper.c` `raise_interrupt2` by `intno` | `helper.c` by syndrome EC | `cpu_helper.c` by cause | `exception.c` by `exception_index` |
| events | `seg_helper.c` (`do_interrupt64`), `helper_iret*`, `cpu_x86_update_cr3`, `wrmsr FS_BASE` | `helper.c` `arm_cpu_do_interrupt`, `helper_exception_return`, `vmsa_ttbr_write`, `TPIDR_EL0` write | `cpu_helper.c` `riscv_cpu_do_interrupt`, `helper_sret/mret`, `write_satp`, `tp` write at S/M | `tlb_helper.c`/`exception.c` delivery, `helper_eret`, `PWBase`/`PWCtl`, `mtc0 UserLocal` |
| session gates | port I/O, `cr8`, APIC MSRs, MTRR/MCE, `SYSCALL/SYSENTER` redirect, `raise_interrupt2` report | `ARM_CP_IO`, PMSA/SAU, `wfi`, `svc/hvc/smc` redirect | `riscv_cpu_interrupt`, `timecmp`, `wfi`, `ecall` redirect | Count/Compare, VPE, `Random`, `wait`, `syscall` redirect |
| syscall vector | IDT gate / `LSTAR` / `SYSENTER_EIP` | `VBAR_ELx` + 0x0/0x200/0x400/0x600 by source EL | `stvec`/`mtvec` by `medeleg` | `EBase + 0x180` (`0x200` when `Cause.IV`) |
| state hook | `tcg-cpu.c` | `cpu.c` | `tcg/tcg-cpu.c` | `cpu.c` |
| fetch probe | `get_physical_address` (`excp_helper.c`) | `get_phys_addr` (`ptw.c`) | `get_physical_address` (`cpu_helper.c`) | `get_physical_address` + `page_table_walk` (`tlb_helper.c`) |
| page walk | 4/5-level by `CR4.LA57` | stage-1 by `TCR` | by `satp.MODE` | the walker's `PWSize`/`PWField` layout |
| clock resync | `x86_spec_clock_resync` (TSC lock) | generic timer re-arm | `timecmp` re-arm, `mip` replay | Count/Compare re-arm, `Cause.IP` replay |

---

## 6. Conformance of this layer to 03

| 03 part | §3 / §2 function(s) |
| --- | --- |
| P1 | 2.1 statement entry points, `insn_df_finish`, `qemu_plugin_insn_facts`, `decode_at` |
| P2 | 2.2 `helper_plugin_after`, `plugin_deliver_raise`, `plugin_syscall_completed`, mem callback |
| P3 | 2.3 producers table, queue |
| P4 | 2.4 hooks |
| P5 | 2.5 session functions |
| P6–P9 | 2.6, 2.7 |
| T1 | 3.2 |
| T2, T5 | 3.3 |
| T3 | 3.4 |
| T4 | 3.5 |
| T6 | 3.6 |
| T7 | 3.7, 3.1 (install refusals) |
| T8 | 3.8 |
| T9 | 3.9, 3.10, 3.11 |
| T10 | 3.12 |
| T11 | §7 M7 |

---

## 7. Milestones — each one full step, closed with its check

| M | Lands | Check that must fail before and pass after |
| --- | --- | --- |
| M0 | Tree prepared (§0.2); build skeleton: the plugin's files compile to `libchampsim_tracer.so` with `qemu_plugin_install` parsing options and refusing as §3.1; `tools/vocab_check.py` | the refusal cells (each bad option string exits non-zero with its cause); the vocab check fails on a planted missing word |
| M1 | P1 (`InsnFacts`, statements reshaped on all four targets, `decode_at`) + T1 + T2 + the encoder's `template` and header paths (templates only, no body) | a user-mode run of each ISA's corpus produces templates the referee scores; every reachable instruction has a word (no `UNDEFINED` except real undefined encodings) |
| M2 | P2 (`after`, raise delivery, user-mode syscall completion) + T3 correct path + T9 entries/writer + M7's decoder update for (f)–(k) | validator correct-path cells on four ISAs; REP/MOPS one entry per iteration; determinism (two runs identical); `cst_audit` 100 % |
| M3 | P3 + P4 + T4 + T7 markers and gate; system mode: faults, interrupts, threads, spaces, `SYSTEM`, continuations | system cells: marked process traced whole; fault continuation ranges; thread ids stable across a `clone`-heavy guest; `interrupts=0` excludes handlers; PAN read passes |
| M4 | P5 + P6 + T5 + T6 wrong path (user and system), `wpprune`, kernel-block excursions | WP cells: chain stops only by budget or fetch fault (counters for every former host stop read 0); squash (guest memory and registers unchanged by `wp=1`: a `wp=0`/`wp=1` pair's correct paths identical); timer agreement cell; `wpdepth` changes nothing on the correct path |
| M5 | T7 windows (`icount`, `symbol`, `simpoint`, marker + schedule), closes (`BUDGET`, `END`, `EXIT`, `SHUTDOWN`, `RESET`, `CEILING`, `IDLE`), T8 static templates, P8 devio | SimPoint region identity; every close reason produced by a cell and read back; `static_templates=1` leaves the body byte-identical; devio owners exact or absent, never positional |
| M6 | Performance (inline tick, arenas), the stats sidecar, docs under `docs/` rewritten in the documentarian voice for the rebuilt tracer | 20M instructions in a few minutes per ISA; the memory limit cell; the doc build |
| M7 | `cst_decode`/`cst_audit`/`cst_visualize` for planned changes (f)–(k) (`SPACE_SWITCH`, `CALL`/`RETURN`/`ERET`, `BB_FAULT_INSN{k}`, templates member, mappings member, DEVIO `attr` unknown) | every trace of M2–M5 decodes and audits; an old-format trace is refused with its magic named |

M7 starts with M2 and runs beside it. Nothing is handed between milestones uncommitted (CLAUDE.md
"land it or lose it").

---

## 8. Decisions this layer makes (derived; each is vetoable)

1. The reading boundary of §0.1: golden = `contrib/plugins/champsim_tracer/**` on `champsim-trace`;
   the QEMU base is the instrument and is reshaped in place.
2. The plugin is rebuilt in place under `contrib/plugins/champsim_tracer/` with the file names of
   §1.1; `docs/`, `tools/`, `validator/`, `regmap/` stay.
3. T1 holds the register map beside the vocabulary (03 T1 names only `Vocab`; the generic id of a
   `RegRef` needs a home, and 01 §3.1 puts classification in one small vocabulary).
4. The templates are a container member of their own (planned change (f) made concrete), and the
   writer patches ustar sizes at close, so `outfile` must be seekable.
5. The `after` for a branch is emitted before each block-exit op through the three TCG exit
   emitters, so rule 1 of 03 §0 holds at the instruction without touching every target's branch
   emitter.
6. The profile block and `warmup_end_trace_insn_idx` are the encoder's sums (03 T9), not captured
   state.
