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

The implementer reads 01, 02, 02a, 03, this layer, `format.rst`, the golden's other docs, and
**upstream QEMU** (`master`). Everything the golden produced is closed (01 §4.8): the plugin's
sources and headers, the offline tools, the validator, the scripts, the generated tables, **and
the golden's modifications to QEMU** — the dataflow extractor, the plugin API additions, the
per-target statements and hooks, the session machinery, the clock freeze. They are
golden-producing source. 02a and 03 mark where such a mechanism existed ("Golden: present") only
as an indicator of where in the emulator the work lies; the docs under
`contrib/plugins/champsim_tracer/docs/` (`qemu_modifications.rst` among them) remain readable for
the same purpose. The QEMU side is rebuilt from 02a and 03 against upstream, exactly as the plugin
is rebuilt from 02 and 03, and the tools from `format.rst` and 03. A felt need to open any golden
file is a gap in Layers 3–4 and is filled there first.

### 0.2 The tree

Work lands on `tracer-rebuild`. Its first milestone establishes the base: every file outside
`rebuild/docs/` and `contrib/plugins/champsim_tracer/docs/` is reset to **`fcaf5a461c` (v10.0.8)**,
the newest release of the `stable-10.0` series the fork is based on (the golden's merge base with
upstream is v10.0.0, `7c949c53e9`, an ancestor of it; `origin` is upstream QEMU and there is no
local `master`) — so the branch carries no golden code and no golden QEMU modification — only the
design of record and the readable docs. The instrument
defects the golden branch fixed in upstream QEMU (`lessons.md` §2) are re-fixed from their
descriptions as the milestones reach them. The specification PDFs under
`contrib/plugins/champsim_tracer/` are reference material and stay. From that base the instrument
(§2), the plugin (§3) and the tools (§7 M7) are written under the names of §1. The golden stays on
`champsim-trace` for the acceptance comparison 01 §3.11 describes.

### 0.3 The loop every function goes through

Every agent brief points at this set — 01, 02, 02a, 03, 04, `format.rst`, `validation.md`,
`lessons.md` — and at nothing else of the golden's. At the close of every milestone an agent
**other than the implementer** checks the landed work against that set: each function against its
step in 03 and §2–§3 here, each template, entry and chain against the sources `validation.md` §3
names for the milestone, each difference against the recorded correct choices and `lessons.md`.
The milestone closes on that agent's report, not the implementer's (maintainer, 2026-11-04).

**One iteration, then escalate.** The checker's findings go to the implementer once; the
implementer answers them in one pass and the checker re-runs once. If the milestone does not close
there, it is not passed back again: it goes to the orchestrator, who resolves each open finding
(a ruling, a correction to these documents, or a decision) and re-issues the milestone. Reviewer and
implementer never exchange a second round (maintainer, 2026-11-04: the last attempt's agents
passed verdicts back and forth and made no progress).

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
| `include/exec/insn-facts.h`, `accel/tcg/insn-facts.c` | P1 | new: the decode-statement collector — per-translation scratch, the op-walk that derives register sets and the dependency map, the statement entry points the translators call |
| `accel/tcg/plugin-gen.c`, `include/exec/plugin-gen.h` | P1, P2 | emission of the `after` call at every instruction end and before every block exit; the memory callback emission (upstream's, extended with the value and the address-only form) |
| `tcg/tcg-op.c` | P2 | the three block-exit emitters (`tcg_gen_exit_tb`, `tcg_gen_goto_tb`, `tcg_gen_lookup_and_goto_ptr`) call `plugin_gen_before_exit()` when a plugin `after` is pending |
| `accel/tcg/translator.c` | P7 | the never-split continue-through |
| `accel/tcg/cpu-exec.c`, `accel/tcg/cpu-exec-common.c` | P2, P5, P6 | raise delivery into the pending `after`; the session loop; the clock freeze; the deterministic per-process tick |
| `plugins/core.c`, `plugins/api.c`, `plugins/api-system.c`, `plugins/api-user.c` | P3, P4, P5, P8 | the event queue, the state view, the session entry points, the lifecycle hooks |
| `include/hw/core/cpu.h` | P3, P5 | the per-vCPU plugin fields: pending `after`, event queue, session, store buffer, TLB log, deferred lines, `plugin_spec_mode` |
| `include/accel/tcg/cpu-ops.h` | P2, P4, P5, P6 | `TCGCPUOps` hooks each target fills: `plugin_state` (priv, root, programmed, paging), `probe_translate`, `walk_page_tables`, `vaddr_is_kernel`, `exception_class`, `active_lanes`, `syscall_vector`, `spec_clock_resync` |
| `target/i386/tcg/{translate.c,decode-new.c.inc,emit.c.inc,seg_helper.c,excp_helper.c,misc_helper.c,system/*}` | P1–P6 | x86 statements and hooks |
| `target/arm/tcg/{translate-a64.c,translate.c,helper-a64.c,op_helper.c}`, `target/arm/{helper.c,ptw.c,cpu.c}` | P1–P6 | AArch64 statements and hooks |
| `target/riscv/{translate.c,insn_trans/*.c.inc,cpu_helper.c,csr.c,op_helper.c,time_helper.c}` | P1–P6 | RISC-V statements and hooks |
| `target/mips/tcg/{translate.c,*_translate.c*,system/*}`, `target/mips/{cpu.c,system/physaddr.c}` | P1–P6 | MIPS statements and hooks |
| `linux-user/{syscall.c,signal.c,main.c,mmap.c,elfload.c,<arch>/cpu_loop.c}` | P2, P3, P9 | user-mode syscall completion, the user-mode events, the pins (`-seed` for `getrandom`, `-pid`, guest-driven `mmap` placement) |
| `util/qemu-timer.c`, `system/cpu-timers.c`, `accel/tcg/icount-common.c` | P6 | the virtual-clock freeze and processing stall, the `-icount` checkpoint, the deadline agency, the re-arm bound |
| `contrib/plugins/champsim_tracer/tools/` | T11 | new: `cst_decode`, `cst_audit`, `cst_visualize`, `cst_attach`, `cst_referee.py` |
| `contrib/plugins/champsim_tracer/validator/` | T11 | new: the seed-driven multi-ISA validator |
| `contrib/plugins/meson.build` | build | the plugin's sources and the tools |

---

## 2. The instrument, function by function

Every function here is `static` to its file unless it is a plugin entry point (`QEMU_PLUGIN_API`)
or a `TCGCPUOps` hook. Every function and field named here is **new** against upstream unless it
is named as upstream's (`translator_loop`, `cpu_exec`, `tb_gen_code`, `do_syscall`, the targets'
translate and exception functions). Where `qemu_modifications.rst` describes the golden's
mechanism for the same fact, that description is a map of where the problem lives and what it
touches — the leak list of 02a §5 is the clearest case — and nothing more.

### 2.1 P1 — decode statements

**Scratch.** `InsnFactsCtx` hangs off `TCGContext` (allocated on first translation, reused, never a
thread-local). It holds, for the instruction being translated: the statement fields a decode site
wrote (`word`, `kind`, `flags`, `static_target`, `delay_slot`, the helper-access positions, the
vector geometry), the op-walk tables (which TCG temporaries derive from which `env` offsets and
which load positions), and the `InsnFacts` being filled.

**Statement entry points** (called by the translators; each a no-op when `plugin_enabled` is off):

- `insn_facts_word(ctx, const char *word)` — the generic word. Exactly one per instruction; a second
  call is a translator bug and aborts.
- `insn_facts_operands(ctx, const RegRef src[], n_src, const RegRef dst[], n_dst)` — the
  **architecture's full operand set** for this instruction (02 §1.1, 02a §1): every register the
  instruction may read and may write, from the decode rule — the register fields of the encoding
  (decodetree arguments on AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on x86) plus the
  class's implicit operands from a per-target table (`target/<isa>/insn-facts-implicit.tsv`, new:
  one row per decode site naming the registers the class reads or writes implicitly — flags, the
  stack pointer, `rCX`/`rSI`/`rDI` for string ops, the FP control register for a rounding
  operation, the vector configuration for a vector operation, the link register for a call). Both
  sources of a conditional move; the zero register when the encoding names it; a system register
  only when the architecture lets software write it at any time (the implicit table records that
  decision per register, with its reason). Width and extent of each write as the rule gives them.
- `insn_facts_dep(ctx, dst_index, src_mask, load_mask)` — an architectural dependency the
  implementation does not exhibit (the untaken source of a conditional move, an operand the
  translator folded): the op-walk ORs these into `dep.dst_dep`.
- `insn_facts_branch(ctx, Kind kind, Flags flags, uint64_t static_target, bool has_static)` — the
  kind, flags and, for a DIRECT kind, the target the translator computed for its own block
  chaining (03 P1). The default when never called is `kind = NONE, flags = 0`.
- `insn_facts_delay_slot(ctx)` — MIPS: this instruction is the preceding branch's slot.
- `insn_facts_helper_access(ctx, dir, width, src_terms, data_terms, ea_ext)` — one load or store
  position the instruction performs inside a helper, invisible to the op-walk (bulk memory, state
  saves, atomics under `CF_PARALLEL`, address-only operations with `width = 0`): the registers its
  address depends on (`src_terms`, a bitset over the instruction's sources, with the folded-PC and
  bit-offset transforms as flags) and, for a store, the registers and loads its data depends on.
- `insn_facts_vec(ctx, elem_width, lanes_per_operand[], pos_operand[], lane_parallel)` — the vector
  geometry.
- `insn_facts_regfile_role(env_offset, role, arch_id, width)` — called once at target init for every
  architectural register the target keeps in `env`, so the op-walk can name a register from an
  `env` offset and give it its role (03 P1 `RegRef`). A write to an `env` offset with no
  declaration is an emulator-internal temporary and is not an operand (02 §1.1).

**The op-walk** `insn_facts_finish(ctx)` runs at each `insn_start` boundary over the ops of the
instruction just translated. It supplies the dependency map's provenance and cross-checks the
statement; it never adds to or removes from `src`/`dst` on its own:
1. Walk the ops in order. A `ld_i32/i64` from `env` at a declared offset makes the result
   temporary carry that register as a term; a `qemu_ld` op opens load position `L` (in order) and
   its result carries the term "load L"; arithmetic propagates the union of its inputs' terms; a
   `qemu_st` op closes store position `S` with `store_addr_dep[S]` = the address temporary's
   register terms and `store_data_dep[S]` = the data temporary's terms; a `st_i32/i64` to `env` at
   a declared offset records, for the stated destination at that offset, `dst_dep[d]` = the stored
   temporary's terms.
2. Add the helper-stated positions after the op-walk's positions (statement order); `n_loads`,
   `n_stores` are the totals. OR the `insn_facts_dep` statements into `dst_dep`.
3. Cross-check. A register the op-walk read that is not in the stated `src`, or wrote that is not
   in the stated `dst`, is a **statement gap**: the translation aborts naming the decode site, the
   register and the PC — the same refusal as a word with no row, because the emulator and the
   statement disagree about the instruction. Exempt: the merge read of a partial write (a `ld`
   from an offset the same instruction `st`s with a narrower extent, feeding only that `st`), and
   the PC-update `st` that ends a translated block (02 §1.1). A stated register the op-walk never
   touched is kept: that is the zero register, the untaken operand, the folded idiom.
4. Fill `InsnFacts` (`pc`, `len`, `bytes`, `word`, `kind`, `flags`, `static_target`, `delay_slot`,
   `src`, `dst` in statement order, `imm`, `n_loads`, `n_stores`, `dep`, `vec`). An instruction
   whose decode produced no ops but an exception raise (an undefined encoding) gets `word =
   UNDEFINED` with its length and no operands.

**Accessor.** `const InsnFacts *qemu_plugin_insn_facts(const struct qemu_plugin_insn *)`, valid
inside the translation callback; `qemu_plugin_decode_at(vcpu, vaddr, max, out[])` (P4) runs the
same translator in decode-only mode (`CF_NO_GOTO_TB`, no code generation retained, no execution) and
returns the facts up to and including the first `kind != NONE` instruction and, on MIPS, its slot.

**Words.** Each target carries one table `target/<isa>/insn-facts-words.tsv` (new): one row per
decode site, naming the generic word that site states. The table is the source of the
`insn_facts_word` strings and of T1's build gate (§3.2). The vocabulary is the one 01 §3.1 names
(reference.rst "Generic opcodes" lists the opcode classes; the words are `domain.operation` names
such as `int.add`, `fp.mul`, `mem.load`, `branch`, `sys.call`, `fence`), fixed by T1's table; a
word is stated with the same rule on every ISA.

**Per-ISA statement rules** (the kind/flags table of 02 §2 and 03 P1 applied at the decode sites):

| ISA | DIRECT / DIRECT\|CONDITIONAL | DIRECT\|CALL | INDIRECT | INDIRECT\|CALL | INDIRECT\|RETURN | SYSCALL | SYSCALL\|CONDITIONAL | ERET | SELFLOOP | delay slot |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| x86-64 | `JMP rel`, `Jcc`, `JCXZ`, `LOOPcc` (`gen_conditional_jump_labels`, `gen_JMP`) | `CALL rel` | `JMP r/m` | `CALL r/m` | `RET`, `RETF` | `SYSCALL`, `SYSENTER`, `INT n`, `INT3`, `UD2`, `VMCALL` (`HLT` is NONE, 02 §1.8) | `INTO`, `BOUND` | `IRET`, `SYSRET`, `SYSEXIT` | `REP*` string ops (`do_gen_rep`) | — |
| AArch64 | `B`, `B.cond`, `CBZ/CBNZ`, `TBZ/TBNZ` | `BL` | `BR`, `BRAA*` | `BLR`, `BLRAA*` | `RET`, `RETAA/RETAB` | `SVC`, `HVC`, `SMC`, `BRK` | — | `ERET`, `ERETAA/AB` | `CPY*`, `SET*` (MOPS, every member of a triple) | — |
| RISC-V | `JAL rd=x0`, `Bcc` | `JAL rd≠x0` | `JALR rd=x0, rs1 ∉ {x1,x5}` | `JALR rd∈{x1,x5}, rs1 ∉ {x1,x5}` | `JALR rd=x0, rs1∈{x1,x5}`; `rd,rs1 ∈ {x1,x5}, rd≠rs1` → RETURN\|CALL; `rd = rs1 ∈ {x1,x5}` → CALL | `ECALL`, `EBREAK` | — | `SRET`, `MRET`, `DRET` | — | — |
| MIPS | `J`, `B*` (incl. likely) | `JAL`, `BAL`, `B*AL` | `JR rs≠$31`, `JALR rd=$0` | `JALR rd≠$0` | `JR $31` | `SYSCALL`, `BREAK` | `TEQ/TNE/TLT/TLTU/TGE/TGEU` and immediate forms | `ERET`, `DERET` | — | every branch and jump except the compact (R6) forms; `SYSCALL`/`BREAK`/`T*`/`ERET` have none |

The RISC-V link-register rule is the spec's return-address-stack hint over `rd`/`rs1` (02 §2). The
return flag never comes from a mnemonic alias.

**Enumerating the decode sites** — how "every instruction reachable in QEMU is classified" (01 §0)
is made checkable. A decode site is the unit that states facts; the set of sites per target is
closed and enumerable from the base's own sources, and the rows a site needs live in two tables
per target: `insn-facts-words.tsv` (site → word) and `insn-facts-implicit.tsv` (site → implicit
reads, implicit writes, and for each system register the writability decision with its reason;
a site with none says `none` explicitly).

| Target | Sites | How they are enumerated | Count (taken on `origin/master` when written; the gate counts the base) |
| --- | --- | --- | --- |
| AArch64 | the `trans_*` functions decodetree generates calls to, from `a64.decode`, `sve.decode`, `sme.decode` and the VFP/NEON tables reachable in 64-bit mode | parse the `.decode` files' pattern names | 156 `trans_` in `translate-a64.c` plus the SVE/SME/vector files' |
| RISC-V | the `trans_*` functions from `insn32.decode`, `insn16.decode` and the vendor `.decode` files the build enables | parse the `.decode` files | 557 `trans_` across `insn_trans/` |
| x86-64 | the rows of `decode-new.c.inc` (`X86_OP_ENTRY*`, `X86_OP_GROUP*`) plus the legacy `disas_insn` opcode cases still in `translate.c` | parse the table macros and the `case` labels | 846 table rows; the legacy cases |
| MIPS | the `case OPC_*` arms of `translate.c` and the companion `*_translate.c*` files, plus the `.decode` files (`rel6`, `msa`, `octeon`, …) the 32-bit little-endian build reaches | parse the `case` labels and the `.decode` files | 705 `OPC_` cases in `translate.c` plus the companions' |

`tools/sites_check.py` (new, internal: it reads only this tree) enumerates the sites per target as
the table says and fails the build when a site has no row in either table, or a row names a site
that does not exist. At run time a translated instruction whose site never stated a word is a
statement gap and aborts the translation naming the site (the same refusal as a missing word: the
emulator and the statement disagree). The *content* of the rows — that the stated operand set is
the architecture's — is checked offline by the referee against LLVM and Capstone
(`validation.md` §2); no external decoder is part of the tracer, its build or a trace run.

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
   up to 64 bytes. A register the target keeps lazily (x86 `EFLAGS` behind `cc_op`/`cc_src`/
   `cc_dst`) is materialised first: the translator emits `gen_update_cc_op` at every instruction
   boundary while a plugin is loaded, and the read goes through `cpu_compute_eflags`
   (`lessons.md` I8).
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
it fires the pending `after` of the syscall instruction with `dst_values` = `regfile_diff(cpu,
snapshot)` — every declared register whose value differs from a snapshot taken before
`do_syscall` (taken only when a plugin `after` is armed) — and `outcome = { taken = false, target
= NONE }`. The same `regfile_diff` serves the `SIGNAL`/`SIGRETURN` events (P3).

**Memory callback.** Upstream's `qemu_plugin_register_vcpu_mem_cb` emission; the callback receives
`Access { dir, addr, size, value (≤ 64 bytes: the `qemu_plugin_mem_value` for ≤ 16 bytes, else a
read-back of the bytes just transferred), phys_page? }`. Address-only operations fire one callback
with `size = 0` at the synthesized address (the target computes it where it stated the position:
prefetch, cache and TLB maintenance by address). A bulk-memory instruction reports one iteration
per `after` (the repeat helper publishes the count register's own decrement per iteration).

### 2.3 P3 — events

**Queue.** A per-vCPU grow-only array (`cpu_plugin_event_push(cpu, Event)`) carrying 03 P3's
`Event` with its stamp `{ vcpu, priv, root }` read at the push through `TCGCPUOps::plugin_state`;
single producer and single consumer, both the owning vCPU thread; never drops; a push inside a
session (P5) is not made. `qemu_plugin_cpu_events_set`, `qemu_plugin_drain_cpu_events` as in 03;
a drain hands out the array and resets its length.

**Producers** (each a one-line call at the site named):

| Event | Site |
| --- | --- |
| `EXC_ENTER {kind, resume_pc, user_sp?}` | each target's synchronous exception delivery (x86 `do_interrupt_all` for faults/traps, Arm `arm_cpu_do_interrupt` synchronous classes, RISC-V `riscv_cpu_do_interrupt` non-interrupt causes, MIPS `mips_cpu_do_interrupt` non-interrupt codes); `kind` by `exception_class`; `user_sp` = the user stack pointer register when the entering privilege was `PRIV_USER` |
| `EXC_RETURN {target_pc, user_sp?}` | each target's exception-return instruction helper (`helper_iret_protected`/`helper_sysret`/`helper_sysexit`, `helper_exception_return`, `helper_sret`/`helper_mret`, `helper_eret`) after the new state is in place; `user_sp` when the new privilege is `PRIV_USER` |
| `INT_ENTER {departure_pc, user_sp?}` | the same delivery functions for asynchronous classes; the vCPU records `{departure_pc, root, thread pointer}` |
| `INT_RETURN {}` | `cpu_exec`'s block lookup, when the PC about to run equals the recorded departure PC and the root and thread pointer equal the recorded ones (the departed context) |
| `AS_CHANGE {new_root}` | the committed root write: x86 `cpu_x86_update_cr3`; Arm `TTBR0_EL1` write (`vmsa_ttbr_write`) and `TTBCR`/`TCR` where the root in force changes; RISC-V `satp` write; MIPS `PWBase` write while the walker is on and `PWCtl.PWEn` rising |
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
- `probe_translate(cpu, vaddr, access ∈ {FETCH, DATA}, priv, &paddr, &prot)`: one side-effect-free
  walk of the real page tables at the `mmu_idx` of `priv` — each target's own translate function
  (`get_physical_address` on x86/RISC-V/MIPS, `get_phys_addr` on Arm) called with a flag that
  forbids accessed/dirty writeback and TLB install (the `in_debug`-style flag each already has or
  gains). Two plugin functions wrap it: `qemu_plugin_fetchable` = the FETCH walk succeeds,
  `prot & PAGE_EXEC`, and `address_space_translate` of `paddr` lands in a RAM or ROM `MemoryRegion`
  (`memory_region_is_ram || memory_region_is_romd`); `qemu_plugin_phys_page` = the DATA walk at the
  current privilege succeeds and lands in RAM (false for a device or no translation). User mode:
  `page_get_flags(vaddr) & PAGE_EXEC` for `fetchable`; no `phys_page`.
- `vaddr_is_kernel(cpu, vaddr)`: the target's own kernel/user split of the virtual address space (x86 canonical halves, Arm `TTBR1` range, RISC-V the sign of the virtual address under the active mode, MIPS kseg vs useg), needing no walk.
- `qemu_plugin_read_memory_vaddr` (upstream): `cpu_memory_rw_debug`; on Arm, `get_S1prot` skips the
  PAN/PAN3/EPAN clauses when `ptw->in_debug` (02 §5.1: the tracer's read, never the guest's).
- `walk_page_tables(cpu, root, cb)`: per target, a leaf walk of the tables at `root` (x86 4/5
  level, Arm stage-1 of the regime, RISC-V Sv39/48/57 by `satp.MODE`, MIPS the walker's tables)
  calling `cb(vaddr, size, perms, ppage)` per leaf; user mode: `walk_memory_regions` with page
  flags and no `ppage`.
- `qemu_plugin_get_registers` / `qemu_plugin_read_register` (upstream): in this build they
  enumerate and read the declared regfile (P1's `insn_facts_regfile_role` table) — one register
  declaration serves the op-walk, the `after` values and the register-file records.

### 2.5 P5 — the session

All new. The parts, each a function or a gate in the file named:

- **State save and restore**: `cpu_plugin_state_save(cpu)` / `_restore` copy `CPUArchState` up to
  the `end_reset_fields` marker each target already has (RISC-V gains one, placed after its
  architectural registers and CSRs and before its timers and pointers). Registers past the marker
  that a wrong path could write are gated at their writers instead (x86 MTRR and machine-check
  banks; Arm PMSA/SAU).
- **Store buffer** (`accel/tcg/plugin-spec.c`, new): per vCPU, a hash of 64-byte lines `{bytes[64],
  valid[64]}`; `spec_store(cpu, addr, bytes, n)` writes lines; `spec_load(cpu, addr, n, out)` fills
  from valid line bytes and then memory. Every store and every atomic read-modify-write under
  `plugin_spec_mode` goes through it: the softmmu and user-mode `do_st*` helpers call `spec_store`
  and return; `do_ld*` call `spec_load`; `atomic_mmu_lookup` returns a pointer into a line
  pre-filled from memory (aligned so host atomics work). No cap and no soft budget: the session's
  footprint is bounded by the plugin's budget (02a §5).
- **Slow-path routing**: session translations carry `CF_FORCE_SLOW`, honoured in the host backend's
  address preparation (`tcg/i386/tcg-target.c.inc`: an unconditional branch to the slow path), and
  in system mode every TLB entry a session installs carries `TLB_FORCE_SLOW` and is logged
  (`cpu->plugin_spec_tlb_log`) for invalidation at `spec_end`. `probe_access` and
  `tlb_vaddr_to_host` return `NULL` under `plugin_spec_mode` so every bulk helper takes its
  instrumented slow path.
- **Device and global gates**, per target at the writers 02a §5's leak list names: x86 port I/O,
  `cr8`/APIC, MSRs; Arm `ARM_CP_IO` system registers; RISC-V `riscv_cpu_interrupt`, `timecmp`;
  MIPS Count/Compare, VPE control, `Random`; page-table A/D writeback on all four. Each applies the
  architectural-register half (rolled back) and skips the device half.
- **Absent reads**: a load whose translation lands outside RAM/ROM, an interrupt acknowledge, an
  entropy read, an unmapped page: no access, value 0, the load position recorded in
  `cpu->plugin_spec_absent` for the instruction; `helper_plugin_after` turns it into `exec.absent`
  = every `dst[d]` whose `dep.dst_dep[d]` names that position.
- **Raises**: `plugin_deliver_raise` under `plugin_spec_mode` delivers the `after` with `raise` and
  then **continues at `pc + len`** (the PC is written and `spec_exec_block`'s loop resumes); no
  signal is queued (`cpu_loop_exit_sigsegv/sigbus` and `host_sigbus_handler` leave by the
  session's landing pad), no handler is entered, no triple fault. An `IFETCH` raise ends the block
  with `IFETCH_FAULT`.
- **Syscall and exception-return instructions**: each target's helper, under `plugin_spec_mode`,
  performs nothing and sets the PC to `TCGCPUOps::syscall_vector(cpu, insn)` — the one hook that
  also supplies `InsnExec.vector` for an unfired conditional trap (P2) — (system mode: the
  handler address — x86 the IDT gate / `LSTAR` / `SYSENTER_EIP`, Arm `VBAR_ELx` + the synchronous
  offset, RISC-V `stvec`/`mtvec` by delegation, MIPS `EBase + 0x180`; for an exception return the
  restored PC) and exits the block; user mode: `outcome.target = NONE`. `do_syscall` carries a
  barrier that refuses a call reached under `plugin_spec_mode` and counts it (must read 0).
- **No host stops**: `hlt`/`wfi`/`wait` set no `halted` and retire; SVM/SMM mode switches raise
  `TRAP`; a code-buffer overflow during a session opens the region's reserve
  (`tcg_region_open_spec_reserve`), records the owed flush, and `spec_exec_block` returns `RERUN`;
  the flush runs at `cpu_exec_loop`'s next safe point after `spec_end`.
- **Entry points** (`plugins/api.c`): `qemu_plugin_spec_begin(vcpu)` (refuse if `!paging`; save;
  mark the clock; set `plugin_spec_mode`), `qemu_plugin_spec_set_pc`, `qemu_plugin_spec_exec_block`
  (loop `cpu_plugin_exec_tb` — one translation block per step with `CF_FORCE_SLOW | CF_NO_GOTO_TB`
  and a one-instruction budget shape — until `TERMINATOR`, `IFETCH_FAULT` or `RERUN`;
  `insns_executed` = delivered `after`s), `qemu_plugin_spec_end` (restore; invalidate the logged
  TLB entries; discard the buffer; thaw and resync the clock (P6); replay deferred interrupt-line
  changes; clear the mode).
- **Interrupt-line replay**: externally caused changes to Arm `irq_line_state`, RISC-V `mip`, MIPS
  `Cause.IP7..2` during a session are logged outside the snapshot and re-applied over the restore;
  the guest's own writes roll back.

**Containment, one row per place a squashed path could reach the machine** (02a §5's list; each
row is a function or gate above and a validator cell that drives a wrong path at exactly that leak
and compares the machine with a `wp=0` run — the cell must fail with the gate removed):

| Leak | Gate (function, file) | Cell |
| --- | --- | --- |
| a wrong-path store reaches guest memory | `spec_store` from `do_st*` (`cputlb.c`, `user-exec.c`) | WP stores to a probe page; page unchanged |
| a wrong-path atomic mutates memory | `atomic_mmu_lookup` → shadow line | WP `lock xadd`/`amoadd`/`cas` on a probe word |
| an inline TLB-hit store bypasses the helpers | `CF_FORCE_SLOW` in `prepare_host_addr`; `TLB_FORCE_SLOW` + install log | same cells on a backend host; TLB log non-empty |
| a bulk helper writes through a host pointer | `probe_access`, `tlb_vaddr_to_host` → `NULL` under the mode | WP `rep movs`, MOPS, `DC ZVA`, `CBO.ZERO`, `FXSAVE` |
| a wrong-path fault reaches the guest as a signal or handler | `plugin_deliver_raise` under the mode; `cpu_loop_exit_sigsegv/sigbus`, `host_sigbus_handler` leave by the landing pad; `raise_interrupt2`-class helpers report | WP load from an unmapped page; process continues; no handler block |
| a wrong-path syscall is performed | the `do_syscall` barrier (counter must read 0); the target helpers redirect and perform nothing | WP `write(2)` to a pipe; nothing arrives |
| a device register is written | x86 port I/O, `cr8`/APIC, MSR gates; Arm `ARM_CP_IO`; RISC-V `riscv_cpu_interrupt`, `timecmp`; MIPS Count/Compare, VPE, `Random` | WP writes to each; device state read back unchanged |
| a device read changes the device | absent-read rule (no access, value 0, `absent` set) | WP load from a FIFO-style device register; device unchanged, `absent` on the destination |
| page-table accessed/dirty bits written | the A/D writeback gates per target | WP touches an untouched page; PTE unchanged |
| a register past the snapshot marker is written | x86 MTRR/MC bank gate; Arm PMSA/SAU gate | WP `wrmsr` to an MTRR; value unchanged |
| a TLB entry survives the session | the install log, invalidated at `spec_end` | WP touches a new page; a later CP access to it misses the TLB |
| an interrupt asserted during the session is lost | the line replay | device asserts during a long WP; interrupt delivered after |
| the halt state persists | `hlt`/`wfi`/`wait` set no `halted` under the mode | WP reaches `hlt`; vCPU keeps running |
| a code-buffer flush unwinds the correct-path block | the reserve and `RERUN` | small `tb-size`, deep `wpdepth`; no cut, `RERUN` counter > 0, trace identical to a large-buffer run |
| a timer fires or moves because the session ran | P6 | the timer cell of `validation.md` §3 |

### 2.6 P6 — time

Derived from 02 §7 rather than from the golden's mechanism. The requirements: (1) after an
excursion every counter, comparator, deadline, status bit and interrupt line agrees with the
architectural registers, no deadline moved relative to its counter, no timer interrupt lost,
duplicated, invented or re-phased (02 §7.1); (2) the tracer's own cost shifts guest-visible time as
little as possible and the shift is measured and reported (02 §7.2); (3) both the host-derived
clock and `-icount` are served (02 §7.3); (4) QEMU's translation time is not changed; (5) user
mode: one deterministic time base per process (02 §7.4). The simplest regime that satisfies (1) is
02a §5's: inside a session time does not move and no deadline is evaluated; at exit the clocks are
reconciled to the architectural registers once. The functions:

- `cpu_plugin_vclock_pause(cpu)` / `cpu_plugin_vclock_resume(cpu)` (`accel/tcg/cpu-exec.c`,
  nesting depth per vCPU): the virtual clock's *value* stands still around every plugin callback
  dispatch (translation, `after`, memory, event drain) and across a session. This is (2): the
  instrumentation's wall time never reaches the guest clock. Composes with `vm_stop`; never
  re-enables a clock the run state owns.
- `qemu_clock_plugin_stall_set(bool)` (`util/qemu-timer.c`): while a session is open the
  virtual clock is also not *evaluated* — `timerlist_expired`, `timerlist_deadline_ns`,
  `qemu_clock_deadline_ns_all` and `timerlist_run_timers` report no virtual deadline and run no
  virtual-timer callback; timers stay on the active list, so every armed deadline is still armed
  at the thaw and fires exactly once afterwards against the clock value it was armed against.
  Taken before the value freeze and released after it, with a reader/releaser handoff so a
  deadline hidden from a waiting main loop is re-notified. This is (1) for the host-derived clock.
- `icount_plugin_checkpoint(cpu)` / `icount_plugin_restore(cpu)` (`accel/tcg/icount-common.c`):
  under `-icount` guest time is a function of retired instructions, so the per-vCPU and global
  instruction counters are checkpointed at `spec_begin` and restored at `spec_end`. This is (1)
  and (3) for `-icount`; the shift there is zero by construction.
- `TCGCPUOps::spec_clock_resync(cpu)`, run at every thaw of either freeze, idempotent: re-derive
  each architectural counter from the frozen clock; re-arm every host timer from its restored
  compare register and deliver any expiry whose deadline passed during the freeze, once; re-derive
  the interrupt-request line from the restored pending state. Per target: x86 locks the TSC to the
  virtual clock once (two oscillators cannot be frozen together; the ratio is measured at start),
  Arm re-arms the generic timers, RISC-V re-arms `timecmp` and replays externally caused `mip`
  bits, MIPS re-arms Count/Compare and replays `Cause.IP`. The MIPS Compare-behind-Count rescue
  (an early interrupt when Compare is programmed at or behind Count) is implemented as the counted
  deviation 02 §7.1 names, until a measurement shows its cause gone.
- `vclock_agency_*` (`accel/tcg/cpu-exec.c`, `system/cpus.c`; system mode, host-derived clock):
  while a plugin is loaded the vCPU evaluates virtual-clock deadlines at its own instruction-slice
  boundaries and the iothread does not (`qemu_clock_use_for_deadline(VIRTUAL)` reads false; the
  halt rule lifts the exclusion when every vCPU is parked). This is 02a §6's single evaluator: no
  deadline is evaluated concurrently with execution or inside a session, so nothing can race the
  freeze.
- The timer re-arm bound (`util/qemu-timer.c`): a callback that re-arms its timer at a time not
  strictly later than the one it fired for is deferred to the next pass and named (`lessons.md`
  I3); with a frozen clock this latent upstream defect becomes a hard hang, so it is fixed at the
  source.
- `cpu_plugin_user_det_ticks(cpu)` (`accel/tcg/cpu-exec-common.c`): one counter per process
  (shared by its threads under `clone_lock`), strictly increasing, advancing on every read,
  served by `RDTSC`/`RDTSCP`, `CNTVCT_EL0`/`CNTVCTSS_EL0`/`PMCCNTR_EL0`, `rdcycle`/`rdtime`/
  `rdinstret`; MIPS `RDHWR $2` reads `CP0_Count`, already constant in user mode. This is (5).
- **Measurement** (2): `time_shift_ns` = the sum of every frozen interval in a run (both freezes),
  reported in the stats sidecar beside run and close time; the validator's timer cell compares a
  guest's own clock reads across a dense-excursion region between `wp=0` and `wp=1` and requires
  agreement within the reported shift, and equal counts of timer interrupts (`dmesg`).

Task #520 (interrupts and timers across an excursion) closes with this section: the open question
was how a real interrupt that arrives during a session is neither lost nor fabricated, and the
answer is the pair *stall the evaluation, replay the line*: the timer stays armed and fires once at
the thaw, and a device's line change is logged outside the snapshot and re-applied over the
restore (P5). Nothing is synthesised.

### 2.7 P7–P9

All new. P7: `qemu_plugin_register_nosplit_sequences` stores the patterns; `translator_loop`, at a
clean block-end decision (`DISAS_TOO_MANY`), checks whether the block's final bytes are a proper
prefix of a pattern and continues through it, extending `max_insns`; where it cannot extend it ends
the block before the sequence's first instruction so the sequence opens the next block whole. P8:
`qemu_plugin_register_vm_shutdown_cb`/`vm_reset_cb` dispatched on a vCPU thread before teardown
with `in_guest_insn`; `qemu_plugin_register_devio_cb` from the block backend with the per-vCPU
doorbell FIFO matched by device token, owner absent when no doorbell was observed. P9: `-seed`
serves `getrandom` and `AT_RANDOM`; `-pid` names the thread group and refuses `fork`; every
non-fixed guest `mmap` is placed by `mmap_find_vma` (guest-driven placement); `tcg_cflags_set_pcrel`
withholds `CF_PCREL` while a plugin is loaded so a block's identity carries its virtual PC.

### 2.8 Inventory: the instrument's public interface

Every `qemu_plugin_*` entry point the plugin calls, upstream's or new. Nothing else crosses the
boundary.

| Entry point | Status | Part | Defined in |
| --- | --- | --- | --- |
| `qemu_plugin_install`, `qemu_plugin_bool_parse`, `qemu_plugin_outs`, `qemu_plugin_num_vcpus` | upstream | entry | — |
| `qemu_plugin_register_vcpu_init_cb`, `_vcpu_tb_trans_cb`, `_vcpu_tb_exec_cb`, `_vcpu_tb_exec_inline_per_vcpu`, `_vcpu_tb_exec_cond_cb`, `_atexit_cb`; `qemu_plugin_scoreboard_*`, `qemu_plugin_u64_*` | upstream | T2, T7 | — |
| `qemu_plugin_tb_n_insns`, `_tb_get_insn`, `_insn_vaddr`, `_insn_size`, `_insn_data`, `_insn_symbol` | upstream | T2 | — |
| `qemu_plugin_insn_facts` | new | P1 | §2.1 |
| `qemu_plugin_register_after_insn_cb` | new | P2 | §2.2 |
| `qemu_plugin_register_vcpu_mem_cb`, `_mem_is_store`, `_mem_size_shift`, `_mem_get_value` | upstream, extended: the value up to 64 bytes, `size = 0` for an address-only operation | P2 | §2.2 |
| `qemu_plugin_cpu_events_set`, `qemu_plugin_drain_cpu_events` | new | P3 | §2.3 |
| `qemu_plugin_priv_level`, `_addr_space_root`, `_paging_enabled`, `_fetchable`, `_vaddr_is_kernel`, `_phys_page`, `_decode_at`, `_walk_mappings` | new | P4 | §2.4 |
| `qemu_plugin_read_memory_vaddr` | upstream (the debug read; Arm PAN exemption added) | P4 | §2.4 |
| `qemu_plugin_get_registers`, `qemu_plugin_read_register` | upstream (the declared regfile is what they enumerate) | P4 | §2.4 |
| `qemu_plugin_spec_begin`, `_spec_set_pc`, `_spec_exec_block`, `_spec_end` | new | P5 | §2.5 |
| `qemu_plugin_register_nosplit_sequences` | new | P7 | §2.7 |
| `qemu_plugin_register_vm_shutdown_cb`, `_vm_reset_cb`, `_devio_cb` | new | P8 | §2.7 |
| `QEMU_PLUGIN_VERSION` | bumped once | — | `qemu-plugin.h` |

The internal functions behind them are those §2.1–§2.7 name; the per-target sites are §5.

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
  build step runs `tools/vocab_check.py` (new), which diffs every target's `insn-facts-words.tsv`
  against the table and exits non-zero on a missing row (CLAUDE.md: a check without a subject must
  fail — the script also fails when a words file is missing).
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

- `refresh(vcpu)` (03 T4): the debug read of `len(START)` bytes at each latched vaddr through
  `qemu_plugin_read_memory_vaddr`; `gated` as defined. Called from `apply(AS_CHANGE)`, at vCPU
  start, and at the vCPU's next `tick` when its `refresh_owed` flag is set — T7 sets the flag on
  every vCPU at each latch change, so the read always runs on the owning vCPU through its own live
  context, with no cross-vCPU call.
- `apply(vcpu, const Event *e)`: the per-type arms of 03 T4.apply, in that order, each one block
  of code. `EXC_ENTER` with `faults=0` and `INT_ENTER` with `interrupts=0` set `Exclusion`.
- `return_to_user(vcpu, sp, target_pc)`: 03's four steps; `by_entry` is a hash map keyed by
  `(space, sp)`.
- `mint_thread(vcpu, space) → Thread*`: `next_id++`; `qemu_plugin_get_registers` /
  `qemu_plugin_read_register` over the declared regfile → `emit::regfile(thread, full)`.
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
  `(vaddr, size, perms, ppage?)` leaves, from `walk_mappings` at the segment's open. It is a
  snapshot of the guest's live state at that instant — the plugin keeps no mapping table of its own
  and resets nothing between segments — so every page valid at the open is in it regardless of when
  it was mapped, and each segment's member stands alone.
- Field ids as `format` §5.1, branch singletons in the low range (tester (a)).

### 3.11 T9 writer (`champsim_tracer_writer.cc`)

- One writer thread per segment; a bounded SPSC queue of buffers; `write(member, buf)` blocks when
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

### 4.1 Verification sources

The six external sources (gem5, PIN, Spike, LLVM, Capstone, the golden tracer), what each
vouches for, the conflict rule and the template checklist are in `validation.md`. They are
**offline, reference-only**: never part of the tracer, its build, or a trace run (validation.md
§0). The build gates below are internal.

### 4.2 The instruments

Each milestone's check is named with it in §7. The instruments, all rebuilt (T11):

- **Build gates:** `tools/vocab_check.py` (every stated word has a row); the plugin API version
  check (`QEMU_PLUGIN_VERSION` as declared by the plugin equals the base's).
- **`cst_decode`** (new, from `format.rst` Part I step by step, with planned changes (f)–(k)):
  objdump-style text and a machine-readable `--format=tsv` for the validator; `--verify-branch` cross-checks each
  entry's outcome against the entry where its context resumes. **`cst_audit`** (new): byte budget
  by section, rolling up to 100 %. **`cst_visualize`** (new): the metrics of the golden's
  `visualizer.rst`. **`cst_attach`** (new): writes the marker sequence into a program at its entry.
- **`cst_referee.py`** (new, offline): LLVM MC and Capstone, through their Python bindings, over a trace's recorded bytes,
  scoring opcode class, register sets and access rows against the trace (01 §3.11); the per-ISA
  Capstone defects `qemu_modifications.rst` lists are its workarounds.
- **Validator** (new, `validator/`): the seed-driven generator and checks of the golden's
  `validator.rst`, written to 02: correct-path attribution, memop counts, branch outcome
  consistency, REP/MOPS one entry per iteration (02 §1.4), metaflags reconstruction, multi-thread
  isolation, SMC revisions, SimPoint per-region identity (02 §8.3), determinism (two seeded
  single-vCPU runs byte-identical, wrong path included, 02 §9.5), and the system-mode cells below.
- **System-mode cells:** a marked guest process under each `*-softmmu` target: content gate,
  thread naming across `clone`/`exec`/signals, fault continuations, `interrupts=0/1`, devio
  owners, wrong path from kernel blocks, `fetchable` stops, timer agreement after excursions
  (02 §7.1: the guest's own clock reads before and after a dense-excursion region agree with
  `wp=0` within the measured shift; no lost tick in `dmesg`).
- **Performance:** 20M instructions in a few minutes per ISA, run and close reported separately
  (01 §3.12), measured at M6 and kept as a regression number.
- **Acceptance against the golden** (01 §1, §3.11): the golden's trace of the same corpus is
  compared offline as a flawed reference; a difference is adjudicated on correctness and, where
  the golden is wrong, recorded in the lessons doc.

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
| `probe_translate` | `get_physical_address` (`excp_helper.c`) | `get_phys_addr` (`ptw.c`) | `get_physical_address` (`cpu_helper.c`) | `get_physical_address` + `page_table_walk` (`tlb_helper.c`) |
| page walk | 4/5-level by `CR4.LA57` | stage-1 by `TCR` | by `satp.MODE` | the walker's `PWSize`/`PWField` layout |
| clock resync | `x86_spec_clock_resync` (TSC lock) | generic timer re-arm | `timecmp` re-arm, `mip` replay | Count/Compare re-arm, `Cause.IP` replay |

---

## 6. Conformance of this layer to 03

| 03 part | §3 / §2 function(s) |
| --- | --- |
| P1 | 2.1 statement entry points, `insn_facts_finish`, `qemu_plugin_insn_facts`, `decode_at` |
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
| T11 | §4, §7 M7 |

---

## 7. Milestones — each one full step, closed with its check

| M | Lands | Check that must fail before and pass after |
| --- | --- | --- |
| M0 | The base (§0.2): the tree outside the two docs directories reset to `fcaf5a461c` (v10.0.8); the build configured per CLAUDE.md; build skeleton: the plugin's files compile to `libchampsim_tracer.so` with `qemu_plugin_install` parsing options and refusing as §3.1; `tools/vocab_check.py`, `tools/sites_check.py` | `git diff fcaf5a461c --stat` shows only `rebuild/docs/`, the tracer docs, the PDFs and the new skeleton; the refusal cells (each bad option string exits non-zero with its cause); the vocab and sites checks each fail on a planted missing row |
| M1 | P1 (`InsnFacts`, statements written at every decode site of all four targets, `decode_at`) + T1 + T2 + the encoder's `template` and header paths (templates only, no body) | a user-mode run of each ISA's corpus produces templates the referee scores; every reachable instruction has a word (no `UNDEFINED` except real undefined encodings) |
| M2 | P2 (`after`, raise delivery, user-mode syscall completion) + T3 correct path + T9 entries/writer + M7's `cst_decode` and `cst_audit` | validator correct-path cells on four ISAs; REP/MOPS one entry per iteration; determinism (two runs identical); `cst_audit` 100 % |
| M3 | P3 + P4 + T4 + T7 markers and gate; system mode: faults, interrupts, threads, spaces, `SYSTEM`, continuations | system cells: marked process traced whole; fault continuation ranges; thread ids stable across a `clone`-heavy guest; `interrupts=0` excludes handlers; PAN read passes |
| M4 | P5 + P6 + T5 + T6 wrong path (user and system), `wpprune`, kernel-block excursions | WP cells: chain stops only by budget or fetch fault (counters for every former host stop read 0); every row of §2.5's containment table (each cell fails with its gate removed); timer agreement cell; `wpdepth` changes nothing on the correct path |
| M5 | T7 windows (`icount`, `symbol`, `simpoint`, marker + schedule), closes (`BUDGET`, `END`, `EXIT`, `SHUTDOWN`, `RESET`, `CEILING`, `IDLE`), T8 static templates, P8 devio | SimPoint region identity; every close reason produced by a cell and read back; `static_templates=1` leaves the body byte-identical; devio owners exact or absent, never positional |
| M6 | Performance (inline tick, arenas), the stats sidecar, docs under `docs/` rewritten in the documentarian voice for the rebuilt tracer | 20M instructions in a few minutes per ISA; the memory limit cell; the doc build |
| M7 | The tools, new (§4, validation.md §4): `cst_decode` and `cst_audit` first (needed by M2), then the validator, `cst_referee.py`, the PIN/Spike/gem5/golden comparison harnesses, `cst_visualize`, `cst_attach` | every trace of M2–M5 decodes and audits; a planted wrong byte in a trace is caught by the decoder's magic/validation checks; the referee scores a corpus and reports its disagreements; the validator's cells each fail on a planted defect before they pass |

M1 and M2 run **one ISA end to end first** — RISC-V, whose decode sites are all decodetree, and
for which Spike and gem5 both exist — so a checked correct-path trace exists before the other
three targets' statements are written; x86-64, AArch64 and MIPS then each repeat M1–M2 against
their own sources, and M3 onward run on all four. M7 starts with M1 and runs beside the plugin
milestones; a tool is landed when its check passes.
Every milestone's close includes the 1-to-1 comparison of `validation.md` §3 against each source
that covers its content; a difference is either a recorded correct choice or a defect to fix
before the milestone closes. Nothing is handed between milestones uncommitted (CLAUDE.md
"land it or lose it").

---

## 8. Decisions this layer makes (derived; each is vetoable)

1. The base of the rebuild is upstream `master`; the QEMU side, the plugin and the tools are all
   written new from Layers 2–3 and `format.rst` (01 §4.5, §4.8). The golden's docs are the only
   golden material read.
2. The rebuilt code lives under the golden's paths (`contrib/plugins/champsim_tracer/` with
   `tools/` and `validator/`), under the file names of §1.1.
3. T1 holds the register map beside the vocabulary (03 T1).
4. The templates are a container member of their own (planned change (f) made concrete), and the
   writer patches ustar sizes at close, so `outfile` must be seekable.
5. The `after` for a branch is delivered at the block exit through the three TCG exit emitters, so
   rule 1 of 03 §0 holds at the instruction without touching every target's branch emitter.
6. The profile block and `warmup_end_trace_insn_idx` are the encoder's sums (03 T9), not captured
   state.
