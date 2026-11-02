# R9a — The QEMU instrument, data-path side

*Layer 2 research dossier. Area: every base-QEMU modification and exposure the fork carries for
observing instructions and their data — classification, dataflow, registers, memory, branches,
decode coverage, register-identity sources, build wiring, determinism of guest-readable values,
and the plugin ABI itself. Wrong-path, time, system-identity and lifecycle families belong to
another researcher and appear here only where a data-path item touches them.*

Tree check (brief §1): `test -d contrib/plugins/champsim_tracer && git rev-parse --abbrev-ref HEAD`
printed `tracer-rebuild`. Golden = branch `champsim-trace` @ `47e954b18e` ("champsim_tracer: record
golden-fix wave 4 (543a + R-W1-2 closed, row 554)"). Upstream base = merge-base `7c949c53e9`
("Update version for the v10.0.0 release", 2025-04-22). No local `master` exists; `origin/master`
is upstream QEMU (it does not contain `include/qemu/qemu-plugin.h`; upstream moved it to
`include/plugins/qemu-plugin.h` in `cab15547f1`). Every data-path file named below is identical
between `champsim-trace` and `tracer-rebuild` (`git diff --stat champsim-trace tracer-rebuild` over
`qemu_modifications.rst`, `qemu-plugin.h`, `insn-dataflow.h` printed nothing), so file:line
receipts read the working tree.

Inventory method (brief area §1). `git diff origin/master...champsim-trace --stat -- . ':!contrib/plugins'`
lists 671 files, but the fork carries upstream stable backports (avocado removal, ui/, vnc …), so the
raw list over-counts. The fork's own set was taken as the intersection of that net diff with the
files touched by fork-authored commits (`--author` Maccoy Merrell / maccoymerrell / copilot): 219
non-test, non-doc files. Files fork commits touched whose net diff is now ZERO: `disas/capstone.c`,
`include/disas/capstone.h`, `include/disas/disas.h`, `include/disas/dis-asm.h`,
`subprojects/capstone.wrap` (and the other wraps), `target/mips/tcg/system/cst_witness.c`, two
stray binaries (`build_wptrace/libwptrace.so`, `wptrace_out.bin`). That zero is the Capstone
retirement (`053215a43a`, §5.3).

---

## 1. REALITY — what a real processor physically produces on the data path

The intent's facts are all things a real core *produces at a moment*. The moment matters because the
instrument (QEMU) exposes each fact at a moment of its own, and the two do not always coincide.

### 1.1 Common to all four ISAs

| Fact (01 §0) | Where a real core produces it | Moment |
| --- | --- | --- |
| Instruction identity / opcode | decode | fetch→decode, before execution |
| Source registers | rename/dispatch reads the architectural names | decode (names), issue (values) |
| Destination registers | rename allocates; writeback produces value | decode (names), writeback/retire (values) |
| Memory access: address | AGU, from the address-source registers | execute, per access |
| Memory access: size, direction | decode (static) — but count can be dynamic (REP, MOPS, vector `vl`, fault-only-first) | decode / execute |
| Memory access: value | load: when the access completes; store: data operand at commit | execute / commit |
| Intra-instruction dependencies | per-µop: which inputs feed the address, which feed the data, which feed each destination | decode (structure), execute (values) |
| Vector lanes / memop→lane | element size, active lanes (vl, predicate, mask), which element each access fills/drains | decode (shape), execute (active set) |
| Branch direction + target | branch unit resolves condition and target | execute; recorded at retire |
| Atomicity / ordering | decode (LOCK, LL/SC, LSE, AMO) | decode |
| Exceptions / partial completion | an access can fault mid-instruction; interruptible instructions (REP, MOPS) retire per iteration | execute |

### 1.2 Per-ISA hard cases (QEMU's target code read as the model)

**x86_64**
- Arithmetic flags are architecturally written by every ALU op; QEMU keeps them *lazily* in
  `CC_OP/CC_SRC/CC_DST/CC_SRC2` (`target/i386/cpu.h:1489` `CC_OP_DYNAMIC`) and materialises
  `EFLAGS` only at sync points. That is an emulation shortcut, not reality — maintainer, 2026-07-28:
  *"fix x86 flag computation to not be lazy. The regs exist even if not consumed, the reg dst is
  there, you are describing a QEMU optimization behavior, not reality."*
  (memory_archive `project_behavioral_oracle.md`).
- `REP`-prefixed string ops are interruptible: each iteration is architecturally a retirement that
  updates `rCX/rSI/rDI` and performs 1–2 accesses (maintainer 2026-10-28, AC-22: *"a real processor
  treats REP (and Arm MOPS) as interruptible, so the register file changes per iteration"* —
  `project_rulings_2026_10_28.md`).
- Segment overrides (`%fs:`/`%gs:`) are address inputs (linear = seg.base + base + index·scale + disp).
- RIP-relative addressing: the PC is an input whose value the displacement already carries.
- LOCK RMW is one atomic load+store; `CMPXCHG*`, `XCHG m` are implicitly locked.
- `FXSAVE/XSAVE/XRSTOR` move a whole state area (up to ~100 accesses) inside one instruction.
- `ENTER` with nesting level ≥ 17 performs > 16 accesses (insn-dataflow.h:167-172).
- TCG implements no EVEX/AVX-512 (no `evex` anywhere in `target/i386/tcg/decode-new.c.inc`), so the
  widest x86 vector access QEMU executes is 256-bit VEX, though `ZMMReg` storage is 512-bit
  (`target/i386/cpu.h:1531`).
- `CMOV` reads its destination (a 32-bit `cmov` writes it even when false — zero-extension).

**aarch64**
- `NZCV` are four separate words in QEMU and `ZF` is stored inverted ("Z set if zero",
  `target/arm/cpu.h:311`).
- SVE vector length up to `ARM_MAX_VQ`=16 × 128 bits = 256 bytes (`target/arm/cpu.h:175`);
  predication decides active lanes at execution.
- FEAT_MOPS `SET*/CPY*` triples move a register-sized byte count with no architectural iteration;
  `DC ZVA` zeroes a `DCZID_EL0.BS`-sized block (512 B under qemu-aarch64, 64 B under `-cpu max`
  system, qemu_modifications.rst:2196-2202).
- Structure loads `LD2/3/4` de-interleave one contiguous region into several registers' lanes.
- Writeback addressing, `LDP/STP` (two accesses), LSE atomics, exclusives, `XZR`/`SP` sharing
  encoding 31.

**riscv64**
- `x0` is hard-wired zero (lowers to no op at all).
- RVV: `vl`, `vtype`, `vstart`, mask `v0`, tail/mask agnostic policy decide which lanes are touched
  at execution; VLEN up to `RV_VLEN_MAX`=1024 bits (`target/riscv/cpu.h:173`), LMUL groups up to 8
  registers; fault-only-first loads have a dynamic access count.
- `CBO.ZERO` zeroes a `cboz_blocksize` block in a helper; `LR/SC`, AMOs, Zacas.
- `fflags` accumulates (sticky) — a documented modelling limit (01 §3.10).

**mipsel**
- Delay slots: a branch's transfer happens after the slot executes; branch-likely annuls the slot
  when not taken (`MIPS_HFLAG_BL`, `target/mips/cpu.h:1173`; `translate.c:1500,1515`).
- `HI/LO`, FR=0/1 FPU register pairing (QEMU gives every FPR its own slot in both modes and emulates
  aliasing by redirection — `project_behavioral_oracle.md` "THREE OF MY BRIEFING CLAIMS WERE FALSE" #3).
- `LWL/LWR/SWL/SWR` merge partial words (old destination is an input; SWL/SWR write up to 4 bytes at
  4 addresses).
- MSA vectors, LL/SC, conditional moves.

## 2. INTENT — which facts Layer 1 requires here, and for whom

All for the consumer of 01 §2: a microarchitectural simulator (cache, branch predictor, prefetcher,
value predictor, OoO) reading commit-order records.

| Fact | Layer 1 receipt |
| --- | --- |
| opcode (portable generic word), register sets, per-access provenance, fold notes — read from QEMU's own decode, zero second decoder | 01 §0, §3.1, §4.2, non-negotiable 2 |
| every reachable instruction classified; probe fault never proof of non-reachability | 01 §0, §4.3, non-negotiable 5 |
| EA always; value with data capture; size always; addresses/sizes even when the value is too wide | 01 §3.3 |
| synthesized EA for prefetch, addressed cache-line ops, TLB shootdowns | 01 §3.3 |
| REP / FEAT_MOPS rendered one access per body entry (1-insn self-loop) | 01 §3.3; maintainer 2026-10-28 design invariant |
| intra-instruction dependencies; generic register IDs that share an ID exactly when ordering is right | 01 §3.4 |
| the four-class dynamic lane-mask model (src/dst/load/store); kind says where to read | 01 §3.4 |
| refiner precision justified only by a real CPU optimization | 01 §3.4 |
| resolved branch direction + target on every branch-terminated block, CP and WP | 01 §3.5 |
| never fabricate; unobserved = absent/unresolved | 01 §4.7 |
| no information loss; no pessimistic discount for a real edge | 01 §4.6, non-negotiable 8 |
| deliberate bounds: 512 slots, 64-byte values, 255 register IDs, MO_128 read-back | 01 §3.10 |
| determinism: guest-readable values pinned (ASLR, randomness, identity, scheduling, environment, cycle/time reads) | 01 §3.9 |
| derivation in the translators is the violation the rebuild exists to remove | 01 §4.2 |
| the plugin interface changes where that simplifies the plugin side | 01 §4.5; maintainer 2026-11-01T22:42:04Z |

The boundary this area must respect (maintainer, 2026-09-24, `project_intended_architecture.md`,
near-verbatim): *"This was meant to be achieved in TWO PARTS: (1) a speculative execution extension
of base QEMU, and (2) widening the plugin window to properly classify each instruction. A further
extension was supposed to be simple: EXPOSE THE EMULATION STEPS THEMSELVES TO THE PLUGIN, and the
plugin determines the instruction's memops, regops, etc. — all instruction information from its
behavior itself, rather than static decode tables or Capstone."* The memory file's own reading:
*"Derivation inside QEMU's translators — the insn-dataflow statement layer, per-target statement
calls, helper notes, fan pools — is on the WRONG side of the boundary."* 01 §3.1 and §4.2 carry both
halves: classification is read from QEMU's decode rules through the dataflow ABI, and derivation in
the translators is the violation. §8 below names exactly where the golden sits on each side.

## 3. CORRECTNESS and ACCURACY — what makes a data-path fact right or wrong

A fact is wrong when it is:

1. **The wrong fact.** A disassembler's operand list instead of the machine's behaviour (the
   Capstone era: every defect was "Capstone right about the name and wrong about the behaviour",
   `project_behavioral_oracle.md`). A QEMU *representation* fact instead of an architectural one
   (x86 `cc_src` written ≠ "ZF written"; a TCG partial-write merge read ≠ an architectural read,
   insn-dataflow.h:1032-1043; the TB-exit `pc` write charged to a NOP, insn-dataflow.h:1103-1107).
   A pointer named as the producer of a loaded datum (insn-dataflow.h:63-70, `e9a9ca7004`).
2. **The wrong moment.** A destination value read after a later instruction overwrote it; a branch
   outcome read from a successor PC that coincides with the fall-through (golden 543a, `59f8101261`);
   EFLAGS read before `cc_op` was flushed (§5.7).
3. **The wrong extent.** One row for 64 de-interleaved accesses, or 64 rows for one architectural
   access (`insn_dataflow_note_split_access`, insn-dataflow.h:1231-1262); a REP collapsed to one entry
   or split by QEMU's 65 536-iteration chunking; a MOPS step reported per byte (4096 accesses for a
   page) instead of per architectural access.
4. **Fabricated.** A store attributed to an instruction whose template says it cannot store (`DC ZVA`
   classified as vector logic, qemu_modifications.rst:2205-2211); a hard-coded `taken=true` for
   coincident-edge branches (`59f8101261` message: *"A prior 'fix' that hardcoded taken=true for this
   shape was a fabrication"*); a constant zero served for a wrong-path RNG read
   (`target/riscv/csr.c:5577-5588`, WP family).
5. **Guessed.** A lane chosen at translation for a register-selected element (the
   `INSN_DF_VEC_REFUSE_DYNAMIC` refusal exists to stop this, insn-dataflow.h:616-631).
6. **Stale.** A cached translation answering for a later one (`plugin_df` guard,
   `plugins/api.c:286-293`); a translation minted under one virtual mapping answering for another
   (CF_PCREL, §5.9).
7. **Lost.** A truncated register set passed off as whole (the refuse-don't-truncate rule,
   qemu-plugin-dataflow.h:25-37); helper-internal bulk accesses invisible to plugins (§5.6); a value
   wider than 16 bytes (`plugins/api.c:881-896`).

Error direction is asymmetric and was decided once in the golden (insn-dataflow.h:198-215): a false
edge costs scheduling accuracy, a missed edge is unsound. 01 §3.4 sharpens it: *"a false dependency
edge costs a consumer as much as a missing one"* for register-ID sharing — so the pessimistic
fallbacks the golden uses (§5.1, "unsourced → whole read set") are admissible only as declared
coarse answers, never as a silent substitute for a real edge (01 §4.6).

Hard cases the design must name explicitly: x86 lazy flags; MIPS delay slot and branch-likely
annulment; coincident-edge conditional branches; REP/MOPS per-iteration retirement; CF_PARALLEL
atomics lowered to helpers; state-area helpers (FXSAVE/XSAVE); prefetch / cache-maintenance with no
access; partial-register merges; RVV/SVE dynamic active lanes and fault-only-first; values wider than
MO_128; MIPS `$zero`/RISC-V `x0`; MIPS FR=0 pairing.

## 4. THE INSTRUMENT — what QEMU knows, and at which moment

### 4.1 The moments, as QEMU's plugin layer actually offers them

| Moment | What a plugin can learn there today | Receipt |
| --- | --- | --- |
| **Translation** (per TB, inside `translator_loop`) | bytes, vaddr, length (upstream); the fork's dataflow result for each insn — reads/writes/kills, provenance, env fields, memop rows + address/data provenance, memop→register datum, synthetic EAs, rule name + generic word, immediates, atomicity, transfer shape, vector shape/lane kind, self-loop unit (`qemu-plugin-dataflow.h:126-517`); static branch target (`qemu_plugin_insn_branch_target_pc`) | `accel/tcg/translator.c:422-431` (`insn_dataflow_insn_begin` before `translate_insn` :454), `:552` (`insn_dataflow_block_stop` before `tb_stop` :554), `:589-590` (`insn_dataflow_extract` then `plugin_gen_tb_end` → tb_trans callback); readable only while that translation is current (`plugins/api.c:279-293`) |
| **Before each instruction executes** | insn-exec callbacks (with `QEMU_PLUGIN_CB_R_REGS` a plugin may read registers = the state *before* this insn = the state *after* the previous insn) | `accel/tcg/plugin-gen.c:351-360` (`PLUGIN_GEN_FROM_INSN`) |
| **During execution, per access** | mem callback after each guest access with vaddr, size, direction and value ≤ 16 bytes | `plugins/api.c:854-896` (>MO_128 → `QEMU_PLUGIN_MEM_VALUE_INVALID`, a fork change from upstream's assert, `764fcc1d269`) |
| **After an instruction / at its retirement** | **nothing.** `PLUGIN_GEN_AFTER_INSN` injects no plugin callback — it only disables the memory helper (`accel/tcg/plugin-gen.c:335-340`); and for an instruction that ends the TB it sits after the exit, i.e. it is dead code. Upstream says so at `accel/tcg/translator.c:457-458`: *"We can't instrument after instructions that change control flow although this only really affects post-load operations."* (Emilio G. Cota, `6ba6f818217`, 2018) | as cited |
| **At TB exit** | nothing direct; the next TB's tb-exec callback is the first point after | `architecture.rst:884-889` |
| **Runtime outside TCG** | fork-added per-vCPU "last value" fields written by helpers / translated arms: `plugin_rep_*` (REP/MOPS accounting, `include/hw/core/cpu.h:704-788`), `plugin_cond_branch_pc/_taken` (`cpu.h:804-816`) — read by the plugin at the NEXT dispatch | `contrib/plugins/champsim_tracer/champsim_tracer.cc:9786-9801` |

### 4.2 Reality facts with NO exposure, or only a LATE one

The single biggest instrument gap is the post-control-flow gap, `accel/tcg/translator.c:457`. Every
fact that a real core produces at an instruction's writeback/retirement, and that QEMU knows only
after the instruction's ops have run, is unobservable until the *next* instrumentation point:

| # | Reality fact | When reality produces it | When QEMU exposes it today | Gap receipt |
| --- | --- | --- | --- | --- |
| G1 | Branch resolved direction | execute | not at all as an event; inferred at the successor TB from the successor PC; since v25 a per-vCPU single-slot stamp (`translator_plugin_cond_branch`, `accel/tcg/translator.c:38-52`) set before the arm's `goto_tb`, read at the next dispatch and re-stamped by any later branch — including a wrong-path excursion (`champsim_tracer.cc:9793-9799`) | `translator.c:457`; `architecture.rst:884-889`; golden 543a (`59f8101261`) |
| G2 | Branch resolved target (indirect) | execute | only as the next TB's start PC | same |
| G3 | Destination register VALUES of insn i | writeback | read at insn i+1's pre-exec callback; for a TB's tail insn only at the next TB ("the one capture the per-insn hooks cannot reach", `architecture.rst:864-867`); a WP fragment's tail falls back to a live post-fragment read (`architecture.rst:591-596`) | `translator.c:457`, `plugin-gen.c:335-340` |
| G4 | Architectural EFLAGS (x86) | every ALU op | lazily, only at QEMU sync points; plugin reads were stale until two fork fixes (§5.7) | `target/i386/gdbstub.c:160-185` (fork comment) |
| G5 | Per-iteration REP/MOPS retirement (iteration count, completion, register values) | each iteration | fork fields written at execution, read at next dispatch; per-iteration register values required by AC-22 have no per-iteration hook | `cpu.h:704-788`, `champsim_tracer.cc:9786-9791` |
| G6 | Accesses a helper performs through a host pointer (MOPS, DC ZVA, PPC DCBZ) | execute | invisible upstream; the fork emits explicit callbacks (§5.6) | qemu_modifications.rst:2145-2165 |
| G7 | Static memop shape of helper-internal / CF_PARALLEL accesses | decode | no op in the stream → no row; the fork states them at the decode site (§5.1) | insn-dataflow.h:1276-1372 |
| G8 | EA of a prefetch / cache-maintenance op (no access) | AGU | no access, no op; components stated at translation, value must be reconstructed from register reads at pre-exec | insn-dataflow.h:1283-1322 |
| G9 | Which static memop row a runtime access is | execute | positional only — `qemu_plugin_meminfo_t` carries no row index, so the plugin matches callbacks to rows by order | `qemu-plugin-dataflow.h:265-287` (rows "in the order the instruction performs them") |
| G10 | Value of an access wider than 16 bytes | execute | not exposed (`plugins/api.c:881-896`); SVE up to 256 B, RVV groups up to 1 KiB | 01 §3.10 (deliberate bound) |
| G11 | Active vector lanes (vl, vstart, predicate/mask), fault-only-first count | execute | only by reading registers; the lane *kind* is a translation statement | insn-dataflow.h:575-631 |
| G12 | Lane / element selector held in a register | execute | refused (`INSN_DF_VEC_REFUSE_DYNAMIC`) — honest, but absent | insn-dataflow.h:616-631 |
| G13 | Instruction identity for x86 `multi0F` group, 3DNow, RSM, UD, and for MIPS microMIPS / nanoMIPS / MIPS16e / MXU / Octeon / R6 / vendor decoders | decode | no rule and/or no generic word stated (agent census, §5.1) | `target/i386/tcg/insn-df-words.tsv:27,468`; zero statements in `target/mips/tcg/micromips_translate.c.inc`, `nanomips_translate.c.inc`, `mips16e_translate.c.inc`, `mxu_translate.c` |

The maintainer named G1–G3 as the design problem (2026-11-02T00:53:20Z, L2_DIRECTIONS §"What Layer 2
must do" item 3): *"the plugin doesn't immediately capture important details, and instead must defer
to the next translation block grabbed by QEMU. Clearly that causes issues, so a rework to create new
QEMU interfaces that make this easier should be assessed."* And 2026-11-01T22:42:04Z: *"the data
capture will likely require modifications to QEMU's exposed plugin interface - that clearly
simplifies what we do plugin side once implemented."*

**Constraint the design must satisfy (derived, not a block structure):** each fact in G1–G5 must be
taken at the instruction it belongs to, by a QEMU exposure that fires at that instruction's
retirement (or carries the instruction's identity with the value), so that no consumer reads a
single-slot "last value" field whose writer may since have been another instruction, another TB,
or a wrong-path excursion. The stamp-and-latch pattern (`plugin_cond_branch_*`, `plugin_rep_*`) is
evidence that QEMU *can* produce these facts at the right moment; what it lacks is delivery at that
moment.

## 5. INVENTORY — every data-path modification, reconciled across the three sources

Columns per item: **Exposes/changes · Moment · Reality fact observed · Why (introducing commit) ·
Upstream defect? · Known problems.** "Doc" = `contrib/plugins/champsim_tracer/docs/qemu_modifications.rst`;
"hdr" = `include/qemu/qemu-plugin.h`; "df.h" = `include/exec/insn-dataflow.h`; "dfabi.h" =
`include/qemu/qemu-plugin-dataflow.h`.

Reconciliation summary first, because it is the finding: **the three sources disagree.** The doc
documents a removed Capstone surface as live (§5.3), states `QEMU_PLUGIN_VERSION = 12` (doc:16, :313)
while the constant is 25 (hdr:271), and has **no section at all for the largest data-path
modification — the dataflow statement ABI** (dfabi.h, df.h, the decodetree `!word=` emission, the
per-target statements, the helper-usage tables). It covers only four satellites of it (doc:2684
`insn_df` scratch, :2726 `InsnDataflow::fields`, :2741 `x86_state_area_accesses`, :2757
`insn_dataflow_note_helper_rmw`). `extending.rst:29` sends readers to qemu_modifications for the
dataflow header, which is not there; `extending.rst:166` shows `insn_dataflow_set_opcode(ctx,
"vec.aes.enc")`, a function that exists nowhere in the tree (grep: only that .rst line). The
behavioural oracle (`accel/tcg/oracle.c`, 2165 lines, `meson_options.txt` `oracle`) is in no doc.
The header changelog omits 26 fork APIs (§6).

### 5.1 The dataflow statement ABI and its reader (the classification instrument)

- **Exposes.** Per instruction of the translation in progress (`dfabi.h:126-517`): register read /
  write / kill sets as bitmaps over a provenance namespace (TCG globals by name, interned CPUArchState
  byte ranges, three atoms ZERO/IMM/CONST, and a memop-datum block); per-write provenance; env fields
  with direction and provenance; memop rows (dir, size) in program order with per-access address and
  data provenance and the register each access fills/drains (`memop_datum`); synthetic EAs (≤4 parts
  with shift/extend, displacement); decode rule name, generic word, `undecoded`; immediates with role;
  status (incomplete reasons, atomic property, transfer shape STATIC/COMPUTED/MULTI, vec element size,
  operand size, lane kind/lane/refusals, self-loop unit). Handshake `qemu_plugin_dataflow_abi_ok`
  (`plugins/api.c:320-375`), `QEMU_PLUGIN_DATAFLOW_VERSION 8` (dfabi.h:74).
- **Reader.** `accel/tcg/insn-dataflow.c` (2913 lines) walks the ops between `insn_start` markers
  before `tcg_optimize` (`translator.c:583-589`): "every TCG op declares how many of its arguments are
  outputs and how many are inputs, and a temp that is TEMP_GLOBAL based on tcg_env is a guest register"
  (df.h:5-11). This half is a genuine *exposure of the emulation steps*.
- **Statements.** Where no op carries a fact, the decode site states it: 28 statement verbs + 3
  lifecycle calls (df.h:986-1471). Call-site census (agent count of `insn_dataflow_*(` excluding
  comments): i386 125, arm 121, riscv 77, mips 55 (+35 `insn_df_mips_ident()` sites), plus generic
  `tcg/tcg-op-gvec.c:62-96` (26 uses). Rule names are emitted by `scripts/decodetree.py:634-636`
  after a `trans_` accepts (validated `!word=` at :55-81, :1106-1116); x86's new decoder states
  `decode.e.rule`/`decode.e.word` once (`target/i386/tcg/decode-new.c.inc:3482-3483`) from
  `insn-df-words.tsv` (469 lines, generated into `.h.inc` by `scripts/insn-df-words.py`); MIPS's
  hand-written decoder gets idents from `scripts/mips-df-ident.py` + `target/mips/tcg/insn-df-words.tsv`
  (619 lines). Generic vocabulary: `include/exec/insn-dataflow-words.h`, 69 hand-written
  `INSN_DF_WORD_*`; plugin join `champsim_tracer_vocabulary.cc`. Helper-pointer directions:
  `target/i386/tcg/insn-df-helper-usage.tsv` (607 lines), `target/arm/tcg/insn-df-helper-usage.tsv`
  (645), joined by `insn_dataflow_declare_helper_usage` which `exit(1)`s on a gap or dead row
  (`insn-dataflow.c:2405-2482`); RISC-V and MIPS have none.
- **Moment.** Translation only (`translator.c:430, 552, 589`), readable only during that translation's
  tb_trans callback (`plugins/api.c:279-293`).
- **Reality observed.** Static register identity of every read/write including reads a decoder misses
  (CMOV preserves its destination) and inert writes (`movcond`) a state diff cannot see
  (`project_behavioral_oracle.md` "THE HEADLINE PROPERTY"); per-access address vs data dependency;
  memop→lane datum; atomicity; vector shape.
- **Why.** `f25f8af675` (2026-08-09) *"Capstone tells us which registers an instruction reads and
  writes. It is wrong often enough that the boundary in disas/capstone.c carries a growing set of
  per-defect repairs … Repairing instances does not converge. QEMU already knows the answer."*
  Clean rewrite `83aafea3cf` (2026-09-15) *"derive an instruction's register reads and writes from the
  ops it emitted"* (reads ops "before any optimisation pass… dead-store elimination is entitled to
  delete an architecturally real write"); ABI `375ccacbe7` (2026-09-16) — an array-size change once
  "moved every field after it… wrong data that looked like data", hence: no bitmap inside a struct,
  structs versioned by size and append-only, sets refused rather than truncated (dfabi.h:11-48).
  DATAFLOW_VERSION bumps: 2 `1dacb5d3ce` gvec operand extent; 3 `36f46856b7` EA carries its scale;
  4 `cdb647c18c` lane kind; 5 `594fe6e8b0` self-loop unit; 6 `e9a9ca7004` loaded value is not the
  pointer; 7 `4e13027832` FXSAVE/XSAVE accesses; 8 `d3a353b188` LD2-4/ST2-4, DC ZVA, CBO.ZERO, RVV
  element accesses + `memop_datum`.
- **Upstream defect?** No — new exposure.
- **Known problems.**
  1. **The handshake is never called.** `qemu_plugin_dataflow_abi_ok` has zero callers in
     `contrib/plugins/` (grep), though dfabi.h:92-93 says *"Nothing else in this header is safe to call
     otherwise."* The ABI's own protection against the failure it was built to prevent is inert.
  2. **ABI change without a DATAFLOW_VERSION bump:** `6a9a9e7ace` (2026-09-24) added
     `QEMU_PLUGIN_DF_EA_EXT_BITOFF` (dfabi.h:341) to the v8 ABI without bumping; it is also missing
     from the `QEMU_BUILD_BUG_ON` binding list (`plugins/api.c:330-367` binds NONE/UXTW/SXTW only).
  3. **DATAFLOW_VERSION 1 names two ABIs:** `f25f8af675`'s seed header and `375ccacbe7`'s rewrite
     both start at 1 (`83aafea3cf` deleted the first).
  4. **Zero-consumer exports:** `qemu_plugin_insn_reg_kills` has 0 callers (grep); the earlier
     archive note listing four zero-caller functions (`project_behavioral_oracle.md`, 2026-08-22) is
     now true only of `reg_kills` and `abi_ok`.
  5. **Zero-producer channels:** `insn_df_const()` has no call site (df.h:855-868 admits it), so
     `QEMU_PLUGIN_DF_ATOM_CONST` cannot fire.
  6. **Stale comments:** df.h:23-24 "The five verbs at the bottom of this file" (there are 28; the
     five date from `31764563b2`); df.h:1158-1164 "NO DECODE SITE REFUSES TODAY" is false —
     `insn_dataflow_refuse()` is called at `decode-new.c.inc:718`, `translate-a64.c:4491,4531`,
     `trans_rvv.c.inc:806`, `trans_rvzicbo.c.inc:119`.
  7. **A silent truncation inside the refuse-don't-truncate layer:** `insn_dataflow_note_immediate`
     drops the 5th immediate with no flag or counter (`insn-dataflow.c:1792-1794`, `INSN_DF_MAX_IMM 4`
     df.h:196).
  8. **Coverage holes (G13):** x86 `multi0F` (0F 00/01/1A/1B/C7), 3DNow, RSM, UD state no word
     (`insn-df-words.tsv:27,468`); MIPS microMIPS, nanoMIPS, MIPS16e, MXU, Octeon, R6, TX79, TXX9,
     VR54xx, Loongson, LCSR translate files carry zero statements and the MIPS decodetree files carry no
     `!word=`. Under 01 §0 ("every instruction reachable in QEMU must be classified") these are owed.
  9. **Ceilings** (df.h): MAX_WRITES 8 (:185, census 0 refusals over 4 ISAs, :150-176), MAX_MEMOPS 16
     (:193, named survivor x86 `ENTER` level 17/51), FIELD_SLOTS 64, FIELDS 16 / WIDE 64 / WIDE_ROWS 256
     (:79, :97-99), FAN_ROWS 1024 (:494), VECOPS 12 (counted), SYNTH_EA 4 (counted). All refuse rather
     than truncate except MAX_IMM.
  10. **Boundary (the decisive one).** The op-walk half is exposure; the statement half — 378+ call
     sites across four translators, two hand-adjudicated helper tables, three generator scripts — is
     *derivation in the translators*, which 01 §4.2 names "the violation the rebuild exists to remove",
     and which the 2026-09-24 ruling places "on the WRONG side of the boundary". The design must
     account for every fact the statements carry (§7.1) without re-importing the per-site statement
     shape by default.

### 5.2 Static branch target — `qemu_plugin_insn_branch_target_pc`

- **Exposes** the translator-resolved absolute target of a direct branch (0 for indirect/non-branch),
  hdr:769-788; recorded via `plugin_gen_record_branch_target` (`include/exec/plugin-gen.h`,
  `accel/tcg/plugin-gen.c`) into `struct qemu_plugin_insn::branch_target_pc`, cleared per insn
  (doc:432-451). Call sites per ISA: doc:461-481.
- **Moment:** translation. **Reality:** the not-taken arm's target of every direct branch — what a
  frontend's BTB/decoder knows statically. **Why:** `9feaade8ec` (2026-05-20) "plugin: surface
  translator-resolved static branch target" — the translator "must produce the value anyway to chain
  translation blocks" and per-ISA immediate encoding (PC-relative, delay-slot accounting, RISC-V
  splits) is already resolved there (doc:18-30). Maintainer ruling 17 (2026-10-28): *"the branch
  target must come from QEMU's exposed branch-target plumbing (built precisely so the other direction
  of every branch is known); the defect is that the plugin failed to use it."*
- **Upstream defect?** No. **Problems:** added at `QEMU_PLUGIN_VERSION 6` without a bump; the bump to 7
  arrived later in a docs commit (`04f3e80029`, "champsim_tracer/docs: document branch-target API and
  true-BB assembly"). Golden bug: WP fall-through taken target computed from the raw immediate instead
  of this API (ruling 17; fixed `4004a2c179`, CP twin `22ffe52bb5`, per `project_rulings_2026_10_28.md`).

### 5.3 The retired Capstone surface (documented as live)

- `053215a43a` (2026-09-17) "disas, plugins, meson: the fork's Capstone additions return to upstream
  form": *"disas/capstone.c and include/disas/capstone.h are byte-identical to upstream again: the 4,315
  lines this fork added … are gone"*; `qemu_plugin_insn_detail` and `qemu_plugin_cap_decode` removed
  "with their version-history line"; `subprojects/capstone.wrap` deleted. `ad93fb6e5f` (same day)
  "plugins: the detail ABI outlived its only producer" removed `qemu_plugin_operand`,
  `qemu_plugin_insn_info`, the `QEMU_PLUGIN_OP_*`/`SYSREG_*` domains (209 lines). Both at
  `QEMU_PLUGIN_VERSION 24` with **no bump**.
- **Stale doc text describing code that no longer exists:** doc:391-421 (`qemu_plugin_operand`
  `segment_id`/`sysreg_class`, `cap_aarch64_sysreg_class`, `cap_riscv_csr_class`); doc:1826-2011
  ("Disassembly and target metadata": the `disas/capstone.c` register-ID map and every
  `cap_fill_*_operands` workaround); doc:2205-2218 (`cap_aarch64_is_block_zero_sysop`,
  `refine_arm64_sysop`); `limitations.rst:814, 854`; `troubleshooting.rst:22-28`;
  `architecture.rst:2715`; doc:2894 ("with the right Capstone dependency" — `contrib/plugins/meson.build`
  has no Capstone; its comment at :136-139 says so). The defects those paragraphs describe now belong to
  the offline referee (`tools/cst_referee.py`, e.g. doc:1870-1882 is accurate on that point).
- **Residue with no consumer:** `include/elf.h` (+48 lines `SHT_ARM_ATTRIBUTES`/`SHT_RISCV_ATTRIBUTES`,
  `Tag_*`) and `linux-user/plugin-api.c` (+1 include) exist to feed
  `contrib/plugins/champsim_tracer/champsim_tracer_elf_attrs.h`, which **no TU includes** (grep). Its
  only purpose was building a Capstone `cs_mode` from the guest ELF (`e4a0468e22` message:
  "the private helpers that build a cs_mode bitmask out of a guest ELF"); its last includer
  `champsim_tracer_capstone_mode.h` was deleted in `c32824defa`. Doc:2127-2140 still claims it detects
  "RVC, RVV, and TSO from the guest ELF rather than guessing". Correctness note for the designer: the ISA
  a run executes is the *CPU model QEMU emulates*, not what the ELF was built for; an ELF-attribute read
  is the wrong source for any trace fact.

### 5.4 Resolved conditional-branch direction — `qemu_plugin_cond_branch_taken` / `_pc` (v25)

- **Exposes** a per-vCPU single slot: the PC of the last instrumented conditional branch and which arm
  ran. `translator_plugin_cond_branch` (`accel/tcg/translator.c:38-60`, decl
  `include/exec/translator.h:300-319`) emits, on each arm, a constant st8 + the branch PC into
  `CPUState::plugin_cond_branch_taken/_pc` (`include/hw/core/cpu.h:823-824`) just before that arm's
  `goto_tb`; getters `plugins/api.c:1691-1699`.
- **Moment:** emitted at translation; acts at execution on the arm that runs (≈ TB exit). The plugin
  reads it at the NEXT dispatch (`champsim_tracer.cc:9793-9801`), before kicking WP because "an
  excursion re-stamps the per-vCPU field as it speculates".
- **Reality:** the branch unit's resolved condition. **Why:** `59f8101261` (2026-10-29), golden defect
  543a: *"a conditional branch whose TAKEN target equals its FALL-THROUGH reaches the same successor PC
  either way, so the plugin's direction classification `taken = (successor_pc != fall_through_pc)` can
  only ever read NOT-TAKEN … There is no honest direction derivable from the PC; it must come from
  QEMU's actual resolved condition outcome (ruling 17) … A prior 'fix' that hardcoded taken=true for
  this shape was a fabrication."* Consumer `572102ab1b`. Version bumped 24→25 with changelog (hdr:251-258).
- **Upstream defect?** No (API gap). **Problems:** coverage — x86 Jcc/JCXZ/LOOPcc
  (`translate.c:2499,2503`), aarch64 CBZ/TBZ/B.cond (`translate-a64.c:1901-1951`), riscv
  (`trans_rvi.c.inc:371,377`), MIPS only the `MIPS_HFLAG_BC` arm (`translate.c:11706,11710`). **Not
  stamped:** MIPS branch-likely (both edges are pc+8 — exactly the coincident shape the API exists for),
  R6 compact branches, all nanoMIPS conditionals. Nothing clears the slot, so hdr:2203-2205 ("Reads zero
  … [when] the last control transfer was not an instrumented conditional branch") is false; consumers
  survive only through the PC match. This is the deferred single-slot shape the maintainer wants
  reworked (§4.2).

### 5.5 REP / MOPS self-loop accounting — `qemu_plugin_rep_*` (six APIs, NO changelog entry)

- **Exposes** `rep_iterations`, `rep_complete`, `rep_reenter`, `rep_chunk_boundary`, `rep_pc`,
  `rep_bytes` (hdr:2035-2163) over `CPUState` fields `cpu.h:761-765, 787-788`. x86 `do_gen_rep`
  (`target/i386/tcg/translate.c:1657-1898`) stores them in generated code at entry, per retired
  iteration (:1797, :1876), on the re-enter exit (:1854-1860) and at `@done` (:1886-1892); FEAT_MOPS:
  `gen_mops_plugin_pc` (`translate-a64.c:5116-5123`) at translation, helpers publish at execution
  (`helper-a64.c:1343-1397`), byte-at-a-time fallbacks accumulate in `plugin_mops_report`
  (`helper-a64.c:1089-1100`); `tlb_vaddr_lookup_flags` (`accel/tcg/cputlb.c:1935-1943`) keeps MMIO
  per-byte.
- **Moment:** execution (written), next dispatch (read, `champsim_tracer.cc:9786-9791`).
- **Reality:** per-iteration retirement of an interruptible instruction, its architectural count from the
  count register itself.
- **Why:** `ffc26a76b8` (2026-07-29) *"REP fan-out counts what the program did, not what QEMU chose"* —
  the count inferred from memops "is a delivery artifact"; *"every can_loop=false REP was billed one
  architectural instruction too many"*; *"cpu_plugin_exec_tb sets CF_SINGLE_STEP, so every wrong-path REP
  was permanently in the one-iteration state"*. `f3f6e985e9` (chunk boundary, BBV parity),
  `7594901a7e` (*"A 4 KiB SETM billed 256, 259, or 4096 entries for identical guest execution"*),
  reshaped by `594fe6e8b0` (unit is a fact of the encoding) and `e1c3e4a238` (MOPS one access per
  iteration as a self-loop, 2026-10-28).
- **Upstream defect, real and unlabelled:** `5a6cb09d0a` (2026-10-28) "target/i386: a single-iteration
  REP leaves past itself on its final iteration" — the upstream trailing pass *"is not architecture: …
  EIP still named the REP and EFLAGS.RF was set… A TF/gdb single-step took one trap too many there,
  -icount counted one instruction too many"*; applied unconditionally (`translate.c:1813-1830`). Neither
  commit nor doc frames it as an upstream bug with a fix path (CLAUDE.md requires that framing).
- **Problems:** six APIs added at `QEMU_PLUGIN_VERSION 13` with no bump and no changelog line; doc:105-107
  omits `rep_bytes`; hdr:2111-2117 and `cpu.h:717-722` still describe the zero-iteration re-entry that
  `5a6cb09d0a` removed. **Golden REP/MOPS contract history (the "not unrolled properly" finding,
  L2_DIRECTIONS item 8):** option-B "one register write, on completion" (ledger #174 cites `3205d7c1cc`, which is NOT an ancestor of the current golden line — champsim-trace was rebuilt from `ff315644d4` in September, `project_rulings_2026_10_28.md`) was
  ruled a BUG by the maintainer 2026-10-28 (AC-22: *"EACH ITERATION must be recorded"*) and fixed in the
  golden by `30e2246c0e` (per-iteration REP/MOPS regs), `6217ac7b98` (WP REP iteration-1 loss),
  `e1c3e4a238` (MOPS per access), `5a6cb09d0a` (trailing pass) — all listed as LANDED in
  `project_rulings_2026_10_28.md`, all ancestors of `47e954b18e` (wave 2, pushed in waves 3/4). The
  design invariant (same file): *"REP and Arm MOPS 'unrolling' is done by treating the instruction as ITS
  OWN BASIC BLOCK … every iteration/chunk is one ENTRY of that single-instruction block … NEVER the same
  PC more than once inside a block, NEVER a block whose length varies with the iteration count."* The
  instrument fact behind it: per-iteration register values exist only because x86 REP and MOPS publish a
  count; there is no per-iteration *retirement* hook (G5).

### 5.6 Bulk-memory instrumentation (helpers that bypass the instrumented path)

- **Exposes** explicit `qemu_plugin_vcpu_mem_cb` pieces (naturally aligned, ≤16 B) for transfers a
  helper makes through a host pointer: aarch64 `arm_plugin_bulk_mem_cb` (`helper-a64.c:1256-1310`,
  sites 1705, 1759, 2211, 2216, 2345, 2351; `dc_zva` 1525); PPC `ppc_plugin_block_zero_cb`
  (`target/ppc/mem_helper.c:304, 378`). Decode-side counts so the template can declare every access:
  `a64_note_zva_stores` (`translate-a64.c:4472-4500`), `note_cbo_zero_stores`
  (`trans_rvzicbo.c.inc:106-129`) from `d3a353b188`.
- **Moment:** execution, inside the helper. **Reality:** every byte a `memset`/`memcpy`/`DC ZVA` really
  moves.
- **Why / upstream defect (stated):** `9ec96a86b3` (2026-07-26) *"The defect is upstream, not
  fork-specific: probe_access()… check_mem_cbs=true… tlb_vaddr_to_host() passes false… in user mode it
  is a bare g2h()"*; measured perlbench `__memmove_mops` 0 CP accesses. glibc dispatches memcpy/memset to
  MOPS under `-cpu max` (doc:2161-2165). `25c9c41cb7` DC ZVA; `3cd2b94708` PPC DCBZ.
- **Related correct-path visibility fix:** user-mode `probe_access` answers NULL under memory callbacks
  (`accel/tcg/user-exec.c:961-972`), `c9d01eb874` (2026-09-24): *"correct path carried no memops at all
  for FXSAVE… XRSTOR"* (doc:1319 calls it an upstream defect). The rest of doc:1232-1530 (spec redirect,
  `tlb_vaddr_to_host` under spec mode, `atomic_mmu_lookup` shadow, sigsegv/sigbus) is WP containment, not
  data visibility; doc:1389-1402 mixes the two in one paragraph.
- **Problems:** doc:2205-2218 is stale Capstone narrative; doc:2241-2247 ("3840 stores for a 64 KiB
  memset… 512 slots") predates `e1c3e4a238`'s one-access-per-entry shape (unverified whether still
  reachable). PPC is not a target ISA: ruling 9 (2026-10-28) *"PowerPC DCBZ hook dropped: CONFIRMED"*,
  yet the golden still carries `target/ppc/mem_helper.c:304` and `tests/tcg/ppc64/dcbz-instrumentation.c`
  — drop in the rebuild.

### 5.7 x86 lazy flags made readable

- **Exposes** architecturally materialised EFLAGS to `qemu_plugin_read_register`:
  `target/i386/gdbstub.c:159-184` returns `cpu_compute_eflags(env)` (`8f972f09c6`, 2026-05-10), and
  `i386_tr_insn_start` calls `gen_update_cc_op` when `plugin_enabled` (`translate.c:5326-5331`,
  `6866ffae5d`, 2026-05-10: *"plugin reads of EFLAGS were stale because cpu_compute_eflags reads
  env->cc_op, and the i386 translator defers writes… R_REGS callbacks are target-agnostic"*).
- **Moment:** run time (read path) + an op at every instruction boundary. **Reality:** EFLAGS after
  each ALU op. **Upstream defect:** yes — upstream `qemu_plugin_read_register` returns stale x86 flags
  mid-TB; not labelled as such. **Problems:** the in-code "KNOWN LIMITATION … until then, plugin-side
  eflags reads can be stale" (`gdbstub.c:169-183`) is obsolete; the flags WRITE path
  (`gdbstub.c:360-362`) still sets `env->eflags` without forcing `CC_OP_EFLAGS` (upstream behaviour —
  a WP register write of flags against live lazy state would be lost). On the register-*identity* side
  the reader maps writes of `cc_src/cc_dst/cc_src2` (not `cc_op`) to the flags destination
  (`f25f8af675`: *"a write to cc_op is not the flags write -- taking it as one puts a phantom EFLAGS
  destination on every CALL, measured at 1135 PCs"*).

### 5.8 Register-identity sources — two namespaces

- **Dependency identity** comes from TCG global names and `insn_dataflow_declare_regfile` names (the
  dataflow ABI). **Value reads** come from `qemu_plugin_get_registers`/`qemu_plugin_read_register`, i.e.
  the gdbstub namespace. The plugin joins each to the wire's generic IDs with two generated tables per
  ISA: `champsim_tracer_regmap_<isa>.h` and `champsim_tracer_gdbmap_<isa>.h`, produced by
  `scripts/cst-regmap.py` (970 lines) from `contrib/plugins/champsim_tracer/regmap/<isa>.tsv` /
  `.gdb.tsv`, scraping every `tcg_global_mem_new*()` / `declare_regfile` call and the CORE gdb XML (and
  since `98f8c621ed` the C-built SVE/RVV gdb register files), refusing on gaps and dead rows in both
  directions (`cst-regmap.py:1-30`, `contrib/plugins/meson.build:85-127`).
- **MIPS gdb XML** (`gdb-xml/mips-cpu.xml`, `mips64-cpu.xml`, +77 lines each; `configs/targets/mips*.mak`;
  `target/mips/gdbstub.c`), `cc98689631` (2026-05-01, "Extended mips api to work with new register
  tracking system"): upstream MIPS had no gdb XML, so `qemu_plugin_get_registers()` returned nothing and
  `regdata=1` MIPS traces carried no snapshots (doc:2013-2020). Upstream feature gap, not a defect.
- **`end_reset_fields`** in riscv and seven non-target `cpu.h` files (doc:2022-2060) — needed by WP
  save/restore; it also decides that every register `regdata=1` reads is rolled back (WP family).
- **Design-relevant fact:** one architectural register reaches the plugin under two spellings from two
  QEMU subsystems, and the wire's identity is a third. 01 §3.4's rule (two registers share an ID exactly
  when ordering them is right) is enforced only by hand-adjudicated TSV rows.

### 5.9 Virtual-PC TB identity under plugins (CF_PCREL withheld)

- `tcg_cflags_set_pcrel` (`accel/tcg/cpu-exec-common.c:79-84`) withholds `CF_PCREL` when
  `qemu_plugin_any_loaded()`; called from `target/i386/cpu.c:8141`, `target/arm/cpu.c:1998`,
  `target/riscv/tcg/tcg-cpu.c:1226`. **Moment:** CPU realize. **Reality:** the virtual address the
  instruction actually executed at, and branch targets the encoding can express. **Why:** `968348d80a`
  (2026-09-23): *"one translated TB is dispatched for every virtual mapping of the same physical code
  page … The false vaddr IS the record; no consumer downstream can repair it"*; measured mid-`strlen`
  PCs flipping to a peer process's mapping, 29 impossible `je` targets → 0 (ledger row 493).
  **Upstream defect:** effectively yes (plugin vaddr attribution under CF_PCREL), not labelled.
  System mode only.

### 5.10 Translating unreached code — `qemu_plugin_translate_at` / `qemu_plugin_decode_only_nobuf` (v24)

- Translates and keeps a TB at a given address without executing it (`cpu_plugin_translate_tb`), with
  non-faulting `MMU_INST_FETCH` probe and sigsetjmp guard; a full code buffer declines instead of
  flushing. **Moment:** run time from a vCPU callback; produces translation-time facts. **Reality:** the
  decoded shape of code a frontend could fetch but the program never retired. **Why:** `9936716463`
  (2026-09-16): *"Every per-instruction fact the dataflow ABI hands a plugin is keyed on (translation,
  index) … There is no post-hoc route to any of it. A decoder run beside the emulator can supply a length
  and a name; it cannot supply those."* Used by `static_templates=1` and the sled sweep
  (`champsim_tracer.cc:3973, 4037-4087, 9652`; `architecture.rst:1570-1595`). Changelog present; not in
  doc. This is also the instrument's answer to "every reachable instruction classified" (01 §0) for code
  the run never executes.

### 5.11 Determinism of guest-readable values (linux-user)

| Mod | Moment | Reality fact | Commit / why | Upstream defect? |
| --- | --- | --- | --- | --- |
| Deterministic per-vCPU tick for x86 RDTSC/RDTSCP (`linux-user/i386/cpu_loop.c:42`), aarch64 CNTVCT/PMCCNTR (`target/arm/helper.c:733, 3549`), riscv rdcycle/rdtime/rdinstret (`target/riscv/csr.c:1030`); counter `cpu_plugin_user_det_ticks` (`accel/tcg/cpu-exec-common.c:46-49`, base 0x0000205200000000 + 0x40 per read), gated `qemu_plugin_any_loaded()` | runtime helper | a guest time read is inside the reproducibility pin (01 §3.9) | `e693a93374` (2026-10-29) code, `b869a0d882` docs; root cause recorded in `project_wp_rdtsc_nondeterminism.md` (WP value drift = raw host TSC) | no — qemu-user design; MIPS needs none (doc:728-732) |
| `-pid N` / `QEMU_PID` vpid bijection (`linux-user/main.c`, `syscall.c` `vpid_arg_syscalls`, `elfload.c`) | syscall emulation | guest-visible pid/tid | `07fb07507f` (2026-08-12) "pin the pid and the getrandom stream so a trace can be taken twice"; measured 12/12 distinct without, 1 with both (doc:2849-2851) | no |
| `getrandom(2)` from the `-seed` PRNG (`linux-user/syscall.c:11259-11274`, `util/guest-random.c:70`) | syscall emulation | entropy the guest reads | same commit: `-seed` covered `AT_RANDOM` but not the call glibc uses | arguably yes (`-seed` claims the class) |
| Non-fixed `mmap` placed by `mmap_find_vma` on every guest (`linux-user/mmap.c`) | syscall emulation | guest addresses = f(guest map sequence) | `89ef914bae` (2026-10-28), ruling 1 CONFIRMED; restores pre-`ad87d26e6b` upstream placement; 7–10/40 → 0/40 | yes (host-thread race moves the guest stack) |
| `do_fork` EINVAL fallback (`linux-user/syscall.c`) | clone | guest threads can be created | `1a87be9109`; triggered by the fork's own static TLS (`90b49e0b5d` moved dataflow scratch off TLS: 0x63bc8 → 0x2c0) | latent upstream fragility |

Already pinned upstream under `-seed`: x86 RDRAND (`target/i386/tcg/int_helper.c:465`), aarch64 RNDR
(`target/arm/helper.c:7358`), MTE IRG (`mte_helper.c:256`), riscv `seed` CSR (`csr.c:5550`) all use
`qemu_guest_getrandom`. On the wrong path the fork returns a constant 0 from the riscv seed CSR
(`csr.c:5577-5588`) and gates x86/MTE RNG (`int_helper.c:452`, `mte_helper.c:239`) — a fabricated
value on WP, for the WP researcher. Memory archive `feedback_guest_env_pinning.md`: environment-string
lengths move the guest stack (third instance 2026-10-13) — the harness, not QEMU, pins it.

### 5.12 Build wiring

- `meson_options.txt`: `oracle` (default false) and `cst_capture` (apparatus, default false).
  `meson.build`: `CONFIG_ORACLE`, and a per-emulator `-tls-guard` custom target running
  `tests/check-emulator-static-tls.sh` with a 65536-byte ceiling (the `do_fork` lesson).
  `accel/tcg/meson.build`: `insn-dataflow.c` with `plugin-gen.c`, `oracle.c` under the option.
  `plugins/meson.build` + `scripts/qemu-plugin-symbols.py`: the export list is built from BOTH
  `qemu-plugin.h` and `qemu-plugin-dataflow.h`. `linux-user/meson.build`: `plugin-api.c` keyed on
  `get_option('plugins')`. `stubs/plugin-devio.c` (devio family). `util/meson.build`: `cst_bqslice.c`,
  `vclock-agency.c` (time family). `contrib/plugins/meson.build`: C++ plugin, generated regmap/gdbmap
  headers. Problem: doc:2890-2896 still says "with the right Capstone dependency".
- **The behavioural oracle** (`accel/tcg/oracle.c` 2165 lines, `include/exec/oracle.h`, hooks
  `translator.c:433-446`, `tcg/tcg.c`, `cpu-exec.c`; `tests/oracle/*`): `74b61624dd` (2026-07-28)
  *"A disassembler describes what an instruction is said to do. QEMU must know what it actually does."*,
  `b61001f3a0` (CF_ORACLE window, poison). Off by default; `tests/oracle/` is in no build system
  (`project_behavioral_oracle.md` 2026-08-22 correction) so its checks "are an acceptance harness with no
  runner". Undocumented in every `.rst`. It is verification apparatus (state diff = lower bound, IR =
  upper bound — the "bracket"), not a tracer input.

## 6. The version contract — verified facts

- **Current constant:** `#define QEMU_PLUGIN_VERSION 25` (hdr:271). The doc says 12 (doc:16, :313) —
  stale by 13 versions. Separate dataflow constant: `QEMU_PLUGIN_DATAFLOW_VERSION 8` (dfabi.h:74).
- **Upstream vs fork.** Upstream v10.0.0 (`git show 7c949c53e9:include/qemu/qemu-plugin.h`) ends at
  **version 4**: v2 (n_vcpus removal), v3 (`qemu_plugin_insn_data` copy), v4 `qemu_plugin_read_memory_vaddr`
  = upstream `595cd9ce2e` (Rowan Hart, "plugins: add plugin API to read guest memory", tagged in
  v10.0.0). **Versions 5–25 are all fork additions.** Upstream later defines **its own v5**
  (`origin/10.1-testing`: write_memory_vaddr, read/write_memory_hwaddr, write_register, translate_vaddr)
  and **v6** (`origin/master:include/plugins/qemu-plugin.h:77-82`: read/write_register return bool,
  `set_pc`, the discontinuity callback API for interrupts/exceptions/host calls, a syscall filter API).
  The fork's v5 (write_register + state save/restore + set_pc + exec_inline_insn) and v6 (spec_mode_begin
  signature) **collide numerically with upstream's v5/v6 with different content**, and the fork's
  `qemu_plugin_write_register` returns `int` (hdr:1644) where upstream v6 returns `bool`. A rebase onto
  upstream ≥ 10.1 cannot keep the fork's numbering. Upstream's v6 discontinuity callbacks are directly
  relevant to the path-event and late-exposure questions (other researcher; noted here because it is ABI).
- **ABI changes made WITHOUT a version bump** (each verified by reading the constant at the commit and its
  parent):
  1. `qemu_plugin_spec_mode_begin` gained `@saved_state` at v5 (admitted, hdr:81-90; fixed by bump to 6).
  2. `qemu_plugin_insn_branch_target_pc` added at v6 by `9feaade8ec`; bump to 7 came in `04f3e80029`.
  3. **Version went backwards 7→6** in `cc98689631` (removed `qemu_plugin_read_register_by_id`, added at
     v7 by `0ada2e22ea`); 7 later re-used for branch_target_pc. v6 and v7 each named two API sets.
  4. `qemu_plugin_register_devio_cb` gained `@doorbell_cb` (inserted, not appended) and the start cb
     gained `@dev_token` at v12 (admitted, hdr:116-142).
  5. **Version went backwards 14→12** in `54374acde6` (removed `qemu_plugin_walk_exec_regions` [v13,
     `014de60b96`] and `qemu_plugin_register_exec_region_grew_cb` [v14, `1ad0d22508`]); 13 and 14 were
     re-used with different meanings (hdr:124-153).
  6. The six `qemu_plugin_rep_*` APIs added at v13 (`ffc26a76b8`, `7594901a7e`, `f3f6e985e9`), no bump,
     no changelog line.
  7. `qemu_plugin_vm_shutdown_cb_t` gained `@in_guest_insn` at v19 (admitted, hdr:195-202).
  8. Identity APIs `get_process_id` (v18, `d6c3e9fef5`), `get_narrow_asid` (v19, `f2b6e2f4e7`),
     `vaddr_to_paddr` (v10, `740b8e446f`) retired in `b6a76f51cc`; hdr:181-184 records only a one-line
     note.
  9. `qemu_plugin_insn_detail`, `qemu_plugin_cap_decode` (`053215a43a`) and the types
     `qemu_plugin_operand`/`qemu_plugin_insn_info` (`ad93fb6e5f`) removed at v24 with no bump, and the
     changelog line that introduced them was deleted ("with their version-history line").
  10. The whole dataflow ABI (23 exported functions, `375ccacbe7`) landed at v23 without a
      `QEMU_PLUGIN_VERSION` move or changelog entry — it versions itself separately, but its handshake is
      never called (§5.1), and it changed once without its own bump (`6a9a9e7ace`, BITOFF).
  11. Fork APIs with no changelog entry at all (26): `async_int_reset, drain_cpu_events, exec_tb,
      fault_depth, get_addr_space_id, get_priv_level, icount_enabled, in_async_int, in_spec_mode,
      paging_enabled, rep_bytes, rep_chunk_boundary, rep_complete, rep_iterations, rep_pc, rep_reenter,
      spec_clear_exception, spec_mem_faulted_take, spec_reserve_exhausted (in v20 text under a short name),
      spec_store_overflowed, spec_syscall_blocked_count, spec_vtime_pause, spec_vtime_resume, vclock_ns,
      vclock_pause, vclock_resume`. Their introducing commits and the constant in force: exec_tb
      `28fdadf5fa` (v5); get_priv_level `763a94ac5b` (v8); vclock_pause/icount_enabled/fault_depth/
      drain_cpu_events/spec_store_overflowed `b9ea45af68` (v8); spec_vtime_pause/in_async_int
      `9cd08d33aa` (v8); in_spec_mode `b3fe72fccb` (v9); spec_mem_faulted_take `8d2212437b` (v10);
      spec_clear_exception `914d452978` (v10); spec_syscall_blocked_count `f90462bfa5` (v13); vclock_ns
      `946382786f` (v14); none moved the constant.
- **The gate convention** the header now states (hdr:260-267: an ambiguous version is refused at the
  entry point, not by raising `QEMU_PLUGIN_MIN_VERSION`) exists, but items 2, 3, 5, 6, 8, 9, 10 never got
  a refusal because the history was not recorded. A design that changes the interface (01 §4.5) needs a
  contract that is enforced mechanically, not by changelog prose.

## 7. EVIDENCE

### 7.1 Lessons (hard truths, with the why)

1. **A second decoder does not converge; QEMU's behaviour does.** `f25f8af675`: *"Repairing instances
   does not converge. QEMU already knows the answer."* The Capstone boundary grew to 4,315 lines of
   per-defect repairs (`053215a43a`). Maintainer 2026-10-18 (`feedback_rebuild_classification_from_qemu.md`):
   *"Capstone dependence in the tracer should be completely removed. The tracer should take info piped
   from QEMU into it to derive ALL instruction information. To the extent this has been done inside the
   golden tracer, it is overly complex and defeats the purpose of the whole system: a clean and complete
   classification for all instructions."*
2. **Read the ops before `tcg_optimize`.** Dead-store elimination deletes architecturally real writes;
   x86 lazy flags exist so that it can (df.h:1009-1014; `83aafea3cf`).
3. **IR is the upper bound, a state diff the lower bound; the truth sits between.** Conditional writes
   (CSEL/CMOV/predication) are invisible to a diff and present in IR (`project_behavioral_oracle.md`
   "Why the bracket matters").
4. **A QEMU representation is not the architecture.** x86 lazy flags (maintainer 2026-07-28, quoted §1.2);
   a TCG partial-write merge is not a read (df.h:1032-1043, R7.1 verbatim: *"the fact that a register's
   upper contents may not be modified does not imply it is a source AND a destination"*); the TB epilogue
   `pc` write is not the last instruction's (df.h:1099-1117, `12d94ec903`); the plugin's own mem-value
   store leaked into read sets (`6a8a6cb404`).
5. **A loaded datum comes from memory, not the pointer** (`e9a9ca7004`; df.h:63-70).
6. **Refuse, never truncate; a refusal must be visible.** dfabi.h:25-37; R12.1 (maintainer 2026-08-27,
   `feedback_no_information_loss.md`): *"Removing capstone does not mean an acceptance of degradation in
   our trace. We should lose NO information."* — REAL-LOST=0 hard bar.
7. **ABI layout must be versioned by size, no arrays in structs** (`375ccacbe7`, after a silent stale-
   binary field shift).
8. **Static TLS is a correctness hazard for guest threads** (`90b49e0b5d`, `1a87be9109`; doc:2643-2724):
   per-translation scratch belongs to the TCGContext.
9. **The branch target is QEMU's** (ruling 17, 2026-10-28) and **the branch direction is QEMU's**
   (`59f8101261`); a PC inference is blind for coincident edges and a hard-coded answer is fabrication.
10. **REP/MOPS are per-iteration retirements**, each its own entry of a one-instruction block (AC-22 and
    the 2026-10-28 design invariant, §5.5); the count must come from architectural state, not from
    delivered memops (`ffc26a76b8`).
11. **The virtual PC is part of an instruction's identity under a plugin** (`968348d80a`).
12. **Helper fast paths hide real traffic** (`9ec96a86b3`, `c9d01eb874`): visibility must be checked
    ("a lint for what never arrives"), not assumed.
13. **Determinism leaks through guest memory**, so every host-sourced guest-readable value needs a pin
    (`07fb07507f`, `89ef914bae`, `e693a93374`).
14. **Placement of the boundary** (2026-09-24, §2): derivation in translators is the bloat and the
    instability — *"every entangled QEMU subsystem is a defect surface, which is why certified-closed
    items kept reopening"* (`project_intended_architecture.md`).

### 7.2 Failures (golden bugs + previous-rebuild corrections) in this area, with golden status

| Failure | Status in golden (verified ancestor of `47e954b18e`) |
| --- | --- |
| 543a coincident-edge branch recorded not-taken; earlier hard-coded taken=true was a fabrication | FIXED `59f8101261` + `572102ab1b`; residual gaps: MIPS branch-likely, R6 compact, nanoMIPS not stamped (§5.4) — **NOT fixed** |
| WP (and CP) taken edge from raw immediate / fall-through instead of the branch-target API ("wrong branch target criteria") | FIXED `4004a2c179`, `22ffe52bb5` |
| x86 recorded static target lacks the EIP mask `gen_jmp_rel` applies in 16/32-bit code (`translate.c:2492` vs `2845-2862`) | **NOT fixed** (found this pass) |
| MIPS never-taken encodings (BNE rx,rx; BGTZ/BLTZ $0; BNEL; BGTZL; BLTZALL $0) publish no target; BLTZAL $0 records the fall-through as its target (`translate.c:5160-5178`) | **NOT fixed** (found this pass) |
| REP/MOPS last-iteration-only register contract (option B) | FIXED `30e2246c0e`; WP REP first-iteration loss FIXED `6217ac7b98`; MOPS per-access self-loop FIXED `e1c3e4a238`; upstream REP trailing pass FIXED `5a6cb09d0a` |
| CF_PARALLEL atomics: template declared no access while runtime delivered two | FIXED `6a9a9e7ace` (x86); atomic result = loaded value alone `646940f50f` (R-W1-2) |
| x86 RIP-relative prefetch named the wrong address (folded displacement added twice) | FIXED `2908184fb0` per `project_rulings_2026_10_28.md`; mechanism `INSN_DF_EA_EXT_FOLDED` (df.h:525-540) |
| sc / sc.w empty store-address dependency | FIXED `f5c3a8b3f8` per same file |
| mips BLEZ/BGTZ classified as call | FIXED `adc7e2537a` per same file |
| R-vs-H wire defects: mips logic imm zero-extend, mips identity/folded forms read+write, i386 imm at operation width, vector broadcast dst, page-split block exit attributed | FIXED `f787a3a591`, `40b2d45b25`, `e574e33e87`, `ad9ad531c3`, `c884129eb5` per same file |
| SC `cpu_lladdr` bind leaking to later instructions | FIXED `e8693c66cc` (agent census) |
| CF_PCREL cross-mapping vaddr attribution | FIXED `968348d80a` |
| MOPS/DC ZVA/DCBZ correct-path traffic invisible | FIXED `9ec96a86b3`, `25c9c41cb7`, `3cd2b94708`; FXSAVE/XRSTOR CP memops `c9d01eb874` |
| x86 stale EFLAGS in plugin reads | FIXED `8f972f09c6`, `6866ffae5d` |
| x86_64 `syscall` drops RCX/R11/EFLAGS (ledger #415 "the one REAL LOSS at the D1 tip") | ledger row **pending** at archive time (`_ledger_archive_2026-11-01.md:434`) — status in golden not re-verified here |
| icount I/O-replay memops land on the wrong instruction (ledger #497) | **pending** (`_ledger_archive:516`) |
| `insn_dataflow_note_immediate` silently drops the 5th immediate | **NOT fixed** (found this pass) |
| dataflow ABI handshake never called; BITOFF unbound | **NOT fixed** (found this pass) |
| Capstone-era doc sections, VERSION=12, ELF-attrs claim, `insn_dataflow_set_opcode` | **NOT fixed** (docs) |
| QEMU FLDENV passes MMU_DATA_STORE (`external_upstream_defects_open.md` item 7) | upstream QEMU defect, not fixed, no wire witness |

Every "FIXED" sha in this table was verified with `git merge-base --is-ancestor <sha> champsim-trace`
(all OK). The ledger #415/#497 rows were not re-verified against the golden tip.

### 7.3 Capabilities the design must account for (keep or drop with a reason)

| Capability | What / why | Receipt |
| --- | --- | --- |
| Op-walk register read/write/kill sets incl. inert writes | the machine's own dependency facts | df.h:1-25, `83aafea3cf` |
| Per-access address vs data provenance, memop→register datum | 01 §3.4 intra-insn deps, memop→lane | dfabi.h:265-311 |
| Decode rule name + generic word; `undecoded` | 01 §3.1 opcode; distinguishes "no rule" from "nothing to say" | dfabi.h:359-373, decodetree.py:634-636 |
| Synthetic EA with scale/extend/folded parts | 01 §3.3 prefetch/cache-op EAs | dfabi.h:313-357, `36f46856b7` |
| Vector shape, lane kind/lane, refusals | 01 §3.4 lane-mask model input | dfabi.h:410-490 |
| Self-loop unit (iterated vs per-access) + runtime REP/MOPS counts | 01 §3.3 one access per entry | dfabi.h:491-511, §5.5 |
| Helper-fan / element-fan accesses with datum (FXSAVE, LD2-4, DC ZVA, CBO.ZERO, RVV) | template declares every access the runtime can deliver (format.rst §4.5 max-count contract) | df.h:1374-1443 |
| Atomic property; CF_PARALLEL RMW shape identical across regimes | consumer memory-ordering model | df.h:244-254, 1349-1372 |
| Static branch target; resolved conditional direction | 01 §3.5 | §5.2, §5.4 |
| Translate-without-execute | classify unreached code; static templates | §5.10 |
| Bulk-memory reporting + user-mode probe visibility | 01 §3.3 every access | §5.6 |
| Materialised x86 EFLAGS | reg data correctness | §5.7 |
| Two-namespace register maps with both-direction refusal | 01 §3.4 generic IDs | §5.8 |
| Virtual-PC TB identity | correct vaddr | §5.9 |
| Determinism pins | 01 §3.9 | §5.11 |
| Refusal/incompleteness reporting with exact access counts even past the row cap | 01 §4.7 never fabricate | dfabi.h:383-399, 452-458 |
| Behavioural oracle (off by default) | verification apparatus — keep as a validation source or drop with that reason; it is not a tracer input | §5.12 |
| PPC DCBZ reporter | not a target ISA; ruled dropped (ruling 9) | §5.6 |
| ELF build-attribute parse | no consumer; wrong source of truth | §5.3 |

## 8. UNNECESSARY COMPLEXITY — machinery whose only job is to compensate

1. **The deferred-previous-TB seal and its satellites** exist because the instrument offers no
   retirement/TB-exit point (G1–G3): the pending-seal slot, `snap_prev_tail_dsts` (`architecture.rst:
   862-889`), the WP "live post-fragment read" fallback for a fragment tail (`architecture.rst:591-596`),
   the per-dispatch latching of `rep_*` and `cond_branch_*` into `rep_state` before a WP excursion can
   re-stamp them (`champsim_tracer.cc:9786-9801`), and the PC-match fallback to successor-PC inference
   (`champsim_tracer.cc:8210-8240`, per agent). A per-instruction retirement exposure carrying the
   instruction's identity removes the reason for every one of these.
2. **Single-slot "last value" CPUState fields** (`plugin_cond_branch_*`, `plugin_rep_*`) need a PC tag
   only because they are read late; the `rep_pc`/`cond_branch_pc` fields and the "falls back to its PC
   inference" logic are compensation, and the never-cleared slot makes the header's "reads zero" promise
   false (§5.4).
3. **Translator-side statements that restate what the emitter could expose generically.** 378+
   statement sites, two helper-usage TSVs (1,252 lines), `insn-df-words.tsv` ×2 (1,088 lines), three
   generators. Some facts genuinely do not survive into ops (prefetch EA, zero register, lane selector
   folded to an offset, atomicity, split vs real accesses) — but the per-site shape is the derivation the
   2026-09-24 ruling places on the wrong side. Specific compensations inside it: `insn_dataflow_window_*`
   epilogue brackets (compensate for the reader attributing tb_stop ops to the last insn), `borrow_*`
   (MIPS delay-slot ops emitted inside the slot's range), `note_preserve_read` (TCG has no partial
   global write), `block_stop` (translator rewinds), `note_split_access` + `note_element_accesses`
   (fold then un-fold the same accesses to fit `INSN_DF_MAX_MEMOPS`), the wide-field pool and fan pool
   (row caps), `INSN_DF_EA_EXT_FOLDED` (CF_PCREL-off RIP fold).
4. **Positional runtime→static memop matching** (G9): the plugin must reproduce QEMU's access order to
   pair mem callbacks with rows; the fold/fan machinery in (3) exists partly to keep that order stable.
   QEMU knows at translation which op emitted each access.
5. **Two register namespaces** joined by two generated tables per ISA (§5.8): identity from TCG globals,
   values from gdbstub. One QEMU-side register identity for both dependency and value would remove one
   table family.
6. **Dead or residual surface:** ELF attributes (§5.3), PPC DCBZ (§5.6), zero-producer `insn_df_const`,
   zero-consumer `reg_kills`, uncalled `abi_ok`, the oracle's unbuilt test harness.
7. **x86 per-boundary `gen_update_cc_op`** compensates for lazy flags so a pre-exec register read sees
   the previous instruction's EFLAGS — itself a symptom of G3 (values read at the next instruction).

## 9. Constraints the design must satisfy (stated, not a block structure)

- C1. Every per-instruction fact is taken at the instruction it belongs to, at the moment reality produces
  it: decode facts at translation, access facts per access, destination values and branch outcome at
  retirement — with the instruction's identity carried with the value, never reconstructed from "the last
  thing written to a per-vCPU slot" (01 §3.5, §4.7; maintainer 2026-11-02T00:53:20Z).
- C2. Where QEMU does not expose a fact at that moment, the interface changes (L2_DIRECTIONS order of
  design §2; 01 §4.5) — and the change is a generic exposure of emulation steps, not a per-decode-site
  derivation, wherever a generic exposure can carry the fact (01 §4.2; 2026-09-24 ruling).
- C3. Every fact the golden's statements carry today (§7.3) is accounted for — kept via exposure, or
  dropped with a reason; REAL-LOST=0 (R12.1).
- C4. Coverage is total: every decode path of every target states identity (G13 owed), every conditional
  branch shape has a resolved direction (MIPS likely/R6/nanoMIPS owed), every direct branch has its
  target including never-taken encodings (01 §0, §3.5).
- C5. Refusal over truncation everywhere, including immediates; counts exact past any cap (01 §4.7).
- C6. The plugin ABI carries one enforced version contract: every addition/removal/signature change moves
  a version the loader checks, the dataflow-style size-versioned structs are kept, the handshake is
  mandatory, and the numbering cannot collide with upstream's (§6).
- C7. Register identity for dependencies and for values comes from one QEMU-side source per register, so
  the 01 §3.4 sharing rule is checkable against QEMU, not only against hand TSVs.
- C8. Deliberate bounds of 01 §3.10 (MO_128 read-back, 64-byte values, 512 slots, 255 IDs) stay explicit;
  a value wider than the read-back is declared absent, never zero.
- C9. Determinism pins stay (01 §3.9); any new runtime exposure must not read host state.
- C10. Upstream defects found here are reported as bugs with a fix path (CLAUDE.md): REP trailing pass,
  stale plugin EFLAGS, CF_PCREL vaddr attribution, helper host-pointer invisibility, user-mode
  `probe_access`, mmap placement race, FLDENV.
