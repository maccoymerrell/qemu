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
research entries; `[git:sha]` a commit; `[src file:line]` a source line in the golden fork
`champsim-trace`, or in upstream where marked `v10.0.8`; `[hdr]`
`include/qemu/qemu-plugin.h`; `[qm]` `qemu_modifications.rst`; `[ruling …]` a maintainer ruling;
`[ledger #n]` the archived task ledger; `[ledger 38a]`, `[ledger 63]` and `[ledger verdict37]` are
entries of the livelock ledger, `memory project_livelock_theory_ledger`.*

---

## 0. The boundary

The intended architecture `[ruling 2026-09-24, memory project_intended_architecture]`: "This was
meant to be achieved in TWO PARTS: (1) a speculative execution extension of base QEMU, and (2)
widening the plugin window to properly classify each instruction. A further extension was supposed to
be simple: EXPOSE THE EMULATION STEPS THEMSELVES TO THE PLUGIN, and the plugin determines the
instruction's memops, regops, etc. — all instruction information from its behavior itself, rather
than static decode tables or Capstone."

QEMU's part therefore has two jobs:
- the **speculative-execution engine**: a contained, zero-time wrong path;
- a **narrow, read-only exposure** of what it emulates: the op stream, decode-site-only facts,
  retirements, accesses, events and context.

The block is the memory record's near-verbatim rendering of the ruling.

**Derivation lives in the plugin.** The memory record's own gloss of that ruling places "the
insn-dataflow statement layer, per-target statement calls, helper notes, fan pools" inside the
translators "on the WRONG side of the boundary" `[memory project_intended_architecture:38-47]`.

What stays at decode sites (T.3, T.4) is not that layer. The ruled-out layer stated what an
instruction *does*: its reads, writes and accesses, derived in the translator. T.3 and T.4 state only
facts the decoder holds and the ops lose (the rule that matched, a folded immediate, the element
size), one per fact and generically where possible, so the plugin can derive. The helpers' access
envelopes are QEMU-side by a later, specific ruling `[ruling 2026-10-28 item 4]` (T.2).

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

**Fork base.** Upstream tag `v10.0.8`. Outside `contrib/plugins` and the repository's own files
(`.github/`, `.gitignore`, `CLAUDE.md`), the fork's diff `git diff --shortstat v10.0.8 champsim-trace`
touches 245 files, +45,266/−3,687.

---

## 1. The needs

### T — what an instruction is  (serves `[02 B]`, `[02 C]`, `[02 G]`)

**T.1 Expose the pre-optimisation op stream.** For each instruction, QEMU exposes its ops in order,
each op's outputs and inputs, the identity of every temp, and the instruction boundaries. It adds two
kinds of **ownership bracket**, each a begin and an end, any number per `tb_stop`:
- **Exit brackets** enclose each exit sequence (a PC write and the `goto_tb`/`exit_tb` code that
  carries it; a rewind likewise), so those ops belong to no instruction. They enclose nothing else:
  aarch64's WFI/WFE/YIELD helper calls, i386's deferred flags spill and `gen_eob()`'s RF and
  interrupt-shadow maintenance, and MIPS's hflags spill sit between or after them and stay with the
  last instruction, because they are its real effects `[src include/exec/insn-dataflow.h:1105-1120]`.
- **Lender brackets**, on MIPS, enclose the delayed-branch code emitted after the slot, so the
  transfer belongs to the branch and not its slot `[R1 F49, F50][R3 G21]`. Atomic RMW rows and their provenance come
from T.4's atomicity statement and the architectural access row, never from the lowering, which
differs between the parallel and serial regimes `[R8 R-W1-3]`. A must-be-0 counter catches any content
key whose facts differ between two of its translations, in either regime or on retranslation
`[R3 G26]`. Its denominator, the keys translated more than once, is reported with it; with none, the
check reports itself unexercised. "Identity"
means which guest register a global temp is, and an id for each constant temp, so that a link-address
constant can be bound to its consumer.
- REALITY: The machine's own register reads and writes and its dependency structure are exactly what
  the ops implement.
- INTENT: Facts are derived from QEMU's behaviour, with no second decoder `[§3.1][§4.2]`.
- CORRECTNESS: Ops are read **before `tcg_optimize`**, because dead-store elimination removes
  architecturally real writes. A `movcond` destination is a write whether or not the condition fires
  `[git:83aafea3cf][R1 §4.3]`.
- ACCURACY: The stream is exposed per instruction, at T, once per translation.
- TODAY: The walk runs inside QEMU (`accel/tcg/insn-dataflow.c`, 2,913 lines) and hands the plugin
  derived sets `[R9a §5.1]`.
- CHANGE: **RESHAPE.** QEMU exposes the ops, and the plugin derives sets, provenance and transfer
  shape.

**T.2 Helper effects: the guest-memory envelope QEMU-side, the register effects plugin-side.** QEMU
exposes each helper call's identity and argument list, which T.1's helper-call boundaries already
carry, and, per helper, its **static guest-memory access envelope**: which guest memory it may access,
relative to its guest-address arguments, next to R.7's architectural access shape `[ruling 2026-10-28
item 4: "Helper access envelopes: option (a), QEMU-side, CONFIRMED"]`. The plugin holds the
**register-effect table**: which guest registers and env fields a helper reads and writes. A
register operand passed by pointer is a row of that table, stated relative to the argument ("pointer
argument *i* covers `oprsz`/`maxsz` bytes, read / write / RMW"); T.1 shows the env offset the pointer
was built from, so the plugin names the register. That is how a gvec helper's out-of-line operands
are expressed.
- REALITY: A helper is part of the instruction's behaviour, but its body is C, not ops. TCG knows
  only its argument list and the coarse no-read/no-write-globals call flags `[src
  include/tcg/tcg.h:245-248]`; the tracer treats a helper with no row as opaque `[R1 §4.3 item 7]`.
- INTENT: "we instrument the helpers. no objections." `[ruling 2026-07-28]`. Derivation lives in the
  plugin `[ruling 2026-09-24]`; the record's gloss puts "helper notes" inside the translators "on the
  WRONG side of the boundary" (§0). The vocabulary table (T.3) follows the same pattern.
- CORRECTNESS: Both declarations are verified, not trusted (02 B). The check has a lower bound only:
  a runtime state diff of the helper's real execution, with its limits stated. The TCG call flags
  bound TCG globals and nothing else: `gvec_add8` is `TCG_CALL_NO_RWG` and writes a vector register
  through a pointer `[src v10.0.8 accel/tcg/tcg-runtime.h:130]`. Every row the diff cannot confirm is
  counted as unverified. Golden's IR oracle is golden's own derivation and is not the
  verifier `[memory feedback_no_reference_code_when_writing, 2026-10-31]`. A state diff cannot be the
  tracer's own source: about 233 ns per armed instruction, after 300–475× in-window before
  optimisation `[memory project_behavioral_oracle]`. Argument-relative rows keep NEON and RVV
  dataflow, which "a design that drops them loses" `[R1 F12, F9]`.
- ACCURACY: Read at T, by helper identity. Runtime accesses arrive through R.2 with the instruction's
  identity.
- TODAY: Hand-adjudicated helper-usage tables exist for i386 and arm (1,252 lines), inside QEMU. riscv
  and mips have none. `note_vec_operand` states gvec operands at one generic site,
  `tcg-op-gvec.c:66,69` `[R1 §4.3][R9a §5.1]`.
- CHANGE: **RESHAPE.** The register effects become the plugin-side table for all four ISAs, and
  `note_vec_operand` becomes its argument-relative pointer rows. The guest-memory envelopes stay
  QEMU-side, declared per helper.
  - **QEMU exposes the helper set at install:** names and TCG call flags, covered by the §3 version
    contract.
  - **A build check** ensures the table covers the set.
  - **A helper with no row at run time** has its effects `UNRESOLVED`, beyond what its call flags say
    of TCG globals, and the coverage census counts it per helper (02 B).

**T.3 State the decode rule that accepted the bytes, on every decode path.**
- REALITY: Rule identity exists only at the decode site.
- INTENT: Every reachable instruction is classified `[§0]`. The plugin's vocabulary maps
  (ISA, rule) to a class `[02 B]`.
- CORRECTNESS: QEMU states identity only. The generic word (the class) is the plugin's.
- ACCURACY: The rule is stated per instruction, at T.
- TODAY: Decodetree emits rule names. x86 and MIPS stamp generated generic words inside QEMU. These
  decode paths are uncovered `[R1 §4.6][R9a §5.1]`:
  - MIPS: MSA and LCSR state a rule but no word; microMIPS, MIPS16e and MXU state no rule; MIPS DSP
    has no rule at all (TX79, VR54xx, Octeon and Loongson are 64-bit only; nanoMIPS is deferred
    with R6);
  - aarch64: SYS/MRS/MSR/TLBI/ZVA and CPY*;
  - riscv: Zicbop `prefetch.*`;
  - x86: `multi0F`, 3DNow, RSM, UD, the x87 tail.
- CHANGE: **RESHAPE.** QEMU states the rule only, generically: once in the decodetree emitter, once
  per hand-written decoder. The word tables move to the plugin. **ADD** coverage on every decode path
  QEMU reaches for the four targets. MIPS Release 6 is out of the rebuild's scope until the rebuild succeeds
  `[§3.6][ruling 8, 2026-10-28]`.

**T.4 State the decode-site-only facts.** These are:
- folded immediates and displacements;
- whether contiguous lowered accesses are one architectural access or many;
- no-access EA parts (base, index·scale/extend, displacement), including a part folded into the
  displacement, such as RIP-relative prefetch, where no op computes it `[R1 F31]`;
- the sub-identity that separates the classes one rule covers, such as the system-register encoding
  under aarch64 `SYS` (02 B);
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

**T.5 Translate on demand, decode-only, in a stated decode mode,** entered holding no plugin lock,
on a vCPU thread only (it uses that thread's `tcg_ctx`), and under `mmap_lock` in user mode, where
the context is shared across threads. It runs the translator loop and T.1's exposure with the
descriptor outside the code buffer, and no `tcg_gen_code`: the translation is never executed and never inserted into the TB hash, so it needs
no host code and uses no buffer space. It therefore has no decline, and its output never depends on
host code size or `-tb-size` (02 C's flush witness).
- REALITY: The decoded shape of code the guest has not reached.
- INTENT: Never-executed coverage, and tails of runs `[02 C, G]`.
- CORRECTNESS: QEMU's own decode, in the mode the target address would execute in.
- ACCURACY: The translation is decode-only, with no execution. **It has no side effect on the
  guest:** its code fetch uses the W.2 walk with a
  non-installing fill, so it sets no page-table Accessed bit and installs no TLB entry. A real core
  that has not fetched a page has not marked it accessed.
- TODAY: `qemu_plugin_translate_at` (v24) `[git:9936716463]` keeps and hashes the block
  `[hdr:2268-2270]`, uses the current vCPU mode `[hdr:2273-2276]`, and fetches through the ordinary
  fill, which can write A bits. It declines when the buffer is full, and `plugin_decode_only_nobuf`
  counts those declines `[src accel/tcg/translate-all.c:303, 360]`.
- CHANGE: **RESHAPE** to the decode-only form above, with the mode parameter and the fetch through
  W.2: **ADD** decode-only translation, and **REMOVE** the decline counter, since nothing declines.
  Its W.2 walk takes the BQL only when it is not already held, so a T.5 call from a callback
  dispatched under the BQL cannot deadlock.

**T.6 Never split a registered byte sequence across TBs.**
- REALITY: A marker is a property of bytes `[git:b6a76f51cc]`.
- INTENT: A marker must never be missed `[§3.7][ruling 2026-08-01]`.
- CORRECTNESS: The whole sequence is in one TB. That TB is keyed by every physical page it covers, so
  a translate-time decision cannot carry one address space's predecessor page into another's. This
  is the case the 2026-08-01 design's page-straddle exception guarded `[memory project_marker_detection]`.
- ACCURACY: Detection is valid only on correct-path translations, never wrong-path or on-demand ones
  `[src champsim_tracer.cc:10500-10505][02 A]`. Wrong-path translations carry their own cflags bit
  (W.9) and on-demand ones are never hashed (T.5), so the correct path only ever executes
  translations it scanned. The sequence is atomic even under single-step and `-icount`, so under
  `-icount` it under-bills the slice by at most its length less one `[qm:595-601][R9b S13]`; that is
  declared and counted (Tm.1).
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
  fall-through `[R9a §7.2]`.
- CHANGE: **KEEP** and fix all three.

**T.8 The per-instruction delay-slot property.** Slot width, branch-likely annulment, and none for
ERET/DERET.
- REALITY: QEMU knows it (`BDS16/BDS32` hflags) `[R3 §4.3 gap 1]`.
- INTENT: Delay slots keep true execution order `[git:8ea8880799]`.
- CORRECTNESS: It is the decoder's own fact.
- ACCURACY: Stated at T. An annulled slot must never look executed. With a plugin loaded, whatever its
  settings, the translator **always ends the TB between a branch-likely and its slot**, and **before
  every unconditional commit-time redirect** (02 F's direction table: syscall, `svc`, `ecall`, `int
  n`, `break`, and the exception returns). A TB start is an interrupt-check point, so a break only
  under `wp=1` would let the setting change correct-path structure `[R8 binding 2026-07-29]`.
  Without a plugin, upstream's TB shape is untouched. The redirect's excursion request rides the
  exit of the TB that ends before it, and the excursion launches (W.4) from its pre-execution state,
  with its fall-through as the start PC; the chain attaches at the redirect's retirement (R.1). The branch's own TB carries the **not-taken arm**: the `bcond == 0` exit to `pc + 8`,
  which today the slot's decode emits after the slot's `insn_start` and plugin callbacks `[src v10.0.8
  target/mips/tcg/translate.c:15013-15020]`. Moved to the branch's TB, an annulled slot is never
  entered, so it never looks executed, and the not-taken retirement rides that arm. The slot's TB
  starts only when the branch is taken. The excursion for a taken likely branch launches (W.4)
  before the slot has run or stored anything, which is the state the not-taken side needs `[02 F]`.
  QEMU already starts TBs inside a delay slot (the branch state rides in hflags and `btarget`), so
  this needs no new translation state.
- TODAY: Not exposed. The plugin string-matches rule names `[R1 U4]`. QEMU emits a not-taken
  branch-likely exit *after* the slot's plugin callbacks `[src target/mips/tcg/translate.c:15892-15899]`.
- CHANGE: **ADD**, with the TB breaks above. R6 forbidden slots are deferred with R6.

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

**R.1 Post-retirement delivery at every retirement path,** armed only while the vCPU's context is
gated (02 D); ungated contexts get only R.4, E.1–E.4 and the thread-pointer retirements. Each
delivery carries:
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
| MIPS delayed branch | Both retirements are delivered on the exit arm after the slot, in true order [branch, slot] `[git:8ea8880799][R1 L14]`. The branch's committed destination values are taken at the slot's pre-execution point, before the slot can overwrite them `[git:d71bb9fcaa]`; its direction, successor and REG_PC on the exit arm. A fault in the slot re-executes the branch with it, so neither retires. For a branch-likely the slot starts a new TB (T.8). Not taken, the branch retires on its own TB's not-taken arm, and the slot never runs. Taken, the **excursion request** rides the branch TB's taken arm, and the excursion launches before the slot runs; the retirement follows the slot. If the branch then re-executes instead (an interrupt at the TB boundary, a fault in the slot, E.1, or, in user mode, a signal delivered between the two TBs, whose frame saves the branch's PC and clears `BMASK` `[src v10.0.8 linux-user/mips/signal.c:108-109]`), it never retired: the plugin holds the chain for the branch's retirement, discards it and counts the discard, so one chain is emitted per retired branch |
| Instruction ending the TB | on **each exit arm**, before `goto_tb` / `exit_tb` / `lookup_and_goto_ptr`, through a translator hook the targets call per exit. The successor is a translation-time constant for direct exits and the PC for indirect ones. Common code at `tcg_gen_goto_tb` knows neither the arm nor the next PC `[review 2026-11-02 round 2, finding 2]`. Under `!CF_PCREL` the PC must be materialized before `goto_tb`, and MIPS today has only the after-ordering. Precedent: `59f8101261`'s per-arm stamp. |
| Helper completes the instruction, then `cpu_loop_exit` (hlt, mwait, pause, WFI, WFE, YIELD, RISC-V WFI, MIPS WAIT, single-step) | in the helper, before the exit |
| User-mode syscall | after `cpu_loop` writes the result and before `process_pending_signals`. Today `syscall_ret_cb` fires before the writeback. |
| `exit` / `exit_group` | at syscall entry |
| ERESTARTSYS (user mode) | **retired**, as an advancing trap: the syscall instruction trapped and the kernel ran. Its successor is its own PC, because the kernel rewound it, or the signal handler when a signal is delivered first (E.1). At the same point as any user-mode syscall |
| ESIGRETURN | retires with the restored registers |
| User-mode fault that raises a signal (SIGSEGV/SIGILL/SIGBUS/SIGFPE); user-mode trap (int3, INTO → SIGTRAP) | at `cpu_loop`'s signal queueing, classified by cause: a re-executing fault does not retire, an advancing trap does. Signal delivery and `sigreturn` are user-mode entry/return events (E.1, E.2). |
| System-mode advancing trap (svc, ecall, syscall, `int n`, MIPS syscall/break) | at exception delivery, classified by cause. x86 system `SYSCALL` raises no exception, so its inline helper needs the point. Its excursion request rode the exit of the TB before it (T.8); the plugin holds that chain for this retirement |
| Exception return (eret, sret, mret, iret, sysret, sysexit, deret, mnret) | at the return's completion (E.2), with the same held chain (T.8). A return that faults instead never retires, and its chain is discarded and counted |
| Re-executing fault (system) | not retired; E.1 |
| Mid-TB end without an exception | R.6 |
| REP/MOPS iteration | R.3 |
| Wrong-path step | the same delivery, inside the speculative step (W.3) |

**R.2 Access delivery with the instruction's identity and the static row it realizes,** armed only
for gated contexts, like R.1. Each
delivery carries:
- address, size and direction;
- the value, delivered up to `MO_128`. An architectural access wider than that (an R.7 row, or
  contiguous lowered accesses stated as one by T.4) has the concatenation of its pieces' delivered
  values, `OBSERVED` when every piece is; a wrong-path piece already carries the store buffer's
  forwarding (W.5). A block-zero op's value is delivered by its helper (R.7), or is `ABSENT`. Past
  01 §3.10's 64-byte width, `ABSENT`. Nothing is read back;
- the physical page;
- the ordering class.

Weights and today's state:
- REALITY: Each access is performed by one instruction and realizes one of its architectural
  accesses.
- INTENT: Addresses, sizes and data on every memop `[§3.3]`.
- CORRECTNESS: Attribution is exact.
- ACCURACY: Delivered at A. The 64-byte value width and the `MO_128` delivery limit are both 01's
  chosen bounds `[§3.10]` (02 §6 reads the latter as the per-delivery bound). A value that cannot be
  had is `ABSENT`, never zero.
- TODAY: Matching is positional, because `qemu_plugin_meminfo_t` carries no row `[R9a G9]`. Wider
  values read as `VALUE_INVALID`, and no in-tree target emits a wider memop `[src
  plugins/api.c:881-896]`. Golden reads synthesized bulk rows back from memory `[src
  contrib/plugins/champsim_tracer/champsim_tracer_mem_access_recorder.cc:84-123]`, which on the wrong
  path reads memory the store buffer has not written; that read-back is not carried.
- CHANGE: **RESHAPE:** add identity, row and ordering class.

**R.3 Per-iteration REP/MOPS retirement,** with coherent registers and the architectural count.
- REALITY: These instructions are interruptible, and "the register file will be changing
  per-iteration" `[ruling AC-22, quoted at R2 §5.2; memory project_rulings_2026_10_28]`.
- INTENT: One iteration per body entry `[§3.3][02 §3.2]`.
- CORRECTNESS: The count comes from the count register `[git:ffc26a76b8]`. **MOPS:** QEMU writes the
  registers only at step boundaries, so each unit commits Xd, Xn, Xs and NZCV before its delivery.
  Without that every unit but the last carries stale registers, golden's last-iteration-only
  contract, ruled a bug `[ruling AC-22][R2 §4.5 C5, §7 item 11]`.
- ACCURACY: Each iteration's registers are its own.
- TODAY: Six `qemu_plugin_rep_*` last-value fields, read late with a PC compare `[R2 §4.2 R17]`.
  They have no changelog entry and got no version bump `[R9a §5.5]`. MOPS registers are rewritten
  per piece, plugin-facing `[R2 §7 item 11]`.
- CHANGE: **RESHAPE.** The facts are kept; delivery becomes per iteration, and the MOPS per-unit
  register commit moves into the step itself.

**R.4 An exact retired-instruction count, correct path only,** cheap enough for fast-forward, and
attributable per context and per privilege. It can be read at every context switch (E.3, E.4) and at
every exception entry and return (E.1, E.2), so the system-mode clock counts only user-privilege
instructions of the content-gated contexts, cumulatively `[02 A][memory project_multiasid_plan
decision 4]`.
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
  ZVA shapes `[R2 §4.3][R1 §3 item 5]`.
- CHANGE: **RESHAPE.** **KEEP** the visibility fix: user-mode `probe_access` returns NULL under memory
  callbacks `[git:c9d01eb874]`, which fixes an upstream defect.

### E — where and whose  (serves `[02 E]`, `[02 A]`)

**E.1 Exception entry, delivered synchronously.** Each delivery carries:
- the cause class (re-executing fault, advancing exception, or async);
- the handler PC;
- the fault address;
- the resume PC;
- the **attempted access** (vaddr, size, direction and static row) when the cause is a memory fault;
- the **user SP before any stack switch**, when the entry is from user (E.3);
- on x86, the **stack address of the hardware-written frame** (E.2);
- the context at that instant.

User mode delivers the same at signal queueing and delivery. A delivery also carries the registers
it wrote (PC, SP, argument registers, link register), and `sigreturn` the registers it restored, so the
plugin can emit them as a REGFILE (02 E): no instruction retires those writes. A riscv semihosting
call is not an exception: QEMU services it in place `[R5 F24]`, so it delivers no E.1 entry and
retires through R.1.

Weights and today's state:
- REALITY: Faults nest per task and keep program order. The faulting attempt reached the MMU, even
  though the instruction did not retire (02 D).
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
  - **A frame is pushed at every entry from user, and at a kernel-privilege entry that creates a
    return context.**
    - MIPS: an exception taken with EXL already set saves no EPC, so it pushes nothing. NMI, error
      and debug entries push through ErrorEPC and DEPC.
    - x86: `SYSCALL` and `SYSENTER` are entries from user, so their inline helpers deliver an E.1
      entry.
    - riscv: a firmware redirect (`sbi_trap_redirect`, M-mode delivering a trap into the S-mode
      handler) is an entry too.
  - **A return to user closes every frame of the thread it resumes**, on all four ISAs. No return
    context survives at user privilege. Every other strand's stack is untouched (02 E).
  - **A return that stays at kernel privilege pops the current strand's top frame,** consuming its
    return context. That is ERET, `sret`/`mret` or MIPS `ERET`/`DERET` to a kernel PC, or an x86
    `IRET` whose stack pointer is at the slot the hardware wrote for that frame (E.1 carries it). An
    `IRET` to self, which OSes use to serialize inside handlers, built its own frame and pops
    nothing.
  - A return elsewhere still pops: a fixup (the saved PC rewritten in place), emulation, a `SYSCALL`
    left by `IRET`, or an interrupt from user returning into a signal handler. Matching by target
    would leave such a frame open forever, and the thread's later code would be lost.
  - A return with no frame open is recorded as such, never ignored.
  - x86 `rsm` is the return from SMM, which only an SMI enters (an async entry, E.1).
- ACCURACY: Delivered at E.
- TODAY: A pop happens only on an exact resume-PC match. These returns never pop: x86 real-mode
  `iret` and `rsm`, AArch32 `eret`, riscv `mnret`, MIPS `deret`. x86 pushes a linear PC but compares
  `eip` `[R5 F24]`.
- CHANGE: **RESHAPE**, and cover every return.

**E.3 The thread pointer at every privilege, and the user SP at endpoints.** These are derived in the
plugin from T.1, T.2, R.1 and T.10, plus one added field in E.1.
- REALITY: The hardware has no notion of a thread `[R11 §3, §4]`. Architecturally, it offers:
  - the psABI thread pointer: FS base; for an x86 32-bit compat process, the user GS base wherever it
    lives (GS base while not swapped, the `KERNEL_GS_BASE` shadow while swapped), which SWAPGS moves
    and never writes; `TPIDR_EL0`, and `TPIDRURO` (`TPIDRRO_EL0`) for an AArch32 compat process; riscv
    `x4`; MIPS `UserLocal`. The kernel's own GS base is never read;
  - the user SP, at exception entry from user and at the return to user.

  No architectural event marks an in-kernel thread switch. Thread-pointer writes are often inline,
  with no single choke point `[R11 §3, §4]`.
- INTENT: Thread identity from architectural state only `[01 §4a][ruling 2026-11-02]`; never a join,
  and a loud report at the condition where the architecture cannot name a thread `[02 E rule 3][ruling
  2026-08-18T01:05Z]`.
- CORRECTNESS: The plugin needs four things, delivered **during fast-forward too**. In fast-forward
  op exposure is limited to the thread-pointer writers, and E.1, E.2 and E.4 are delivered, so that
  identity is a function of the whole run (02 E):
  - **the thread pointer's value at every privilege, and the retirement of every write to it**,
    identified by T.1 (the ops writing it) and T.2 (helper or cpreg writes, a `mov gs`, `wrmsr
    KERNEL_GS_BASE` or `wrgsbase` included; a riscv `csrrw` whose CSR is `sscratch` is named by its
    helper's row), delivered by R.1 with the value before and after, and read through T.10's register
    identity. 02 E rule 2 decides which writes are switch evidence: a write that leaves the value
    unchanged, a SWAPGS and a riscv `x4` write sourced from `sscratch` are not;
  - **the user SP at the E.1 entry from user**. This is a new E.1 field. x86 loads RSP from the TSS
    during delivery `[src target/i386/tcg/seg_helper.c:1009-1012]`, so QEMU captures the user SP
    before the stack switch. On aarch64 the user SP is in the banked SP_EL0, and on riscv and MIPS in
    the GPR, all readable at entry;
  - **the user SP at the E.2 return to user**, read after the return retires;
  - **the entry event itself**, which opens a span (02 E rule 2), and the return, which names the
    thread it resumes (02 E rule 2) or proves a join (rule 3).

  The plugin reads values value-blind. It never interprets one as "the current task", never binds a
  degenerate value, and reads no OS structure, per-image offset or memory location as identity
  `[02 E]`.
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
- INTENT: Refresh the content gate at every committed change, with a MIPS EntryHi write taken when
  the new ASID next governs execution (02 E) `[§3.6]`.
- CORRECTNESS: Every write that changes the translation context is covered.
- ACCURACY: Delivered at E.
- TODAY: `register_asid_write_cb`, plus an event. Missing: riscv `vsatp`, `hgatp` and V-mode
  transitions; MIPS `tlbr`, `mttc0`, MMID, and the CP0 TLB writes `tlbwi`/`tlbwr` (the gate's
  re-read after an unreadable refresh, 02 E); aarch64
  TTBR1, the TCR.A1 ASID (the label reports TTBR0 only) and the EL2 regime writes `[R5 F25]`.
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

**E.8 Disk-I/O ownership,** from the store that published each request.
- REALITY: A request is published by one guest store in one thread.
  - **virtio:** the store that made the element available. In a split ring that is the store that
    wrote the element's avail-ring slot entry, which is written once per element and reused only
    after the pop, so its writer is unique. In a packed ring it is the descriptor's avail flag. The
    doorbell only says "look": under
    batching one doorbell releases elements published by several threads, and under notification
    suppression there is none.
  - **IDE/AHCI:** the command-issue write (AHCI `PxCI`, the IDE command register).
- INTENT: The consumer models thread blocking on I/O `[02 E]`.
- CORRECTNESS: QEMU states each queue's ring range at queue setup (the split avail ring, or the packed
  descriptor ring), and states it again at every device reset or queue re-setup, so the plugin keeps
  the last writer only for those addresses. DEVIO START and STOP are delivered **per virtqueue
  element**, at `virtqueue_pop` and `virtqueue_push`. START carries the consumed slot: the split
  ring's avail index the pop read, `last_avail_idx` modulo the ring size `[src v10.0.8
  hw/virtio/virtio.c:1219, 1718]`, or the packed ring's descriptor index `[src v10.0.8
  hw/virtio/virtio.c:1876]`. The owner is the context of the delivered store to that slot entry or
  avail flag. The block backend's merging of elements into one request does not matter here. Stores
  are delivered only for gated contexts inside an open segment (R.2), so an element published from
  an ungated context or during fast-forward has an `UNRESOLVED` owner. For IDE/AHCI the owner is the
  command write's context.
- ACCURACY: Exact wherever a delivered store published the element. Otherwise the owner is
  `UNRESOLVED`, never positional.
- TODAY: `register_devio_cb` credits the doorbell writer on the vCPU-context virtio path, and
  everything else falls back to positional attribution, `attr=pos`, "a guess otherwise" by golden's
  own docs `[docs quickstart.rst:979-992]`. Its v13 change inserted an argument rather than appending
  it.
- CHANGE: **RESHAPE** to per-element events with the publishing address. Positional attribution and
  doorbell crediting are removed.

**E.9 Async delivery, recorded on the interrupted thread.** The delivery carries the departure PC
and the context at that instant. The async window is a frame on the **interrupted guest thread's**
nesting (E.1).
- **It closes** at the exception return that pops that frame (E.2).
- **A context switch inside the handler suspends it.** The frame stays on the departed thread. When
  that thread is switched back in, still inside the handler that was running when it was switched
  out, its window is still open. The rest of its handler is excluded until the exception return that pops
  its frame.
- REALITY: An interrupt is delivered to one CPU at an instruction boundary `[R5 §1.6]`. The handler
  borrows the interrupted task's kernel stack `[R5 §1.4]`. If it preempts, the interrupted task
  "resumes at its departure PC later, possibly on another CPU" `[R5 §1.6]`; until the handler's
  return pops its frame, what runs on that task's kernel stack is still the handler. The handler
  belongs to the interrupt, not to the task's program, until it returns.
- INTENT: Async exclusion `[§3.6]`; depth is per guest thread.
- CORRECTNESS: The window belongs to the thread that was interrupted, so the resumed thread's handler
  tail is never traced as synchronous work, outside the counted fresh and silent classes (02 E). The interrupted thread's block was already emitted at
  delivery, with the departure PC as its successor.
- ACCURACY: Delivered at E, with the BQL held, under W.14's leaf-lock rule.
- TODAY: The window is per vCPU. It closes at a main-loop
  lookup by PC match, with tp and root discriminators, and needs a reset API `[R9b S5]`. The root
  discriminator exists because two no-TLS processes running one static image share a thread-pointer
  value, so a twin resuming at the same VA passed the (pc, tp) test `[git:75f8e8f987]`.
- CHANGE: **RESHAPE.** The close is an event on a per-thread frame, not a PC match. Where the key has
  a root, the twin case cannot arise: a twin is a different thread, with its own nesting, so its
  returns pop its own frames. Twins the key cannot separate (02 E rule 3's silent cases) share a
  nesting, so a return can close the other twin's frame: a stated bound, since nothing marks it. No
  PC, thread-pointer or root comparison is made.

### W — a contained, zero-effect wrong path  (serves `[02 F]`)

**W.1 The speculative session, and what it snapshots: all of `CPUArchState`.** That is:
- the architectural registers, renamed and commit-time alike;
- the LL/SC monitors and the softfloat status;
- QEMU's emulation state held there: `cc_op`, the hflags caches, MIPS `btarget`/`bcond`, the exception
  staging fields;
- and, from `CPUState`, `cflags_next_tb` and the fields the wrong path can write (below).

Architectural state that QEMU keeps **outside** `CPUArchState` has one of two rules:
- a derived cache of it is rebuilt from `env` at the close (riscv `pmu_event_ctr_map` from
  `mhpmevent`);
- a primary copy (the MIPS CP0 TLB) is never written on the wrong path (W.6).

`CPUState` fields the wrong path can write (`halted` from a wrong-path HLT/WFI/WAIT, `exception_index`)
are restored with the snapshot. `CPUState`'s request fields are **never** restored: `icount_decr`, `exit_request`,
`interrupt_request` and the work queue. They carry kicks and requests from other agents, which are
served after the excursion (W.4). The wrong path writes registers in place (W.6), and the snapshot
puts them back. No other agent writes `CPUArchState` during the excursion (W.16), so the restore is
total, with no mask.
- REALITY: A squashed path leaves nothing behind. Every real event in the CPU lands after the
  excursion's instant (W.16).
- INTENT: Zero architectural effect `[§3.5]`; "no events should be fabricated" `[ruling 2026-08-19]`,
  and none lost: a real event lands after the instant (W.16).
- CORRECTNESS: The whole-machine diff (02 §3.4 rule 3), hunted exhaustively over every subject and
  never by hand list, proves that after an excursion only real events have changed the machine `[R8
  H3, H22][memory feedback_enumerated_zeros]`. The golden restored device-written bits while the CPU's own
  timer callback was still writing them, and that erased real interrupts and caused the aarch64
  storm `[git:9cd08d33aa][git:76a7eca0bd]`. W.16 removes the concurrent writer, which is the cause.
- ACCURACY: Taken at the branch's resolution, inside the bracket: its retirement, except where T.8's
  break puts the point earlier (a taken branch-likely, before its slot; a commit-time redirect,
  before it executes).
- TODAY: On the four ISAs, a memcpy of `CPUArchState` up to `end_reset_fields`, taken while other
  agents may still write into it `[R9b W1]`.
- CHANGE: **RESHAPE** to a total restore of `CPUArchState`, under W.16.

**W.2 A side-effect-free "would this instruction fetch fault" query,** per mode, covering every byte
fetched, including page 2 of a straddling instruction.
- REALITY: A frontend stops only when a fetch would fault. Inside a present, executable page it
  decodes whatever is there.
- INTENT: The three stop reasons. "THIS SHOULD NEVER BE CONFLATED WITH THE TLB … THE QEMU TRANSLATION
  BUFFER"; "identify which pages are code pages, effectively which would 'fault' or not for the given
  address space" `[ruling 2026-11-01T21:43]`.
- CORRECTNESS: The answer comes from the mode's real mapping state:
  - User mode: the process's PROT_EXEC map, `page_get_flags & PAGE_EXEC`, tested in
    `probe_access_internal` `[src accel/tcg/user-exec.c:889-929]`. That is QEMU-user's model: it never
    applies `READ_IMPLIES_EXEC` and models no core without NX/XI, so a readable non-exec page never
    executes `[R9b §1.1]`.
  - System mode: a debug-mode walk for `MMU_INST_FETCH` at the wrong path's privilege and regime.
    x86 needs a debug mode added to `mmu_translate`. a64, riscv and mips need a public fetch entry over
    their internal walkers `[R9b §4.1]`.
  - Translation off: the physical map and PMP.
  - **What lies behind the address.** The walk also answers whether the physical address is backed
    by RAM or ROM. On aarch64, riscv and MIPS an unbacked fetch faults in QEMU, through each target's
    `do_transaction_failed` (synchronous external abort, instruction access fault, instruction bus
    error) `[src v10.0.8 target/arm/cpu.c:2686][src v10.0.8 target/riscv/tcg/tcg-cpu.c:147][src
    v10.0.8 target/mips/cpu.c:562]`, and x86 has none: stop 3. On x86 with paging off it does not fault; the fetch reads open bus `[R9b §1.1]`. A
    device-backed fetch faults on no ISA, but cannot be made without a device read, which the wrong
    path never performs (W.5). For a device region, and for unbacked memory where the target does not
    fault, the interim reading is owed to the maintainer (02 §6): the fetch produces no instruction,
    and the walk ends with the system fetch-fault stop. For an unbacked x86 paging-off fetch that
    departs from what the hardware does.
  - **MIPS.** Segment and privilege come first, from the core's own segment configuration
    (`SegCtl0`–`SegCtl2`, which QEMU programs to the legacy map by default `[src v10.0.8
    target/mips/cpu.c:364-380]`), never a fixed kseg list. In the legacy map kseg0 and kseg1 are
    unmapped kernel segments, where a kernel-mode fetch never takes a translation fault, and under
    `Status.ERL` kuseg is unmapped too (the segment's EU bit). A user-mode fetch of a kernel-only
    segment, or an odd PC on a core without MIPS16 or microMIPS, raises Address Error, which is a
    fetch fault `[R4 §1.3]` for the odd PC. Only a mapped segment reaches the TLB question. Whether a fetch there would fault
    depends on whether the core walks page tables itself.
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

QEMU continues at the fall-through itself. A data fault does not end the instruction: QEMU writes the
faulting load's destination with an address-keyed placeholder, so younger instructions run, and the
access is delivered `ABSENT`; the plugin propagates taint from it (02 F). An execution fault QEMU
raises (an undefined instruction, a divide fault) continues at its fall-through with its
destinations `NOT-PRODUCED`. Wrong-path retirements and accesses are delivered as on the correct
path. **The step starts from 02 F's entry state,** which for a MIPS delay-slot class
includes the delayed-branch state (the BDS/BL hflags, `btarget`, `bcond`). For a correct-path
not-taken branch-likely the start is the slot, with `bcond` set to taken and `btarget` the taken
target, so the slot runs and then transfers to the target. A must-fire cell covers it. The step owns its own `jmp_env` and `exception_index`, so a wrong-path exception
unwinds only the step.
- REALITY: The frontend knows what it fetched and where it stopped.
- INTENT: The same content as the correct path; stop reasons recorded `[§3.5]`.
- CORRECTNESS: QEMU states what happened. The plugin infers nothing.
- ACCURACY: The outcome arrives at the end of the step.
- TODAY: `qemu_plugin_exec_tb` returns a bare `bool`. Exceptions longjmp out of the whole TB, and
  `spec_clear_exception` plus PC arithmetic reconstruct what happened `[R9b W3, W13]`.
- CHANGE: **RESHAPE.**

**W.4 Run the excursion immediately after the correct-path TB returns,** before
`cpu_handle_interrupt`/`cpu_handle_exception`. Only a gated context requests one (02 D). The TB that
carries the request (the branch's, or the one T.8 ends before a commit-time redirect) is made to
exit by setting `icount_decr.u16.high`, not `exit_request`, which would leave `cpu_exec` for the
iothread. When the code reservation fails (W.13), the excursion runs instead from the TCG thread's
exclusive handler, outside `cpu_exec`.
- REALITY: The wrong path starts from the state at the branch, not from an interrupt vector.
- INTENT: The entry state is the state 02 F names for the branch's class.
- CORRECTNESS: No correct-path host code is live, so nothing is nested inside a callback.
- ACCURACY: A pending interrupt is delivered after the excursion, where it would have been, in
  guest time; host-anchored device latency is the stated exception (02 §6).
  TB starts are already interrupt-check points, so no new check point is introduced.
  `cpu_handle_interrupt`, which runs next, clears `u16.high` and reads the request levels itself
  `[src v10.0.8 accel/tcg/cpu-exec.c:798-878]`. So a kick that lands during the excursion simply waits for
  it: nothing is deferred and nothing is re-armed. `cflags_next_tb`, which a correct-path event may
  have set (for example `CF_NOIRQ` after an I/O recompile), is emulation state carried across the
  excursion, never consumed by it `[02 §5.2: the cflags_next_tb leak]`. When it carries `CF_NOIRQ`,
  `cpu_handle_interrupt` returns early without clearing `u16.high` `[src
  accel/tcg/cpu-exec.c:3207-3213]`. The next TB is `CF_NOIRQ` and does not poll, and the following
  loop iteration clears it. So no kick is lost and no TB is cut.
  - **Witness (must be 0):** a request pending at the bracket's close with `u16.high` clear, the one
    field a past wave saw the wrong path clear and not restore (331,862 brackets) `[memory
    project_livelock_theory_ledger:1713-1716]`. Its positive control plants a clear inside a bracket. Layer 3 names every
    step-path write of `u16.high`.
- TODAY: The excursion runs nested inside the next correct-path TB's exec callback `[R9b W3]`.
- CHANGE: **RESHAPE.** The point is placed after the TB return in `cpu_exec_loop`. It is not the
  `plugin_flush_pending` point, which sits inside the interrupt-handling loop `[src
  cpu-exec.c:3535-3555][review 02a B7]`.

**W.5 One host-independent sandbox route for every wrong-path memory access.** This covers:
- watchpoints are never consulted: a debug exception is taken at commit, and `cpu_check_watchpoint`
  would raise a debug interrupt from a path that never retired, under an unconditional `bql_lock()`
  `[src accel/tcg/watchpoint.c:74-84]`. The bracket's close asserts `watchpoint_hit` is clear;
- the store buffer, which holds **every** wrong-path store, to RAM and device addresses alike. It
  forwards its data to every younger wrong-path load of those bytes **in memory**;
- the atomic shadow, as a must-be-0 assertion: under the sandbox no access reaches it;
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
- CORRECTNESS: One route, on every host and in both modes. Golden's `~CF_PARALLEL` is kept (W.9)
  because the parallel atomic helpers would bypass the store buffer.
- ACCURACY: Applied at A. Store-to-load forwarding is exact, so the D1/D2 holes are closed.
- TODAY: Two routings exist. `CF_FORCE_SLOW` works only in the i386 backend. `TLB_FORCE_SLOW` works
  only in softmmu, and needs a full TLB flush per excursion, a capability gate, and `_exit(1)` for
  user-mode WP on non-x86 hosts `[R9b §4.2]`. Past the hard cap, stores are silently not forwarded.
  Tag memory goes ungated beyond its own gates.
- CHANGE: **RESHAPE** into one sandbox at QEMU's memory choke point.
  - **Where it sits:** in `do_ld*_mmu`/`do_st*_mmu`, in both modes. That is where every access lands,
    a helper's own C accesses included (FXSAVE/XSAVE, MOPS, the aarch64 SETG slow path through
    `cpu_st16_mmu`), and it is where the golden intercepts `[src accel/tcg/cputlb.c:3247-3604][src
    accel/tcg/user-exec.c:1330-1434]`.
  - **Host pointers:** under speculation `probe_access` and `tlb_vaddr_to_host` return no host
    pointer, so no helper writes RAM directly.
  - **The op pass:** after exposure (T.1), a pass only moves guest `qemu_ld`/`qemu_st` onto the
    generic `helper_ld*`/`helper_st*_mmu` calls. So the reader sees the guest memops, never their
    sandbox form.
  - **The sandbox's own reads** use host atomics where the host has them for that size, and
    otherwise read bytewise and flag the access non-atomic. The value stays `OBSERVED`. They never
    reach the atomicity predicate or `cpu_loop_exit_atomic`.

**W.6 On the wrong path a write is made, and its effect on the machine is not.** Registers are written
in place, so younger wrong-path reads see them, and W.1 restores them. Memory writes go to the W.5
store buffer. What is gated is the **effect**. QEMU performs effects at a small set of choke points,
and each one is gated by **origin**: it does nothing when the calling vCPU is on the wrong path. A
device driving the same funnel is never suppressed `[R10 §4, C-dev]`.

The effect classes:
- device MMIO and PIO accesses (W.5);
- interrupt lines and pending-bit updates (`qemu_irq_*`, `cpu_interrupt`, the per-target pending
  setters);
- timer re-arms (`timer_mod` from a CPU timer or comparator write);
- TLB installs and flushes, `tb_flush`, and page-table A/D writeback and demand paging;
- breakpoint and watchpoint host objects (x86 DR, Arm debug);
- the guest entropy pool behind RDRAND/RNDR/IRG/riscv `seed`. It is not advanced, and the value is
  `ABSENT`;
- QEMU-internal side effects of pure reads: the lazy MIPS Count expiry in `cpu_mips_get_count`, the
  MIPS `Random` LCG step, and the deterministic tick's advance. The value is returned frozen;
- instruction-count debug triggers (riscv `helper_itrigger_match`, which runs per instruction whatever
  the TB's flags `[src target/riscv/debug.c:740-765]`), and PMU overflow interrupts. PMU counts are
  CPU state that the restore undoes;
- MIPS IOCSR/ITC;
- **writes into another CPU or into state CPUs share**: MIPS MT `mtt*` into another VPE, DVPE/EVPE,
  and `mtc0 Count`, which writes the shared Count base and its sibling copies;
- **writes into device state through a system register** (the register part is made in place; the
  device part is the effect, as for the MIPS `Cause` IP0/IP1 software bits, whose line raise is
  gated): x86 CR8 → APIC TPR, the x2APIC MSRs,
  GICv3 `ICC_PMR`/`ICC_EOIR*`/`ICC_SGI*R`, and IMSIC indirect writes;
- **architecturally side-effecting reads**: interrupt acknowledge and claim (ICC_IAR, a PLIC or IMSIC
  `*TOPEI` claim, the i8259 acknowledge) and device-register reads that pop or latch. They are not
  made, and the value is `ABSENT`. The golden's IMSIC gate returns a fabricated 0 instead `[src
  hw/intc/riscv_imsic.c:206-221]`.

Two writes need their own rule:
- **What QEMU's TLB or translations cache is not written on the wrong path.** The criterion is every
  write QEMU makes effective by flushing its TLB or its translations (riscv `write_misa` calls
  `tb_flush`, `[src target/riscv/csr.c:2209]`), plus the MIPS CP0 TLB itself (written by TLBWI/TLBWR,
  stored outside `CPUArchState` `[src target/mips/cpu.h:1230]`). A flush QEMU makes only to install a
  watchpoint does not count: debug-register writes are made in place, and their watchpoint objects
  are the effect. That covers:
  - the translation regime (x86 CR0/CR3/CR4/EFER; aarch64 TTBRn/TCR/SCTLR/HCR/VTTBR/VTCR/SCR_EL3;
    riscv `satp`, `mstatus` MPRV/MPP/SUM/MXR, `mnstatus.MNPV` and the H-extension registers);
  - x86 PKRU (`helper_wrpkru` flushes);
  - riscv PMP `[src target/riscv/pmp.c:497, 554, 615]`.

  A real core does not run younger instructions under such a change before it commits:
  - x86 MOV to CR, WRMSR and WRPKRU serialize;
  - Arm applies a new regime only after a context-synchronizing event;
  - PMP changes need SFENCE.VMA;
  - MIPS TLB writes need a hazard barrier.

  On the wrong path the write is not made, and a younger read of the field is `ABSENT`. Every other
  mode register, `vl`/`vtype` included, is renamed state: written in place, and effective for
  younger wrong-path instructions.
- **Fault state written during fault detection**: x86 CR2 in `x86_cpu_tlb_fill`; MIPS BadVAddr,
  Context, XContext and EntryHi in `raise_mmu_exception` and on misalignment `[src
  target/mips/tcg/system/tlb_helper.c:529-603][src target/mips/tcg/ldst_helper.c:32-45]`. A real core
  writes them only when it takes the exception, and the wrong path reports the outcome instead (W.3).

**Reads.**
- CPU state, pending bits included, is read in place: the instant, plus the wrong path's own writes
  (W.16 keeps everything else out). Comparator status is evaluated, never read from its lazily
  stored bit (Tm.10).
- State held in a device and read through a CPU register (`ICC_HPPIR*`, `ICC_RPR`, the x2APIC
  MSRs, riscv `mtopi`/`stopi`) is `ABSENT`, the same rule as a device load (W.5). A real wrong path
  never performs these reads, so the faithful value is unresolved, not the device's current one
  `[R10 §3 item 1]`.
- Another CPU's state (a MIPS MT move-from-thread) is read live, like memory: a peer VPE runs its own
  correct path without the BQL. That is outside the determinism pin.
- The golden's `ARM_CP_IO`-wide gate returns a fabricated 0 for device-held registers and pure
  counters alike `[R10 C-read]`. Its x86 device-read 0s `[src
  target/i386/tcg/system/misc_helper.c:52-58, 651-662]` become `ABSENT`.

Weights and today's state:
- REALITY: A real machine performs these effects at commit. Speculative register writes are visible to
  younger speculative reads, and a squash undoes them. Many system-register writes serialize, so the
  values younger wrong-path instructions compute follow the forwarding ruling `[02 §3.4][ruling
  2026-11-02]`.
- INTENT: Zero effect; determinism `[§3.5][§3.9]`.
- CORRECTNESS: The gates sit at the effect choke points, so an inline register write needs no gate:
  it is a register write and the snapshot undoes it. The whole-machine diff (02 §3.4 rule 3)
  verifies the rule `[R8 H3, H22][memory feedback_enumerated_zeros]`.
- ACCURACY: The gates act at I.
- TODAY: An enumerated, per-target list of **writer** gates that make the write itself not happen:
  - the device, cr8/MSR, `ARM_CP_IO`, RISC-V lines/timecmp/PMU and MIPS Count/Compare/VPE/Random
    gates;
  - MTRR/MCE, PMSA/SAU, MIPS TLB writes, A/D;
  - x86 RDRAND, MTE IRG and `stgm`.

  On top of the list sit the Arm regime freeze (system-register writes held to retire, `[R9b
  W17r]`), and interrupt replay and an unconditional timer resync, which repair what memcpy rollback
  broke `[R9b T6, T13][review 02a B3]`. x86 CR3 and RISC-V
  `satp` wrong-path writes are not frozen.
- CHANGE: **RESHAPE** the writer gates into effect gates at the choke points. **REMOVE** interrupt
  replay (T13) and the unconditional resync (T6): nothing they repaired can happen. That also removes
  the MIPS and RISC-V timer re-phase, which is not fixed in golden `[R10 H19]`.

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
  per unit `[ruling GAP-2]`, which by derivation needs no clamp.
- CORRECTNESS: The CP and WP shapes are identical.
- ACCURACY: Every iteration is charged.
- TODAY: A borrowed gdb `CF_SINGLE_STEP` (it imports TF semantics and breaks MIPS page discipline),
  and `MOPS_SPEC_MAX_BYTES = 256` (it truncates the access stream and fabricates register results).
  Neither is fixed in golden `[R2 §5.3][R3 G19][R9b W10]`.
- CHANGE: **RESHAPE** to a translation meaning of one iteration, derived from the architecture's
  per-iteration interruptibility, not from any earlier tree's fix. The clamp
  is **removed**.

**W.9 Translate at most the remaining budget** on the wrong path. Wrong-path translations carry a
**dedicated cflags bit**, so they never collide with a correct-path translation. That matters under
`-icount` in particular, where the correct path mints exact-count TBs. They are **cached in the one shared code cache** like any TB: hashed under their bit, and listed on
their pages so SMC invalidates them. A lookup takes its physical page from the W.2 walk, never from
`get_page_addr_code`, which would install a TLB entry. The wrong path executes far more than the correct path, so its
translations must persist across excursions. A separate wrong-path region that resets was measured
to thrash, "UNUSABLY SLOW" `[memory project_specmode_codecache]`. They also carry:
- **no `CF_PARALLEL`**, as golden does `[src accel/tcg/cpu-exec.c:764, 881]`. The atomicity
  predicate `cpu_in_serial_context()` is **left alone**, because `tb_flush` reads it too. Every
  wrong-path memory access goes through the W.5 sandbox at `do_ld*`/`do_st*_mmu`, which makes its
  own read. So no wrong-path access ever reaches `cpu_loop_exit_atomic`. The lowering differs
  between the regimes, and golden's templates differed with it `[R8 R-W1-3]`; T.1 therefore takes
  atomic rows from the architectural statement, never from the lowering, and its must-be-0 counter
  catches any content key whose facts differ between two translations;
- `CF_NOIRQ` and no icount billing (Tm.3). A kick that lands stays set and is served after the
  excursion (W.4);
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

**W.10 Wrong-path syscalls are fetched, never performed,** with a must-be-0 witness that sits at the
host syscall boundary itself, so it fires on every route, the omission route included, where
golden's blocked counter read 0 while a syscall reached the host `[R8 N9 F2/F6]`. A planted omission
is its positive control.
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

**W.13 Code-buffer capacity, by construction.**
- **R is sized from the buffer.** It is a stated fraction of the code buffer. Each wrong-path TB's
  total footprint (body, slow-path stubs, constant pool, relocations, search data, descriptor and
  alignment `[src v10.0.8 tcg/tcg.c:6477-6498][src v10.0.8 accel/tcg/translate-all.c:427]`) is capped
  at C = max(R/`wpdepth`, Cmin), through QEMU's existing `-2` arm that halves the TB and retries.
  **Cmin is QEMU's own per-TB bound, not a measurement.** QEMU refuses a TB whose host code passes
  `UINT16_MAX` before its finalization tails, and halves it `[src v10.0.8 tcg/tcg.c:6481-6482]`; the
  slow-path stubs and constant pool that follow have their own `-2` checks `[src v10.0.8
  tcg/tcg.c:6489-6498]`. A one-instruction TB past that bound aborts QEMU at the arm's `assert(max_insns
  > 1)` `[src v10.0.8 accel/tcg/translate-all.c:391]`, with or without the tracer. So every TB that
  can exist fits in `UINT16_MAX` plus the backend's stated tail bound plus its search data and
  descriptor, and that is Cmin. One excursion runs at most `wpdepth` wrong-path TBs, so it fits in
  `wpdepth`·C.
- **The reservation is enforced in the allocator.** At the W.4 point, before the bracket opens, an
  excursion reserves R atomically through `tcg_tb_alloc`/`tcg_region_alloc`, for MTTCG regions and
  for user mode's single region alike. While the vCPU is running inside `cpu_exec`, no exclusive
  section can start (`start_exclusive` waits for every running vCPU to reach `cpu_exec_end` `[src
  v10.0.8 cpu-common.c:191-232]`), so no peer's flush takes the reservation back before the
  excursion ends. A peer whose allocation then fails flushes through its own queued exclusive work,
  after this excursion.
- **A failed reservation leaves `cpu_exec` by the `EXCP_ATOMIC` pattern.** At the W.4 point the vCPU
  sets a new exit code at or above `EXCP_INTERRUPT` and leaves through `cpu_loop_exit`, as
  `cpu_loop_exit_atomic` does with `EXCP_ATOMIC` `[src v10.0.8 accel/tcg/cpu-exec-common.c:84-90]`.
  `cpu_exec_loop` re-enters at `cpu_handle_exception`, which returns any code at or above
  `EXCP_INTERRUPT` before `cpu_handle_interrupt` runs `[src v10.0.8 accel/tcg/cpu-exec.c:719-725,
  951-955]`, so no interrupt is delivered. The TCG thread handles the code directly after
  `tcg_cpu_exec` returns, as it handles `EXCP_ATOMIC` with `cpu_exec_step_atomic`, with the BQL
  dropped and before `qemu_wait_io_event`, so no queued work and no VM stop intervene `[src v10.0.8
  accel/tcg/tcg-accel-ops-mttcg.c:93-117][src v10.0.8 accel/tcg/tcg-accel-ops-rr.c:257-273]`. The
  handler is `cpu_exec_step_atomic`'s own shape `[src v10.0.8 accel/tcg/cpu-exec.c:562-615]`:
  `start_exclusive`, with the BQL not held; `do_tb_flush` and the reservation; **the whole excursion
  bracket inside the exclusive section**, taking the BQL inside it (W.15); then `end_exclusive`. The
  BQL is never held across `start_exclusive`, so no lock-order cycle forms (W.14), and a peer that
  holds the BQL inside `cpu_exec` releases it and reaches `cpu_exec_end` as it would for any
  exclusive section. Peers waiting in `exclusive_idle` are blocked behind the excursion, so they are
  in k (Tm.1). `last_tb` is cleared by the exit, so no freed TB is chained.
- **User mode.** `cpu_loop` runs `process_queued_cpu_work` after `cpu_exec_end` and before its trap
  switch `[src v10.0.8 linux-user/i386/cpu_loop.c:214-217, 315-316][src v10.0.8
  linux-user/riscv/cpu_loop.c:37-46][src v10.0.8 linux-user/aarch64/cpu_loop.c:39-41, 118-119][src
  v10.0.8 linux-user/mips/cpu_loop.c:75-77, 203-204]`. The items queued there (peers' flush requests,
  plugin E.6 reads) write no CPU state, so the excursion's entry state is untouched. Signals are
  processed after the switch.
- **The install check** refuses a buffer that cannot hold `wpdepth` TBs of footprint C beside the
  correct path's working space, and names the sizes. A TB never straddles regions (`tcg_tb_alloc`
  moves to a new region past `code_gen_highwater`), so a region of size s holds ⌊s/C⌋ of them. Under
  MTTCG every peer may hold a region after a flush, so the check is (regions − (`max_cpus` − 1)) ×
  ⌊region size / C⌋ ≥ `wpdepth`. With one region (user mode, and every serial or `-icount` system
  run `[src v10.0.8 tcg/region.c, tcg_n_regions]`) it is ⌊(buffer − a stated margin) / C⌋ ≥
  `wpdepth`. A validator flush-stress cell uses the smallest admissible `-tb-size`.

So an excursion always fits, and a wrong path is never cut for buffer reasons.
- REALITY: Host capacity is not a fetch reason.
- INTENT: The walk never stops for a host-instrument limit `[§3.5]`.
- CORRECTNESS: The reservation is atomic, so any number of peers launching at once cannot overcommit.
  That matches the recorded approach, a reserve for the in-flight chain in the one shared cache
  `[memory project_specmode_codecache]`. A stale wrong-path lifetime label once inflated the pending-bytes count and drove spurious
  flush requests `[memory project_livelock_theory_ledger:196-198][git:269516e0e2]`, so a must-be-0 check holds the
  reservation and facts-cap accounting at zero outside open excursions.
- ACCURACY: A "must be 0" overflow counter proves the bound.
- TODAY: A shared reserve of up to 2 MiB, cut when exhausted, 299 times a run under chaining. That
  is golden bug F12, not fixed in golden `[R9b W21]`.
- CHANGE: **RESHAPE** to the enforced reservation and the exclusive handler.

**W.14 Lock order.**
The order is:
1. the BQL, which every excursion holds (W.16);
2. page locks;
3. the plugin's leaf locks. Nothing that holds a leaf lock acquires any other lock.

The rules that keep it:
- **No translation-time plugin work takes the BQL.** The plugin's translation time is excluded by
  Tm.1, which takes no lock. The inversion of `[git:2c260268b8]` came from a translation-time
  callback taking the BQL under page locks.
- **No translation holds a page lock while it may take the BQL.** A code fill whose page walk
  touches MMIO takes the BQL, and today the page-1 fill runs with page 0 locked `[src
  v10.0.8 accel/tcg/translator.c:299]`. The fix is upstream's own `tb_lock_page1` pattern:
  - drop page 0;
  - look up page 1 with no page lock held;
  - relock both pages in order;
  - restart the translation through its `-3` arm.

  The page-1 physical address and host pointer the unlocked lookup found are carried across the
  restart, so the restarted pass does no lookup and takes no BQL under the page locks (each pass
  resets `host_addr[1]` today `[src v10.0.8 accel/tcg/translator.c:142]`). Page 0 stays locked across the
  code read and `tb_link_page` on the restarted pass, so SMC invalidation can never fall between
  them. Then the excursion (the BQL, then page locks for its
  own translations) and a peer's translation can never form a cycle.
- **Translate-on-demand (T.5) runs only outside translation,** with no page lock held. A T.5 call
  from a translation-time callback would re-enter the translator loop on the thread's own
  `tcg_ctx` while that translation is in flight, and its W.2 walk can take the BQL under the held
  page locks `[git:2c260268b8][R9b W23]`.
- **The exclusive handler (W.13)** takes `start_exclusive` with the BQL not held, and the BQL inside
  the exclusive section, the order `cpu_exec_step_atomic`'s callers already keep `[src v10.0.8
  accel/tcg/tcg-accel-ops-mttcg.c:106-109]`.
- **User mode** has no BQL hold. Its translation lock is `mmap_lock`, which comes before page locks.
  User-mode debug reads also take it, and a plugin callback under it takes only leaf locks.
- **No plugin callback acquires the BQL.** A callback dispatched with the BQL held takes only leaf
  locks, and never waits on another vCPU or on a writer drain. That covers the whole wrong path,
  E.1/E.9/R.1 inside `do_interrupt`/`cpu_exec_interrupt` `[src v10.0.8 accel/tcg/cpu-exec.c:745,
  802]`, E.6 work items and reset. Devio events run on the device's thread: the main loop under the
  BQL, a dataplane iothread without it, or, under record/replay (ioeventfd off), the vCPU thread.
  They also take only leaf locks.
  - This reverses R10's P12 ("plugin lock → BQL; never dispatch a plugin callback under the BQL"):
    callbacks do run under the BQL here. H38's cycle, golden's `exec_lock` held across the launch,
    cannot form, because no plugin lock is ever held while another lock is taken `[R10 H38, P12]`.
- **A QEMU helper the wrong path reaches never re-takes the BQL.** The `ARM_CP_IO` accessors, the
  riscv `mip` updaters and the x86 CR8 path take it when it is not already held. That is the
  `BQL_LOCK_GUARD` form, which riscv's `mip` updater already uses `[src
  target/riscv/cpu_helper.c:808]`, and a small change where a helper locks unconditionally today
  `[src target/arm/tcg/op_helper.c:1001-1076]`.
- **The guest-poweroff route** records its shutdown in the device write and dispatches it after the
  write completes, since "releasing it mid-handler would publish a half-updated device"
  `[git:13c24d8c4e]`. Its status is kept in L.1.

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

**W.15 The BQL is held across every wrong-path excursion, on every target.**
- REALITY: The excursion is one guest instant, and nothing else may touch the CPU inside it (W.16).
  Every agent that would is QEMU code that holds the BQL: device code raising or lowering lines,
  every VIRTUAL timer callback on the main loop's timerlists, the CPU's own timers included
  (`vclock_agency_consume`, `[src system/cpu-timers.c:590-596]`), the PMU and trigger timers, RNMI,
  and the monitor. Under the vCPU agency no other thread consumes VIRTUAL deadlines (Tm.7). MIPS MT's
  cross-VPE writers do not take it today. They are made to: move-to/from-thread, the sibling Count
  re-arm of a peer's `mtc0 Count` (`mips_count_rearm_siblings`, `[src
  target/mips/system/cp0_timer.c:277-314]`), and DVPE's `mips_vpe_sleep`, which writes `halted`
  unlocked `[src target/mips/tcg/system/cp0_helper.c:75-94]`. So the BQL is the closed CPU. In user
  mode no other agent writes a CPU's state, and the hold is a no-op. Under MTTCG, excursions on
  different vCPUs serialize against each other on it, which is the hold's main cost.
- INTENT: The ruling holds x86's hold: "KEEP for now, POST-REBUILD follow-up" `[ruling 2026-10-28]`.
  The derivation above extends the same hold to the other three targets. It is required by this
  design's choice of a total restore (W.1), not by reality `[R10 §6.2]`; that reading is 02 §6's.
- CORRECTNESS: One existing lock replaces a per-CPU bracket lock, its funnel lists, its lock level,
  the entry-race window, replay and the reconciles. The BQL-alone shape was measured on x86 only
  `[git:620cc7a01c][R10 H37]`; the other targets' measurement is the W.16 witness. Golden drops a real DVPE aimed at a sibling in an excursion;
  that is a golden bug, not fixed in golden.
- ACCURACY: For exactly the bracket (W.16).
- TODAY: x86 only `[src cpu-exec.c:2580-2677]`.
- CHANGE: **RESHAPE** to every target. The hold can go after the rebuild only for a mechanism that the
  whole-machine diff (02 §3.4 rule 3) proves closes the CPU as well. The MIPS sibling Count re-arm takes the BQL
  across both the shared Count base store and the re-arm. Its cost under MTTCG (device work and peer
  MMIO wait while any vCPU is in an excursion) is a measured Layer-3 item against the rate bar. It is
  also guest-visible: peers' VIRTUAL timer callbacks and device work wait for every excursion's BQL,
  so with `wp` on their timer interrupts and I/O completions arrive later in guest time. That is the
  owed peer-timing decision (02 §3.4, §6).

**W.16 One bracket per excursion.**
- It opens before the snapshot, with the BQL taken (W.15), and closes after the restore and the
  discard of the store buffer.
- Every exit route, normal or longjmp, runs the same close.
- Inside it the vCPU is never non-speculative.
- REALITY: The excursion is one guest instant. Whatever else touches the CPU happens after it in
  guest time, and the guest sees it where it would have been in guest time `[R10 C-bracket]`,
  host-anchored device latency excepted (02 §6).
- INTENT: Zero time and zero effect `[§3.5][§3.8]`; "no events should be fabricated" `[ruling
  2026-08-19]`, and none lost; interrupts managed by the simplest interface `[ruling 2026-11-02]`.
- **The processing stall is held for the bracket**, on every target. The stall `[git:e33fdc7e58]`
  gates the four places QEMU evaluates a VIRTUAL deadline, so while it is held no deadline on that
  clock is found expired and no callback on it is entered, on any timerlist; armed timers stay armed
  and are evaluated once after the release. It is scoped to the excursion, as the landed
  `63a6e21ca4` scopes it, never to correct-path windows: keyed to the machine-wide refcount that
  correct-path windows own, it measured RED, 6 of 12 against 0 of 12, because it stalled timer
  processing across correct-path windows `[memory project_livelock_theory_ledger:436-457]`. Its
  release notifies only when it hid a deadline, through the reader/releaser handshake, since a
  hidden deadline the main loop is never re-notified of is a hang `[git:e33fdc7e58]`.
  - **Why it is kept under the hold.** The hold closes the main loop's VIRTUAL callbacks, which need
    the BQL: hold alone admitted 0 in-excursion callbacks on x86, against 219 without it `[memory
    project_livelock_theory_ledger:470-477]`. It does not close a VIRTUAL timer on an iothread's
    AioContext timerlist, which runs without the BQL; golden counts any such arm as
    `vagency_aio_virtual_arms` and finds none in its machines `[src include/qemu/vclock-agency.h:94-98][src
    util/vclock-agency.c:123-137]`. The stall closes it, and R10 records that removing the stall
    under the new shape "is UNTESTED. It should not be dropped on argument alone" `[R10 §7.2 (c),
    caveat 1]`. The AioContext arm count is carried as a must-be-0 witness.
  - **Under MTTCG** the stall also hides peers' due VIRTUAL deadlines from their slice-breakout checks
    while any bracket is open. That is part of the owed peer-timing decision (02 §6).
- CORRECTNESS: With W.15 holding the BQL, device code never reads wrong-path state (`[src
  target/arm/cpu.c:968][src target/riscv/cpu_helper.c:859-874]`), and the total restore (W.1) erases
  nothing real.
- ACCURACY: Every excursion, every exit route. A timer due inside a bracket is delivered at the next
  slice breakout after its close (Tm.7). **Witnesses (must be 0), per target:** timer callbacks
  entered inside a bracket on every clock type, and CPU interrupt-line changes inside a bracket, on
  any thread, with a planted positive control (a callback forced into a bracket); and VIRTUAL timers
  armed on a non-main-loop timerlist. R10's H15 A/B, in the rollback world `[R10 §7.2 (c)]`, measured 188
  in-excursion callbacks without the stall and 0 with it `[R10 H15]`. The counters are reported
  through the plugin API, and the plant exists only in test builds.
- TODAY: The open and close are spread across `spec_vtime_pause`/`_resume` and the kick deferral
  `[src cpu-exec.c:963-979, 2808-2843]`, with a fault-skip gap.
- CHANGE: **RESHAPE** into one bracket, holding the BQL and the excursion-scoped stall. **REMOVE**
  the kick deferral, replay and the reconciles.

### Tm — guest time  (serves `[02 §3.4]`)

**Tm.1 Instrument time is never guest time.** That covers the excursion, and correct-path
instrumentation: plugin callbacks (in-TB and per-instruction) and the plugin's share of translation, its callbacks and the op exposure done
for it in `tb_gen_code`. With a plugin `tb_gen_code` costs 63.5 µs per block against 13.2 µs unplugged
`[git:81f5d4da58]`. The difference is plugin and fork translation work, measured as a fixture
constant, not a dose function, and it happens with any plugin `[memory project_livelock_theory_ledger:24-26, 363]`. QEMU's base
translation time is not modified `[ruling 2026-11-02: "Why make modifications we don't need?"]`.
- REALITY: The tracer is not part of the machine. A guest's timers measure guest time per guest
  instruction.
- INTENT: "Its host wall-clock cost is never charged to guest time"; "A wrong path consumes exactly
  zero guest time" `[§3.8]`.
- CORRECTNESS:
  - **One rule.** On the virtual clock the clock advances at **(N−k)/N**. N is the number of vCPUs able
    to execute (not halted or stopped; 1 under single-threaded TCG). k is the number of them not
    doing guest work: in an excursion, in correct-path instrumentation, or blocked behind an
    excursion (a state test: in N, not executing guest code, while an excursion is open).
    - On one vCPU the clock stands still for the whole excursion, which is ruling D4's freeze `[ruling
      2026-08-13, R10 D4]`, and while the vCPU instruments. That is the machine-wide shape H4 and P3
      tested `[R10 H4, P3]`.
    - Under MTTCG, (N−k)/N is the design's reading of D4, and the choice is owed (02 §3.4, §6).
  - **Under `-icount`** with a fixed shift and `sleep=off`, this holds by construction: the
    instrument retires nothing. With `sleep=on` an idle guest's clock advances by host real time
    `[src accel/tcg/icount-common.c:368-386]`. A never-split sequence (T.6) under-bills the slice by
    at most its length less one, and that is counted.
  - **No double subtraction.** A callback fired by a wrong-path TB is already inside the excursion's
    k, and is not counted again.
  - **Accrual.** Each vCPU accrues its own instrument time divided by the N in force, splitting an
    interval where N changes. The clock reads raw time minus the sum of all accruals, open intervals
    included up to the reading instant. That is the integral of (N−k)/N, so it is monotone, and a
    change of N never moves it. Only the vCPU itself writes its own accrual, so the hot path shares
    nothing.
  - **One formula, nothing composed.** The excursion is an accrual like any other, with no separate
    freeze beside it, so a peer's instrumentation inside another vCPU's excursion is never excluded
    twice.
  - **The excursing vCPU's own k** runs from the launch decision, at the requesting TB's return, to
    the first correct-path dispatch after the close. Its BQL wait before the bracket, the
    reservation and any W.13 exclusive handler's flush are inside it, as instrument time. The record's
    zero for the edge sliver held only because the excursion was kicked from inside an outer freeze
    already held `[memory project_livelock_theory_ledger:337-339]`; W.4's placement has no outer
    freeze, so that zero does not transfer, and the stamps at the TB's return close the pre-side leak
    of #117 ("the stamp is the acquisition instant and everything before it leaks"
    `[cst_runs/p1/freeze/patches/agentF_FIX_waitfree_freeze_stamp.partial.patch:37-38]`).
  - **Witness (CLKEQ):** on one vCPU the clock advances by 0 across each excursion, sampled at the
    requesting TB's return and the first correct-path dispatch after, never inside the bracket, where
    the record found the witness blind by construction `[memory
    project_livelock_theory_ledger:327-339]`. Its positive control is the calibrated widening plant.
    Under MTTCG the measured quantity is each vCPU's clock advance across its own excursions (02
    §3.4).
  - **Blocked behind an excursion.** Excursions serialize on the BQL (W.15), so at most one is open at
    a time, and one global counter E(t) holds the cumulative time an excursion has been open: from
    its bracket's open, or from a W.13 handler's `start_exclusive`, to its close. Only the open
    excursion's vCPU writes it, and it is monotone. A vCPU's blocked
    time over a wait is E(wait end) − E(wait start). The waits stamped are where a peer can stand
    behind an excursion: the BQL's contended acquisition path (an MMIO access `[src v10.0.8
    accel/tcg/cputlb.c:1986, 2007, 2527]`, `cpu_handle_interrupt`, the `ARM_CP_IO` helpers), page-lock
    contention (the excursion translates under page locks, W.14), and `exclusive_idle` (behind a W.13
    handler). That counts exactly the overlap of each wait with open excursions, and each vCPU still
    writes only its own accrual.
  - **QEMU stamps every instrument entry and exit at its choke points**, not by an enumeration:
    - the trampoline around each emitted callback `[src accel/tcg/plugin-gen.c:128-135]`;
    - the `plugins/core.c` dispatcher, through which every other QEMU-to-plugin call passes;
    - the op exposure and `plugin_gen_inject`;
    - the launch decision, the bracket and the first correct-path dispatch after it;
    - the waits above.

    A rate change updates the clock offsets consistently under the clock's seqlock.

    A stamp counts only on a vCPU thread, and only for a vCPU counted in N. A call on a non-vCPU
    thread (devio on the main loop or an iothread) withholds no vCPU's guest time; lifecycle
    callbacks run on a vCPU (L.1) and count as that vCPU's instrument time. A halted vCPU running an
    E.6 item is not in N, so it is not in k either, and the clock can never run backward.
  - The wrong path reads time at its bracket's open.
  - **What this rule cannot exclude** is 02 §6's one list of unfreezable components.
- ACCURACY: There is no lag and no absorption point. The cost per callback (a host clock read and an
  atomic) and the fixed per-TB cost the fork adds (R.1's exit-arm delivery, the stamps, inline ops)
  are measured in Layer 3 against the rate bar, and only against it: cost is never offered as a cause
  or co-cause of a stall `[memory project_livelock_theory_ledger:1918-1921]`. #117's refuted fix
  stamped the freeze at its start by moving `cpu_clock_offset`, which can step the clock backward;
  the rule keeps the clock continuous at both edges, and Layer 3 shows the stamps are not that fix
  `[memory project_livelock_theory_ledger:1380][cst_runs/p1/freeze/patches/agentF_FIX_waitfree_freeze_stamp.partial.patch:56-57]`.
  Layer 3 carries its baselines and the `-d nochain` rule for transparency ratios `[memory
  project_livelock_theory_ledger:2118-2120]`.
- TODAY:
  - The excursion freeze is `spec_vtime_pause/_resume`, with the excursion-scoped processing stall
    `[R9b T2, T4]`.
  - In-TB callbacks are charged `[ledger #122]`.
  - Translation-time work takes the BQL through `vclock_pause` `[src cpu-exec.c:2896-2898]`.
  - An attempt that excluded base translation was reverted `[git:81f5d4da58, faf1e1aff7]`.
  - The correct-path bracket edge leaks up to 2.13 ms per window `[ledger #117]`.
- CHANGE: **RESHAPE** both freezes and `vclock_pause` into the one rule. The excursion-scoped
  processing stall is kept (W.16).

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
translated without icount or slice billing and `CF_NOIRQ` (W.9). So they decrement neither
`u16.low` nor the icount and poll no exit request. Instruction-count triggers and PMU overflow
interrupts are effects gated by W.6. PMU counts are CPU state that the restore undoes.
- REALITY: In icount mode, time is the count of retired instructions. Under agency, the slice is the
  delivery bound of guest events, in guest instructions. A squashed path retires nothing.
- INTENT: Zero time; positioning independent of the wrong path `[§3.8][ruling R-1016-C]`.
- CORRECTNESS: A budget that is never consumed needs no save and no restore. The golden billed its
  wrong-path TBs and then repaired the counts:
  - `IcountFreeze` `[git:800106129c]`, without which icount over-counted 11–27×;
  - the slice save/restore in `util/cst_bqslice.c`;
  - a recorded attempt to give the wrong path its own quantum moved the CP's own quantum, leaked time,
    and was held `[ledger #504, #507]`.
- ACCURACY: Per excursion. The correct path's own quantum is untouched, and the walk is never
  truncated by it.
- TODAY: Billed, then frozen and restored `[src include/qemu/cst_bqslice.h]`.
- CHANGE: **RESHAPE** to no billing. `IcountFreeze` and the slice save/restore go.

**Tm.4** is merged into Tm.1.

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
- CORRECTNESS: The vCPU class is the only consumer of VIRTUAL deadlines. That fixed the #106
  mechanism on x86 by
  intervention `[git:34e55de9fc]`, and its class (#48) stays open `[R10 H36][memory project_livelock_theory_ledger:2106]`.
- ACCURACY: Evaluation happens at slice breakouts.
- TODAY: `util/vclock-agency.c`, with its delivery bound, the guest-instruction slice of
  `util/cst_bqslice.c` (65,535 instructions, the u16 cadence icount itself uses) `[src
  include/qemu/cst_bqslice.h]`.
- CHANGE: **KEEP** both. The slice's wrong-path save/restore goes, since wrong-path TBs are not billed
  (Tm.3). Of the agency's five tripwires `[src include/qemu/vclock-agency.h:78-98]`,
  `vagency_aio_virtual_arms` becomes W.16's must-be-0 witness and `vagency_stall_fence_hits` stays the
  stall's; `vagency_consume_runs`, `vagency_spec_mode_skips` and `vagency_foreign_vruns`, the
  unconsumed witness and the `CST_BUDGET_QUANTUM` override move out of the base (§2.4).

**Tm.8 A frozen clock must not wedge a legal guest.**
- REALITY: A device timer that re-arms at "now" is legal guest programming.
- INTENT: Time is never the cause `[§3.8]`.
- CORRECTNESS: These are upstream defects that a frozen clock makes fatal. They are fixed on the fork
  with proof tests: MIPS GIC clamp `[git:964fbeb09a, 2bb3b88946]`. The RISC-V itrigger defects
  `[git:346910c7c5, aad4c7800d]` are upstream defects of another kind: reached only under `-icount`,
  which the rebuild supports, not exposed by a frozen clock. The `timerlist_run_timers` re-arm bound `[git:4f01146454 …]` is **kept pending the
  maintainer's word**: it sits on the boundary between an instrument that finds a source bug and
  machinery that survives one `[memory feedback_fix_at_source]` (§4).
- **Not one of these:** the MIPS R4K "Compare behind Count" rescue `[git:fb1cbca1bb, 1746348e32]`.
  - It re-arms 2^24 ticks out instead of a full wrap. When that fires, `cpu_mips_timer_expire` sets
    TI and raises the line while Count ≠ Compare `[src target/mips/system/cp0_timer.c:105-116,
    207-213]`. That is a **fabricated interrupt**, which the standards forbid.
  - Its commit message attributes the wedge to emulator time: under cold TCG "the guest's
    read-Count-write-Compare window costs more virtual time than the clockevent's minimum delta". The
    standing ruling does not accept time as a cause of a guest stall `[ruling 2026-08-12, memory
    feedback_time_is_never_the_cause]`, so that attribution is the commit's, not this design's. What
    is architectural is the state: a Compare written behind Count arms a full wrap.
  - Ruled: a **declared, counted deviation until measured** `[ruling 2026-11-02]`, reported in the
    run's statistics. The measurement that removes it: the arm at a full wrap, as the architecture
    defines, on both clocks, holding the invariant "no guest write is left behind Count unserved" over
    a run count with the power stated for the wedge rate it must exclude. A rate alone is not the
    criterion `[memory feedback_full_reliability_no_improbability]`.
- ACCURACY: At device evaluation.
- CHANGE: **KEEP**, with their tests.

**Tm.9 The tracer runs under QEMU record/replay.**
- REALITY: Replay is the strongest determinism instrument there is.
- INTENT: Determinism; "Icount is a prereq for determinism, and record/replay" `[ruling 2026-08-17,
  memory project_livelock_theory_ledger:1399][ledger #139]`.
- CORRECTNESS: A wrong-path excursion consumes no replay events and no icount (Tm.3). The BQL hold
  and the instrument-time rule are consistent with the replay log.
- ACCURACY: Every excursion.
- TODAY: The plugin crashes under record/replay `[ledger #139]`.
- CHANGE: **ADD.**

**Both guest clocks are supported** `[ruling 2026-11-02]`: the host-derived virtual clock with agency
(Tm.1, Tm.7) and `-icount` (Tm.3). Every Tm need holds on each, and validation runs both.

**Tm.10 Comparator status and its interrupt line move together.** A register read whose helper runs a
recalc reads the virtual clock, so it is translated as I/O (`translator_io_start`, last in its TB under
`-icount`). Otherwise `-icount` aborts with "Bad icount read" `[git:07149706e6]`. These are ISTATUS, Sstc STIP,
MTIP and MIPS TI.
- REALITY: Hardware computes comparator status continuously, and drives the interrupt line from it.
- INTENT: Register data is the architectural value `[§0]`.
- CORRECTNESS: QEMU stores the status lazily, when a host timer fires. So a correct-path guest can
  read "counter past compare, status clear" for up to a slice under agency, a state no real machine
  is in `[R10 C-status]`. Computing only the bit on read would create the opposite unreal state:
  status set with no line raised and nothing pending. So:
  - **on the correct path**, a read of comparator status evaluates the status function at the read
    instant and sets status and its line together. It never calls `timer_mod`: the devices' own
    recalc paths (`riscv_timer_write_timecmp`, `cpu_mips_timer_update`) re-arm relative to now, which
    re-phases the timer `[R10 H19, P6]`. The armed deadline stays as it was, and its later expiry
    finds status and line already set. An idempotence witness checks that an armed deadline is
    unchanged across a status read;
  - **on the wrong path**, a status read evaluates the same status function, against the counter at
    the bracket's open, and writes nothing: no status bit, no line. It never reads the stored bit,
    which QEMU updates lazily and would show the unreal state above. A wrong-path `Cause` read on
    MIPS therefore carries the TI that `cpu_mips_get_count`'s own expiry check would set, which W.6
    suppresses as a write.
  - The read needs a helper to run the function in. Arm `CNTV_CTL_EL0` already has a `readfn` `[src
    v10.0.8 target/arm/helper.c:3204]`; the MIPS `Cause` read is an inline load today `[src v10.0.8
    target/mips/tcg/translate.c:5492]`, and gains a helper.
- **The status function is each architecture's own.**
  - Arm ISTATUS and riscv STIP/MTIP are level comparisons (counter ≥ compare).
  - MIPS TI is a **latch**, not a comparison. It sets when Count *equals* Compare, Count being a
    32-bit counter that wraps, and only a Compare write clears it. So the MIPS recalc sets TI when
    Count has passed Compare since the last evaluation, and leaves it set otherwise.
- ACCURACY: At the read. Interrupt *delivery* keeps the agency bound, which is stated `[02 §3.4]`.
- TODAY: Stored bits.
- CHANGE: **ADD.**

### L — lifecycle and contract  (serves `[02 A]`, `[02 I]`)

**L.1 Shutdown and reset notification,** delivered on a vCPU while the machine is still readable,
with the origin and whether a guest instruction is in flight.
- REALITY: A machine powers off or resets.
- INTENT: A run must be able to end; a reset's new world is never recorded `[§3.7]`.
- CORRECTNESS: The trace closes while the machine can still be read. Shutdown and reset callbacks are
  dispatched with the registering plugin's own id; golden dispatched them with id 0 `[R8 N9 W2]`.
- ACCURACY: `in_guest_insn` is inferred from `current_cpu` plus the BQL, and that is stated.
- TODAY: `register_vm_shutdown_cb` (v16, reshaped at v20/v21) and `register_vm_reset_cb` (v22)
  `[R9b L1, L2]`. Dispatch drops the BQL on every route except the guest-poweroff direct route, which
  `[git:13c24d8c4e]` marks as the open case.
- CHANGE: **KEEP**, and close the poweroff route: **owed**. It records its shutdown in the device
  write and dispatches after the write completes (W.14).

**L.2 One enforced version contract** (§3).
- REALITY: A plugin and the QEMU it loads into are built separately. A stale plugin reads shifted
  fields as data `[git:375ccacbe7]`.
- INTENT: Every interface above means what it says `[§4.5]`.
- CORRECTNESS: Every change moves a version the loader checks, in a namespace that cannot collide
  with upstream's. A refusal is per plugin: a plugin below the floor is refused alone, and the run
  goes on. Golden's version floor called `_exit(1)` and killed the run when an old-API plugin was
  co-loaded `[R8 N9 W1]`.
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
  the header exports `[R9a lines 553-554]`.
- CHANGE: **KEEP.**

**L.4 User-mode determinism pins.**
- REALITY: Guest-visible pid, entropy and addresses are inputs.
- INTENT: `[§3.9]`.
- CORRECTNESS: The `-pid` vpid bijection, including process-group targets (`kill(-pgrp)`,
  `PRIO_PGRP`), which golden left untranslated `[R8 N9]`, and `getrandom` from `-seed`
  `[git:07fb07507f]`; non-fixed mmap placed by QEMU `[git:89ef914bae]`; the `do_fork` stack fallback
  `[git:1a87be9109]`. Two static-TLS build guards protect it: the plugin's `[git:9f7079cf7f]`, and the
  emulator's, a per-emulator `-tls-guard` build check with a 65,536-byte ceiling `[src
  meson.build:4345][git:90b49e0b5d][R9a §5]`.
- **Guest time, ADD.** While a plugin is loaded, `clock_gettime`, `gettimeofday` and `time`, and the
  vDSO entries that issue them as syscalls, return the deterministic per-vCPU tick (Tm.6), as
  `getrandom` returns the seed's stream. Today they return host time `[src v10.0.8
  linux-user/syscall.c:9661-9664, 10626-10631, 13005-13019][src v10.0.8
  linux-user/x86_64/vdso.S:22-36]`, so a program that reads the time is not deterministic and its
  correct path can move with `wp`. Exactness is claimed for single-vCPU user mode with these pins
  (02 §3.6).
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
| Statement verbs that compensate for a reader inside QEMU: `window_*`, `borrow_*`, `note_preserve_read`, `state_read`/`state_write`/`state_write_from`, `block_stop`, `note_split_access` + `note_element_accesses`, the wide-field and fan pools, `INSN_DF_EA_EXT_FOLDED` | REMOVE | With ops exposed and derivation in the plugin, the plugin sees the lowering. The ownership facts of `window_*`, `borrow_*` and `block_stop` are carried by T.1's exit and lender brackets; state reads and writes by T.1's ops and T.2's rows, and an architectural read no op shows by the vocabulary row (02 B); the rest by T.4/T.8 or derived plugin-side |
| Decodetree `!word=`; `insn-df-words.tsv` ×2; `scripts/insn-df-words.py`, `mips-df-ident.py`; `insn-dataflow-words.h` | RESHAPE → T.3 | QEMU states rule identity only |
| Helper-usage TSVs (i386, arm), `declare_helper_usage`, `note_vec_operand`, and their scripts (`scripts/insn-df-usage.py`, `scripts/insn-df-arm-fpst-rows.py`) | RESHAPE → T.2 | Register and env effects, pointer operands included, move into the plugin-side table for all four ISAs. Guest-memory access envelopes stay QEMU-side, declared per helper (ruling 2026-10-28 item 4). Both are checked against a runtime lower bound |
| `declare_regfile`; `scripts/cst-regmap.py`; regmap/gdbmap TSVs; MIPS gdb XML | RESHAPE → T.10 | One identity. The both-direction refusal is kept |
| Static branch-target plumbing | KEEP (T.7) + fix | EIP mask; MIPS never-taken targets; `BLTZAL $0` |
| Conditional-direction stamp (v25) | RESHAPE → R.1 | It becomes the retirement record. Coverage for MIPS branch-likely is owed; nanoMIPS and R6 compact branches are deferred with R6 (T.3). The never-cleared slot goes |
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
| `translate_at` | RESHAPE (T.5) | ADD decode-only translation: a never-executed translation needs no host code, so it has no decline |
| `plugin_decode_only_nobuf`, the decline counter for a full buffer `[src accel/tcg/translate-all.c:303, 360]` | REMOVE | Nothing declines (T.5) |
| Memory-value API returning `VALUE_INVALID` past 16 B | KEEP | The per-delivery bound (01 §3.10's `MO_128`). A wider architectural access is the concatenation of its pieces up to 64 B, and `ABSENT` past it (R.2) |
| Determinism pins | KEEP (Tm.6, L.4) | |
| ELF build attributes (`include/elf.h` +41 against v10.0.8; `linux-user/plugin-api.c` include; `champsim_tracer_elf_attrs.h`) | REMOVE | No consumer, and the wrong source: the ISA is the CPU model QEMU emulates `[R9a §5.3]` |
| Behavioural oracle (`accel/tcg/oracle.c`, `CF_ORACLE`, `tests/oracle/*`, `--enable-oracle`) | RESHAPE, as **black-box validation apparatus** | Only its runtime state diff is used: a lower bound on a helper's effects, an observation of real execution, with its stated limits. Its IR derivation is golden's derivation, sealed during writing, and is not the verifier `[memory feedback_no_reference_code_when_writing]`. It is not a tracer input. Its tests are in no build system today; the validation layer wires them |
| The `cst_capture` meson option and the comparison capture it builds `[git:d8fe8a425d]` | KEEP, as validation apparatus | The referee scores QEMU's classification from this capture. It is never built into a release |
| MSA register-name overflow `[git:e5038f35bd]` | KEEP | Upstream defect (§4) |
| Unimplemented-opcode length, MDMX reserved, EXTRQ /0 `[git:082a999443, 06c6cf6186, acb8e9b3e0]` | ADD → T.12 | Fixed only on `refs/arc3/monster-tip` (a ref, not a branch), not on `champsim-trace`. Carried |
| Capstone residue in docs | REMOVE (docs) | The code was retired at `[git:053215a43a, ad93fb6e5f]` |

### 2.2 Wrong-path family `[R9b §5A]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| W1 state save/restore (memcpy up to `end_reset_fields`) | RESHAPE → W.1 | The defined snapshot |
| `end_reset_fields` markers added to non-target `cpu.h` files (alpha, avr, tricore, xtensa, loongarch, …) `[git:11709a7cc3]`, and riscv's fork-added marker `[git:3f94e23262]` | REMOVE | They sized the memcpy prefix. W.1 restores `CPUArchState` whole |
| `gen_mops_plugin_tb_end`, the plugin-forced TB end after a MOPS instruction `[git:7594901a7e]` | REMOVE → R.3 | Each MOPS unit is delivered from the step itself (R.3), so no TB end is needed to reach a per-unit point |
| riscv IMSIC wrong-path gate returning 0 `[src hw/intc/riscv_imsic.c:206-221]` | RESHAPE → W.6 | A `*TOPEI` claim is a side-effecting read: not performed, value `ABSENT`, never 0 |
| `contrib/plugins/wptrace_tests/*` (per-ISA wrong-path assembly tests) | KEEP, as validation apparatus | They exercise wrong-path faults on every ISA. The validation layer wires them |
| W2 `set_pc/get_pc` | KEEP (W.3, W.4) | The plugin names the excursion's start PC, the direction it derives `[02 F]`, and reads the PC back |
| W2 `qemu_plugin_write_register`, and the `gdb_write_register` export it needed (`gdbstub/gdbstub.c`) | REMOVE | Zero consumers |
| W3 `exec_tb` nested in a callback; `tcg_ctx_drop_gen_tb` | RESHAPE → W.3, W.4 | |
| W3 `qemu_plugin_exec_inline_insn` | REMOVE | Zero consumers |
| W4 `spec_mode_begin/_end`, `in_spec_mode` | RESHAPE → W.16 | Folded into the one bracket |
| W5 spec store buffer and forwarding | KEEP (W.5) | Sized by construction. The soft-budget **stop** goes |
| W6 atomic shadow | RESHAPE (W.5) | The wrong path's atomics read and forward through the sandbox. Their reads are atomic where the host can make them so, and are otherwise flagged non-atomic. The shadow's own path is unreachable because `CF_PARALLEL` is cleared on every wrong-path TB `[R9b W6]`, so it becomes a must-be-0 assertion |
| W7 `CF_FORCE_SLOW` | RESHAPE → W.5 | |
| W8 `TLB_FORCE_SLOW`, entry flush, `spec_mode_supported`, `_exit(1)` | REMOVE | They existed only because W7 was per host backend |
| W9 TLB-install log, victim-promotion denial, large-page save | REMOVE → W.6 | A TLB install by the wrong path is an effect, gated. The wrong path's fetch and data walks use non-installing fills (W.2), so nothing needs logging. Never a full flush at excursion end `[ruling 2026-08-13]` |
| W10 host-pointer denial | KEEP (W.5) | |
| W10 MOPS 256-byte clamp `[git:12e6f61f33]` | REMOVE → W.8 | It truncates content and fabricates results |
| W11 linux-user signal routing; sigbus code-fetch exemption | KEEP (W.11) | |
| W12 placeholder for wrong-path data faults | RESHAPE | QEMU continues: the faulting load's destination takes an address-keyed placeholder so younger instructions run (W.3). The access is reported `ABSENT` and taint propagates plugin-side. **Never for instruction fetches** (W.2) |
| W13 `spec_clear_exception` | REMOVE → W.3 | |
| W14 x86 `raise_interrupt2` gate | KEEP (W.12) | |
| W15 halt / SVM / SMM aborts | RESHAPE → W.3 | Reported as a commit-time redirect; the walk continues |
| W16 wrong-path syscall barrier and counter | KEEP (W.10) | |
| Wrong-path `~CF_PARALLEL` `[src accel/tcg/cpu-exec.c:764, 881]` | KEEP (W.9) | The parallel atomic helpers would bypass the store buffer |
| MIPS MT cross-VPE writers (`mtt*`/`mft*`, `mips_count_rearm_siblings`, `helper_dvpe`/`mips_vpe_sleep`) | ADD → W.15 | They take the BQL, so they land after a sibling's excursion |
| W17–W20 device/global gates, Arm regime freeze, MTRR/MCE/PMSA gates, A/D suppression, MIPS TLB-write gates; x86 RDRAND / MTE IRG / `stgm` gates `[src target/i386/tcg/int_helper.c:447ff][src target/arm/tcg/mte_helper.c:234ff]` | RESHAPE → W.6 | One rule per writer class, with whole-state verification. The existing gates are its first enumeration. Inline system-register writes, x86 CR3 and RISC-V `satp` become covered |
| W21 code-buffer spec reserve and deferred flush | RESHAPE → W.13 | Sized by construction; never cuts |
| W22 `qemu_plugin_request_tb_flush` + `tb_flush_deferred` | KEEP | The facts store is bounded in bytes, and a deferred flush at its cap bounds it; #91's recorded cure was the nop-slide cap and spec-born reclaim, and the reclaim at the cap was never exercised `[memory project_heap_runaway_solved]`. The deferred, async-safe arm keeps a flush out of an in-flight translation `[memory project_rearchitecture]` (02 C) |
| W23 `translate_at` | RESHAPE (T.5) | Decode-only, no buffer, no decline |
| W24 x86 BQL hold across every excursion | RESHAPE → W.15 | Held on every target as the closed CPU |
| W25 `paging_enabled` launch gate | REMOVE | Reality continues to the budget with translation off. The gate stood for two causes `[R9b W25, §3 case 4]`: an unbounded nop slide, which the budget bounds per walk, and garbage templates growing across excursions, which keys-only retention, the facts store's byte bound and template retirement bound (02 C). `paging_enabled` stays as state (E.7) |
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
| S12 devio | RESHAPE → E.8 | Per-element events with the publishing address |
| S13 never-split | KEEP (T.6) | |
| S15 MIPS MT `evp_owner` `[git:bf7a505c97]`; malta per-CPU MVPControl `[git:cf2d71ace6]`; DVPE/EVPE atomic `[git:e7df2be670]` | KEEP | Upstream defects (§4). The `-smp 4` wedge that remains is owed |
| x87 FABS/FCHS clear C1 `[git:be9ca3ce9b]`; MIPS odd PC without an ISA-mode ASE `[git:d2ccb70eb4]` | KEEP (§4) | Upstream defects |
| x86-64 linux-user SYSCALL writes RCX/R11 `[git:8c8fa49be1]` | KEEP (§4) | Upstream defect: a dependency hardware breaks survived the call |
| `b0a355b519`, `8d90d0eb6a`, `58ac41599f`, `79ea63935a`, `7cdf63a003`, `3331f6eeb2` | KEEP (§4) | Upstream defects, each fixed at source |
| 34Kf Config3.ULRI `[git:740b8e446f]`, QEMU half | KEEP (§4, E.3) | The real 34K implements UserLocal. Without it the guest never writes the thread pointer |
| x86 CR3 bit 63 (PCID NOFLUSH) masked in the address-space report `[git:6db5eeaa47]` | KEEP (E.7) | The label must not change on a NOFLUSH write. It is unobservable under TCG today, and correct when PCID appears |
| `contrib/plugins/meson.build` (the plugin, tools and tests build) and the `disas/disas-target.c` residue | RESHAPE | The build is rewritten for the rebuild's parts. The disas residue goes with Capstone's removal |
| S15 `MIPS_MVP_DEBUG` | REMOVE | Diagnostic |

### 2.4 Time and lifecycle `[R9b §5B, §5D]`

| Modification | Verdict | Reason |
| --- | --- | --- |
| T1 CP vclock pause | RESHAPE → Tm.1 | Its BQL-taking form formed the page-lock inversion (W.14). Correct-path instrument time is excluded by the per-vCPU instrument-time rule instead |
| T2 WP vtime pause | RESHAPE → Tm.1 | The excursion freeze becomes the one instrument-time rule |
| T3 `qemu_plugin_vclock_ns` | REMOVE | Nothing in the design reads guest time. Stall detection uses architectural denominators, the retired count `[02 A]` |
| T3 `qemu_plugin_icount_enabled` | REMOVE | Zero consumers |
| T4 processing stall (excursion-scoped, `63a6e21ca4`) | KEEP → W.16 | Held for the bracket on every target. It closes an AioContext VIRTUAL timer, which the BQL does not, and its removal under the hold is untested `[R10 §7.2 (c)]` |
| T5 IcountFreeze | REMOVE → Tm.3 | Wrong-path TBs are not billed, so nothing needs freezing |
| T6 `spec_clock_resync` (unconditional) and every per-target resync body | REMOVE → W.6 | Nothing a timer depends on is rolled back. It re-phased MIPS and RISC-V timer interrupts `[R10 H19]`. The x86 body only arms the tick lock, which is armed at install instead (Tm.2) |
| T6x TSC lock | RESHAPE (Tm.2) | Armed at install, machine-wide, at a declared rate |
| T7–T9 device fixes | KEEP (Tm.8) | Upstream defects a frozen clock makes fatal (§4). The `timerlist_run_timers` re-arm bound among them is kept pending the maintainer's word |
| T10 vclock agency | KEEP (Tm.7) | It fixed the #106 mechanism on x86 by intervention `[git:34e55de9fc]`; class #48 stays open |
| T11 det ticks | RESHAPE (Tm.6) | |
| T12 RTC | KEEP (Tm.5) | |
| T13 interrupt replay, the device-owned masks, the line carries and the exit reconciles | REMOVE → W.15, W.16 | No device write reaches the CPU inside the bracket, so nothing needs replay |
| riscv `wfi` ends its TB `[git:07149706e6]` | REMOVE | The idle resync it served was already deleted (`cd92dde13a`); what remains behind it is the `CST_TIMER_DIAG` probe, a diagnostic. `wfi` retires in its helper (R.1) |
| MIPS Count and Cause upstream fixes `[git:053a0cc9b4 (with `machine.c`), 5b9ecaec94]`; their corrected comments `[git:f5747e0d43]` | KEEP (Tm.8, §4) | Upstream defects. The `cpu-exec.c` comment of f5747e0d43 goes with the resync |
| The MIPS Compare-behind-Count rescue `[git:1746348e32, fb1cbca1bb]` | KEEP, as a declared, counted deviation (Tm.8) | It fabricates an interrupt. Ruled: kept until measured (02 §6); the measurement is the architectural full-wrap arm with no wedge (Tm.8) |
| x86 IGNNE written on vCPU 0 by any vCPU's x87 load `[git:d8531a8492]` | KEEP (§4) | Upstream defect; it also kept the write off a peer on the wrong path |
| L1 shutdown, L2 reset | KEEP (L.1) | |
| L3 per-entry-point version gates | REMOVE → §3 | |
| L4 determinism pins | KEEP (L.4) | The qemu-user time syscalls join them (ADD, L.4) |
| Emulator static-TLS build guard (`-tls-guard`, `tests/check-emulator-static-tls.sh`) `[git:90b49e0b5d]` | KEEP (L.4) | A large static TLS block stops a guest from creating threads (the `do_fork` lesson) |
| Tests that prove KEPT fixes: `tests/plugin-shutdown/*`, `tests/tcg/riscv64/itrigger-priv.S`, the riscv sigbus code-fetch test, `tests/unit/test-timer-rearm-bound.c` | KEEP | Each proves a KEPT fix |
| Diagnostic levers in base QEMU: the `CST_*` names in `accel/tcg/cpu-exec.c` (wprot, sdiff, tlbsave, clkeq, clkaudit, clkprobe, fetchgate, specescape, `CST_NO_BQLHOLD`, `CST_RUNTIMERS`, `CST_WP_FULLFLUSH` …); `CST_TIMER_DIAG` (riscv `time_helper.c` ×3, `cpu_helper.c:2376`, `csr.c:1673`, `op_helper.c:606`, `riscv_aclint.c` ×2); `CST_IRQ_DIAG` (riscv `cpu_helper.c:654`, mips `tlb_helper.c:1585`); `CST_ILL_DIAG`; `CST_TICK_DIAG`; `plugins/core.c` `CST_ASYNC_NOGATE` (an A/B lever) and `CST_ASYNCPROD_DIAG`; `plugins/api.c` `CST_SPEC_ESCAPE_DIAG`; the agency tripwires `vagency_consume_runs`, `vagency_spec_mode_skips`, `vagency_foreign_vruns`, the unconsumed witness and the `CST_BUDGET_QUANTUM` override (Tm.7) | REMOVE | Instruments of past hunts. Diagnostics live in the plugin and in tests |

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
| `qemu_plugin_hwaddr_is_io` dereferences a NULL `haddr` `[R5 §4][src plugins/api-system.c:83-86]` | **not fixed** — owed: return false for a NULL handle |
| MIPS DSP `DP_NOFUNC_PH` never sets the DSPControl overflow flag `[memory project_closeout_sequence]` | **not adjudicated** against the manual — owed |
| The remaining malta wedge's provenance is unproven without a pristine-v10.0.8 run `[memory project_handoff_prepush]` | owed: a pristine-upstream arm |
| A MIPS R4K Compare written at or behind Count wedges a boot whose clockevent expected an earlier interrupt | `[git:1746348e32, fb1cbca1bb]` — kept as a **declared, counted deviation**: its re-arm fabricates an interrupt (Tm.8) |
| `rr_wait_io_event` runs queued vCPU work without setting `current_cpu`, so an E.6 item on a single-threaded run with `-smp >1` reads the wrong vCPU `[src accel/tcg/tcg-accel-ops-rr.c:135-137]` | **not fixed** — owed: set `current_cpu` to the CPU whose work runs, around the queued work |
| `x86_update_hflags()` and `cpu_x86_load_seg_cache()` disagree on HF_SS32 for a null SS in long mode `[memory project_wedge_mechanism]` | **not fixed** — owed, at the state-load path |
| MIPS VPEs of one processor read different Counts | `[git:053a0cc9b4]` |
| A guest write of MIPS Cause overwrites the bits hardware owns | `[git:5b9ecaec94]` |
| An x87 state load on any vCPU clears vCPU 0's IGNNE | `[git:d8531a8492]` |
| x87 FABS and FCHS leave C1 set | `[git:be9ca3ce9b]` |
| The LAPIC latches an IRR bit for the reserved vector 0 and never clears it | **not fixed** — owed. Fix path: `apic_set_irq()` refuses vectors below 16 and sets the ESR "Received Illegal Vector" bit `[ledger 63][R10 §3.5]` |
| `gen_cpu_index` mutates a constant temp, and folds the vCPU index under round-robin | `[git:b0a355b519]` |
| VROUNDSS/SD with VEX.L set aborts on an assert | `[git:8d90d0eb6a]` |
| A reserved CR3/CR4 bit takes `cpu_vmexit` outside SVM, and the machine hangs | `[git:58ac41599f]` |
| MXU register names are unterminated | `[git:79ea63935a]` |
| `cputlb` decrements `n_used_entries` twice | `[git:7cdf63a003]` |
| The MIPS gdbstub enters MIPS16 on an odd PC | `[git:3331f6eeb2]` |
| x86-64 linux-user SYSCALL does not write RCX/R11 | `[git:8c8fa49be1]` |
| The 34Kf model does not advertise Config3.ULRI, so its guest never writes UserLocal | `[git:740b8e446f]` (the QEMU half) |
| An odd MIPS PC enters MIPS16 mode on a CPU without the ASE | `[git:d2ccb70eb4]` |
| riscv `minstret` (and `mcycle` off x86) read host ticks; the tick counter is locked to the virtual clock only on x86 | **not fixed** — owed (Tm.2, Tm.5) `[src target/riscv/csr.c:1280-1294][src system/cpu-timers.c:45-51]` |
| Malta `-smp 4` MT bring-up: DVPE/EVPE made single read-modify-writes and `helper_mtc0_mvpcontrol` a compare-exchange `[git:e7df2be670]`, which closes the non-atomic residual of `[git:cf2d71ace6]` | fixed: the wedge fires 0 times in 320 boots after `[git:bf7a505c97]`, against 30 of 40 before. Three of the 320 stopped on a different mechanism, an RCU grace-period kthread's timer wakeup that never arrived: **not fixed** — owed |
| `timerlist_run_timers` has no re-arm progress bound (kept **pending the maintainer's word** `[memory feedback_fix_at_source]`; in the rebuild no VIRTUAL callback is entered inside a bracket, so Layer 3 must show the route that still reaches the unbounded loop, or cut it at source) | `[git:4f01146454, 78cec2d8b6, ae3255a211, df63f5ddde, 5a5d5d8ef4]` |
| RISC-V itrigger (four defects) | `[git:346910c7c5, aad4c7800d]` |
| MIPS MT: the VPE that disabled the processor is disabled | `[git:bf7a505c97]` |
| Malta shares one MVPControl context across CPUs (15/32 pristine boots wedge); `--disable-plugins` build break | `[git:cf2d71ace6]`. Its non-atomic RMW residual is closed by `[git:e7df2be670]` (row above) |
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
| T.4 decode-site-only facts | folded immediates, access granule and no-access EAs are lost |
| T.7 static target | the taken edge is guessed |
| T.8 delay-slot fact and TB breaks | slot attribution by string match; annulled slots published as executed; no entry state for a branch-likely's or a commit-time redirect's wrong path |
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
| W.6 effect gates by origin | the wrong path rewrites device, TLB, timer, entropy or tag state; interrupts lost; timers re-phased |
| W.7 exception-return gates | speculative privilege drops; walks end by a VA proxy |
| W.8 per-unit REP/MOPS on the wrong path | gdb single-step semantics; MOPS truncation; monolithic hang |
| W.9 wrong-path TBs (own bit, cached, unchained, serial) / W.13 code-buffer bound and reserve / W.14 lock order | a wrong path cut at a host-dependent depth; a cross-vCPU freeze; a wrong path cut by lock contention or a full buffer; a correct path running a wrong-path translation; wrong-path re-translation thrash |
| W.16 one bracket | the wrong path sees host-timed device events; a peer's register write is rolled back |
| W.9 dedicated cflags bit, `CF_NOIRQ`, no billing | wrong-path and correct-path TBs collide; a kick truncates the walk; the wrong path drains the CP slice |
| Tm.10 status computed on read | a guest reads counter past compare with status clear |
| Tm.1–Tm.9 | guest time drifts or runs backward; the #106 stall returns; timers wedge; the wrong path is cut by the CP's slice; wrong-path values depend on host time or on `wp`; replay crashes |
| L.1 shutdown/reset | a system run never finalizes; a reset's world is recorded |
| §3 version contract | a stale plugin reads shifted fields as data |

---

## 6. What Layer 3 enumerates

1. **Per target:** every exit emitter that calls the R.1 hook; every runtime retirement site; the R.6
   extent sites; the user-mode fault and signal sites; the commit-time redirects T.8 breaks before.
2. **Per target:** the W.2 fetch-walker entry; the whole-machine diff's subjects (02 §3.4 rule 3),
   hunted exhaustively, never listed by hand; the W.6 effect choke points, the TLB-flushing writers, and the
   cross-CPU writers; the helpers that must take the BQL conditionally (W.14: the `ARM_CP_IO`
   accessors, riscv `mip` updaters, x86 CR8, FERR `fpu_helper.c:47`, x2APIC `misc_helper.c:462, 663`,
   the aarch64 ERET el-change hooks, `mips_vpe_wake`); the W.7 return gates; the E.1/E.2 sites with their cause classes; the E.3
   thread-pointer registers and the instructions that write them; the E.4 address-space writers.
3. **Formats:** T.1 op exposure and its brackets; T.2 guest-memory envelopes and helper register
   effects (and the lower-bound check that verifies them);
   the T.4 statement set, generic sites first.
4. **The W.5 lowering point** relative to op exposure; the W.13 reserve size; the W.6 effect choke
   points per target; the helpers that must take the BQL conditionally (W.14).
5. **The freeze census** (Tm.1): a source-derived list, per target, of every guest-readable clock,
   counter and timer path, each with one per-excursion row and a planted control; any component that
   cannot be frozen joins 02 §6's one list `[ledger 38a]`. **The Tm.1 instrument-time rule: its trampoline, its reader, its cost per callback, and its error under unequal MTTCG load;** the Tm.3 budget list;
   the Tm.9 replay protocol; the MIPS MT writers made to take the BQL (W.15).
6. **The version namespace and its build-time check.**
