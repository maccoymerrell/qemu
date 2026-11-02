# R8 — Everything already learned: previous-rebuild corrections and the golden-bug ledger

*Research dossier for Layer 2 (cross-cutting EVIDENCE). Questions 1–4 of the brief are context
only for this area. Question 5 (lessons, failures, capabilities) is answered in full. Section 5 below
gives question 6 (unnecessary complexity) from the same evidence.*

## 0. Provenance, conventions, caveats

- **Tree check (brief step 1):** `test -d contrib/plugins/champsim_tracer && git rev-parse --abbrev-ref HEAD`
  printed `tracer-rebuild`. The golden is branch `champsim-trace`, tip **`47e954b18e`** (2026-10-29 20:56,
  "record golden-fix wave 4"). No golden commit is later than 2026-10-29. So anything ruled or found on or
  after 2026-10-30 (GAP B, GAP 2, the WP first-fetch question, the rebuild's M-series) **cannot** be fixed
  in golden, and every such row below says so.
- **Sources read in full:** all 157 files of `memory_archive/memory/`. The 2,131-line
  `project_livelock_theory_ledger.md` was read in full at its head (refuted/confirmed/forbidden/established),
  its closing entry and its ruling-bearing entries. The #106 hunt middle was read via a grep for every
  ruling, rule and landing. Also read: the 514-row archived session ledger, the in-tree golden
  `TASK_LEDGER.tsv` (570 rows, rows 500–554 in full, all pending rows), the maintainer verbatim file,
  `L2_DIRECTIONS.md`, `01_intent.md`, and every golden commit message cited below. Every sha marked
  **G** was verified with `git merge-base --is-ancestor <sha> champsim-trace`.
- **Receipt notation:** `G:<sha>` = a commit on golden (verified ancestor). `R:<sha>` = a commit object
  that still exists in the repo but is NOT a golden ancestor (the deleted champsim-rebuild / clean-rebuild
  trees, or the pre-history-rewrite shas). `mem:<file>` = memory archive file. `L#n` = archived session
  ledger row. `T#n` = golden in-tree `TASK_LEDGER.tsv` row. `V:<time>` = maintainer verbatim file.
  `code:<path>:<line>@golden` = read with `git show champsim-trace:<path>`.
- **Verbatim discipline:** a quote is called verbatim only where the source file says so. Memory files
  often record "verbatim intent". Those are labelled as such.
- **SHA-rewrite hazard (2026-10-28 Wave 2b):** history from the manifest commit onward was rewritten to
  purge private-paper acronyms (mem:project_rulings_2026_10_28). The in-tree ledger row T#542 still cites
  the PRE-rewrite shas (`0bff3bf65c`, `e65458e907`, `6c4e543fe5`), which are **not** golden ancestors.
  Their golden equivalents are `adc7e2537a`, `f6c56e06ee` and `2005a17160`. Never cite a T#542 sha
  without mapping it.
- **Demolition-era hazard (N11-WIDE):** ARC 3 restarted clean from `ff315644d4` on 2026-09-15. Fixes from
  the demolition era (e.g. R:`8e56cc1290`, R:`ccfaf4fdc5`, R:`067ddc5ee8`, R:`f262adc415`) are **not**
  golden ancestors. Only a re-landed equivalent counts. For example, the syscall RCX/R11 clobber re-landed
  as G:`8c8fa49be1`/G:`0637f63560`. The rule (mem:project_handoff_current, "PREP WAVE RESULTS"): 23 of
  the 27 commits cited by the gate tables had no twin at HEAD.

---

## 1. The golden-bug ledger (complete as far as the record reaches)

### 1.1 The four the maintainer named

The maintainer's words: "bugs in golden (wp loop dedup, rep/mop not being unrolled correctly, wrong branch
target criteria, and there is one more I am forgetting)" (V:2026-11-02T00:18:04). And: "there were
certainly a few where it seemed like you patched what you were building but not the golden that should be
made explicit" (V:2026-11-02T00:36:35).

#### (1) "WP loop dedup" — the wrong-path loop collapse plus budget refund. **NOT fixed in golden.**

- **What golden does (verified in code):** the wrong-path accumulator **deduplicates consecutive
  identical instructions** (same pc, same size, same bytes). The accumulator tail check is
  `code:contrib/plugins/champsim_tracer/champsim_tracer_wp.cc:300-453@golden` (`wp_append_fragment_insns`,
  "de-duplicating against the accumulator tail (a self-looping single-insn TB re-appends the same insn)").
  The budget then **charges at least 1 per exec_tb even when every appended insn dedup'd**
  (`…_wp.cc:1895-1903`, `sim_insns += appended_insns ? appended_insns : 1`). A same-pre_pc guard
  **force-advances the PC past the instruction** after `CST_FID_SLOT_COUNT` repeats. The same guard
  **bails the excursion** after 2 no-memop-progress repeats and poisons the target (`…_wp.cc:505-575`).
- **Origin and WHY:** G:`50c7a6f78b` (2026-05-03, "WP: forward-progress guard for stuck spec-mode
  iterations"). An x86 `REP STOSB` with a huge speculative RCX returned from exec_tb with the PC unchanged.
  The dedup kept `appended_insns`=0, so the walk spun until a NULL-deref. The fix was the charge-at-least-1
  rule plus the force-advance nudge. **The mechanism is a breakout for monolithic REPs, not a model of
  fetch.**
- **Discovery as a bug:** the deleted rebuild's **GAP 2** (2026-11-01, mem:project_rebuild_writing_program,
  "M7-WP + GAP 2"). At a multi-insn self-loop's final iteration, golden commits [body; exit-branch
  not-taken] as ONE wrong-path block. Golden also dedups multi-insn loops (≈43% of load/irregular loops)
  and **reclaims wpdepth budget for the dedup'd iterations**. That gives fewer self-loop blocks and
  longer excursions. It contradicts "the charge is never taken back" (deleted plan 30:914-916; pre-filed
  as WP-AC-6). The finding is ISA-generic: x86 templates-only diff of 6,669 lines, riscv diff of 11,078
  lines. It **reopened** the earlier "M6 x86 WP byte-identical" claim, which had been proved on one
  loop-heavy corpus only (mem:feedback_corpus_breadth_byte_identity).
- **Ruling (2026-11-01, recorded as a paraphrase; no verbatim survives):** "the REP/MOPS terminate+refund
  is VESTIGIAL under the current BB-unrolling (each REP/MOPS iteration = its own 1-insn basic block; a
  wrong-path REP runs wpdepth=64 iterations then drops at the normal budget cut — the old refund was only
  a breakout for monolithic REPs spinning on an uninitialized count, now moot; it must NOT be applied to
  loops generally). So the rebuild (emit every real iteration, no collapse/refund, REP/MOPS + general) is
  CORRECT; golden's collapse+refund (incl. mis-scoped to general loops) is an ACCEPTED documented
  divergence." (mem:project_rebuild_writing_program, "★ GAP 2 RESOLVED").
- **Related golden debt:** T#47 (pending), "WP stuck-bail valves terminate an excursion but are invisible
  on the wire". The no-progress bail ends a wrong path for an instrument reason with no wire trace. That
  violates the three-stop rule (V:2026-11-01T21:43:46).
- **Validation must expect the corrected behaviour:** every real wrong-path iteration is emitted as its
  own block. Each iteration costs budget. No collapse and no refund on any loop. Golden **will** differ
  wherever its dedup/refund fires: on any wrong-path loop, REP or MOPS, and at loop exits. Those diffs are
  golden's, not the rebuild's.

#### (2) "REP/MOP not being unrolled correctly" — a family of golden defects

The design invariant (2026-10-28, mem:project_rulings_2026_10_28): "REP and Arm MOPS 'unrolling' is done
by treating the instruction as ITS OWN BASIC BLOCK … every iteration/chunk is one ENTRY of that
single-instruction block, carrying that iteration's register writes and memops. NEVER the same PC more
than once inside a block, NEVER a block whose length varies with the iteration count — fixed-length basic
blocks are the point of the whole design." Ruling 16 (same day): "REPs are treated as branches, and MOPS
SHOULD BE TOO." Tester correction d (V:2026-11-02T00:53:20): "MOPs should be unrolled just like REPs
(already addressed?)", with the instruction that the finding "needs resolved and clarified here so it
doesn't cause confusion during validation later".

| # | Defect | Discovery receipt | Golden status | Validation expects |
|---|---|---|---|---|
| 2a | REP iteration count inferred from memop-callback count, which is a delivery artifact. icount, CF_SINGLE_STEP, TF, irq-shadow and mid-REP faults all changed trace structure. QEMU re-entered after the zeroing iteration, so every can_loop=false REP was billed N+1 with an empty trailing entry. CP rendered 5 blocks against WP 6 for the same REP | L#67, mem:feedback_full_reliability_no_improbability (RULE 2) | **Fixed G:`ffc26a76b8`** (2026-07-29, architectural iterations from do_gen_rep facts) | Fan-out = architectural iteration count, invariant to icount/single-step/CP-vs-WP |
| 2b | Fault mid-REP discarded the pre-fault retired iterations (the self-loop facts arm had been severed by the 0x1E refactor). A staged 96-iteration REP STOSB rendered only 64 stores | L#92, mem:project_blockfid_epoch | **Fixed G:`0f68b4663b`** (2026-08-12) | Retired iterations before a fault are published as a rep-split prefix piece |
| 2c | Last-iteration-only register contract ("option B": iterations 1..N-1 carry width-0 slots). This was installed deliberately as G:`0bc131da50` (re-land of R:`3205d7c1cc`, #174) on the theory that intermediate counters are not architectural results | L#174, mem:project_handoffs_superseded | Ruled a **BUG** 2026-10-28 (AC-22: "a real processor treats REP (and Arm MOPS) as interruptible, so the register file changes per iteration"). **Fixed G:`30e2246c0e`** | Every iteration publishes its own destination values, read from the guest |
| 2d | Trailing zero-work pass under single-iteration translation (every wrong-path REP, every -icount REP). The final iteration published RF set and REG_PC = the REP's own pc. TF single-step took one trap too many | finding (a) of the w2 report, cited in G:`5a6cb09d0a` | **Fixed at the i386 source G:`5a6cb09d0a`** (2026-10-28). The tracer's trailing-pass suppression is now dead code and reads 0 | The final iteration publishes the completed state (RF clear, PC past the REP) |
| 2e | A wrong-path REP that shares its block with earlier insns lost iteration 1 (the WP fragment walk read "landed on insn_pcs[i]" as "did not run") | ruling 16, WP-AC-2, cited in G:`6217ac7b98` | **Fixed G:`6217ac7b98`** | WP REP renders exactly like CP: iteration 1 on the entering block's tail slot, 2..N as one-insn self-loop entries |
| 2f | FEAT_MOPS templates declared 0/0 memops while executions delivered accesses (impossible-slot memops). A wrong-path MOPS was not iterated at all (all accesses on one entry) | T#525, AC-33 | **Fixed G:`e1c3e4a238`** (one access ≤16B per iteration, both paths iterate) | One piece per iteration on both paths |
| 2g | **WP MOPS 256-byte clamp.** `mops_spec_clamp()` cuts the size register to 256 under spec, so prologue P consumes everything and M/E publish nothing. The WP access stream differs from the identical CP execution. The written justification "indistinguishable to any consumer" is false: the memops are the deliverable | T#535 (pending); INC5 "MOPS-CLAMP … false justification" (mem:project_champsim_rebuild); F4 | **NOT fixed in golden.** Verified: `code:target/arm/tcg/helper-a64.c:1843-1852@golden` (`MOPS_SPEC_MAX_BYTES 256`), applied at 6 call sites. Fixed only in the deleted rebuild R:`7c9f44eb03` (2026-09-24): the clamp is removed, Main forms are bounded one page per WP call with an architecturally reachable mid-op exit (EXCP_YIELD) | WP MOPS transfers its real size (each piece one entry, budget-bounded). Golden's WP MOPS is truncated and will differ |
| 2h | The MOPS fan-out varied 16× with watchpoints / MMIO / dirty page / host page size / IRQ timing | L#138, mem:project_handoff_2026_07_29 (d) | **Fixed G:`7594901a7e`** (single reporter, ≤16B tiling, true per-byte only on genuine MMIO) | Fan-out is a function of the architecture, not the emulation |
| 2i | WP REP/MOPS publication channel leaked: CP adopted spec-published REP facts (15k–34k adoptions per stalling cell) | livelock ledger entry 28 | **Fixed G:`2299052a5f`** | WP never feeds CP |
| 2j | The MOPS WP **monolithic-hang hazard**: if QEMU emulates a REP/MOPS monolithically on the wrong path, an uninitialized count spins forever. x86 is safe because single-step makes each iteration interruptible. ARM MOPS is the forward risk | mem:project_rebuild_writing_program (GAP 2 resolution, "THE ONE HAZARD") | Golden avoids it **only through the false clamp (2g)** | A design must bound WP MOPS by budget per iteration, never by a clamp that changes content |
| 2k | WP used `CF_SINGLE_STEP` (gdb single-step semantics) solely to make do_gen_rep translate one iteration. As a side effect the MIPS translator stopped ending WP TBs at page crossings, so a straddling excursion faulted at translation with 0 insns run (0/16 vs 16 on CP) | F5, champsim-rebuild WP suite (mem:project_champsim_rebuild) | **NOT fixed in golden.** Verified: `code:accel/tcg/cpu-exec.c:766,882@golden` still sets `CF_SINGLE_STEP`. Fixed only in R:`7c9f44eb03` (a new `CF_SINGLE_ITER` cflag) | A WP translation obeys page discipline exactly as CP does |

**Clarification for validation (what "unrolled" means in golden today):**
- **Correct path:** REP and MOPS are unrolled correctly in golden as of 2026-10-28/29 (2a–2f, 2h).
- **Wrong path:** golden's REP unrolling is correct per iteration (2e/2d) but sits inside the dedup/refund
  walk of (1). Golden's MOPS wrong path is **truncated at 256 bytes (2g)**, and its WP TBs carry gdb
  single-step semantics (2k). A validator comparing rebuild against golden on any wrong-path REP/MOPS must
  expect golden to be wrong in (1), (2g) and (2k).

#### (3) "Wrong branch target criteria" — fixed in golden

- **Ruling 17 (2026-10-28):** "Wrong-path fall-through taken target from the raw immediate: FIX IT — the
  branch target must come from QEMU's exposed branch-target plumbing (built precisely so the other
  direction of every branch is known); the defect is that the plugin failed to use it."
  (mem:project_rulings_2026_10_28)
- **3a WP-AC-3:** a WP walk that fell through a direct conditional stored the **raw encoded immediate** as
  `taken_pc`. For example `je rel32` serialised `targets: 0x1cd`. 636 templates had a target below 0x10000
  and 827 raw-immediate templates were replaced. **Fixed G:`4004a2c179`.**
- **3b WP-AC-4:** a conditional with no usable immediate, a block sealed at a non-branch, and every
  syscall-class terminator recorded its **own fall-through as its taken edge**. **Fixed G:`4004a2c179`**
  (WP) and **G:`22ffe52bb5`** (CP, 15 x86 syscall templates). The rule: recorded static target, else the
  observed transfer if it is not the fall-through, else no taken edge.
- **3c MIPS BLEZ/BGTZ classified BRANCH_DIRECT_CALL** (opcodes 0x06/0x07 shared the BLEZALC/BGTZALC label
  whose word was "call"), so a predictor pushed a return address never written. Surfaced by 22ffe52bb5.
  **Fixed G:`adc7e2537a`** (pre-rewrite sha 0bff3bf65c).
- **3d Row 543a, coincident-edge direction:** when taken target == fall-through, `taken = (succ != ft)`
  can only read not-taken. "A prior 'fix' that hardcoded taken=true for this shape was a fabrication."
  **Fixed G:`59f8101261`** (QEMU exposes the resolved brcond direction: `plugin_cond_branch_pc/_taken`,
  API v25) **+ G:`572102ab1b`** (plugin consumes it on CP and WP; `cond_branch_dir_mismatch` measured 0).
- **3e Row 543b:** the SMP duplicate checker read every BRANCH_DIRECT_CALL as unconditional, but MIPS
  BGEZAL/BLTZAL/BxxZALC are conditional calls. **Fixed G:`2b4ca11868`.**
- **3f (older siblings, fixed):** the F2/BND prefix published BRANCH_REP on call/jmp/ret (G:`0be51eb312`).
  aarch64 `b.<cc>` shared one id with `b` and was typed DIRECT_JUMP; mips `jr $ra` was typed
  INDIRECT_JUMP (`f6aeae90dc`, Capstone era; mem:project_branch_taxonomy_hardening). The BRANCH_REP taken
  target was made structural (G:`ffc26a76b8`).
- **Validation expects:** every non-indirect terminator's taken edge is the translator-resolved target.
  The direction is QEMU's resolved condition, never a PC inference and never a constant.

#### (4) "One more I am forgetting" — candidates, strongest first

1. **GAP B, a false FLAGS ← address-register dependency on memory-operand ALU/cmp (x86).** Golden gives
   the FLAGS dst_dep of `cmp/alu [mem], imm` a dependency on the ADDRESS register (PC for RIP-relative,
   else the base). It does this only for imm8 forms (83/80) and not for imm32 (81). It is FLAGS only,
   about 110 x86 dst_dep cells. Discovered 2026-10-30 by the M5b rebuild. **Ruled a golden bug
   2026-10-31.** The maintainer's verbatim intent (mem:feedback_correctness_over_golden): "Do what is
   CORRECT. Assess whether the golden's change is CORRECT. If it is not CORRECT, do the CORRECT thing. …
   The golden should never override CORRECTNESS." The rebuild's clean mask (FLAGS ← load data; address on
   the memop) was confirmed by gem5: rebuild 0 dep over-approximations against golden's 17
   (mem:project_rebuild_writing_program, 2026-10-31 "x86 CP externally validated"). **NOT fixed in golden**
   ("champsim-trace carries the bug — matching golden fix backlogged"). This **exactly** fits "patched what
   you were building but not the golden".
2. **The wrong-path first-fetch "poison / non-code" refusal.** Golden refuses a wrong-path first target
   via a translation-time poison check (G:`b6bd8320f6` 2026-05-23, "gate WP at non-code": a Capstone
   decode failure or bytes changed since first sighting poison the start_pc; later the QEMU undecoded
   rule, `…_wp.cc` "Refuse to speculate into a previously-poisoned PC"). It sets
   WP_FIRST_TARGET_UNAVAIL with an empty chain. On aarch64 the refused targets were **real code** (abort
   and memcpy prologues), 7 against 0 per shape. This was an open maintainer decision when the rebuild
   died (mem:project_rebuild_writing_program, ★M9). It was then **decided by reality**: "The tracer will
   stop tracing for exactly THREE reasons … 1. Exhaustion of the wrong-path budget. 2. Code is not
   available (user mode only …) … 3. The page being fetched into is not a code page. System mode only."
   (V:2026-11-01T21:43:46, verbatim). Also: "A real frontend inside a present+executable page fetches and
   decodes whatever bytes are there" (L2_DIRECTIONS). **NOT fixed in golden.** It is also the mechanism
   behind golden bug T#523 below.
3. **The WP MOPS clamp (2g)** and **WP CF_SINGLE_STEP page-discipline loss (2k).** Both were fixed only in
   the deleted champsim-rebuild (R:`7c9f44eb03`) and both are still in golden.
4. **The softmmu WP store-forwarding holes D1/D2.** The wrong-path store overlay was not applied in the
   16-byte in-page arm or the cross-page RAM arms (D1), and was applied after the byte swap on MOVBE (D2).
   A wrong-path load could miss its own wrong-path store or see it byte-swapped (7 shapes red). Fixed only
   in R:`c258599faf` (2026-09-25). **NOT fixed in golden** (verified: not an ancestor).
5. **`rdsspq` fabricated value.** QEMU does not model the shadow stack, and golden "fabricates value 0"
   for rax (R-1, mem:project_rebuild_writing_program 2026-10-31). **NOT fixed in golden.**
6. **The x86 imm8 FLAGS issue = (1) above.** **GAP A (the xor zeroing idiom)** is **not** a golden bug: it
   is consistent, and the rebuild was aligned to it (R3) at R:`530a1f6aa0`.

### 1.2 Golden bugs FIXED in golden (each sha verified as a golden ancestor)

Grouped by tracer area. "Reality rule" is the corrected behaviour validation must expect.

**Wrong path — control and fetch**
| Bug | Receipt | Fixed at |
|---|---|---|
| A wrong path that stopped at a syscall instead of walking past it at the fall-through | ruling 2026-09-25 verbatim: "We are meant to replicate the fetch behavior of a real frontend on the wrong-path, which to me suggests that syscalls would be treated as fall-through, since taking them via the btb redirecting the frontend is likely not possible, it is probably done at commit." (mem:project_wp_fault_continue_policy) | G:`f90462bfa5` (2026-07-26; reverses G:`7b69c88aa4`) |
| Back-end faults truncated the wrong path (dep-branch-kill, about 8% of WP pollution lost on mcf) | mem:project_wp_fault_continue_policy | G:`914d452978`, G:`18bbec8956` (continue to budget on deterministic splitmix64 garbage) |
| A WP block opened past the wpdepth budget | T#492 class | G:`6966402cc8` |
| A 0-block WP with a resident target (cross-context poison at a reused VA, keyed by bare VA) | L#92, mem:project_92_wp_zero_block_bugfix | G:`9db30fdeb1` + G:`5e7ac27b85` (hash-guarded poison; flush re-run) |
| The WP synthetic EA was withheld by the plugin's own early return | — | G:`951e77a3a7` (2026-09-18); docs G:`cc1ee7a7e3` |
| The WP delay-slot branch published zero-filled destinations (REG_PC, REG_LR = 0x0:w=0) | T7a, T#539 | G:`d71bb9fcaa` |
| WP-only kernel templates minted per root (33,122 duplicates) | mem:project_multiasid_accepted | G:`5f643f0915` |
| Host IRQ kicks mid-excursion truncated WP chains (WP content rode on host IRQ timing) | mem:project_handoff_2026_07_30 | G:`a2712d64b2` |

**Wrong path — containment and transparency (base QEMU)**
| Bug | Receipt | Fixed at |
|---|---|---|
| CF_FORCE_SLOW was dead under softmmu, so every TLB-hit WP store committed to real guest RAM (kernel oops cascade) | mem:project_sysmode_wp_storm_eliminations | G:`86b593fac2` (+ portable TLB_FORCE_SLOW stamp) |
| aarch64/riscv/mips host timer parked after a WP rollback (gt-timer at INT64_MAX) | mem:project_sysmode_aarch64_storm_solved | G:`9cd08d33aa`, G:`dba5b90256` |
| x86 livelock #80: CP instrumentation cost charged to guest time | mem:project_sysmode_x86_livelock | `qemu_plugin_vclock_pause` + TSC pin (shas listed in mem:project_phase1_verdict13) |
| #106: the iothread raced as a VIRTUAL deadline consumer against WP interposition | livelock ledger closing entry | G:`34e55de9fc` (the vCPU is the sole VIRTUAL consumer while a plugin instruments) |
| Fabricated events: kick re-arm from standing flags (99.93% fabricated), riscv WP-PMU interrupts, deferred overflow bail, TPR gate | L#142/143, mem:feedback_no_fabricated_events | G:`d977e4b2a5`, G:`01b1d3e626`, G:`db8e637719`, G:`22a27cf721` |
| A full TLB + jump-cache flush on 96% of excursions (large-page escape hatch) | mem:project_wedge_mechanism | G:`c62bcd2fad`, G:`337b0265b9` |
| The user-mode trapless host-pointer path wrote real memory on the WP (FEAT_MOPS, DC ZVA, string ops) | — | G:`12e6f61f33` (`tlb_vaddr_to_host` returns NULL under spec in user mode). **Note:** the deleted rebuild's aarch64 wp64 segfault (R:`40434a894c`) was a **rebuild omission of this golden base mod**, not a golden bug |
| User-mode `probe_access` ignored TLB_MMIO under plugin callbacks, so FX/XSAVE, cbo.zero and string helpers wrote memory with no CP callback (a silent memop loss) | T#514 | G:`c9d01eb874` |

**Body emission, close, and deferral**
| Bug | Receipt | Fixed at |
|---|---|---|
| #79: a close-drained block published register values from the vCPU state at close, not the instruction's results | L#79 | G:`08bf21bb52` (bb_stop = fully observed, epoch 0x1E) |
| #81: an unresolved terminal branch published the previous block's direction (delta-persist read omission as repeat; `je` rendered taken against its own store data) | L#81, G:`6494135e39` (made it visible) | G:`08bf21bb52` (CST_BB_FLAG_BRANCH_UNRESOLVED) |
| #64: close-time tail emission violated program order (the pending-seal deferral was keyed per vCPU while the sealing successor is a property of the THREAD) | L#64, mem:project_blockfid_epoch | dissolved by G:`08bf21bb52` |
| A fan-out instruction split by a window close (3-chunk REP truncated 47%) | mem:project_handoff_2026_07_30 | G:`2932e53088` |
| A segment's opening block carried the previous iteration's memops (two executions in one entry) | T#515 | G:`e794c3b5ea` |
| Foreign memops corrupted the next entry's drain (1,149 memops piled on a lui) | mem:project_merge_content_guard | G:`fa59f81495` |
| A clamped simpoint warm-up crossing fell at the configured warmup, not the clamp | ruling 18 | G:`34a81627f1` |
| `N_LOADS/N_STORES` staged raw (up to 65,280) while the entry carried 512 | mem:project_closeout_sequence | G:`f8b2312e45` |

**Dataflow and classification (the wire's register and memop facts)**
| Bug | Receipt | Fixed at |
|---|---|---|
| A store-conditional's memops had an empty address dependency (riscv sc.w, MIPS sc) | ruling 12, AC-31 | G:`f5c3a8b3f8` |
| x86 RIP-relative prefetch/synthetic EA added the PC twice (0x803000 vs 0x402000) | ruling 14, AC-34 | G:`2908184fb0` |
| riscv AMO/LR-SC/Zacas declared 0 memops under CF_PARALLEL; the template shape depended on which regime translated first | R-W1-3 | G:`1295a52507` |
| The CF_PARALLEL atomic result named address + operand + loaded value (superset); the serial form names the loaded value only | R-W1-2, T#528 | G:`646940f50f` |
| A dataflow binding outlived its instruction (MIPS two-SC store address [base1,base2]; aarch64 ADR → `br` false PC source) | R-W1-5 | G:`e8693c66cc` |
| MIPS ORI/XORI/ANDI/LUI immediates were published sign-extended | B1, T#545 | G:`f787a3a591` |
| MIPS `addiu $a0,$a0,0` and other identity/constant-folded forms published no register read or write (REAL-LOST) | B2, T#546 | G:`40b2d45b25` |
| x86 `mov r32, imm32` published a 64-bit sign-extended immediate | B3, T#547 | G:`e574e33e87` |
| x86 vector broadcast from a register lost its source (dupm_vec not read) | B4, T#548 | G:`ad9ad531c3` |
| The page-split rewind put the block-exit PC write on the last surviving non-transfer instruction (`mov` publishing %pc) | B5, T#549 | G:`c884129eb5` |
| The FEAT_MOPS prologue's phantom NZCV read | mem:project_allowlist_false_justifications | G:`048b3a3297` |
| MIPS MTHC1 lost its RMW edge | same | G:`87a1dd26de` |
| x86 F2-prefix (BND) published BRANCH_REP on call/jmp/ret; the AT&T operand-order fallback put the dest first | L#95, mem:project_95_field_defects_landed | G:`0be51eb312`, G:`7012240504` |
| The kernel-privilege thread identity was read only at user privilege (braided strands, clone tail stamped as parent) | mem:project_smp_attribution_followups | G:`359889ad79`, G:`dce04fe6e9` |
| The REG_IP wire name (ruled REG_PC, id 252 unchanged) | ruling 5 | G:`11eb3b0d58` |

**Determinism**
| Bug | Receipt | Fixed at |
|---|---|---|
| The 64-bit linux-user stack base was a coin flip (call_rcu arena raced host mmap(NULL)) | T#536, mem:project_user_stack_placement_race | G:`89ef914bae` |
| Guest rdtsc / CNTVCT / rdcycle returned the host TSC in user mode, so the WP load address was host-time-derived | mem:project_wp_rdtsc_nondeterminism (decision (a), 2026-10-29) | G:`e693a93374`, G:`08d4c0d1b3`, G:`2cfd5f1544`, G:`4938b22858` (det tick gated on `qemu_plugin_any_loaded()`, both paths) |
| The translator's constant cpu_index temp was scaled (rr+smp SIGSEGV); cross-step per-vCPU TLS | mem:project_handoff_2026_07_30 | G:`b0a355b519` |

### 1.3 Golden bugs NOT fixed in golden

**These must stay visible.** Rows marked ◆ were fixed only in a deleted rebuild tree. That is exactly the
"patched what you were building but not the golden" class.

| # | Bug (area) | Discovery receipt | Where it was fixed, if anywhere | Validation must expect |
|---|---|---|---|---|
| N1 | **WP loop dedup + budget refund** (WP), §1.1(1) | GAP 2, 2026-11-01 | ◆ the rebuild was already correct at R:`0e69c21df7`; golden untouched | every real iteration, no refund |
| N2 | **GAP B: FLAGS ← address register on imm8 memory-operand ALU/cmp** (dataflow) | 2026-10-30/31 | ◆ rebuild clean mask (M5b); golden backlogged | FLAGS ← load data only |
| N3 | **WP MOPS 256-byte clamp** (WP/REP-MOPS), §2g, T#535 | INC5 2026-09-25; T#535 | ◆ R:`7c9f44eb03` | the full transfer, iteration-per-piece |
| N4 | **WP TBs use CF_SINGLE_STEP; MIPS loses page discipline** (WP/translation), F5 | champsim-rebuild WP suite 2026-09-24 | ◆ R:`7c9f44eb03` (CF_SINGLE_ITER) | WP translation = CP translation shape |
| N5 | **Softmmu WP store-forwarding D1/D2** (WP containment) | quality audit 2026-09-24; arms R:`2d5d3ef045` | ◆ R:`c258599faf` | a WP load sees its own WP stores, in memory order |
| N6 | **Softmmu WP store probe gap F8:** a WP store to a read-only or absent page was indistinguishable from an ordinary one (no synthetic mark) | phase-2 softmmu net (mem:project_champsim_rebuild) | ◆ R:`2263ff6544` | a faulting WP store is marked synthetic |
| N7 | **`cflags_next_tb` leak F13:** the plugin's exec_tb left a count-1 CF_MEMI_ONLY\|CF_NOIRQ block for the next CP exec (one CP block ran with mem-callbacks only and its IRQ check skipped) | same | ◆ R:`dddfbef1ed` | no WP state reaches CP translation |
| N8 | **`qemu_plugin_vclock_ns()` returned 0 under icount** (F9) | same | ◆ R:`7338fad1b2` | the clock query is exact in both regimes |
| N9 | **W1** version-floor `_exit(1)` killed the whole run when an old-API plugin was co-loaded; **W2** shutdown/reset callbacks dispatched with id 0; **F2/F6** a wrong-path syscall on the omission route reached the HOST (real write) with blocked-counter 0; **F26** `-pid` missed kill(-pgrp)/PRIO_PGRP | quality audit; arms R:`2d5d3ef045` | ◆ R:`273c1f9599` | no WP syscall ever reaches the host; refusals are per plugin |
| N10 | **The WP first-target poison/non-code refusal of real code** (WP stop), §1.1(4)-2 | ★M9 2026-11-01; decided by V:2026-11-01T21:43:46 | not fixed anywhere (the rebuild died before R1 code) | the WP stops only for budget, user-mode outside executable mappings, or a system-mode non-code page |
| N11 | **An unfetchable WP ifetch (valid translation to no RAM, or MMIO) served placeholder bytes, so the walk "executed" code never read from memory** (60.8% of an x86 wp16 dictionary) — latent in golden because golden never traces a boot window | L#506, R:`9b55be35aa` message ("The same branches exist in the original; they are latent there") | ◆ R:`9b55be35aa` | fetch nothing; the walk ends |
| N12 | **MIPS DSP ASE has no decode rule, so `detect_tb_poison` refuses the WHOLE CP TB** while its memops still land in the CP accumulator. A correct-path block QEMU translated and executed is never published (classification-coverage and REAL-LOST violation) | T#523 (pending) | not fixed | every QEMU-reachable insn classified; poison ≠ unreachable |
| N13 | **mipsel system marker capture loses the process after its first context switch** (the content gate never re-opens: the MIPS debug read is TLB-based, the PWBase walk refuses 16K leaves/PWEn=0, and the refresh runs while PWBase still names the OUTGOING mm) | T#534 (pending; the riscv twin was fixed under T#495 — SUM ignored for debug reads) | not fixed | the gate is evaluated against the INCOMING address space |
| N14 | **WP MIPS syscall block's REG_PC dst = the syscall's own pc** (the WP walk stops at the syscall: "post-completion graceful stop") | T#540 | not fixed | consistent with walk-past-syscall; PC dst = successor |
| N15 | **rdsspq: value 0 fabricated** (shadow stack unmodelled) | R-1 2026-10-31 | not fixed | declared absent, never 0 (01_intent §4.7) |
| N16 | **WP register values for each fragment's last insn are read live AFTER the whole exec_tb**, so later fragments' writes can shadow them ("the residual case where WP regdata loses per-insn precision") | `code:…_wp.cc:434-445@golden` comment | not fixed | the value is the state after that instruction |
| N17 | **The wire flag is overloaded:** CST_BB_FLAG_TRANSLATION_UNAVAIL marks both the user-mode escape and the privilege-domain-switch terminate (SMEP/PXN model, `…_wp.cc:586`) | livelock ledger 49a | not fixed | stop reasons distinguishable |
| N18 | **An aarch64/riscv register-offset load names its own DESTINATION as a source** (fabricated RAW edge) | T#414 / L#414 (210-H) | not fixed | no self-edge |
| N19 | **QEMU's store-exclusive cmpxchg performs a REAL load**, so the wire shows an RMW for a write-only instruction | T#399 (206-A) | not fixed | reality: STXR/SC writes only (plus status) |
| N20 | **A folded register id has no member discriminator** (one wire name carries two registers) | T#282 | not fixed | distinct ids where a consumer must order them apart |
| N21 | **riscv64 and mipsel carry no architectural REG_PC destination at all** | T#261 | not fixed | decide on reality |
| N22 | **RVV/aarch64 residues:** LMUL>1 lanes mapped only for the base register; segment accesses carry no datum; strided/indexed/whole-register/ff/mask families state no per-element accesses; VLEN>255-element bounds refused; DC ZVA opcode GEN_OP_UNKNOWN; riscv user-mode cbo.zero | T#520 | not fixed | memop→lane maps for every vector memop family |
| N23 | **lock NEG not stated under CF_PARALLEL** (50 over-max memops on 2 insns) | T#529 | not fixed | memops declared in both regimes |
| N24 | **The x86_64 SYSCALL dropped RCX/R11** | T#415 | re-landed G:`8c8fa49be1` (row kept pending until quoted) | — |
| N25 | **-icount WP coupling: wrong-path dispatches consume the CP quantum, so simpoint positioning depends on WP** ("Original's -icount coupling stays adjudicated a bug (R-1016-C)") | L#504, L#507 | the rebuild's fix R:`ade04795e1` was itself defective (it leaked WP into guest time) and was HELD | positioning is WP-independent (R-1016-C: "Simpoint positioning must not be wrong-path dependent.") |
| N26 | **CP entry counts depend on tb_flush placement, which depends on host code size** | L#508 | not fixed | load-/build-invariant capture |
| N27 | **icount I/O-replay memops land on the wrong instruction** | L#497 | not fixed | — |
| N28 | **Cross-process block-end marks:** insn identity (pc, bytes, sys) shares cutting evidence across address spaces | L#498 | not fixed | identity includes the address space |
| N29 | **In-TB plugin callbacks are still charged to the guest clock** (#122); the CP freeze bracket edge leaks ≤2.13 ms/window (#117) | livelock ledger closing entry | not fixed (Phase-3 residuals) | zero guest time charged (01_intent §3.8) |
| N30 | **The plugin crashes under record/replay** | L#139 | not fixed | — |
| N31 | **WP stuck-bail valves invisible on the wire** | T#47 | not fixed | (folded into N1/N10) |
| N32 | **SMP: thread 0 of a two-thread mipsel system workload never appears** | T#502 | unattributed | — |

### 1.4 Filings that were NOT golden bugs (do not resurrect)

| Filing | Why it is not a bug | Receipt |
|---|---|---|
| "The WP carries no synthesised EA" (deleted plan DO-6) | golden carried it since G:`951e77a3a7`; the filing came from two stale doc sentences, corrected in G:`cc1ee7a7e3` ("the rebuild plan inherited the 'known loss' from the header and filed it as a golden bug") | G:`cc1ee7a7e3` |
| x86 narrow sub-register writes | ruling 11: "NOT a defect and are not to be raised again: it is the same hardware register regardless of width, and the width of a register write travels in its own FID" | mem:project_rulings_2026_10_28 |
| aarch64 writeback / STOS / LODS classed LOAD/STORE | ruling 15: classify by the most significant non-memory work; if the main work IS the load/store, LOAD/STORE is correct | same |
| MIPS software-TLB cores must be refused | ruling 3': "NO problem exists: the marker page must remain resident (documented contract) … never re-raise" | same |
| GAP A (xor idiom) | golden is consistent (R3); external truth agrees | mem:project_rebuild_writing_program |
| FINDING-B (callq return-address store_data_dep=REG_PC) | golden correct; the rebuild needed the bind | same |
| DC ZVA WP segfault | the rebuild omitted golden's `tlb_vaddr_to_host` spec gate | §1.2 |
| "golden MOPS `0:w=0` dst records are a readback bug" (2026-10-17) | at that date they were the deliberate #174 contract; later ruled a bug and fixed (2c) | mem:feedback_consult_reference_first |
| A "WP truncated" red as a code-buffer exhaustion | it was the user-mode escape; the story contradicted its own counters | livelock ledger 49a |
| Tick saturation, R_g falling, the libgcc unwinder, exposure — as #106 mechanisms | refuted (22 theories) | livelock ledger "REFUTED" |
| Capstone "names 7 of 8 z-regs" (SME vgx4) | it was our MAX_OPS=8 truncation | mem:project_closeout_sequence |

### 1.5 One-line validation contract (from the above)

Golden output is a regression check only (01_intent §1, §4a). Wherever §1.3 rows N1–N23 fire, the
expected output is the reality rule, and golden is expected to differ. Byte comparisons must be scoped to
exclude those classes and must say which corpus they cover (§3, hard truth H25).

---

## 2. Corrections, rulings, findings and hazards from the previous rebuild attempts

Status vocabulary: **BINDING** (stands and bites the design), **BINDING-AS-EVIDENCE** (a fact the design
must honor, not a design rule), **SUPERSEDED** (replaced; see §4), **VOID** (the artefact was deleted).
The deleted trees were champsim-rebuild (09-24..10-17), clean-rebuild M0–M9 (10-30..11-01) and REGROUND
(11-01). All were VOID on 2026-11-01. Their **findings** still count as evidence.

### 2.1 Wrong path

| Item | Statement | Date / receipt | Status | Area |
|---|---|---|---|---|
| The three stop reasons | (verbatim) "The tracer will stop tracing for exactly THREE reasons. 1. Exhaustion of the wrong-path budget. 2. Code is not available (user mode only, the fetch falls outside the actual code space of the binary. THIS SHOULD NEVER BE CONFLATED WITH THE TLB … NEVER BE CONFLATED WITH THE QEMU TRANSLATION BUFFER …). 3. The page being fetched into is not a code page. System mode only. … You must identify which pages are code pages, effectively which would 'fault' or not for the given address space, and stop walking there." Refinement 21:58: "a binary's code space is again, just adopting a mechanism instead of solving the issue." | V:2026-11-01T21:43:46, 21:58:06 | BINDING | WP stop |
| Wrong path = FETCH | (verbatim) "Is wrong-path an execute-only phenomenon? NO. IT involves FETCH. It involves DECODE, BRANCH PREDICTORS, BTBS." | V:22:07:02 | BINDING | WP |
| Single execution-resolved direction | (verbatim) "The wrong-path follows a single execution-resolved wrong-path direction, as it does now. We do not rely on predictor state, because that would bake in microarchitectural mechanisms into the trace" | V:22:17:43 | BINDING | WP |
| First-seen WP templates | (verbatim) "The golden should be including first-seen templates on the wrong-path as well." | V:21:33:31 | BINDING | templates |
| Minting rules | (verbatim) "any code, executed on WP or CP, must have a minted template … There is no rule that claims templates must meet some requirement to be minted, that is an invented requirement." Plus the other-side minting mode that mints never-executed templates | 2026-10-16, mem:feedback_windowed_sysmode_and_minting | BINDING | templates |
| Syscalls = fall-through on WP | verbatim ruling of 2026-09-25 (§1.2) | mem:project_wp_fault_continue_policy | BINDING; supersedes "syscalls TERMINATE" (07-13) | WP |
| WP/CP equivalence | WP may differ from CP only by: (1) execute around faults (continue to budget on deterministic garbage); (2) immunity to faults/interrupts; (3) no privilege crossing. "Any other carve-out needs thorough, written justification." | 2026-07-29, mem:feedback_wp_cp_equivalence | BINDING (carve-out 3 is reshaped by 01_intent §3.5 "crosses the privilege boundary under the same MMU rules a real speculative fetch obeys" — see §4) | WP |
| WP acceptance model (GAP 2) | "wrong-path is NOT held to golden byte-identity where golden's vestigial collapse/refund fires; WP acceptance = structural correctness (per-BB, budget cut, NO hang) + gem5 per-instruction content" | 2026-11-01, mem:project_rebuild_writing_program | the structural+gem5 half BINDING; the "byte-identity elsewhere" half SUPERSEDED by 01_intent §4a | validation |
| gem5 = WP arbiter | gem5 arbitrates which WP **value** is correct, per instruction; never a byte oracle of the fixed-wpdepth stream | 2026-10-29, mem:feedback_gem5_wrongpath_arbiter | BINDING | validation |
| GAP 2 | §1.1(1) | 2026-11-01 | BINDING-AS-EVIDENCE | WP |
| The MOPS monolithic-WP hang | §1.1 2j | 2026-11-01 | BINDING hazard | WP / REP-MOPS |
| WP first-fetch question | golden refuses real code via poison; the coordinator leaned "golden limitation, don't reproduce" | ★M9 2026-11-01 | decided by the three-stop rule; BINDING | WP stop |
| DC ZVA host-pointer WP escape | a speculative bulk helper writing via raw g2h escapes the sandbox; FEAT_MOPS cpy*/set* (helper-a64.c:1057,1102) are the same class | ★M9, R:`40434a894c` | BINDING hazard: every host-pointer bulk helper must be sandboxed under spec (golden: G:`12e6f61f33` user mode) | containment |
| riscv WP terminator capture | a WP terminator takes its OWN exec_tb landing, not the next block's (the opposite skew from x86 M6) | R:`0e69c21df7` 2026-11-01 | BINDING-AS-EVIDENCE (value-moment hazard) | WP data |
| WP value capture timing | the rebuild deferred WP block value capture to the "successor's first access / next-access state" to kill a 1-iteration offset; golden renders pre-header WP loop chains deferred | R:`bc33aa58b4` | BINDING-AS-EVIDENCE: the moment a value is read is a correctness axis; see N16 | WP data |
| WP-outcome flags ride CP blocks | e.g. WP_FIRST_TARGET_UNAVAIL is a CST_FID_BB_FLAGS delta on the CP entry | ★M8 2026-11-01 | BINDING-AS-EVIDENCE | wire |
| Golden refuses wpdepth=0 | "invalid value for wpdepth: 0"; a golden-wp0 run yields EMPTY traces (cpb=1), a no-subject false success | ★M8 | BINDING-AS-EVIDENCE (verification method) | validation |
| Page-boundary WP memop drop/shape | 4–5 instances, shared engine, also in the verified riscv M7-WP | ★M9 | open; BINDING hazard | WP data |
| Runaway WP bound | golden silently DROPS blocks unsealed past 2048 insns (`…_wp.cc` nop-slide bound); the old rebuild published cut+flagged blocks instead | mem:project_champsim_rebuild 2026-09-27; mem:project_heap_runaway_solved | evidence; the drop is an instrument limit, not a fetch stop | WP |
| System-mode WP must not run with paging off | the single root cause of the boot-time WP nop-sled → OOM | mem:project_sysmode_wp_marker | BINDING-AS-EVIDENCE (= stop reason 3) | WP stop |
| TLB misses must not stop speculative ifetch | (maintainer 2026-10-15, quoted in R:`9b55be35aa`) "If it's in system mode, if it's unmapped, it would fault, and the instructions would not be fetched … Note that TLB misses in system mode should NOT prevent speculative ifetch." | 2026-10-15 | BINDING | WP stop |
| A wrong path never allocates pages / never writes PTE A/D bits | spec walks probe without raising; A/D writeback gated on `!plugin_spec_mode` per target | mem:project_system_mode_readiness | BINDING | containment |
| The WP must be QEMU-side tested | the maintainer: develop QEMU-side tests validating the wrong path itself ("something we neglected to do last time") | 2026-09-24, mem:project_champsim_rebuild | BINDING | validation |

### 2.2 REP / MOPS
All rows of §1.1(2), plus:
- **No setting may change trace structure through an implicit path** (verbatim 2026-07-29): "REP is always
  fanned out, it is not a matter of convenience. We structurally and consistently do it, regardless of
  setting. No tracer or qemu setting should leak to the structure of the trace through an unnamed or
  implicit path." The general test: "any quantity inferred from OBSERVED CALLBACK COUNTS is suspect."
  (mem:feedback_full_reliability_no_improbability). BINDING.
- **The window clock ticks ARCHITECTURAL instructions** (a REP = 1 tick; the trace may exceed the budget
  by design) → refined to bbv-billed units (chunk-boundary re-entries keep their tick)
  (G:`ffc26a76b8`, G:`f3f6e985e9`; mem:project_handoff_2026_07_29 rulings 7–8c). BINDING (simpoint
  positioning must match the bbv generator).
- **The format carries the big fans** (verbatim 2026-09-23): "1. Yes, the format supports that. 2. this
  should have already been being done, the format supports it. Do not misunderstand how the load/store
  vector lane maps work." DECLARE FXSAVE/XSAVE/LDn/STn/RVV fans; never a capacity stop
  (mem:project_lane_mask_model). BINDING.

### 2.3 Branches
All rows of §1.1(3), plus:
- **The branch target and direction are QEMU's** (ruling 17 + 543a). BINDING. The deferred-target
  structure (the plugin learns a direction and target only at the next TB) is exactly what the maintainer
  flagged for rework: "the plugin doesn't immediately capture important details, and instead must defer to
  the next translation block grabbed by QEMU. Clearly that causes issues" (L2_DIRECTIONS item 3).
  Evidence of the issues: #81 (an omitted outcome read as the previous one), 543a (direction unobservable
  from the PC), T7a (the delay-slot branch REG_PC knowable only at exit), the SMP cross-thread taken-edge
  poisoning (prepush bug 1: `bb_tmpl->taken_pc` overwritten per seal, so at an excluded-async thread
  switch the "successor" was the other thread's pc; mem:project_prepush_smp_fault_churn), and the
  rearchitecture diagnosis ("the single legitimate deferral (branch resolution) leaks as
  `g_cp_prev_tb_template` mutated from 7 sites", mem:project_rearchitecture). The 0x1E design kept
  "`prev_tb_` SHRINKS, not deletes — branch-successor resolution still needs one dispatch of lookahead"
  (mem:project_blockfid_epoch). 59f8101261 shows QEMU can expose the resolved direction at the branch.
  BINDING-AS-EVIDENCE.
- **Calls vs jumps:** BRANCH_DIRECT_CALL/INDIRECT_CALL exist so a consumer can drive a RAS
  (mem:project_branch_calls_wpprune). Conditional calls exist (MIPS). BINDING.
- **The branch FIDs should be the LOWER FIDs** (tester correction a, V:00:53:20). BINDING (wire).

### 2.4 Dataflow, classification, lanes

| Item | Statement / receipt | Status |
|---|---|---|
| Purpose statement corollaries | every QEMU-reachable instruction is classified; a probe fault is never proof of non-reachability (verbatim, mem:project_purpose_statement) | BINDING |
| Zero Capstone in the tracer | (verbatim 2026-10-18) "Capstone dependence in the tracer should be completely removed. The tracer should take info piped from QEMU into it to derive ALL instruction information. To the extent this has been done inside the golden tracer, it is overly complex and defeats the purpose …" (mem:feedback_rebuild_classification_from_qemu) | BINDING |
| Intended architecture | QEMU = the speculative engine + a narrow read-only EXPOSURE; ALL derivation in the PLUGIN; "derivation inside QEMU's translators … is on the WRONG side of the boundary" (the ~43K QEMU-side lines) (2026-09-24, mem:project_intended_architecture) | BINDING (01_intent §4.2) |
| x86 lazy flags | (maintainer, 2026-07-28) "fix x86 flag computation to not be lazy. The regs exist even if not consumed, the reg dst is there, you are describing a QEMU optimization behavior, not reality." (mem:project_behavioral_oracle) | BINDING (reality) |
| IR = upper bound, dynamic = lower bound | a conditional (CSEL/CMOV) write is in the IR whether or not the condition fires; read ops BEFORE `tcg_optimize` (dead-store elimination removes real writes) | BINDING-AS-EVIDENCE |
| Helpers are instrumented | "we instrument the helpers. no objections." (mem:project_behavioral_oracle) | BINDING |
| "We care about the instruction" | (2026-09-16) "If QEMU is emulating it, then it has the registers somewhere somehow." Naming mismatches (TCG globals vs gdbstub) are one generated per-ISA table, never a blocker (mem:feedback_external_comparison) | BINDING |
| No information loss | (verbatim 2026-08-27) "Removing capstone does not mean an acceptance of degradation in our trace. We should lose NO information." REAL-LOST=0 hard (mem:feedback_no_information_loss) | BINDING |
| Lane-mask model | 4 per-slot dynamic classes (src/dst/load/store); `kind` says only where to read; load/store data masks are always computed dynamically from address+size+lane width; template-static layout anchors (n_src, n_dst, max_dep_loads/stores) never change per execution (mem:project_lane_mask_model) | BINDING |
| Refiner precision | justified only when it enables modelling a real CPU optimization (speculative register release, independent value/address scheduling) (mem:project_refiner_design_principle) | BINDING |
| Classification rule 15 | §1.4 | BINDING |
| Narrow writes (ruling 11) | §1.4 | BINDING |
| GAP B | §1.1(4) | BINDING (golden bug) |
| GAP A | §1.4 | BINDING-AS-EVIDENCE |
| FINDING-B | read-only folded PC is insufficient; the BIND is required (the callq return address is an interned constant with empty provenance) (2026-10-30) | BINDING-AS-EVIDENCE (the interface must expose constant temps with ids) |
| M5b gaps | (1) the ABI must expose TEMP_CONST with a temp-id; (2) AC-48 page-rewind re-bracket (= G:`c884129eb5`); (3) max_dep_loads is template-STATIC | BINDING-AS-EVIDENCE |
| pxor-idiom vector src-read | 14 SRC_LANE misses; an operand-extent question | open evidence |
| R-1 rdsspq | N15 | BINDING (no fabrication) |
| R-2 register VALUES never scheduled | the M-ladder under-decomposed a complete plan; the fix was a coverage map whose 3 axes are header flags + FID families + BODY_TAG_* (mem:project_rebuild_writing_program) | BINDING (process lesson; H20) |
| Synthetic EA | prefetch / addressed cache ops / TLB shootdowns carry a synthesised EA (01_intent §3.3); by-VA DC ops from a per-cpreg classification (G:`d57d200283`) | BINDING |
| M7-prefetch | riscv Zicbop decoded as `ori` in the base (a classification gap) | open evidence |
| SVE predicates | (2026-07-26) "SVE predicate registers MUST be closed (not documented)" — predicate dst/src as first-class dataflow (mem:project_closeout_sequence) | BINDING |
| Register-ID rules | (2026-09-18) "255 unique architectural registers should be sufficient. You are ignoring my rules for how architectural registers should be assigned"; option B distinct ids (REG_TLS, REG_VSTART, REG_DSPCTRL, REG_VCSR; vl+vtype = REG_VCTRL; vlenb → REG_SYS) (mem:feedback_no_prereq_loops; mem:project_closeout_sequence) | BINDING |
| Deposit-merge / partial writes | MIPS MTHC1 writes the high half only (an RMW); x86 narrow writes are the same register | BINDING-AS-EVIDENCE |
| Folded field publishes its container's value | option (a), #277 (L#277) | BINDING-AS-EVIDENCE |
| Wire-constant rule | every FID/enum wire value must be checked against a decoded trace, not plan arithmetic (EXTENDED 6151 vs 6154 caught at M2) | BINDING (verification) |

### 2.5 System mode, identity, windows, termination

| Item | Statement / receipt | Status |
|---|---|---|
| Content-at-vaddr identity | "System-mode identity is ENFORCED by content-at-vaddr … NOT page-table root + ASID. Root+ASID was tried multiple times in system mode and FAILED (root reuse after exit, KPTI CR3 swap, PCID variance, 8-bit-ASID rollover, fork-COW…)" (mem:feedback_reality_is_the_ground COROLLARY); the latch reduction G:`b6a76f51cc` (2026-08-21) | BINDING |
| Scope of a latch | every address space mapping the latched marker bytes is a target ("either enforce one instance, or you are tracing all of them; whoever compiles the marker in can compile it out") (mem:project_latch_reduction) | BINDING; supersedes process-membership gating |
| Kernel in a gated space is traced | "Kernel code executing in a gated address space IS TRACED — including kworkers borrowing the mm. 'That models true OS behavior, so it is acceptable.'" (2026-08-21) | BINDING |
| Thread identity | (verbatim 2026-07-30) "context represents a thread, a single program path within a multi-threaded process. If kernel code runs on a separate thread, then it should be treated as a separate thread. If it runs via taking over control of a thread, the thread id should not change." The vCPU is never on the wire (mem:project_handoff_2026_07_30) | BINDING |
| Thread pointer at kernel privilege | MIPS UserLocal / TPIDR_EL0 / FS.base track current (reloaded in switch_to); riscv does not (trap swaps tp) → task-derived (G:`359889ad79`, G:`4d969d0922`) | BINDING-AS-EVIDENCE |
| Linux-specific thread-pointer tracking | ruling 7 (2026-10-28): KEEP what exists; guest-agnostic attempts were all implemented wrongly; patch after the rewrite succeeds | BINDING (scope) |
| Latches are per PROCESS | (verbatim 2026-08-17) "Latches are per PROCESS. NOT THREAD. … ALL THREADS SHOULD BE CAPTURED FROM A PROCESS … LAUNCHERS MUST NOT CREATE NEW PROCESSES TO EMULATE MULTIPLE THREADS. FORKS DO NOT WORK." (mem:feedback_latch_process_semantics) | BINDING (multi-thread fixtures are true clones) |
| Marker contract | (verbatim 2026-08-01) "It is not acceptable to trace an unmarked process in marker mode … not acceptable to trace beyond a marker to fulfill an instruction budget. A marker must never be missed …" (mem:feedback_marker_mode_contract) | BINDING |
| Marker detection | the translator never splits a magic sequence; one byte scan at translate time (not spec); START latches the vaddr; END releases it; a jump to mid-sequence is NOT a marker; zero guest writes; the marker page must stay resident (mem:project_latch_reduction) | BINDING; supersedes exec-time PC-adjacency detection (07-09) and translate+straddle-pair (08-01) |
| END kills the tracer | (verbatim 2026-08-02) "END kills the tracer, regardless of simpoints, just like a program ending in user mode would do." An END that closes no window is a defect (mem:feedback_end_marker_kills_tracer) | BINDING |
| END closes the block it fired inside | (verbatim 2026-08-15) "resolving the END marker, we SHOULD delay closure until the end of the block once we see it." (G:`bf943eeada`; overrules G:`bfb484278e`) | BINDING |
| Windowed-only system mode | (verbatim 2026-10-16) "A, clearly. Without A, virtual addresses mean nothing. Thread ID means nothing, ASID means nothing." The refusal set = every system window without a MARKER anchor (icount, symbol, bare simpoint, default) (mem:feedback_windowed_sysmode_and_minting) | BINDING (= V:23:36:29) |
| Termination | (verbatim 2026-08-01) "Detecting process teardown must not be OS specific …"; OS-agnostic teardown detection is PROVEN impossible (only absence is observable); the shutdown-handler close is the bounded route (`run target ; shutdown`); `qemu_plugin_register_atexit_cb` cannot do it (fires after vCPUs stop; current_cpu NULL); the architectural ceiling is NOT a practical wall bound (~15K insn/s idle → 37 h at 2e9) (mem:project_termination_design) | BINDING |
| KPTI off canonical | "KPTI off is canonical; the consumer models isolation"; the "kernel wire-asid = owning process asid" fold was an implementation, RETIRED 08-21 — the LIVE asid is published (mem:feedback_kpti_off_canonical) | BINDING |
| Async interrupts excluded, sync kept | "trace what the workload causes (sync); exclude what the environment imposes (async)"; async makes the branch's real target TB bail at its prologue, so the tracer mislabels the vector as the target (mem:project_async_interrupt_exclusion); `interrupts=1` opt-in | BINDING |
| No fabricated events | (verbatim intent 2026-08-19) "across ALL ISAs, no events should be fabricated. No fabricated interrupts, timers, etc."; classify every event-synthesis site as passthrough / replay-of-recorded-single-shot / fabrication (prohibited) | BINDING |
| Freeze model | (2026-08-15) "both icount AND every timer is a component of cpu time, so we should be careful to actually freeze everything"; "Freezing the clock would only EVER apply to spec mode"; "We should consider switching over to the full-clock-freeze model instead of the save/restore model just out of principle" (livelock ledger 38/38a/50) | BINDING (01_intent §3.8) |
| Sole VIRTUAL consumer | the #106 mechanism: the iothread's async VIRTUAL deadline consumption racing WP interposition; the fix makes the vCPU the sole consumer while a plugin instruments (G:`34e55de9fc`) | BINDING-AS-EVIDENCE |
| riscv/mips interrupt-replay gap | pending-interrupt state lives inside the rolled-back CPUArchState (mip, CP0_Cause.IP); only MTIP/STIP/VSTIP were replayed (mem:project_smp_attribution_followups item 4); the MIPS CP0_Cause replay recovered 61.7% of lost UART IRQs (L#18) | BINDING hazard |
| MIPS models | (verbatim 2026-08-21) "all MIPS systems should work, we shouldn't place arbitrary restrictions, particularly those which have lost their last justification." R6 out of scope until rebuild success (ruling 8) | BINDING |
| x86 BQL hold across WP | ruling 2026-10-28: KEEP for now; post-rebuild follow-up | BINDING (scope) |
| Context gating off the hot path | "never put O(all-TBs) work or clock manipulation on the hot path to make an O(context-switches) decision"; filter foreign contexts event-driven (2026-07-11, mem:feedback_context_gating_not_pertb) | BINDING |
| Debug reads vs PAN/SUM | a debug read is not an architectural access (G:`1ea6a3af21` aarch64 PAN; T#495 riscv SUM); MIPS TLB-based debug read fails on eviction (marker missed 4/200,000) (mem:project_marker_detection (c)) | BINDING-AS-EVIDENCE (the interface needs a debug walk that sees what the walker would refill — G:`3282e2983c`) |
| Faults in program order | a faulting block emits [0,k) at the fault; handlers follow; resumption [k,n) as a continuation of the same template ("program order within a (thread,asid) context becomes unconditional") (mem:project_blockfid_epoch) | BINDING |
| The fault stack is QEMU-owned | push on re-executing faults, pop on matching eret; read the state, never reconstruct it from sampled counters (mem:project_sysmode_fault_merge_robust) | BINDING-AS-EVIDENCE |
| SimPoint in one pass | (verbatim 2026-11-01) "simpoint tracing, that is, tracing each simpoint from a loaded simpoint file in one pass is a HIGH PRIORITY USER FEATURE. Each generated trace should be stand-alone, unpolluted by the previously traced regions." | BINDING |
| Window modes | (verbatim) "Marker + simpoint, simpoint, marker + instruction range, and a few other user-mode-only modes are acceptable. In system mode, it is marker + something, having a marked program is a hard requirement." | BINDING |
| Markers' purpose | (2026-08-01) "Markers exist to replicate user mode in system mode." The count set = pinned space AND user privilege; the trace set = the pinned space (mem:project_marker_detection, mem:project_sysmode_wp_marker) | BINDING |
| Usability | (2026-08-17) "If system mode is not easy to use, it will not be used." | BINDING |

### 2.6 Determinism, time, resources

| Item | Statement / receipt | Status |
|---|---|---|
| Load-invariant capture | trace bytes = f(guest image, seed, plugin config), independent of host state; acceptance = idle-vs-hog byte identity (2026-07-29, mem:feedback_load_invariant_capture); "trace validity and hang prevention should NEVER ride on the host's load" | BINDING |
| icount | 07-29: "icount is not canonical … For the sake of comparing against golden cells, it is fine to force icount for determinism"; 08-17: "Icount is a prereq for determinism, and record/replay" — a foundation candidate, not a band-aid | BINDING (both clauses: no masking; a determinism foundation) |
| Time is never the cause | (verbatim 2026-08-12) "there is no mechanism by which a heavy-duty plugin can cause a stall, doubly-so if it is freezing the clock. … Categorically, if the clock is frozen, time is not the cause." | BINDING |
| WP-only stall = restore defect | the three-arm filter (present wp64+default, absent wp0, absent/inert wp64+icount); "We have NEVER seen a stall without wrong-path" | BINDING |
| The guest-visible env / argv / option string / output path / run-dir CONTENT move the guest stack | 6+ instances; harness-only settings must be flags (mem:feedback_guest_env_pinning; T#541) | BINDING |
| det tick | §1.2 | BINDING |
| Streaming body | (verbatim 2026-09-25) "Buffering the entire trace inside the plugin is unacceptable … trace bodies … on the order of hundred of GiBs uncompressed. It should be streaming to disk." (mem:feedback_resource_guards_mandatory) | BINDING |
| Rate bar | (verbatim 2026-09-26) "20M in a few minutes if not less"; run and close reported separately (mem:feedback_tracing_rate_bar) | BINDING |
| Consumer costs are acceptance axes | size, dictionary count/bytes, spills, close wall, decode RSS (mem:feedback_consult_reference_first) | BINDING |
| Decode is streaming | (verbatim) "DECODE IS STREAMING, THIS IS A BUG." (mem:feedback_validator_decode_bounded) | BINDING (tools) |
| Process-wide C++ aggregates are immortal | atexit vs `__cxa_thread_atexit` ordering; system-mode main thread first touches TLS at exit (mem:feedback_plugin_cpp_lifetimes) | BINDING-AS-EVIDENCE |
| PT_TLS ceiling | the TLS trap struck 3 times (dlopen refusal); the build-time guard is G:`9f7079cf7f` | BINDING-AS-EVIDENCE |

### 2.7 Previous-rebuild process corrections (they shape how the design is verified)

- **M-ladder failures:** under-decomposition hid register VALUES, REGFILE and PROFILE (R-2); the "M6
  DONE" that STRIPPED the WP profile fields via `strip_wp_fields` was a silent false success; scoped
  per-milestone parity checks hid 3 content gaps behind a green structural diff; a single-corpus
  byte-identity was survivorship bias; a cross-session diff without a pinned stack produced 841 phantom
  lines; the method fix was a same-qemu plugin-swap A/B (mem:project_rebuild_writing_program).
- **The rebuild re-derived golden mechanisms one crash at a time** (spec-born reclaim F9, slide bound
  F10, a 385 MB / 4.1M-template dictionary) (mem:feedback_consult_reference_first). The 2026-11-01
  maintainer correction then reframed the meaning: read the evidence for **WHY**, never to adopt the
  mechanism. (Verbatim) "You are going to mindlessly reimplement the mechanisms as described in the commit
  messages instead of actually addressing the listed issue CLEANLY and EFFICIENTLY." (V:21:54:16)
- **System mode cannot be deferred:** (verbatim) "Much of the code bloat was handling system mode
  problems (find and latching to a process, identifying each thread and address space, etc...) which you
  seem to think can be saved cleanly for later, but things like faults, interrupts, etc... will require
  touching nearly every piece of code." (V:23:15:26)
- **Feature parity:** (verbatim 2026-10-16) "We had that feature. The fact that it has been dropped means
  you have failed. No features should have been dropped." (mem:feedback_windowed_sysmode_and_minting)
- **Byte-identity crept back into the docs twice** (V:2026-11-02T02:50:42). See §4.
- **Brief-writing:** a brief commissioning wire emission names the carrier, slots and width, with
  format.rst cites; agents pattern-match the last landing; a port/design brief names a mechanism's FULL
  state lifecycle (mem:feedback_brief_pins_wire_carrier).
- **One full step, no spin** (verbatim intent 2026-11-01): "We don't want M5g, or M5z, we want M5, one
  full step or nothing at all."

---

## 3. Hard truths — lessons learned the hard way that any design must honor

| # | Hard truth | WHY (what broke) | Receipt |
|---|---|---|---|
| H1 | **Identity is content-at-vaddr, never a root/ASID/pid.** | root reuse after exit, the KPTI CR3 swap, PCID variance, 8-bit ASID rollover (200 reuses in one churn run) and fork-COW each mis-attributed or dropped a process; the root never did the identity work; the reduction deleted ≈8,800 lines | mem:project_latch_reduction; G:`b6a76f51cc`; mem:feedback_reality_is_the_ground |
| H2 | **A wrong path consumes zero guest time; time is never the cause.** | #80 (CP cost charged to guest time → tick storm); #106 (WP interposition on async VIRTUAL consumption); every "it was contention" story was laundering a real defect (6 times) | mem:feedback_time_is_never_the_cause; mem:project_hang_class_never_closed; G:`34e55de9fc` |
| H3 | **A WP-only stall is a restore desync or leak; hunt it exhaustively, never by hand list.** Prior order: clock sync → unenumerated registers → device state → loads/stores escaping containment → reads with side effects. Never "flush the TLB". | the "flush TLB at end" proposal recurred and never once was the bug; enumerated-channel zeros are survivorship bias | mem:feedback_wp_leak_priors; mem:feedback_enumerated_zeros |
| H4 | **A WP store must never reach RAM by any route** (inline TLB fast path, host-pointer bulk helpers, PTE A/D writeback, page allocation, syscalls on the host). | CF_FORCE_SLOW was dead under softmmu (kernel oops cascade); DC ZVA via g2h corrupted the heap; a WP syscall wrote to the host (F2) | §1.2/§1.3 N9; mem:project_sysmode_wp_storm_eliminations |
| H5 | **A WP must not alter CP-visible state** (cflags_next_tb, REP facts, TLB/jump-cache shape, timer arming, interrupt lines, kicks, PMU counts). | F13, 2299052a5f, the gt-timer park, MSIP erased (L#13), stuck HARD line, fabricated kicks | §1.2; L#13, L#19 |
| H6 | **The body streams to disk.** | 107 GB RSS user cell; a near-OOM of a 487 GB host | mem:feedback_resource_guards_mandatory |
| H7 | **END kills the tracer; END closes the block it fired in; an END that closes no window is trace-invalidating.** | 72–78% of a "wedge" window was recorded after the workload exited; the END policy was reverted once from stale docs | mem:feedback_end_marker_kills_tracer; G:`bf943eeada`; mem:project_wedge_mechanism |
| H8 | **SimPoint segments are stand-alone and unpolluted.** A region's trace is identical alone or as one of N. | the defining use case; the 2026-11-01 audit called it bloat | V:23:29:12; mem:feedback_reality_is_the_ground (OUTPUT CONTRACT) |
| H9 | **System mode requires a marker; a windowless system trace is refused.** | without a window, vaddr/tid/asid mean nothing | mem:feedback_windowed_sysmode_and_minting |
| H10 | **KPTI off is canonical; the consumer models isolation.** | the per-insn SYSTEM bit plus disjoint kernel/user VAs make isolation reconstructible; under PTI on Intel-presenting CPUs x86 kernel coverage collapsed 3747→24 templates without the ownership fix | mem:feedback_kpti_off_canonical; mem:project_kernel_asid_semantics |
| H11 | **No fabricated events** (interrupts, timers, kicks, PMU, re-deliveries). | 99.93% of the kick re-arms were fabricated; riscv WP-PMU minted interrupts | mem:feedback_no_fabricated_events |
| H12 | **No fabricated values or outcomes.** An unobserved fact is declared absent/unresolved. | #81 (an omitted outcome read as the previous one), #79 (values from close-time state), 543a (taken=true constant), rdsspq 0, WP placeholder-byte code (N11) | L#79/81; G:`59f8101261` message |
| H13 | **TBs are not BBs.** Reason about true BBs; a TB can split a BB, hold several, or be one of many translations. | the dominant WP bug class (WP=CP mirror on mipsel, fragment collisions) | mem:feedback_tbs_are_not_bbs |
| H14 | **Delay slots keep true execution order and real PCs; consumers scan for the branch.** | the swap / positional-PC attempt broke regdata coherence and a cascade of consumers | mem:project_delayslot_positional_pcs; G:`8ea8880799` |
| H15 | **No setting may change trace structure implicitly; counts come from architectural state, never from callback counts.** | REP fan-out changed with icount / single-step / TF / WP's own CF_SINGLE_STEP; MOPS varied 16× | mem:feedback_full_reliability_no_improbability; G:`ffc26a76b8` |
| H16 | **Template layout anchors are static; runtime counts may be smaller than the static max, never larger.** | the over-max/impossible-attribution population (FXSAVE 1-vs-55, LDn, DC ZVA, MOPS 0/0) | mem:project_lane_mask_model; T#505/509/525 |
| H17 | **Deferred-to-next-TB facts are fragile.** Branch outcomes, delay-slot PCs, value moments, SMP successors and close tails all broke because a fact was learned one dispatch late. | #79, #81, #64, 543a, T7a, the SMP taken-edge poisoning, the 7-site prev mutation | §2.3 |
| H18 | **Wrong-path stops are physical (budget / unmapped-or-non-exec in user mode / non-code page in system mode); never the TLB, the code buffer, a poison heuristic or a VA range.** A TLB miss does not stop a speculative ifetch. | the poison refused real code (N10); a code-buffer cut was charged to the guest (d6025b6f74); placeholder-byte fetches (N11) | V:21:43:46; R:`9b55be35aa` |
| H19 | **Sync kernel work (syscalls, faults) is kept; async interrupts are excluded by default.** | async bails the target TB at its prologue and mislabels the vector as the target | mem:project_async_interrupt_exclusion |
| H20 | **A silently missing element is a MAJOR defect;** the coverage map enumerates header flags + FID families + BODY_TAG_*. | REGFILE/PROFILE/values were all in the plan and never built | mem:project_rebuild_writing_program (INVISIBILITY FIX) |
| H21 | **A check with no subject must FAIL** (empty traces, unmatched pins, piped exit codes, timeouts read as verdicts, partial logs). | "the DOMINANT failure mode" — 8 instances in two days; golden-wp0 empty traces | mem:feedback_silent_false_success |
| H22 | **Prove every instrument can fire; state its blind spots.** | the #106 instruments argued the refuted case 4 times | mem:feedback_enumerated_zeros; mem:project_hang_class_never_closed |
| H23 | **Closure = an enforced invariant, not a low rate;** intermittents need power (~3/p runs) and an instrumented condition; A/B interleaved inside one wave. | 8/8 against a 19% bug; 0/42 at 2–5%; 25.3% vs 8.3% between identical waves | mem:feedback_full_reliability_no_improbability; mem:feedback_intermittent_proof_power; mem:feedback_no_crosswave_rates |
| H24 | **A justification must be verified against the architecture, Sail or QEMU, never plausibility.** | six allowlist justifications hid real defects; the MOPS clamp comment; the stale docs that reverted END | mem:project_allowlist_false_justifications; T#535 |
| H25 | **Byte-identity from one corpus is an existence claim about that corpus.** CP and WP are separate claims; regenerate fresh. | GAP 2 hid behind a loop-heavy corpus | mem:feedback_corpus_breadth_byte_identity |
| H26 | **Guest-visible environment bytes are trace inputs** (env, argv, the plugin option string, output path, run-dir content, the plugin .so LOAD span). | 6+ false "wire changes"; the .so growth shifted the stack 0x400000 | mem:feedback_guest_env_pinning; mem:project_handoff_2026_07_30 |
| H27 | **External bugs are reported as bugs with a fix path, never pre-decided as limitations;** every Capstone/QEMU defect is fixed locally on the fork (no upstream PRs). | the x86 lazy-CC gdbstub; the MIPS Compare wrap; the riscv itrigger | mem:feedback_external_bugs; L#179; mem:project_behavioral_oracle (2026-08-22 correction) |
| H28 | **Fix at source; no watchdogs, deadlines or bounded waits in the product** (harness timeouts are fine). | the compress-sink deadline killed healthy runs | mem:feedback_fix_at_source |
| H29 | **Proportionate fixes:** "I don't want to see some crazy mechanism of 2000 lines of code to fix a simple bug." | iterative patch-on-patch | mem:feedback_proportionate_fixes |
| H30 | **Reality is sometimes the messy, hard-won solution** — read why something was forced before calling it bloat. | content-at-vaddr and system-mode machinery were called proxies/bloat in the 2026-11-01 audit | mem:feedback_reality_is_the_ground COROLLARY |
| H31 | **A disas/ (decoder) change needs the QEMU binaries rebuilt; `ninja contrib-plugins` never picks it up.** | a decoder fix was invisible on the trace path while isaxcheck saw it | mem:project_handoff_2026_07_29 |
| H32 | **The plugin must dlopen at every commit** (PT_TLS, missing symbols). | two golden commits cannot dlopen (`c7cdf3eddf` → `c6ca18a0d8`); a bisect cannot cross them | mem:feedback_silent_false_success |

---

## 4. Dead rulings (do not apply; use the replacement)

| Dead ruling | Date | Replaced by |
|---|---|---|
| "Wire parity is the spec": the golden's output (incl. minting) is the format; old-vs-rebuild wire leg in every wave | 2026-10-15 | correctness over golden (2026-10-31); reality is the ground (2026-11-01); 01_intent §4a; "When did byte-identity get back into the docs?" (V:02:50:42) |
| "Bug → fix, else match the original" (R-1016-C, first half) | 2026-10-16 | reality/correctness adjudication; "Simpoint positioning must not be wrong-path dependent" SURVIVES |
| The GAP 2 acceptance clause "golden byte-identity except where refund fires" | 2026-11-01 | 01_intent §4a (golden never a gate) |
| REGROUND R0 "golden byte-identity = regression check; wire FORMAT parity stays" | 2026-11-01 | the trace format itself is open: tester changes a–e (low branch FIDs, initial FID values, lazy WP overlay, MOPS unroll, database backends) |
| ACCEPTANCE_MANIFEST "six rebuild-vs-golden legs" | 2026-10-15 | VOID with the deleted rebuild; validation doc owed |
| Root-keyed ownership (PWBase/CR3/TTBR0/SATP), recycled-root detection, re-bind rule, narrow-ASID guards, pin_reuse_guard | 07-13 .. 08-20 (L#40/42/43/44) | content-at-vaddr (b6a76f51cc, 2026-08-21) |
| Process-membership latch gating (borrowed-mm kthreads excluded) | 2026-08-17 | every space mapping the marker bytes is traced; kernel in a gated space traced (2026-08-21) |
| Single-address-space scope | 2026-07-12 | multi-ASID (thread_id, asid) (2026-07-13/16) |
| "Kernel wire-asid = owning process asid" fold | 2026-07-14 | the live asid is published (2026-08-21) |
| MIPS model allowlist / P5600-only / refuse 34Kf / refuse software-TLB cores | 08-13..10-28 (ruling 3) | all MIPS models valid (08-21); ruling 3' (marker page resident; no refusal) |
| Exec-time marker detection by user-PC adjacency (07-09); translate-decide/exec-fire + physical page-pair straddle (08-01) | — | never-split translator + one translate-time scan; a mid-sequence entry is not a marker (08-21) |
| Wrong-path syscalls TERMINATE the walk | 2026-07-13 (7b69c88aa4) | walk past at the fall-through (f90462bfa5 07-26; verbatim ruling 09-25) |
| WP fault poison propagation + dep-branch-kill | 2026-07-10 | continue to budget on deterministic garbage, synthetic-fault mark (07-12) |
| WP privilege carve-out "WP cannot cross privilege boundaries" (WP/CP equivalence carve-out 3) and SMEP/PXN domain-switch terminate | 07-16/07-29 | 01_intent §3.5: crosses under the same MMU rules a real speculative fetch obeys; stops only for the three physical reasons |
| "WP first-target unavailable" via poison / undecoded bytes / code-buffer / VA range / halt-wfi | 05-23 .. 10-15 | the three stop reasons (V:21:43:46) |
| REP option-B: register writes only on the final iteration (#174) | 2026-08-21 / 09-16 | every iteration publishes (ruling 2026-10-28, 30e2246c0e) |
| REP/MOPS terminate+refund in the WP walk | 2026-05-03 | vestigial (GAP 2 ruling 2026-11-01) |
| CAPSTONE RETAINED PERMANENTLY for identification; boundary fixes as tripwires | 2026-07-28/29 | Capstone out of the tree (09-17); zero Capstone in the tracer (10-18); Capstone only in the offline referee (ruling 6, 10-28) |
| "Leave Capstone defects as tripwires" | 2026-07-29 | (verbatim 08-22) "All capstone defects should be fixed … Patch them locally." (now referee-only) |
| Static decode tables + per-instruction refiners + the operand walk | pre-09 | behaviour-derived classification from QEMU exposure (intended architecture) |
| "Bucket 3": the insn-dataflow statement layer inside QEMU translators | to 09-24 | "BUCKET-3-NEVER-LANDS … no derivation inside QEMU, ever" (2026-09-24); then 01_intent §4.2 |
| "Plugin port" of the old code | 2026-09-24 | (verbatim) "a large-scale direct port like you propose is undesireable"; rebuild = intent, not port (10-17) |
| Earlier rebuild plans (`rebuild_plan/`, champsim-rebuild, clean-rebuild, qemu-rebuild, REGROUND) | — | deleted 2026-11-01; the layered design is the only plan |
| "Consult the reference FIRST … carry the function" (10-15) as a design source | 2026-10-15 | evidence only for WHY; never adopt the mechanism (V:21:54:16; L2_DIRECTIONS §3) |
| Magic: "bump the magic per change" (reference_trace_format) and "magic never changes" | 05 .. | frozen through pre-release; MAY bump at a formal release (feedback_no_magic_bump) |
| "Syscalls are BRANCH_SYSCALL_TYPE terminators WP refuses to speculate through" (user-mode readiness note) | 05-30 | walk past (09-25) |
| The tick-saturation model, "R_g falls with overhead", "icount masks" as fixes | 07-29 .. 08-14 | refuted (livelock ledger 18/19); the mechanism = VIRTUAL consumer race |
| "icount is not canonical" read as "never use icount" | 2026-07-29 | still no masking; but "Icount is a prereq for determinism, and record/replay" (08-17) |
| `qemu_plugin_register_atexit_cb` as the system close | — | the vm-shutdown callback (2026-08-01) |
| Writeback loads/stores = INT_ADD | 2026-06-06 | ruling 15 (2026-10-28) |
| SLURM for all runs (10-28) | 2026-10-28 | suspended 2026-10-31 (operational, not design) |
| "One scope-of-damage sweep first" as a standing rule | 2026-08-01 | (verbatim 08-26) "I never mentioned a rule to sweep for malformed artifacts on bugs." |
| system-mode whole-boot / windowless cells (inc6 *_ct) | 2026-09-26 | ruling A (10-16) |
| deferred `prev_tb_` held as a one-dispatch pipeline (0x1E) | 2026-08-12 | under review: L2_DIRECTIONS item 3 asks for new QEMU interfaces to capture facts at the moment (not yet replaced; flagged) |

---

## 5. Capabilities the evidence shows the design must account for

Each was built for a reason found the hard way. Keep it, or drop it with a reason.

| Capability | Why it exists | Receipt |
|---|---|---|
| Window modes: user simpoint / icount / symbol / marker / marker-composed; system marker + simpoints / range; `policy=latch` vs `trace-all` | the user-interaction contract | 01_intent §3.7; mem:project_marker_detection |
| `cst_attach` ptrace injector (marker into an unmodified static/dynamic binary post-execve) | the wrapper-then-execve model captured the launcher's space | mem:project_sysmode_marker_attach |
| Exact coarse fast-forward + pinned-simpoint (user-insn countdown JIT-inlined, compensated for foreign insns via the ASID-write hook) | a 488B-insn simpoint in a system guest in hours, not days | same; G:`27cce05072` |
| `interrupts=` / `faults=` toggles | independent async/sync inclusion (maintainer expectation) | mem:project_future_objectives |
| Branch-alternate (other-side) minting, `static_depth` | trace-inferred WP for consumers that model fetch | mem:feedback_windowed_sysmode_and_minting; G:`54374acde6` |
| `wpprune=0/1/2` | skip cold-branch WP | mem:project_branch_calls_wpprune |
| SMC: template revisions, content-signature reuse, revision cap | identity by template_id, not start_pc | 01_intent §3.2; mem:project_future_objectives |
| `compress=<cmd>` per member; >8 GiB members via base-256 | real traces reach hundreds of GiB | mem:feedback_compress_traces; mem:feedback_derive_before_asking (4th) |
| `stall_ceiling_any`, `latch_timeout`, shutdown-callback close, dead-latch backstop | a system run must be able to end | mem:project_termination_design |
| Determinism pins: `-seed`, `-pid`, det tick, QEMU-placed guest maps | bit-determinism incl. the WP | §1.2 |
| Thread-identity sources per ISA (TP at kernel privilege; riscv task-derived) | guest-thread id, never the vCPU | §2.5 |
| BODY_TAG_REGFILE per thread, THREAD/ASID switch records, per-thread field-state tables | consumers reconstruct state per strand | format (mem:project_multiasid_plan) |
| PROFILE block (run-aggregated, discardable) incl. WP tallies | consumers' annotation | mem:project_rebuild_writing_program (M5f, M6) |
| IFRAMEs (complete-absolute, validation-only) | decoder replay seek points | G:`9be3b92820` |
| Synthetic EA for prefetch / by-VA cache ops / TLB shootdowns | a prefetcher sees them | 01_intent §3.3 |
| Physical page FIDs (ppage, 0.40 B/insn) | vaddr→paddr is dynamic | mem:project_multiasid_accepted |
| Offline tools cst_decode / cst_audit / cst_visualize (ported, not dev tools) | R-1016-D: "Decoder, audit, and visualizer are not dev tools, they should be ported." | mem:project_rulings_2026_10_16 |
| Offline referee (Capstone python), external legs (PIN/gem5/Spike/LLVM) | "How are we meant to know whether what you are doing is even right if you are just comparing it to itself?" | mem:feedback_external_truth_standing_gate |
| Seed-driven validator incl. generative per-thread content oracles, `--cst-decode` flag | correctness comes from generative oracles; goldens only guard refactors (livelock ledger 49) | mem:feedback_validator_entrypoint |
| QEMU-side WP assertion suite (tests/tcg/plugins/wp-assert.c) | "develop QEMU-side tests validating the wrong-path itself" | mem:project_champsim_rebuild |

---

## 6. Unnecessary complexity the evidence identifies (do not carry)

Machinery whose only job was to compensate for other machinery or for an instrument gap. Each has a
receipt for why it existed.

- **WP dedup + charge-at-least-1 + same-pre_pc nudge + no-progress bail** (§1.1(1)). It compensated for
  monolithic REPs under a walk that dedups. It became vestigial once REP/MOPS became 1-insn blocks; a
  per-iteration budget bounds everything (GAP 2 ruling).
- **The 256-byte MOPS spec clamp** (N3). It compensated for a garbage size register; per-iteration budget
  bounding does the job without changing content.
- **The borrowed `CF_SINGLE_STEP` on WP** (N4). It only existed to make do_gen_rep loop once; it imported
  gdb semantics. A dedicated one-iteration meaning (R:`7c9f44eb03`) or an architectural iteration exposure
  suffices.
- **The translation-time poison / first-sighting byte check / undecoded-TB refusal** (N10, N12). It
  compensated for not knowing whether a page is fetchable; it refuses real code. Replace with the physical
  fetch rule. It also caused cross-context poison at reused VAs, then a hash guard (G:`9db30fdeb1`) to
  compensate for the poison.
- **The nop-slide 2048 drop** (`…_wp.cc` bound). It compensated for the walk continuing while a BB is
  unsealed past the budget; budget cuts with partial blocks (0x1E ranges, G:`6966402cc8`) remove the need.
- **REP reconstruction laws, trailing-pass suppression, exit-edge recovery, the rep_split re-pairing
  arithmetic.** These compensated for the delivery-artifact iteration counts and the trailing pass. The
  source fixes (G:`ffc26a76b8`, G:`5a6cb09d0a`, G:`08bf21bb52`) made them dead; G:`5a6cb09d0a` says they
  "no longer fire (both read 0)".
- **Suspend-or-seal, whole-BB fault merge, close drains, peer-builder drain, the round-6 census.**
  Deleted by the 0x1E emit-at-extent model (mem:project_blockfid_epoch). They compensated for a
  per-vCPU deferral of a per-thread fact.
- **Root-keyed identity, recycled-root detection, re-bind, narrow-ASID guards, the kexc ownership complex
  and the PathBuilder kernel-span cutting** — compensated for root ≠ process; deleted or questioned by
  content-as-gate (mem:project_latch_reduction).
- **Marker run sets, cross-vCPU handoff banks, fences around exec-time detection.** Deleted by the
  never-split translator + translate-time scan.
- **Close-time re-cut of provisional shapes and the field-state re-encode at close** (the streaming spill
  design, R:`6ff14183ed`). It compensated for shapes not known until close; flagged for the design to
  re-derive (a cost axis: close wall).
- **Every in-QEMU derivation layer** (insn-dataflow statements, word tables, survivor/refiner/identity
  machinery, the oracle) — the "wrong side of the boundary" (intended architecture).
- **Capstone boundary workarounds** — moot in the tracer; referee-only.

---

## 7. Constraints the evidence imposes on Layer 2 (stated, not designed)

1. The WP walk is bounded only by a per-instruction budget and the three physical stops; no dedup, no
   refund, no instrument-limit stop that leaves no wire mark.
2. Every REP/MOPS iteration is one entry of a one-instruction block on BOTH paths, with that iteration's
   registers and memops, its count derived from architectural state; no translation flag may change this.
3. Branch target and direction are taken from QEMU at the branch, never inferred from the successor PC
   and never defaulted.
4. A value, an outcome or a range is published only for what was observed, at the moment it was true;
   otherwise declared absent/unresolved.
5. WP containment covers every write route (inline, helpers, host pointers, PTE A/D, page allocation, host
   syscalls) and every CP-visible side channel (cflags, facts channels, timers, lines, kicks, counters).
6. The design accounts for each §1.3 row as either fixed by construction or a stated limit, and the
   validation doc lists §1.3 N1–N23 as expected golden deviations.
