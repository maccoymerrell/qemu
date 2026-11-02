# R4 — THE WRONG PATH (Layer 2 research dossier)

Tree verified: `/mnt/md0/QEMU/qemu`, branch `tracer-rebuild`. The plugin source and the QEMU base on
`tracer-rebuild` are identical to golden `champsim-trace` @ `47e954b18e` (`git diff --stat
champsim-trace tracer-rebuild -- contrib/plugins/champsim_tracer accel include plugins linux-user target
system` is empty). Every `wp.cc:` / `cc:` line ref below is to that tree.
Abbreviations: `wp.cc` = `contrib/plugins/champsim_tracer/champsim_tracer_wp.cc`; `cc` =
`contrib/plugins/champsim_tracer/champsim_tracer.cc`; `bh.cc` = `champsim_tracer_branch_history.cc`;
docs paths are under `contrib/plugins/champsim_tracer/docs/`; MEM = the memory archive
`/mnt/md0/QEMU/cst_runs/scratch/l2/memory_archive/memory/`; MDV = `maintainer_directions_verbatim.md`.

The existing tracer appears below only as evidence. Matching its output is not a goal of anything in this
dossier.

---

## 0. The ruling for this area (verbatim, binding)

- 2026-11-01T21:43:46Z (MDV:13): "The tracer will stop tracing for exactly THREE reasons. 1. Exhaustion of
  the wrong-path budget. 2. Code is not available (user mode only, the fetch falls outside the actual code
  space of the binary. THIS SHOULD NEVER BE CONFLATED WITH THE TLB. ... THIS SHOULD NEVER BE CONFLATED WITH
  THE QEMU TRANSLATION BUFFER ...). 3. The page being fetched into is not a code page. System mode only.
  System mode can have ALL contents within the QEMU translation buffer, which means that you can walk off
  the binary and into uninitialized memory very easily. You must identify which pages are code pages,
  effectively which would 'fault' or not for the given address space, and stop walking there."
- 21:58:06Z (MDV:33): "No, a binary's code space is again, just adopting a mechanism instead of solving the
  issue." (L2_DIRECTIONS:139-142 records the resolution: user mode = "outside the code that is actually
  mapped executable for the process; never the TLB, never the QEMU translation buffer, never a 'binary
  code space' range".)
- 22:02:24Z (MDV:37): "Does QEMU not decode every instruction, and stop when it finds an unsupported
  instruction? Does it not do that?"
- 22:07:02Z (MDV:41): "what does a real frontend do when it jumps into different scenarios. Into it's own
  mapped pages, but a data page, into it's own mapped pages, an instruction page, and outside it's mapped
  pages. ... Is wrong-path an execute-only phenomenon? NO. IT involves FETCH. It involves DECODE, BRANCH
  PREDICTORS, BTBS."
- 22:17:43Z (MDV:49): "The wrong-path follows a single execution-resolved wrong-path direction, as it does
  now. We do not rely on predictor state, because that would bake in microarchitectural mechanisms into the
  trace - something we do NOT want."
- 21:33:31Z (MDV:5): "The golden should be including first-seen templates on the wrong-path as well."
- Earlier, still standing (MEM `project_wp_fault_continue_policy.md`, ruled 2026-09-25, verbatim): "We
  are meant to replicate the fetch behavior of a real frontend on the wrong-path, which to me suggests that
  syscalls would be treated as fall-through, since taking them via the btb redirecting the frontend is
  likely not possible, it is probably done at commit." The memory records the derived lens: redirects
  effected at commit (syscalls, traps, faults, and by the same logic exception returns) are fall-through on
  the wrong path; only BTB-modelable redirects redirect the walk.
- MEM `feedback_reality_is_the_ground.md` records the worked truth behind the three-reason ruling: "a real
  front-end's speculative fetch continues while an instruction fetch would SUCCEED — the target page is
  present AND executable (a code page) — and ends the instant that fetch would FAULT ... Within a
  present+executable page it fetches and decodes whatever bytes are there (rodata in an R-E segment is
  fetched and decoded — a real front-end does not distinguish code from data, only fetchable from
  faulting)." It also names the vestigial mechanisms of the discarded rebuild: "a QEMU soft-TLB
  `TLB_INVALID_MASK` cache-state gate standing in for 'would the ifetch fault'; a `start_code/end_code`
  range; Capstone decode-success".

---

## 1. REALITY

### 1.1 What the wrong path physically is

An out-of-order core's frontend fetches by prediction. When a branch is mispredicted, the frontend has
already fetched, decoded, renamed and issued instructions down the predicted (wrong) direction. Those
instructions execute speculatively: they read registers as renamed at the branch, issue loads to the cache
hierarchy, forward from older in-flight stores, and resolve their own branches. None of them retires. When
the mispredicted branch resolves, everything younger is squashed: no register, memory, device or time
effect survives. Microarchitectural effects remain: cache fills, TLB fills, prefetcher training, predictor
updates. Those effects are why the trace carries the wrong path at all (concepts.rst:299-312: cache
pollution, prefetcher training, mispredict studies).

The wrong path is a **fetch** phenomenon first. How far it goes is set by the frontend: it fetches until
the misprediction resolves (the consumer's timing model decides that, so the trace provides a fixed budget,
`wpdepth`), or until fetch itself cannot proceed. Fetch cannot proceed when the instruction fetch would
fault. The fault is not taken, because the faulting fetch is younger than the mispredicted branch. The
frontend just has nothing more to deliver.

### 1.2 Per scenario: what a real frontend does

| Scenario | Real frontend | Stop? |
|---|---|---|
| Jump into its own **mapped instruction page** (present + executable) | Fetches and decodes whatever bytes are there: real code, `.rodata` sharing an R-X segment, alignment padding, literal pools (AArch64/MIPS), jump tables. Decode is pure function of bytes. | No |
| Jump into its own **mapped data page** (present, readable, not executable / NX / XN / `X=0`) | The I-side translation succeeds but the execute permission check fails. Fetch would fault, so it delivers nothing. | Yes (reason 2/3) |
| Jump **outside its mappings** (no PTE / no VMA) | I-TLB miss, page walk finds not-present, fetch would fault, nothing delivered. A page walk on the wrong path is legal and fills the TLB for a *present* page; only a would-fault walk stops fetch. | Yes (reason 2/3) |
| Fetch **crosses** into a non-fetchable page mid-stream, including an instruction that straddles the boundary | The bytes before the boundary are delivered; the straddling or following instruction cannot complete fetch. | Stops at the boundary, after the fetched prefix |
| **Syscall / software interrupt / unconditional trap** (`syscall`, `sysenter`, `int n`, `ud2`, `svc`, `hvc`, `smc`, `brk`, `ecall`, `ebreak`, MIPS `syscall`/`break`) | The privilege transfer happens at retire; the frontend does not redirect to the vector (not BTB-predictable). It keeps fetching sequentially past it. On the wrong path it never retires. | No — fall-through (2026-09-25 ruling) |
| **Conditional trap** (MIPS `teq`/`tge`..., x86 `into`, `bound`) | Same: the trap is a retire-time effect; fetch continues sequentially. | No |
| **hlt / wfi / wfit / wait / mwait** | Halting takes effect at retire. The frontend keeps fetching past it. A wrong-path halt never halts the core. | No — fall-through |
| **Exception return** (`iret`, `sysret`, `sysexit`, `eret`, `sret`, `mret`, MIPS `eret`) | Context-synchronizing; its redirect is effected at commit (the 09-25 lens places it in the commit-time class; MEM `project_wp_fault_continue_policy.md` final paragraph: "Exception returns (IRET/ERET/xRET — the filed unmarked-transfer residue) fall under the same commit-time class when their treatment lands"). | Not a stop. Direction under the ruling's lens: fall-through. **Open in golden** (see §5.2). |
| **Undecodable bytes** (no valid encoding) | The decoder emits an invalid-opcode marker uop that would raise #UD / UNDEFINED / illegal-instruction at retire. Fetch is not stopped by decode: on fixed-length ISAs the next fetch is pc+4 (pc+2/4 RISC-V C); on x86 the length decoder still delimits the bytes (legacy length rules, 15-byte limit). | No — not one of the three reasons |
| **REP string op** (x86) on the wrong path | Issued as a microcoded loop; each iteration is architecturally interruptible (RCX/RSI/RDI updated per iteration). With a garbage count it keeps issuing iterations until the squash. | No; each iteration is one dynamic instruction against the budget (GAP-2 ruling, §5.2) |
| **FEAT_MOPS** (`CPYP/M/E`, `SETP/M/E`) | Architecturally interruptible in units (registers updated per unit); same as REP. | Same as REP |
| **Speculative load from an unmapped / non-readable page** | The D-side walk finds not-present (or permission fails). The load is marked faulting in the ROB and produces **no architecturally defined value**. What dependents observe is implementation-specific and not architectural (some Intel parts forwarded stale L1D/fill-buffer data, L1TF/MDS-class; others return zero or never wake dependents). An architectural emulator cannot know it. | No — the path continues; the value is unknowable |
| **Speculative load from MMIO / uncacheable** | Uncacheable loads are not performed speculatively; the load waits until non-speculative, which a wrong path never becomes. | No value is ever produced |
| **Speculative store** (any page) | Sits in the store queue; forwards to younger loads to the same bytes; never written. Store to a non-writable/absent page is marked faulting; never written. | No |

### 1.3 Per ISA

- **x86_64.** Variable-length (1–15 bytes), so decode of arbitrary bytes depends on where fetch entered.
  NX (EFER.NXE) separates data from code pages; SMEP forbids CPL0 fetch from U pages; U/S bit forbids CPL3
  fetch from S pages. `syscall`/`sysenter` escalate at retire; `int n`/`int3`/`into`/`ud2` trap.
  `iret`/`sysret` are serializing. `hlt` is privileged (CPL3 `hlt` is #GP). REP string ops are the
  unbounded-memory case. Under `-icount`/single-step QEMU translates one REP iteration per execution
  (`do_gen_rep`, see 5a6cb09d0a).
- **aarch64.** Fixed 4 bytes. XN/UXN/PXN control fetch per EL; Linux sets PXN on user mappings, so EL1
  cannot fetch user pages. An EL0 fetch of a TTBR1 (kernel) VA faults. BTI (PROT_BTI pages): a Branch
  Target exception is raised at the target instruction at execute, so it is a retire-time effect. PAC auth
  failure (FEAT_FPAC) faults at execute. `svc`/`hvc`/`smc`/`brk` are retire-time. `eret` is
  context-synchronizing. `wfi`/`wfe`/`wfit`. FEAT_MOPS prologue/main/epilogue triples. Literal pools inside
  `.text` decode as garbage.
- **riscv64.** 2/4-byte (C extension). S-mode can never execute U pages (SUM affects data only); U-mode
  cannot access S pages. A jump target that is not 2-aligned (4-aligned without C) raises
  instruction-address-misaligned at the jump. `ecall`/`ebreak` are retire-time. `sret`/`mret`/`mnret`
  are commit-time. `wfi`. M-mode runs untranslated (bare), bounded only by PMP X permission. `cbo.zero`
  stores a whole block.
- **mipsel.** Fixed 4 bytes plus delay slots: the instruction after a branch is fetched and, except for
  branch-likely not-taken (annulled), executed on both directions. Software-managed TLB on most models: a
  fetch to a mapped segment (kuseg/kseg2/3) VA with no TLB entry raises a TLB refill exception, which
  cannot be taken speculatively, so on those models the architectural TLB *is* the translation structure
  and a refill miss means "would fault" (format.rst:1946-1950 states this). kseg0/kseg1 are unmapped kernel
  segments: a kernel-mode fetch there never takes a translation fault. Bit 0 of a jump target selects
  MIPS16/microMIPS on cores that implement them; on cores that do not, an odd fetch address raises Address
  Error, a would-fault. `syscall`/`break`/`teq`-family/`wait`/`eret` (no delay slot).

Note on "the TLB": for hardware-walked ISAs (x86, AArch64, RISC-V, MIPS with a hardware walker) the TLB
is a cache of the page tables, and "would the fetch fault" is a question about the page tables at the
fetching privilege. For a software-TLB MIPS core the architectural CP0 TLB contents are the guest-visible
translation state. Neither is QEMU's softmmu TLB, which the ruling forbids as a stop criterion.

---

## 2. INTENT (Layer 1 citations)

- **§0 purpose:** "trace qemu execution on the 4 target ISAs for both correct and wrong-path". The wrong
  path carries the same per-instruction facts as the correct path: opcode, registers, memops with
  addresses and (opt-in) values, dependencies, lanes.
- **§1 carve-out:** "The wrong path is a single, execution-resolved direction — no branch predictor, no BTB,
  no replacement policy. Those belong to the consumer's simulator."
- **§2 consumer:** the WP stream feeds cache-pollution / prefetcher-training / mispredict-penalty studies
  (concepts.rst:299-337).
- **§3.3:** REP and FEAT_MOPS are rendered one access per body entry (synthetic 1-insn self-loop). This
  applies on the wrong path too (rulings 16 and AC-22, §5.2).
- **§3.5 (the area's own section):** every WP block carries its resolved direction and target; WP bounded
  by `wpdepth`; walks past a syscall at its fall-through; "physically **stops** only for a real fetch
  reason: budget exhausted, or an instruction-fetch the guest MMU cannot translate — never for a
  host-instrument limit." Note for the designer: the 2026-11-01 ruling refines the second reason by mode.
  In user mode the question is whether the target is in the process's executable mappings (linux-user has
  no guest MMU). In system mode it is whether the fetch would fault in that address space. §3.5's last
  sentence ("instruction identity down an arbitrary byte stream is best-effort by design") comes from the
  Capstone era (limitations.rst:909-922 is the stale source, flagged in 01 §5). With QEMU-derived decode,
  identity is QEMU's own decode. The open case is bytes QEMU declines (§3.4 below).
- **§3.6:** "The wrong path crosses the privilege boundary under the same MMU rules a real speculative fetch
  obeys." Read with the 09-25 lens, this means: excursions launched from kernel code run in kernel code; a
  WP fetch into the other domain is permitted or refused exactly as the page tables at the fetching
  privilege say. Syscalls and exception returns are not followed (commit-time).
- **§3.8:** "A wrong path consumes **exactly zero guest time** ... Time is never offered as the cause of a
  guest that stops progressing ... such a case is a state defect on the WP restore."
- **§3.9:** single-vCPU user-mode traces are bit-deterministic "wrong path included"; guest cycle reads come
  from a deterministic per-vCPU tick while a plugin is loaded.
- **§3.10:** 512 slots per direction per instruction also bound WP memops; `MO_128` read-back.
- **§3.11:** gem5 is "the only arbiter of wrong-path content (which wrong-path value is correct,
  instruction by instruction) ... never a comparison of the wrong-path instruction stream."
- **§3.12:** the WP walker is the dominant cost (wp=0 is ~16x faster on mcf, quickstart.rst:628-634;
  limitations.rst:124-217). The rate bar includes WP.
- **§4.6 / §4.7:** no information loss; "The trace never fabricates a value it did not observe. A fact the
  tracer could not see is declared absent or unresolved, never guessed."
- **Templates:** WP-only, CP-only, and never-executed templates are all legitimate (MEM
  `feedback_windowed_sysmode_and_minting.md`, ruling 2026-10-16, verbatim: "any code, executed on WP or CP,
  must have a minted template to reference. A template that only appears on wrong-path ... should be
  included"), restated 2026-11-01T21:33 (MDV:5).
- **Tester change (c)** (L2_DIRECTIONS:104-106): the WP overlay is "flushed and applied lazily on top of the
  correct-path overlay to track deltas, so the wrong path is decoded only when needed; template initial
  values keep the state overhead of WP entries that never see a CP visit low." **(a)**: branch direction and
  target FIDs are low FIDs, which matters most for WP blocks (every WP block carries them). **(d)**: MOPs
  unrolled like REPs, on both paths.

---

## 3. CORRECTNESS and ACCURACY

### 3.1 The single execution-resolved wrong direction, per branch kind

"Execution-resolved" means the correct path's own resolution is the only input. The wrong direction is
"the side this execution did not take".

| Branch kind | Architecturally defined "other side" | What golden does | Policy? |
|---|---|---|---|
| Conditional direct (jcc, b.cond, cbz/tbz, beq...) | Yes: exactly one, taken target vs fall-through. | CP taken: WP = fall-through. CP not taken: WP = QEMU's recorded static target (`InsnFields::taken_target_pc`, from `plugin_gen_record_branch_target` / `qemu_plugin_insn_branch_target_pc`). Coincident edge (target == fall-through): no WP. `resolve_wrong_target` cc:7019-7097. | None. Fully execution-resolved. |
| Unconditional direct jump / direct call | No other side (single target). | No WP (cc:7093-7096; reference.rst:396-402). | None. A BTB-miss sequential-fetch wrong path would be microarch policy, and it is correctly absent. |
| Indirect jump / indirect call / return | **None defined by the execution.** The resolved target is the only architecturally known fact; the set of wrong targets is unbounded. | Per-branch-PC history of **CP-observed** targets: a 16-entry table (`BRANCH_TARGET_HISTORY = 16`, champsim_tracer.h:1365) with count + LRU replacement (`note_target`, bh.cc:72-130). WP = most-frequent target ≠ actual (ties broken by recency) when ≥2 distinct targets have been seen; otherwise the fall-through if it differs from the actual target; otherwise the best other (bh.cc:19-49, 132-150). History is fed only on CP (`!g_wp_in_progress` guard, cc:7041-7052). Returns use the same rule (no RAS). | **Yes, predictor-shaped state.** It is deterministic and uses only the trace's own CP history, but it is a per-PC target table with a fixed capacity (16) and a replacement policy. Its choice changes with that capacity and policy. The fall-through fallback for a monomorphic indirect models a BTB-miss sequential fetch. History: the walk began on a Smith predictor (`5396bec16b` "Reworked wrong-path to use execution path instead of smith-predictor path", `3bb7c5b7dd` "Fixed smith predictor poisoning"). The indirect frequency rule arrived in `0ada2e22ea` ("Indirect branch wrong-path now determined by frequency"). |
| Syscall-class terminator as a CP branch | The "taken" side is the kernel vector. | Not indirect, not direct_cond: returns 0, so no WP (cc:7058-7096). | None. |
| Branch *inside* a WP block | — | Follows its own execution-resolved direction on WP state; no nested mispredicts (quickstart.rst:619-626; limitations.rst:46-51). | None. |

The maintainer's 22:17:43 sentence ("as it does now") endorses the execution-resolved model. For indirects,
"execution-resolved" yields no unique answer. The designer must state a rule for indirect, call and return
targets, derived from the ruling ("We do not rely on predictor state"). Constraints that rule must meet:
deterministic; free of any structure size or replacement parameter a consumer's BTB/RAS/ITTAGE would model;
stated in the docs; identical in user and system mode. The "wrong branch target criteria" golden bug the
maintainer names (MDV 00:18:04; L2_DIRECTIONS:126) has one verified candidate: ruling 17 (raw immediate as
the taken target, fixed, §5.2). The indirect-target rule above is the other candidate the designer must
account for. Which one the maintainer meant is not recorded verbatim anywhere I found.

`wpprune=1|2` (cc:7114-7142, 8268-8274; quickstart.rst:647-663) skips the walk using CP direction counts and
target counts. That is a heuristic about which branches a predictor would mispredict. It is an opt-in cost
knob, default 0, recorded in the header command, and the validator relaxes for it (MEM
`project_branch_calls_wpprune.md`). It removes WP coverage. It does not change any recorded fact.

### 3.2 Where the walk stops (right vs wrong)

- **Right:** stop at the budget; stop where the next fetch would fault, according to the real per-mode
  answer (user: the process's executable mappings; system: the page tables at the fetching privilege, plus
  the architectural TLB on software-TLB MIPS). The block in flight at that point ends at the last
  instruction that was fetched.
- **Wrong extent (too short):** any stop for a host or instrument reason: code buffer, a forward-progress
  guard, a nop-slide cap, poison, a store-sandbox budget, a resume-PC failure, a TB-flush unwind. Also: any
  stop that drops instructions already fetched inside the budget (§5.1, rows 6, 12 and 13).
- **Wrong extent (too long):** attributing instructions past `wpdepth` (golden's fault-block exemption,
  format.rst:1930-1933, wp.cc:1308-1314); walking into a page a real fetch could not enter.
- **Hard case: undecodable bytes.** Reality says fetch continues (§1.2). The non-negotiable 01 §3.1
  says "what the emulator refuses to execute is what the tracer refuses to record". These conflict. QEMU
  translates an undecodable encoding as a TB that raises illegal-instruction (the maintainer's 22:02
  question points at exactly this behaviour), so QEMU can run it as an exception-raising instruction. The
  open design question: does the trace record such an instruction (marked, with no opcode classification
  QEMU did not give), or omit it? Either way, the walk does not stop there. The fall-through length is QEMU's
  decoded length on x86. The pre-Capstone-removal doc text argued the same direction: "rejecting them would
  replace a plausible-but-wrong instruction with no instruction at all, which is a worse model of a machine
  that fetches and decodes down a wrong path before the fault resolves" (limitations.rst:909-922).
- **Hard case: the page boundary.** A TB or true-BB that spans pages with the second page unfetchable must
  deliver the first-page instructions.
- **Hard case: block shape at a stop.** A fetch-fault stop or a budget stop ends a WP block that has no
  terminating branch. Its template must describe what was fetched. The 2026-10-16 minting ruling ("By
  nature, templates mirror true...") constrains it, and a partially-fetched block is still an observed
  fact.

### 3.3 Values seen on the wrong path

- **Registers at entry:** the CP architectural state at the branch, i.e. the state just after the branch
  retired. For a MIPS delay-slot branch, the state after the slot. For an indirect call, the link register
  already written (both directions of a call link). Correct by construction, provided the state snapshot is
  taken at that moment.
- **Loads from present, readable pages:** real memory overlaid with older WP stores (store-to-load
  forwarding). Correct.
- **Loads from absent / non-readable pages:** reality produces no value (§1.2). Golden fills a
  deterministic pseudo-random value keyed on the address (`plugin_spec_garbage_fill`, splitmix64,
  include/exec/plugin-spec.h:61-81; served via `plugin_spec_absent` at accel/tcg/cputlb.c:1538-1551 and the
  do_ld paths). It records that value on the wire as LOAD_DATA when `wp_memdata` is on
  (`MemAccessRecorder::record` captures data regardless of `mem_faulted`; only ppage is suppressed,
  champsim_tracer_mem_access_recorder.cc:192-222). It marks only the block's **first** fault
  (`CST_BB_FLAG_SYNTHETIC_FAULT` + `CST_FID_BB_FAULT_INSN`, wp.cc:849-865). Against 01 §4.7 this is a
  fabricated value. The marking declares it at block granularity only, and propagation is left to the
  consumer ("everything downstream ... is synthetic", architecture.rst:1478-1501).
- **Syscall results, skipped faulting instructions:** destinations left stale (the pre-instruction value)
  "as the deterministic placeholder" (wp.cc:1408-1441; qemu_modifications.rst:1716-1724). Reality: the
  instruction never produced a result. Same fabrication class.
- **MMIO loads:** return zero (qemu_modifications.rst:1594-1597). Reality: never performed speculatively.
  Fabricated.
- **Control flow after a fabricated value:** a branch that depends on a placeholder "resolves" on fabricated
  data, so the direction the walk takes from there is itself fabricated. The docs' claim "Wrong-path
  *control flow* and *addresses* are exact" (limitations.rst:921-922; 01 §3.5) holds only up to the first
  synthetic value. Hard case for the designer. The ruling forbids stopping there. Truncation was tried and
  reversed: dependent-branch kill under-modelled about 8% of WP pollution (MEM
  `project_wp_fault_continue_policy.md`: "mcf simpoint-5, fault→kill discards 123.6M WP entries / 528M WP
  insns vs continue-to-budget"). So the walk continues. The open question is how the trace declares the
  values and directions that derive from an unobserved value without fabricating them.
- **Garbage, not zero:** the stated reason for pseudo-random instead of zero is "so a data-dependent branch
  on it is not systematically biased" (plugin-spec.h:66-67).
- **WP register snapshots** (`wp_regdata`): taken at the next instruction's pre-exec hook. The last
  instruction of each fragment is read live after `exec_tb`, so in a multi-fragment TB "those tail snapshots
  reflect post-everything-in-exec_tb state" (quickstart.rst:712-723; wp.cc:438-449). That is an accuracy
  defect of the instrument (wrong moment). The delay-slot branch REG_PC value is taken from the post-exec
  PC (wp.cc:411-437; fix d71bb9fcaa).
- **WP fetched bytes that differ from an existing template:** golden commits WP blocks with
  `cp_confirmed=false`, and "A byte-drifted block reuses the live template silently" (wp.cc:1133-1145). The
  recorded instruction content is then not what was fetched (wrong fact). Reality: the frontend decodes the
  bytes in memory at that moment. Under the identity rule (content-at-vaddr; templates by id), different
  bytes mean a different template. The golden's worry was that a WP read of a mid-write or foreign page
  would perturb the CP's SMC state. That is a containment requirement on CP state, not a reason to record
  stale content.

### 3.4 Containment and time (what "no effect" means)

- **No guest-visible effect:** registers rolled back; no store reaches memory; no atomic RMW on real memory;
  no device register write; no read with a side effect (read-to-clear, FIFO pop, EOI); no page-table A/D
  writeback; no state outside the snapshot changed (x86 MTRR/MCE, Arm PMSA/SAU, MIPS shared `mvp`, MIPS
  `Random` LCG); no guest signal queued; no syscall performed; no halt; no interrupt taken or lost; no
  kick lost or fabricated (MEM `feedback_no_fabricated_events.md`, ruling 2026-08-19: "across ALL ISAs, no
  events should be fabricated. No fabricated interrupts, timers, etc."). The leak priors, in the order they
  have paid out (MEM `feedback_wp_leak_priors.md`, maintainer 2026-08-13): clock sync, unenumerated
  registers, DEVICE state, escaped stores, side-effecting reads. "never propose flushing the TLB at
  excursion end".
- **Zero guest time:** virtual clock frozen for the whole excursion; under `-icount` the instruction counter
  checkpointed and restored; every clock, timer and line resynchronized to the frozen time (§3.8; MEM
  `feedback_time_is_never_the_cause.md`: "the clock rolls BACKWARDS to the excursion's start on return — no
  time progresses on wrong path").
- **Determinism:** WP content must not depend on host timing, code-buffer occupancy, IRQ arrival, or TB
  flush placement (01 §3.9). Each of these was a measured golden failure (§5.1 rows 9-10; ledger #508;
  kick deferral cpu-exec.c:962-981).

---

## 4. THE INSTRUMENT (what QEMU knows, when, and what it exposes)

### 4.1 Running a contained wrong path (golden's spec-mode machinery)

| Need | Mechanism (receipt) | Moment |
|---|---|---|
| Snapshot/restore registers | `qemu_plugin_cpu_state_save/restore`, copying `CPUArchState` up to `end_reset_fields` (accel/tcg/cpu-exec.c:1299-1307) | excursion entry/exit |
| Redirect | `qemu_plugin_set_pc` / `get_pc` (qemu-plugin.h:1701-1710); checked round trip `wp_set_pc_checked` wp.cc:253-264 | between steps |
| Execute one speculative TB with all callbacks | `qemu_plugin_exec_tb` → `cpu_plugin_exec_tb` (cpu-exec.c:868-1036). cflags `CF_NO_GOTO_TB|CF_NO_GOTO_PTR|CF_SINGLE_STEP` (+`CF_FORCE_SLOW`) (cpu-exec.c:880-886). Local `sigsetjmp` pad installed *before* `tb_gen_code` so translation faults land in it (cpu-exec.c:936-960, 1010-1035) | per step |
| Spec mode flag | `qemu_plugin_spec_mode_begin/end` → `cpu->plugin_spec_mode` | session |
| Stores sandboxed | per-vCPU line-granular store buffer with forwarding (`PluginSpecLine`, plugin-spec.h:22-59; qemu_modifications.rst:1441-1481); hard cap `PLUGIN_SPEC_STORE_LINE_MAX` 1<<20 lines, soft budget 1<<18 (plugin-spec.h:31-40) | every store |
| Atomics sandboxed | `atomic_mmu_lookup` → `spec_atomic_shadow`, scratch line when the pool is full (qemu_modifications.rst:1483-1526; 74ac19eb61) | every RMW |
| No host-pointer bypass | `probe_access*` return NULL under spec (cputlb.c / user-exec.c:939-947); user-mode `tlb_vaddr_to_host` NULL under spec (include/exec/cpu_ldst.h:348-350); per-target helpers (DC ZVA, `access_prepare_mmu`, cbo.zero op_helper.c:191-195) | helpers |
| Store containment on any host | `TLB_FORCE_SLOW` softmmu stamp (ecf936a638); user mode needs the x86 host `CF_FORCE_SLOW` inline bypass, otherwise it refuses (41e8d318a2; limitations.rst:29-38) | translation |
| No guest fault delivery / demand paging | softmmu `tlb_fill_align` forces probe and sets the `plugin_spec_absent` sentinel (cputlb.c:1500-1551); linux-user `cpu_loop_exit_sigsegv/sigbus` longjmp instead of queuing (qemu_modifications.rst:1347-1387) | access |
| Exceptions do not vector | x86 `raise_interrupt2` → `cpu_loop_exit_restore` under spec (target/i386/tcg/excp_helper.c:105-112); `qemu_plugin_spec_clear_exception` | raise |
| Syscalls never performed | linux-user: the unwind lands in the plugin pad, plus a `do_syscall` barrier counter (`qemu_plugin_spec_syscall_blocked_count`, reads 0); system x86 `helper_syscall`/`helper_sysenter` unwind (target/i386/tcg/system/seg_helper.c:54-56, target/i386/tcg/seg_helper.c:2318-2320) | raise |
| Halt family not executed | x86 `hlt`/`mwait` (target/i386/tcg/system/misc_helper.c:697-708, 729-734), Arm `wfi`/`wfit` (target/arm/tcg/op_helper.c:387-391, 436-440), RISC-V `wfi` (target/riscv/op_helper.c:589-593), MIPS `wait` (target/mips/tcg/exception.c:72-77): `cpu_loop_exit` under spec | helper |
| Device / global side effects | per-target gates (qemu_modifications.rst:1551-1650): x86 port I/O, CR8, APIC MSRs, MTRR/MCE; Arm `ARM_CP_IO`, PMSA/SAU; RISC-V interrupt line, timecmp; MIPS Count/Compare, VPE, MVPControl, `Random`; PTE A/D suppression | helper |
| TLB pollution of CP | install log, invalidate only WP-installed pages (cputlb.c `plugin_spec_tlb_log`; c62bcd2fad, 337b0265b9) | exit |
| Zero guest time | `qemu_plugin_spec_vtime_pause/resume` (cpu-exec.c:2466, 2685); pause **before** the snapshot so an external raise is captured for replay (wp.cc:2090-2117); `TCGCPUOps::spec_clock_resync` per target (architecture.rst:2290-2347); kick deferral (cpu-exec.c:962-981; a2712d64b2; edge-semantics re-arm d977e4b2a5); deterministic user-mode tick (b869a0d882) | session |
| Code buffer while nested in a CP TB | spec reserve + deferred flush (tcg/region.c:366-400; translate-all.c:303-399; honored at cpu-exec.c:3541-3555) | translation |
| REP/MOPS facts per step | `qemu_plugin_rep_pc/iterations/bytes/complete/reenter/chunk_boundary` (qemu-plugin.h:2066-2163) | after `exec_tb` |
| Conditional direction | `qemu_plugin_cond_branch_taken/pc` (qemu-plugin.h:2193-2208), the last conditional in the TB only | after `exec_tb` |
| Marker callbacks fenced from WP | b3fe72fccb; `g_wp_session_vcpu` (wp.cc:207-213) | callback |

### 4.2 Answering "would this fetch fault?" from the real mappings

- **User mode (golden):** `cpu_plugin_exec_tb` probes `probe_access_flags(pc, MMU_INST_FETCH, nonfault)`
  (cpu-exec.c:888-892). Under linux-user that is `probe_access_internal`, which tests
  `page_get_flags(addr) & PAGE_EXEC` (accel/tcg/user-exec.c:889-929). `PAGE_EXEC` comes from the guest's own
  `mmap`/`mprotect` prot (`validate_prot_to_pageflags`, linux-user/mmap.c:121-125). **This is the
  process's real executable mapping**, the ruling's criterion, and it consults neither QEMU's TLB nor the
  TB cache. A second-page fault during translation takes the same `cpu_loop_exit_sigsegv` route into the
  pad. A code read past the end of a file mapping (SIGBUS) also ends the walk (29;
  qemu_modifications.rst:1357-1387). Nuance: linux-user defines `READ_IMPLIES_EXEC` (linux-user/elfload.c:74)
  but `validate_prot_to_pageflags` does not apply it, so a legacy-personality guest's RW pages, which a
  real kernel would make executable, are not executable here. That is an instrument fidelity point, minor.
  The VMA-level criterion also means a not-yet-faulted-in file page counts as fetchable. On real hardware
  that fetch would stall on a not-present PTE, but user mode does not model the guest kernel's demand
  paging, and the ruling names the mapping as the criterion.
- **System mode (golden):** the same probe runs the target's page-table walker with `probe=true`, at the
  fetching privilege's `cpu_mmu_index(cpu, true)`, **without demand paging** (cputlb.c:1500-1556,
  1690-1710). A present, executable, privilege-permitted page that merely misses QEMU's TLB **walks, fills
  and is fetched**. ab762d639c locks this in with a regression guard
  (`tests/test_wp_tlb_cold_capture.py`, validator `behavior:wp_tlb_cold_capture`), and its measured
  classification of 194 rejects is "11 absent, 179 NX kernel-data, and 4 cross-privilege; zero are
  present-executable-permitted pages". So golden's system-mode gate answers the right physical question.
  `TLB_INVALID_MASK` here is the probe's "would fault" return value. It is not a TLB-residency test. The
  ruling's ban on "the TLB" targets a residency test of the softmmu TLB, which is what the discarded rebuild
  used (MEM `feedback_reality_is_the_ground.md`). Software-TLB MIPS: the walker `r4k_map_address` consults
  the architectural CP0 TLB, so a refill miss reports would-fault. That matches §1.3.
- **Other QEMU entry points answering the same question:** `qemu_plugin_translate_at` / `cpu_plugin_translate_tb`
  (cpu-exec.c:1038-1082) "declines an unmapped, non-executable or privilege-denied page without
  demand-paging" and translates without executing. `qemu_plugin_read_memory_vaddr` is a **data** read
  (readable is not executable), used by the alternate minter (architecture.rst:1615-1618).
- **What is NOT exposed (gaps):**
  1. `qemu_plugin_exec_tb` returns one `bool` (cpu-exec.c:868-1036). It conflates: fetch would fault at
     entry; translation fault on a later page; code buffer full (`tb_gen_code` NULL); TB-flush unwind; an
     exception during execution. The plugin reconstructs which from side counters (TB flush count,
     `qemu_plugin_spec_reserve_exhausted`, `g_last_spec_refusal`) and from PC arithmetic (wp.cc:660-789,
     1792-1824). QEMU knows each cause at the moment it happens: the probe result, the
     `get_page_addr_code` fault, the `tb_gen_code` NULL, `cpu->exception_index` and the raising
     instruction.
  2. Which instructions of the TB retired: inferred from post-exec PC matching against the fragment's
     `insn_pcs` (wp.cc:1752-1790). A landing on `insn_pcs[0]` is ambiguous, and a REP re-entering itself is
     special-cased.
  3. Whether an exception was raised AT an instruction (direct match) or AFTER it (post-completion, e.g.
     AArch64 SVC with ELR = SVC+4, x86 HLT with `gen_update_eip_next`, target/i386/tcg/emit.c.inc:2189-2197;
     a64 DISAS_WFI updates PC by 4): inferred by PC arithmetic (wp.cc:1792-1824). The architectural
     fall-through of the raising instruction is computed as `pc + len` (wp.cc:1466). That produces
     non-representable PCs on MIPS (31cf819b58).
  4. Register values at retire: no retire-time exposure, so the next instruction's pre-exec hook is used, a
     live read for each fragment tail (the §3.3 accuracy defect).
  5. The launch moment. The CP learns a branch's resolution at the next TB's `vcpu_tb_exec` callback, which
     runs inside that TB's host code. So the excursion runs nested inside a live CP TB
     (qemu_modifications.rst:1259-1266, "that TB's host code must stay intact until the walk unwinds").
     That forces the spec reserve, the deferred flush, and the flush re-run (§6). QEMU has a natural
     no-TB-in-flight moment in `cpu_exec_loop` (where it already honors `plugin_flush_pending`,
     cpu-exec.c:3541-3555), but no plugin hook runs there.
  6. MOPS runs its loop monolithically inside one helper. It is clamped on the WP to
     `MOPS_SPEC_MAX_BYTES = 256` (target/arm/tcg/helper-a64.c:1843-1847) instead of being stepped per unit.
     x86 REP is stepped per iteration only because `cpu_plugin_exec_tb` sets `CF_SINGLE_STEP`.
  7. WP and CP translate the same code as different TBs (different cflags, cpu-exec.c:880-886), so
     CP/WP structural equivalence depends on translation flags (MEM `feedback_wp_cp_equivalence.md`: "A flag
     like CF_SINGLE_STEP set only on the WP path ... that changes emitted structure ... is a divergence in
     none of the carve-outs").
  8. No typed exception-return gate: `iret`/`sysret`/`eret`/`sret`/`mret` run speculatively (the only
     spec gates in target/i386/tcg/seg_helper.c are at SYSCALL/SYSENTER; target/riscv/op_helper.c gates only
     the `mnstatus` writes, :497-541). The privilege drops, and the next fetch then trips the plugin's
     domain-cross terminate (wp.cc:591-607) instead of the commit-time fall-through the ruling's lens implies.
  9. MMU-off and M-mode: `qemu_plugin_paging_enabled` (plugins/api.c:1263-1270) is false for riscv M-mode
     or satp=0 (target/riscv/tcg/tcg-cpu.c:145), Arm SCTLR.M=0 (target/arm/cpu.c:2700), x86 CR0.PG=0; MIPS
     always true (target/mips/cpu.c:606-608). With paging off no WP launches. Reality still has a
     would-fault answer there: PMP X permission on RISC-V M-mode, unassigned physical memory elsewhere.

---

## 5. EVIDENCE

### 5.1 Every stop / termination condition in golden, classified against the three reasons

Legend: **R1/R2/R3** = one of the three ruling reasons; **INST** = an instrument or host limit (not a stop
reason); **DEFECT** = contradicts reality or the ruling; **NONSTOP** = present in code but does not end
the walk.

| # | Condition | Receipt | Class | Notes |
|---|---|---|---|---|
| 0a | No distinct wrong target (`wrong_target == 0`) | cc:7180, 7205-7210; cc:7093-7096 | (no excursion) | Correct for unconditional direct; see §3.1 for indirect |
| 0b | `wp=0` | cc:7180 (`enable_wrong_path`) | user option | — |
| 0c | `wpprune` | cc:7114-7142, 8268-8274 | user option | coverage knob |
| 0d | **No speculation without paging** | cc:7167-7180; a1378ecbaa; qemu_modifications.rst:1528-1549 | **DEFECT / INST** | Not one of the three. Exists only to stop the nop-slide runaway when no fetch fault bounds the walk. Also suppresses all M-mode RISC-V WP (§4.2 gap 9) |
| 0e | `qemu_plugin_cpu_state_save` fails | wp.cc:2117-2128 | INST | counted as an early exit |
| 1 | Budget exhausted (`sim_insns >= wpdepth` and in-flight block sealed) | loop wp.cc:2193-2194; mid-TB open gate wp.cc:1826-1839 (6966402cc8) | **R1** | The walk finishes the in-flight block *past* the budget, then cuts attribution (wp.cc:1292-1332). Fault blocks are exempt and can overshoot (wp.cc:1308-1314; format.rst:1930-1933): DEFECT against R1 |
| 1b | Self-loop fan-out cut at the budget | wp.cc:950-961 (`wp_self_loop_budget_cut_iters`) | **R1** | correct |
| 2 | Fetch would fault at entry: user `!(page_flags & PAGE_EXEC)` / system walker says fault; null template, `TRANSLATION_UNAVAIL` or `WP_FIRST_TARGET_UNAVAIL` | cpu-exec.c:888-932; user-exec.c:903-925; wp.cc:712-789 | **R2 (user) / R3 (system)** | Right question, right source. DEFECT in extent: `acc.clear()` at wp.cc:784 **drops the in-flight unsealed block's already-fetched instructions** (a block whose earlier TBs ran, e.g. the part on the previous page) |
| 2b | Translation-time fault on a later page (straddle) | cpu-exec.c:1016-1035 pad | R2/R3 | same drop of fetched prefix |
| 2c | User-mode code SIGBUS (file mapping past EOF) | qemu_modifications.rst:1357-1387; fix #29 | R2 | correct |
| 3 | **Privilege-domain cross** (`cst_va_is_kernel_code(pre_pc) != excursion_is_kernel`) | wp.cc:575-607; 5f643f0915 | **proxy for R3** | A VA-class range test (`qemu_plugin_vaddr_is_kernel`, plugins/api.c:1303-1320), not the page tables. It is redundant where U/S, SMEP, PXN or the RISC-V S/U rule would make the probe fail anyway, and wrong where the hardware would allow the fetch (x86 with SMEP off). Its other job (keeping a WP mis-stamp out of the shared kernel template bucket) is template bookkeeping, not a fetch reason |
| 4 | Global poison at `pre_pc` (QEMU `insn_undecoded` verdict cached per TB start) | wp.cc:483-508; cc:10819-10971 | **DEFECT** | Undecodable bytes in an executable page are fetched in reality (§1.2). Exempt on the first iteration (wp.cc:493-501) because a stale verdict blocked real targets (#92). Cached across contexts, so it needs a content hash and correct-path healing to stay sane (architecture.rst:2408-2435) |
| 4b | Poisoned TB yields no fragment, null template, reported as TRANSLATION_UNAVAIL | cc:10958-10966; `SpecRefusal::POISON` wp.cc:780 | **DEFECT** | same as 4: a decode verdict is charged as a fetch stop |
| 5 | No-forward-progress: same `pre_pc`, no memop growth, two strikes | wp.cc:510-547 (50c7a6f78b) | **DEFECT / INST** | Truncates a legitimate WP spin loop (`b .`, `jmp $`, a register-only spin), which a real frontend fetches until the budget. Exists for REP re-entry, fault re-entry, and kick-starved TBs (the latter now fixed at source by kick deferral, cpu-exec.c:962-981) |
| 6 | REP overrun nudge: same PC more than 512 times, PC forced to `pc + len` | wp.cc:549-568 | **DEFECT** | Fabricates control flow (skips the rest of the REP). It can only fire at `wpdepth > 512`. Vestigial under the GAP-2 ruling |
| 7 | Excursion-local `poisoned_targets` at `pre_pc` | wp.cc:570-573 | **DEFECT / INST** | Anti-refault guard created by the skip machinery |
| 8 | Code-buffer reserve exhausted | wp.cc:728-752; translate-all.c:380-399; d6025b6f74 | **INST** | Host state. Golden's own stats label: "WP chain cut by code-buffer (must be 0)" |
| 9 | TB flush unwound the spec `exec_tb`: discard and re-run the whole excursion (≤3 attempts) | wp.cc:753-755; cc:7181-7204; 9db30fdeb1 | **INST** | Exists because the excursion is nested in a live CP TB (§4.2 gap 5) |
| 10 | Spec store soft-budget overflow ("wild store") | wp.cc:791-804; plugin-spec.h:33-40 | **INST / DEFECT** | Not a real stop. With every REP/MOPS unit charged to the budget, the budget already bounds it |
| 11 | **Nop-slide cap**: unsealed block > 2048 insns, accumulator dropped, walk ends | wp.cc:1875-1891; MEM `project_heap_runaway_solved.md` (#91) | **DEFECT** | Fires only because the walk keeps running past the budget to seal the block (loop condition `|| !bb_pcs.empty()`, wp.cc:2193-2194). The drop discards the in-budget prefix the frontend really fetched |
| 12 | MIPS bare delay-slot branch faulted with its slot in the next TB | wp.cc:1501-1518, 1568-1581 | **INST** | QEMU's unwound state keeps `MIPS_HFLAG_BMASK`; drops the accumulator |
| 13 | Same PC re-faults 16 times | wp.cc:1533-1537, 1560-1566 | INST guard | — |
| 14 | Fall-through of a fault is a locally poisoned PC | wp.cc:1538-1542, 1574-1580 | DEFECT / INST | drops the accumulator |
| 15 | Resume PC not representable (`wp_set_pc_checked` fails; MIPS ISA bit) | wp.cc:234-264, 555-564, 1543-1551, 1595-1608; 31cf819b58 | **INST**, sometimes R3 | Arithmetic resume PCs. On a non-MIPS16 core an odd fetch address really faults (Address Error), so that sub-case is R3; the rest is a gap (§4.2 gap 3) |
| 16 | Landing PC after commit is locally poisoned | wp.cc:1983-1987 | DEFECT / INST | — |
| 17 | Fault PC outside the TB | wp.cc:1994-2002 | INST | "Give up the chain rather than guess" |
| 18 | Back-end memory fault | cputlb.c:1538-1551; wp.cc:849-865 | **NONSTOP** | continues on a placeholder (value fabrication, §3.3) |
| 19 | Execution-time fault (#DE/#UD/#GP, overflow, conditional trap, alignment) | wp.cc:1555-1665 (914d452978) | **NONSTOP** | skip, mark, continue at fall-through |
| 20 | Syscall-class | wp.cc:1624-1657, 1484-1499; f90462bfa5 (reversed 7b69c88aa4) | **NONSTOP** | fall-through, never performed |
| 21 | **Kernel-entry "graceful stop"** (post-completion SVC/ECALL) | removed by f90462bfa5 ("the graceful-stop plumbing (bb_fault_stop / fault_stop) has no producer and is removed") | **NONSTOP (residue)** | Stale comments still describe it (wp.cc:1742-1745, 1868-1870, 2080-2086), and `WpStep::FAULT_STOP` is "unused: reserved" (wp.cc:175) |
| 22 | **"Unsandboxable" aborts**: hlt/mwait/wfi/wfit/wait, SVM vmrun/vmload/vmsave, SMM rsm | helpers cited in §4.1; qemu_modifications.rst:1666-1689 ("On the wrong path the simulator simply stops there") | Docs: stop. **Code: mostly NONSTOP** | `helper_hlt` runs after `gen_update_eip_next` (emit.c.inc:2189-2197) and Arm/RISC-V `wfi` after PC+4, so `cpu_loop_exit` leaves the PC at the fall-through. The walker's post-completion match (wp.cc:1808-1823) then continues there (wp.cc:1519-1554), marked synthetic. The docs' "stops there" is stale for the halt family. The SVM/SMM cases were not traced through in this research |
| 23 | Exception returns (`iret`/`sysret`/`eret`/`sret`/`mret`) | no spec gate (§4.2 gap 8) | effectively ends via #3 | executes the privilege drop speculatively. Under the ruling's lens this should be a commit-time fall-through. Open |
| 24 | FEAT_MOPS clamped to 256 B | helper-a64.c:1843-1847 | INST (fabricated size) | then fanned out per unit (wp.cc:884-1045) |
| 25 | WP memops past 512 per instruction dropped | limitations.rst:406-409 | deliberate bound (01 §3.10) | not a stop |
| 26 | User-mode WP on a non-x86 host | limitations.rst:29-38; 41e8d318a2 | INST | refuses loudly |
| 27 | `#47` "WP stuck-bail valves terminate an excursion but are invisible on the wire" | ledger `_ledger_archive_2026-11-01.md:66` [pending]; format.rst:1935-1944 | wire gap | Bails 5-17 look like early budget ends. Consumers infer them by comparing summed ranges with `wpdepth` from the header's command string |

Summary: golden's user-mode and system-mode fetch gates (#2) answer the ruling's question from the right
source. Everything else that ends a walk is either R1, or an instrument/compensation stop that the ruling
does not permit, or a defect.

### 5.2 Failures: golden bugs and previous-rebuild corrections (status verified with `git merge-base --is-ancestor <sha> champsim-trace`)

| Item | What | Status in golden |
|---|---|---|
| **WP loop dedup** (GAP 2 / WP-AC-6) | The accumulator dedups a consecutive same-PC/same-bytes instruction (wp.cc:298-349, 324-349 origin fd9a592d62) and charges "AT LEAST 1 per exec_tb" (wp.cc:1893-1904). Golden collapses self-loop iterations, commits `[body; exit-branch-not-taken]` as one WP block, and **refunds** budget for dedup'd iterations, mis-scoped to general loops (MEM `project_rebuild_writing_program.md:88`). Maintainer ruling 2026-11-01 (same file :90): "the REP/MOPS terminate+refund is VESTIGIAL under the current BB-unrolling ... it must NOT be applied to loops generally ... emit every real iteration, no collapse/refund ... golden's collapse+refund ... is an ACCEPTED documented divergence." | **NOT fixed in golden.** Only the previous rebuild followed the ruling |
| **REP/MOPS not unrolled on the WP** | ruling 16 (2026-10-28): "Wrong-path REP first-iteration loss: FIX IT. REPs are treated as branches, and MOPS SHOULD BE TOO." AC-22: "EACH ITERATION must be recorded". Design invariant: "every iteration/chunk is one ENTRY of that single-instruction block ... NEVER a block whose length varies with the iteration count" (MEM `project_rulings_2026_10_28.md:37-38, 56, 64`) | **Fixed in golden:** 6217ac7b98 (WP REP keeps its first iteration), e1c3e4a238 (MOPS one access per iteration, both paths), 30e2246c0e (per-iteration regs), 5a6cb09d0a (REP trailing pass removed at i386 source; the tracer's trailing-pass drop and exit-edge recovery "no longer fire (both read 0)"). Residue: MOPS 256 B clamp, REP overrun nudge (#6), the dedup refund above |
| **Wrong branch target criteria** (candidate 1) | ruling 17: "Wrong-path fall-through taken target from the raw immediate: FIX IT — the branch target must come from QEMU's exposed branch-target plumbing" (x86 `je rel32` published `targets: 0x1cd`, wp.cc:1165-1179) | **Fixed in golden:** 4004a2c179 (WP), 22ffe52bb5 (CP same rule; syscall templates → 0). Earlier related fix bc01231f3f ("WP target from QEMU translator, not Capstone immediate") |
| Wrong branch target criteria (candidate 2) | indirect / return wrong target from a 16-entry frequency/LRU table (§3.1) | Unchanged in golden. Not adjudicated |
| WP delay-slot branch destinations published as zero | quickstart.rst:725-753 (24,218 of 24,482 WP REG_PC zero-width) | **Fixed:** d71bb9fcaa (ruling 2, 2026-10-28: "T7a ... CONFIRMED"); net re-bank f2c216bae1 |
| WP block opened past budget, range [0,0) | 6966402cc8 message | **Fixed** 6966402cc8 |
| Code-buffer cut charged as "first-TB unavailable" | d6025b6f74 | **Fixed (accounting only)**; the cut itself remains (#8) |
| 0-block chains from cross-context poison | #92 (MEM `project_92_wp_zero_block_bugfix.md`) | **Fixed** 9db30fdeb1 (content-hash poison, flush re-run, first-target flag) |
| WP mis-stamped kernel templates, 33,122 duplicates | 5f643f0915 | Fixed (via the VA-class hook) |
| Syscall terminates the WP | 7b69c88aa4 | **Reversed** f90462bfa5 (ruled 2026-09-25) |
| Poison + dependent-branch kill on back-end faults | 05b1e0063e | **Reversed** 18bbec8956 / 8d2212437b / 914d452978 (maintainer 2026-07-12; MEM `project_wp_fault_continue_policy.md`) |
| x86 system SYSCALL/SYSENTER ran the real kernel entry on WP | f90462bfa5 message | Fixed f90462bfa5 |
| MIPS odd resume PC → zero-size TB assert (P5600) | 31cf819b58; ledger #53 | Fixed (by ending the walk) |
| WP-borne fabricated kicks / interrupts / PMU | d977e4b2a5, 01b1d3e626, 76a7eca0bd, 158d0e2c80, 506ae8cc00 | Fixed; standing rule "no fabricated events" |
| riscv WFI lost wake (#77) | MEM `project_sysmode_riscv_wp_leak.md` | memory says "NOT committed" at that time; MEMORY.md lists #77 OPEN. Not verified further here |
| #81 unresolved terminal branch publishes the previous block's direction ("cut-short walk" among the four sites) | ledger :100 ("THE DEFECT ITSELF IS OPEN") | Open per ledger text |
| #47 stuck bails invisible on the wire | ledger :66 | **Open** |
| #501 spec TBs translate 250-512 insns where only the budget's worth is used (~53% of post-cut x86 wp16 wall) | ledger :521 | Open (cost) |
| #502 WP-only retranslation variance on mips (delay-slot hflag) | ledger :522 | Open |
| WP first-fetch refusal of real code (M9 aarch64: golden 7 first-target-unavail on abort/memcpy prologues) | MEM `project_rebuild_writing_program.md:92` ("OPEN MAINTAINER DECISION ... golden's refusal is most likely a translation-reuse LIMITATION") | Open, unresolved. Under the three-reason ruling a present executable page must be fetched |
| Fault-bearing WP blocks attribute past `wpdepth` | wp.cc:1308-1314; format.rst:1930-1933 | Open (by design in golden; contradicts R1) |
| Byte-drifted WP block reuses the live template | wp.cc:1133-1136 | Open (by design in golden; wrong content) |
| Undecodable bytes stop the walk (poison) | §5.1 #4 | Open; contradicts the ruling |
| In-flight block dropped at stops (#2, #11-#14) | §5.1 | Open; information loss (01 §4.6) |
| Spin-loop truncation by the no-progress guard | §5.1 #5 | Open |
| Docs stale: halt-family "stops"; "graceful stop" comments; label "WP early exits (fault)" counts all bails (champsim_tracer_stats_report.cc:434) | §5.1 #21-#22 | Open (documentation) |

**Previous-rebuild corrections to bake in** (MEM `project_rebuild_writing_program.md`):
- **WP acceptance model** (ruling 2026-11-01, :90): "wrong-path is NOT held to golden byte-identity where
  golden's vestigial collapse/refund fires; WP acceptance = structural correctness (per-BB, budget cut, NO
  hang) + gem5 per-instruction content". Under 01 §4a no golden comparison is a gate at all.
- **gem5 is the WP content arbiter** (2026-10-29, MEM `feedback_gem5_wrongpath_arbiter.md`): "per-instruction
  CONTENT arbiter ... NOT a byte-identity oracle of our wrong-path instruction STREAM".
- **GAP-2 REP/MOPS ruling:** every iteration is its own 1-insn block entry and is charged one instruction
  of the budget; no collapse, no refund. "THE ONE HAZARD: QEMU emulating a REP/MOPS MONOLITHICALLY
  (uninterruptable) on the wrong path → infinite hang on an uninitialized count; ... ARM MOPS is the
  forward-risk to guard" (:90).
- **WP value capture moment** (M6, :84): "WP value capture = successor's-first-access / next-access state,
  kills the 1-iteration offset". Golden renders pre-header WP loop chains deferred (next-access); a plan
  note was owed.
- **Spec-sandbox escape class** (M9, :92): "a speculative bulk-memory helper that writes via a raw host g2h
  pointer escapes the spec sandbox" (DC ZVA zeroed real guest memory in the rebuild's base). Golden carries
  the gates (cpu_ldst.h:348-350; qemu_modifications.rst:1389-1418). The lesson is that every host-pointer
  helper on every target is a containment obligation.
- **Corpus breadth** (MEM `feedback_corpus_breadth_byte_identity.md`): a loop-heavy corpus masked the WP
  self-loop-exit seal. WP acceptance corpora need calls/returns and self-loop exits. CP and WP are separate
  claims.
- **WP/CP equivalence carve-outs** (MEM `feedback_wp_cp_equivalence.md`, maintainer 2026-07-29): WP must not
  differ from CP except "1. execute around faults ... 2. immunity to faults/interrupts ... 3. WP cannot cross
  privilege boundaries. Any other carve-out needs thorough, written justification." There is no WP
  reference, so equivalence must be asserted directly.

### 5.3 Lessons (hard truths, with the WHY)

1. **Back-end faults never stop a wrong path.** Truncation under-modelled ~8% of pollution (07-12
   reversal). Only a fetch that cannot complete stops it.
2. **Commit-time redirects are fall-through** (09-25 ruling). Syscalls are walked past (f90462bfa5: "a
   million syscall-class instructions execute speculatively per ISA, ... stdout stays empty and the blocked
   counter stays 0"). The same lens covers traps, halts and exception returns.
3. **A cold QEMU TLB is not a fetch fault** (ab762d639c guard). The emulated TLB must not shape the trace
   (MEM `project_wp_fault_continue_policy.md`: "a mapped-page spec TLB miss already walks+fills+continues").
4. **A wrong path consumes zero guest time, and the restore is the suspect when it doesn't** (01 §3.8; MEM
   `feedback_time_is_never_the_cause.md`). Pause before snapshot (wp.cc:2090-2114: an MSIP raised between
   them deadlocked OpenSBI). Resync every clock unconditionally (architecture.rst:2306-2309).
5. **Never flush the TLB at excursion end** (2026-08-13 verbatim, §3.4). Log and invalidate only
   WP-installed pages (c62bcd2fad).
6. **WP content must be load-invariant:** kick deferral (cpu-exec.c:962-981), code-buffer cut as a host
   fact (d6025b6f74), deterministic tick (b869a0d882), no fabricated re-arm (d977e4b2a5).
7. **The CP-observed target pool must stay CP-only** (cc:7043-7052): feeding WP targets back "would poison
   the very decision that picks the next speculative target".
8. **A WP read never mutates persistent CP state** (detect_tb_poison spec read-only, cc:10857-10866; 5e64bfdd47,
   7093329543). Mid-refill or foreign-ASID bytes otherwise dropped whole CP blocks.
9. **Unbounded straight-line walks exhaust memory** (#91: 3272 B/insn InsnFields; 23 GB). Golden bounded it
   with a cap. The reality-side bound is the budget plus the fetch-fault stop.
10. **Two "obvious" WP hardenings were reverted** because they changed WP semantics (MEM
    `project_heap_runaway_solved.md`: "2-strike fault-poison relaxation and a fault-skip streak bound").
    Validate any WP guard against content.
11. **Every host-pointer helper is a containment hole** (DC ZVA, MOPS, FXSAVE/XSAVE, cbo.zero, atomics;
    qemu_modifications.rst:1306-1418).
12. **WP REP shape bugs are invisible to CP references** (5a6cb09d0a: "The REP fan-out test hid it by
    excluding the final iteration from its value-parity check").

### 5.4 Capabilities the design must account for

| Capability | What / why | Receipt |
|---|---|---|
| `wp=0|1` (default 1) | WP on/off; CP-only traces ~16x faster | quickstart.rst:628-636; cc:60 |
| `wpdepth=<n>` (default 64, >0) | the budget, in speculative instructions, REP/MOPS units included | quickstart.rst:638-645; cc:58; plugin_config.cc:15, 426 |
| `wpprune=0|1|2` | cold-branch WP skip; size/time knob (p2 −16% size / −17% time aggregate) | quickstart.rst:647-663; MEM `project_wpprune_bench.md` |
| `wp_memdata`, `wp_regdata` | WP value capture overrides (inherit CP flags); WP addresses kept when values are off | quickstart.rst:755-763; plugin_config.cc:435-436 |
| WP chains on the wire | per CP entry `wp_chain_section` (`num_wp`, template-id deltas, per-block delta sections), persistent WP overlay read WP → CP → template default | format.rst:1806-1838; 6fd48c7aa4, 1ef7c1c1e3 |
| WP block flags | `CST_BB_FLAG_SYNTHETIC_FAULT` + `CST_FID_BB_FAULT_INSN`; `CST_BB_FLAG_TRANSLATION_UNAVAIL` (last block); `CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL` on the CP entry | format.rst:1840-1950 |
| WP branch outcome singletons | every WP block carries direction and target (tester change (a): low FIDs) | wp.cc:1217-1291; 01 §3.5 |
| First-seen WP templates | WP-discovered true BBs are minted into the dictionary (SPEC lifetime class, spec-born reclaim) | wp.cc:1123-1158; rulings 2026-10-16 and 2026-11-01T21:33 |
| WP profile counters | `exec_wp`, `taken_wp`/`nottaken_wp`, `memops_wp`, WP address range / pattern classes | format.rst:576-663 |
| Synthesized EA on WP (prefetch / cache-line ops) | 951e77a3a7 | cc1ee7a7e3 |
| Alternate minting interplay (`static_templates`, `static_depth`) | mints the untaken side of WP-internal branches, and of CP branches whose WP did not launch | architecture.rst:1564-1631 (separate area; listed for completeness) |
| Stats / diagnostics | "WP host syscalls blocked" (must be 0), "WP chain cut by code-buffer (must be 0)", first-TB unavailable, flush re-runs, budget-cut blocks/insns, self-loop fan-out / past budget, resume PC not representable; `CST_WP_DIAG`, `CST_FETCHGATE_DIAG`, `CST_NO_FAULT`, `CST_DELAY_DIAG`, `CST_WP_FULLFLUSH`, `CST_WPROTECT` | champsim_tracer_stats_report.cc:418-461; wp.cc:775; cpu-exec.c:913, 1659, 2970; cc:12271 |
| Validator WP checks | exact-or-longer chains (dd7dc1686b), first-target acceptance, wpprune auto-relax, `wp_tlb_cold_capture`, syscall-through probe (563ee6ed77), gem5 WP leg (ledger #288, #465) | MEM `project_92_wp_zero_block_bugfix.md`; ab762d639c |
| Host requirement | user-mode WP needs an x86 host (refuses otherwise); system mode is host-portable | limitations.rst:29-38 |

---

## 6. UNNECESSARY COMPLEXITY (machinery that only compensates; do not carry)

Each item names what it compensates for. Constraint form only; no block structure is proposed.

1. **Nested-in-TB excursion support.** The spec code reserve (tcg/region.c:366-400), deferred flush
   (translate-all.c:380-399, cpu-exec.c:3541-3555), flush-interrupted detection and up-to-3 re-runs
   (wp.cc:753-755, cc:7181-7204), `RETRY_SESSION`, reserve-exhausted accounting (wp.cc:728-752). All exist
   because the WP runs inside the next CP TB's `vcpu_tb_exec` (qemu_modifications.rst:1259-1266).
   Constraint: run the excursion at a moment with no CP host code live, a moment QEMU's cpu loop already has
   (§4.2 gap 5).
2. **Outcome inference.** Post-PC fragment matching, the direct vs post-completion fault match, `pc + len`
   resume arithmetic, `wp_set_pc_checked`, cause inference from side counters (wp.cc:660-789, 1735-1824,
   234-264). All compensate for `qemu_plugin_exec_tb` returning a bare `bool` (§4.2 gaps 1-3). QEMU knows
   the retired count, the raising instruction, the exception kind, the architectural next PC, and the
   fetch-fault cause at the moment each happens.
3. **The poison family.** Global `g_poisoned_pcs` with a content hash, CP healing, the first-iteration
   exemption, the local `poisoned_targets`, `SpecRefusal::POISON`, `g_first_insn_word` on the spec side
   (cc:10819-10971; wp.cc:483-508, 570-573, 1497-1498, 1629, 1983-1987). It began as a Capstone "is this
   data?" test (b6bd8320f6) and grew cross-context staleness fixes (#92). Reality has no such stop (§3.2).
   Decode failure is an instruction-level fact QEMU reports at translation (`qemu_plugin_insn_undecoded`).
4. **Forward-progress guards.** No-progress two-strike, REP overrun nudge (512), repeated fault ≥16, plus
   the REP trailing-pass drop and exit-edge recovery (wp.cc:510-568, 1225-1264, 1533-1566). They compensated
   for REP re-entry under `CF_SINGLE_STEP` (trailing pass now removed at source, 5a6cb09d0a), for kick-stalled
   TBs (fixed at source, cpu-exec.c:962-981), and for skip loops made by the skip machinery. A wrong path
   whose every step is one fetched instruction charged to the budget always terminates at the budget.
5. **Block-atomic run-on past the budget, plus its compensations.** Loop condition `|| !bb_pcs.empty()`
   (wp.cc:2193-2194), budget-cut attribution and its fault exemption (wp.cc:1292-1332), the nop-slide cap
   2048 (wp.cc:1875-1891), the mid-TB open gate (wp.cc:1826-1839). All exist because a block is executed to
   its branch so its template has a branch end. Reality: fetch stops at the budget. Constraint: a block's
   recorded extent is what was fetched. The template question for a branchless or budget-cut block is a
   minting question, not an execution one.
6. **Accumulator tail dedup and the "charge at least 1" refund** (wp.cc:327-349, 1893-1904). Ruled
   vestigial (GAP 2).
7. **MOPS clamp and after-the-fact fan-out** (helper-a64.c:1843-1847; wp.cc:884-1045). They compensate
   for a monolithic helper. The instrument should step each unit (as `CF_SINGLE_STEP` does for REP). Then
   the fan-out, the clamp, and the store soft-budget bail (wp.cc:791-804) have no job.
8. **Privilege-domain VA check** (wp.cc:575-607) duplicates the ifetch probe at the fetching privilege
   (§5.1 #3). Its template-bucket role belongs to template identity, not to the walk.
9. **Paging-off launch gate** (cc:7167-7180) compensates for item 5's runaway when no fetch fault exists.
10. **Stale residue:** `WpStep::FAULT_STOP` unused (wp.cc:175); "graceful stop" comments
    (wp.cc:1742-1745, 1868-1870, 2080-2086); `CST_WP_INV_CHAIN_REF` "vestigial define (zero uses)" (MEM
    `project_92_wp_zero_block_bugfix.md`); the misnamed "WP early exits (fault)" stat; the halt-family
    "stops there" docs (qemu_modifications.rst:1666-1675) contradicted by code.
11. **Fragment-tail register reads and the delay-slot REG_PC patch** (wp.cc:384-450) compensate for having
    no retire-time register exposure (§4.2 gap 4).
12. **Different cflags for WP translations** (cpu-exec.c:880-886) cause CP/WP structural divergence risk
    and double translation (#501 cost). `CF_FORCE_SLOW`/`TLB_FORCE_SLOW` is needed for containment. Which
    of the other flags are needed only to compensate (`CF_SINGLE_STEP` for REP stepping; `CF_NO_GOTO_TB` for
    PC sync) is an instrument decision to make deliberately, not to inherit.

Machinery that is **reality, not compensation** (keep in some form): the state snapshot and restore; the
store, atomic and host-pointer sandbox; device/global side-effect gates; the syscall barrier; signal
non-delivery; the TLB-install log; vtime pause, icount checkpoint, per-target clock resync, kick deferral,
deterministic tick; the per-mode fetch-fault probe (golden #2); the CP-only target pool; spec-read-only
treatment of CP state; per-unit REP/MOPS accounting.

---

## 7. Constraints the design must satisfy (derived; no block structure)

1. The walk ends only at R1 (budget), R2 (user: target outside the process's executable mappings,
   `PAGE_EXEC` of the guest's own prot), or R3 (system: fetch would fault per the page tables at the
   fetching privilege, or per the architectural TLB on software-TLB MIPS). Never QEMU's softmmu TLB
   residency, the TB cache, a code-range constant, decode success, a host buffer, a guard, or a cap.
2. Instructions fetched inside the budget before a stop are recorded. No stop drops a fetched prefix.
3. Nothing is attributed past `wpdepth`. Every REP iteration and MOPS unit is one instruction of it.
4. Commit-time redirects (syscall, traps, halts, exception returns) continue at the architectural
   fall-through, are never performed, and are marked.
5. Undecodable bytes in a fetchable page do not stop the walk. The trace's treatment of such an
   instruction must reconcile 01 §3.1 with reality (an open designer decision, §3.2).
6. A value the instrument did not observe (absent-page load, MMIO load, skipped instruction's result,
   anything derived from them) is declared, not presented as observed (01 §4.7). The walk still continues
   (07-12 reversal). How derived directions are declared is open.
7. Indirect, call and return wrong targets follow a stated rule free of predictor/BTB structure parameters
   (§3.1).
8. Zero guest time; no guest-visible effect; no fabricated events; WP content independent of host load,
   code-buffer occupancy, IRQ timing, and flush placement.
9. WP-fetched content is recorded as fetched. A WP read never mutates CP-side persistent state.
10. Bounded memory without a content-changing cap (the budget and fetch-fault stop are the bound).
11. Stops are named on the wire. Today only the fetch-fault stop is named, and the others are silent (#47).
12. User-mode and system-mode rules are the same rule over each mode's real mapping source.
