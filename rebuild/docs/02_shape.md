# ChampSim Tracer — Layer 2: the SHAPE

*Layer 2 is the shape of the tracer that the intent requires. It is designed from what is being
modelled and what must be recorded about it, not from the existing tracer. Layer 1
(`01_intent.md`) says why each part exists. Layer 3 will say what each function does. This document
decides what the parts are, what each one is responsible for, what crosses between them, and what
each needs from QEMU, where and when. Its arrangement is what Layer 3 fills in. After this document,
nothing new should need inventing, only specifying.*

*The order of design is fixed:*
1. *Reality and the intent come first.*
2. *Each part is weighed on four counts:*
   - ***REALITY**: what physically happens.*
   - ***INTENT**: what must be recorded, and why.*
   - ***CORRECTNESS**: whether it is the right fact for a microarchitectural simulator.*
   - ***ACCURACY**: whether it is taken at the moment reality produces it, at the extent that actually
     ran, with nothing fabricated, stale or lost.*
3. *Only then does the evidence enter. Evidence means the existing ("golden") tracer, its history,
   and the testers. A defect a discarded rebuild found is a lesson only on a primary receipt, and
   its fix is never taken `[ruling 2026-10-28 item 10]` (§5.1). It plays three roles:*
   - *completeness: every capability is accounted for;*
   - *lessons: hard truths are honored and failures are not repeated;*
   - *verification: it confirms what QEMU can provide.*

*The golden is never the starting shape and never the measure, and matching its bytes is never a
goal.*

*Receipts:*
- *`[§n]` is a Layer 1 section.*
- *`[R1 §x]` … `[R9b §x]` is a research dossier under `research/`, which carries the full evidence
  and primary receipts.*
- *`[git:sha]` is a commit.*
- *`[src file:line]` is a source line.*
- *`[fmt]`/`[arch]`/`[qm]`/`[qs]` are the authoritative docs.*
- *`[ruling …]` is a maintainer ruling.*
- *`[real]` is a physical fact of the hardware or system.*
- *`[memory …]` is a file in the archived session memory; `[DB:…]` a design note under
  `cst_runs/p1/design_b/`; `[ledger #n]` the archived task ledger; `[ledger 38a]`, `[ledger 63]` and `[ledger verdict37]` are
entries of the livelock ledger, `memory project_livelock_theory_ledger`.*
- *`[docs …]` is a golden documentation file; `[review …]` an adversarial review report.*

*The QEMU side of every need below is specified in `02a_qemu_interface.md`.*

---

## 0. What is modelled, and what must come out

**REALITY.** A processor fetches runs of instructions from a redirect target to the next control
transfer. It decodes them, executes them, and retires them in program order. Retiring an instruction
commits its register results and memory accesses and resolves its branch. When a branch is
mispredicted, the frontend fetches and decodes down the wrong direction. That wrong-path work is
executed without architectural effect and squashed. All of this happens for software threads in
address spaces at privilege levels, on several CPUs, with synchronous faults and asynchronous
interrupts. `[real][R1 §1][R2 §1][R4 §1][R5 §1]`

**INTENT.** Record, per executed instruction, the facts a microarchitectural simulator needs:
- opcode;
- registers;
- memops;
- register data, memory data, and memory addresses;
- intra-instruction dependencies;
- vector lanes;
- memop→lane maps.

Record them in commit order, on the correct path and the wrong path, on all four ISAs, in user and
system mode. Do this for exactly the execution the user selected: one pass yields one stand-alone
trace per region. Every reachable instruction is classified. Nothing is fabricated and nothing a
microarchitecture needs is lost. `[§0][§3][§4]`

So the tracer is **a recorder of retirement and of the wrong-path fetch stream, for a selected
execution**. Its parts are the steps of recording that reality. QEMU is the instrument it reads
through.

---

## 1. The shape at a glance

```
                       ┌────────────────────────────── QEMU (the instrument, 02a) ───────────────────────────────┐
                       │ translation exposure │ retirement delivery │ access delivery │ exception/context events │
                       │ fetchability query   │ contained speculative step (structured outcome) │ lifecycle      │
                       └───────┬──────────────┴─────────┬───────────┴───────┬─────────┴──────────┬───────────────┘
                               │ T (translation)        │ R (retirement)    │ A (per access)     │ E (event instant)
                               v                        v                   v                    v
  ┌────────────────┐   ┌───────────────────┐   ┌──────────────────────────────────┐   ┌──────────────────────┐
  │ A. SESSION &   │   │ B. INSTRUCTION    │   │ D. RETIREMENT CAPTURE            │<──│ E. CONTEXT           │
  │    SEGMENTS    │   │    FACTS          │   │   per vCPU: the in-flight block's│   │   per vCPU context,  │
  │ windows, clock,│   │ class, regs, deps,│   │   per-insn results, accesses,    │   │   per-thread nesting,│
  │ segment life,  │   │ lanes, access     │   │   outcome; emits the invocation  │   │   async window,      │
  │ terminators,   │   │ shape, branch     │   │   WHEN THE BLOCK IS LEFT         │   │   content gate,      │
  │ routing        │   │ class, slots      │   └──────┬───────────────┬───────────┘   │   switches, devio    │
  └──────┬─────────┘   └────────┬──────────┘          │ conditional   │ invocation    └──────────┬───────────┘
         │ retired-count,       v                     │ retired       │                          │ context records
         │ markers         ┌───────────────────┐      v               │                          │
         │                 │ C. BLOCKS & THE   │  ┌───────────────────┐│                          │
         │                 │    DICTIONARY     │<─│ F. WRONG PATH     ││                          │
         │                 │ true-BB content,  │  │ excursion after   ││                          │
         │                 │ content identity, │  │ the TB returns;   ││                          │
         │                 │ one dictionary    │  │ 3 stops, taint    ││                          │
         │                 │ per segment       │<─┤ G. NEVER-EXECUTED ││                          │
         │                 └────────┬──────────┘  │    COVERAGE       ││                          │
         │                          │ templates   └────────┬──────────┘│ WP chain                 │
         v                          v                      v           v                          v
  ┌──────────────────────────────────────────────────────────────────────────────────────────────────────────┐
  │ H. RECORD MODEL — typed records, every fact OBSERVED | ABSENT | NOT-PRODUCED | UNRESOLVED | TAINTED       │
  │    routed by A to every open segment that covers the instruction                                        │
  └───────────────────────────────────────┬──────────────────────────────────────────────────────────────────┘
                                          v
  ┌──────────────────────────────────────────────────────────────────────────────────────────────────────────┐
  │ I. ENCODING BACKENDS behind a seam (.cst; database/columnar candidates) · async writer · container        │
  │ J. REPORTS & WITNESSES (stats, must-be-0 counters, sidecar, lifecycle lines)                             │
  └───────────────────────────────────────┬──────────────────────────────────────────────────────────────────┘
                                          v
                K. OFFLINE CONSUMERS — simulator readers, cst_decode / audit / visualize, referee, validator
```

**What crosses between the parts:**

| From → to | What crosses | When |
| --- | --- | --- |
| QEMU → B | the translation exposure: rule identity, the pre-optimisation op stream, decode-site-only facts | T, once per translation |
| B → C | an `InstructionFacts` per instruction, plus the run-ending property | T |
| QEMU → D | one `Retirement` per retired instruction: committed values, successor/direction, extent; an `Access` per memory access, with the instruction's identity; per-iteration retirements for REP/MOPS | R / A |
| QEMU → E | exception entry and return, address-space and thread-pointer commits, async delivery, all at the instant | E |
| E → D | the current context, stamped on the instructions as they retire | R |
| D → F | "a correct-path branch with a wrong side retired, with this direction and target", or a commit-time redirect about to execute, which requests an excursion | R, or the TB exit before it |
| F ↔ QEMU | the contained speculative step and its structured outcome; WP retirements; the fetchability query | immediately after the CP TB returns |
| D, F, E → H | invocations, WP chains, context records, fault records | at the moment the block is left / the event happens |
| A → H | segment open/close, routing, close reason | retirement-count crossings, END, lifecycle events |
| H → I | records in production order, per segment | streaming |

**The moments, and who acts at each.** These come from reality, and 02a makes QEMU deliver each one:

| Moment | Reality | Parts that act |
| --- | --- | --- |
| **T** translation | the decoder knows what the bytes are | B, C (and G through translate-on-demand) |
| **R** retirement of instruction *i* | results commit; the branch resolves | D, E (stamp), A (clock), F (launch request) |
| **A** a memory access | the address is generated; data moves | D |
| **E** exception entry/return, context commit, async delivery | the context changes | E, D (block left), A (gate, END) |
| **after a TB returns**, before interrupt handling | (instrument moment, no guest code live) | F runs the excursion |
| **segment open/close, lifecycle** | the region starts or ends; the machine stops | A, H, I |

There is **no deferral**. No part waits for the next translation block to learn what the previous
one did. §3.1 is the answer to the deferred-structure question the maintainer raised, together with
everything it removes.

---

## 2. The parts

Each part below follows the same pattern:
1. reality, intent, correctness and accuracy;
2. the shape: responsibility, data structures, interfaces, and what it needs from QEMU and when;
3. the evidence: capabilities kept, lessons honored, failures not repeated, and compensations not
   carried;
4. what Layer 3 must specify.

### A. Session, windows and segments — *which execution is recorded*

**REALITY.** A researcher simulates regions, not whole programs:
- **How a region is named.** SimPoint divides a program's retired instruction stream into intervals,
  clusters them by basic-block vector, and names one representative region per cluster. The name is
  an instruction-count offset plus a weight, in the unit the BBV producer counted.
- **What a simulator does with a region.** It replays warm-up, then the measured interval, per region,
  independently.
- **Whose instructions count.** In a whole machine, only the marked program's own user-mode
  instructions advance the position. Its kernel work is real and traced, but not counted.
- **How programs end.** In user mode, by exit. In system mode a program's death is invisible to the
  architecture; only absence is observable. A machine ends by shutdown or reset. A run can stall.
  `[R6 §1]`

**INTENT.** `[§3.7]`
- **The defining use case.** SimPoint in one pass, producing **N stand-alone, unpolluted traces**.
  `[ruling 2026-11-01T23:29]`
- **User-mode modes.** User mode also offers icount, symbol, marker, and the whole run.
- **System mode.** System mode requires a marker plus something (simulation, a composed simpoint
  schedule, an instruction range). A bare clock is refused, because "without A, virtual addresses mean
  nothing". `[ruling 2026-10-16]`
- **END.** END kills the tracer. `[ruling 2026-08-02]`
- **Ending.** A run must be able to end.

**CORRECTNESS.** The position clock counts **correct-path retired** instructions: never wrong-path
instructions, and never dispatched instructions that did not retire `[R6 §3.1]`. In system mode it
counts the user-privilege instructions of every content-gated context, cumulatively: "multiple
marker programs → totals CUMULATIVE across all tagged processes' user insns (kernel/non-tagged don't
advance it)" `[memory project_multiasid_plan decision 4, 2026-07-13]`. It is in the same unit as the BBV that produced the schedule. Positioning must not depend on the wrong path `[ruling R-1016-C]`.

**ACCURACY.**
- A window opens at the instruction whose retirement crosses its start, and closes at the instruction
  that completes its budget.
- A REP/MOPS instruction is never split by a close.
- The trace says how it ended.
- Nothing from one region reaches another.

**SHAPE.**
- **Configuration.** The configuration parser yields exactly one window mode, with per-mode keys.
  Cross-mode keys, half-compositions, and unbounded system runs are **refused at install** with a
  message naming the problem `[R6 §5.3]`. The option surface is listed in §4.
- **The position clock.** A counter of correct-path retired instructions in the count set, fed by the
  retirement delivery (D) or by QEMU's exact retired count during fast-forward (02a §R.4). In system
  mode the count set is the user-privilege instructions of every content-gated context, cumulative
  across them (decision 4); under `policy=trace-all`, where no content gate applies, it is the
  user-privilege instructions of every context. The BBV producer counts the same set. "SimPoints are
  SINGLE-PROGRAM-ONLY — invalid with >1 marker program" (decision 4): when more than one E **root**
  (E's key root, sampled at user endpoints) of a gated context is concurrently live at user
  endpoints in a SimPoint window (fork children, concurrent instances), the segment is marked invalid
  in its end record and warned loudly, with counts by root. Roots are counted, never ASID labels: an
  ASID changes under one live process at rollover or per-CPU assignment ("NOT the raw ASID field
  (MIPS 8-bit / ARM 8-16-bit roll over)" `[memory project_multiasid_plan:16]`). On MIPS without HTW
  the root is the ASID (E), so a second ASID there is a counted bound reported in the end record, not
  an invalidation. Whether a fork child of the marked program is a second "marker program" is owed
  (§6). Icount and range windows count cumulatively and stay valid. Positioning, absolute from the
  anchor and monotone across segments, is a separate thing from each window's budget
  `[git:c360fdec50]`.
- **Multi-threaded programs.** The position is defined **once, for both modes**: the total retired
  user instructions of the traced program across all its threads. It is deterministic for a single
  thread and interleaving-dependent under MTTCG, which the documentation says.
- **The BBV producer.** The rebuild ships its own BBV producer, which counts the **same unit** from the
  same retirement count and emits one interval stream per segment, over the position clock's count
  set. Simpoint offsets therefore land by
  construction, not by imitating a producer's TB-entry billing. That meets the binding requirement
  that "simpoint positioning must match the bbv generator" `[R8 §2.2]`. The producer records its unit
  with the interval stream.
- **The tick.** In the rebuild's unit a REP or MOPS instruction ticks once, at its first iteration,
  however many iterations it runs, in R.4's fast-forward count and in D's retirement count alike.
  Upstream `libbbv` bills TB executions instead: a chunked REP of N iterations bills
  1 + floor((N−2)/65536) `[memory project_handoff_2026_07_29]`, the unit golden's clock was refined
  to `[R8 §2.2]`. So existing `libbbv` schedules keep working, `bbv_unit=libbbv` selects that unit,
  and the header records which unit positioned the segment. A schedule's unit is never guessed. A
  witness compares the fast-forward count with the in-window count over a REP-heavy region.
- **Segments.** A segment is one stand-alone trace: its own header, dictionary, encoder state, context
  maps and register baseline. **Several segments may be open at once.** When regions overlap (cluster
  k+1's warm-up begins before k ends), every open segment covering an instruction receives its records.
  That is how N overlapping regions each get a complete stand-alone trace.
- **Overlapping segments and the wrong path.** A segment must be the trace a run of that region alone
  would produce: "A region's trace is byte-identical whether traced alone or as one of N" `[§3.7]`.
  The property covers everything but the header's provenance fields (command line and datetime),
  which differ by what they are `[R6 §3.3]`. Golden had no check for it; the validator's
  alone-versus-one-of-N cell is the witness.
  An indirect branch's wrong target comes from the segment's own target history, and `wpprune` from
  the segment's own counts (F). Two open segments can therefore decide differently at one branch.
  The wrong path then runs **one excursion per distinct decision** and routes each chain only to the
  segments whose decision it is. An excursion takes no guest time and its state is restored, so
  running several changes nothing else in the guest's state. Host-anchored device latency is the
  exception (§6, the unfreezable components), so the alone-versus-one-of-N identity is exact under
  `-icount` with replay and in single-vCPU user mode with the pins (§3.6), and measured elsewhere.
  Where all open segments decide alike, one excursion serves
  them all. A non-indirect branch has the same wrong side in every segment, so only a `wpprune`
  decision can split it.
- **Routing.** The segment router routes every record in the record model (H) to the segments that
  cover it.
- **Terminators.** A segment is closed by exactly one of:
  - budget (OK);
  - END;
  - program EXIT (user mode);
  - SHUTDOWN;
  - RESET (the new world is never recorded);
  - CEILING (owned-context `stall_ceiling`, or any-context `stall_ceiling_any`);
  - IDLE (`latch_idle_insns`);
  - WALLCLOCK (the opt-in `latch_timeout`), a host-time close kept apart from every architectural
    one, so a consumer can tell them apart (golden's F18 labelled it END/OK).

  **The close reason is recorded in the trace.**
- **Install-time check.** It verifies that a *live* terminator exists for the chosen policy.
- **Ending in user mode.** When the last user-mode window ends before the program, the run ends with a
  distinct, documented exit status.
- **`cst_attach`** injects the marker by writing it and releasing the guest, on every ISA, so the
  poked bytes run as ordinary code and are detected at translation like any marker. Single-stepping
  them instead would set the guest's TF, which ends a TB after every instruction `[src
  target/i386/tcg/translate.c:5387-5394]`. The poked bytes must stay in place and resident while the
  marker is live, under the residency contract `[memory project_latch_reduction:31-33]`. An x86
  `cst_attach` cell covers it.
- **Markers.** START/END are detected at translation of a never-split sequence: one scan, with no wait
  for execution, as the maintainer set it `[memory project_latch_reduction]`.
  - Detection counts only on **correct-path translations**. Wrong-path and translate-on-demand
    translations (C tails, G mints) never fire a marker `[src champsim_tracer.cc:10500-10505]`.
  - Never-split keeps the whole sequence in one TB, keyed by every physical page it covers. That makes
    the translate-time decision valid across a page straddle too. The 2026-08-01 design decided
    straddlers at execution because a TB keyed by fewer pages could be reused by another address
    space behind a different predecessor page `[memory project_marker_detection]`.
  - A jump into the middle of a sequence is not a marker.
  - START latches the vaddr; END releases it.
- **END semantics.**
  - END closes at the end of the block the END marker fired in `[ruling 2026-08-15]`.
  - END terminates the run regardless of outstanding simpoints.
  - END always wins, even in an ungated context.
  - END is non-reentrant.
  - In a user-mode window that is not a marker window (icount, symbol, simpoint), marker bytes are
    just instructions and close nothing `[memory project_marker_detection, 2026-08-01]`. In a marker
    window, an END that closes no window is a hard failure, never a benign no-op `[memory
    feedback_end_marker_kills_tracer]`.
- **Policies.**
  - `policy=latch`: every address space that maps the latched marker bytes is traced.
  - `policy=trace-all`: the first START opens whole-system capture.

**QEMU NEEDS.**
- The exact retired-instruction count, correct path only, cheap enough for fast-forward
  (02a §R.4), and during fast-forward the identity events too: E.1–E.4 and the thread-pointer
  retirements (E).
- Retirement delivery (02a §R.1).
- Never-split code sequences (02a §T.6).
- Shutdown and reset notification on a vCPU while the machine is readable (02a §L.1).
- Install information (02a §L.3).
- The symbol of an instruction, for `trace_window=symbol` and the template's `symbol_name`: upstream's
  `qemu_plugin_insn_symbol`, unchanged, at T.

**EVIDENCE.**

*Kept:*
- user simpoint/icount/symbol/marker/whole-run;
- system marker + simulation / composed simpoints / range;
- `policy=latch|trace-all`;
- `cst_attach`;
- the terminators;
- the refusals;
- warm-up boundary and weight in the header;
- per-segment statistics and histograms.

*Lessons honored:*
- markers are a property of bytes in one translation `[git:b6a76f51cc]`;
- END position and block publication `[git:bf943eeada]`;
- a reset is a teardown `[git:a59c043d7a]`;
- system atexit cannot close a trace `[R6 §6.1]`;
- architectural denominators, not wall clock.

*Failures not repeated (golden status):*
- dispatch billing `[git:5a928bb6fa, fixed]`;
- the clamped warm-up crossing `[git:34a81627f1, fixed]`;
- the golden bugs below, none fixed in golden `[R6 §6.2]`:
  - branch history surviving across segments, polluting later SimPoint traces (F15);
  - overlapping user simpoints opened late, or never traced (F16);
  - a dead-latch terminator accepted at install but disabled in composed/trace-all runs (F17);
  - the wall-clock close labelled END/OK (F18);
  - the close reason absent from the trace (F19).

*Compensations not carried* (they existed because the instrument has no retired count and because
emission was deferred):
- clock reconciliation (prebilled, unbilled, open and close credits, the lagged fold, the phantom
  bill, the REP-surplus fold);
- the wrong-path save/restore of the position counter;
- the deferred-close apparatus (`window_close_armed` second step, pending closes, END coverage wait,
  peer ordered flushes);
- the coarse/exact fast-forward split with foreign-instruction compensation.

The `;` separator is kept because existing recipes use it and the shape of user interaction is
preserved `[ruling 2026-11-02T00:18]`; it costs one parser alternative.

**LAYER 3.** Specify:
- the segment router;
- concurrent-segment lifetime;
- the install-time terminator-liveness check, and the refusals the user surface needs: a composed
  schedule under qemu-user, a composed schedule with trace-all, a marker on an ISA with no marker
  encoding `[R6 §5.3]`;
- symbol mode's detection point (today a TB head only `[R6 §3.1]`), so a symbol inside a TB is found;
- the SMP-4 END/shutdown residual (L#74), with a cell;
- a fast-forward acceptance figure;
- the BBV producer's interval format;
- the exit-status value;
- the contracts the seal carries forward: the stats-log label text and the profile stride step
  `[memory feedback_seal_scope]`.

### B. Instruction facts — *what an instruction is*

**REALITY.** Before an instruction runs, a decoder fixes all of the following. It does so from the
encoding and static mode state (x86 CS mode and REX/VEX; SVE VL; RVV vtype; MIPS FR and ISA mode).
`[R1 §1]`
- **The class of work.** This is the most significant non-memory work: a load/store is LOAD/STORE only
  when the memory access *is* the work `[ruling 15, 2026-10-28]`.
- **Every architectural register read and written, including implicit ones.**
- **Partial-register aliasing:**
  - x86 AL/AH/AX/EAX/RAX are one register. 8/16-bit writes merge; a 32-bit write zero-extends.
  - x86 XMM/YMM/ZMM are one register. A legacy-SSE write preserves the upper bits; a VEX write zeroes
    them.
  - AArch64 W/X, and B/H/S/D/Q views of V.
  - RISC-V NaN-boxed F registers.
  - MIPS FR=0 register pairs, separate HI and LO, per-code fcc, and MSA W aliasing F.
- **The intra-instruction dependency structure:**
  - which inputs feed each destination;
  - which feed each memory address;
  - which feed each store's data;
  - when each load's datum becomes available.
- **The vector shape:** element size, width, lane relation, and predication source. The active lanes
  are runtime.
- **The memory-access shape:**
  - count, size, direction and order;
  - pairs and multiples;
  - gather/scatter;
  - fault-only-first;
  - atomics;
  - state areas;
  - block-zero ops (**one block write**);
  - interruptible bulk ops;
  - operations that address memory without accessing it (prefetch, cache and TLB maintenance).
- **The branch class:**
  - conditional, unconditional, indirect;
  - call and return (RAS push/pop);
  - trap and syscall;
  - **exception return**, which must not pop a user RAS;
  - conditional trap;
  - the coincident edge.
- **MIPS delay slots:** order is [branch, slot]; branch-likely annuls the slot; R6 has a forbidden
  slot; ERET/DERET have no slot.

**INTENT.** `[§3.1][§3.3][§3.4]`
- Opcode, registers, dependencies, lanes, and memop→lane maps, all **derived from QEMU's behaviour**.
- No second decoder: what the emulator refuses to execute is what the tracer refuses to record.
- Every reachable instruction classified.
- Generic register IDs shared exactly when ordering one against the other is right.
- The four-class dynamic lane-mask model.

**CORRECTNESS.**
- **A QEMU representation is not the architecture.** Three examples:
  - x86 lazy flags are written by every ALU op: "you are describing a QEMU optimization behavior, not
    reality" `[ruling 2026-07-28]`.
  - A TCG partial-write merge read is not an architectural read, unless the instruction itself takes
    the old value as a source `[R1 §3 item 2, ruling R7.1]`. The ops cannot tell the two apart, so the decode
    rule's vocabulary row states the exception, including an architectural read that no op shows.
    The extent distinguishes preserved bytes from bytes the architecture leaves undefined.
  - The TB-epilogue PC write belongs to no instruction.
- **Ops are read before `tcg_optimize`.** Dead-store elimination deletes real writes, and a `movcond`
  write is a real write whether or not the condition fires.
- **A false dependency edge costs as much as a missing one** `[§3.4]`. So:
  - an over-approximation is admissible only as a **named interim survivor**, counted per site,
    with a path to zero like the coverage gaps below; it is never widened to a default `[memory
    feedback_no_information_loss R12.1]`;
  - an empty provenance is a fact (a zeroing idiom reads nothing as data) and is published as such.
- **Access shape is the architectural shape, identical in user mode, system mode, CP and WP:**
  - DC ZVA and CBO.ZERO are one block write, not 16-byte or byte pieces;
  - x86 INS is one store. QEMU's dummy restartable write is an emulation artifact, tagged and never
    published (02a R.7);
  - nothing is clamped. An instruction carries two counts: its exact access count, and the number of
    rows carried. Where one non-REP instruction has more accesses than the slot bound (512, 01
    §3.10), the rows past it are `ABSENT` and counted, so the two differ visibly: golden once
    advertised up to 65,280 memops while carrying 512 `[git:f8b2312e45]`. A declared row the
    execution did not perform (a predicated-off element, a zero REP count) is `NOT-PRODUCED`.

  "THE NUMBER IS THE EMULATION'S, NOT THE ARCHITECTURE'S" `[src include/exec/insn-dataflow.h]` is a
  defect under reality.

**ACCURACY.**
- **Static facts are fixed at translation, and runtime facts at retirement.** A template's layout
  anchors (source and destination counts, maximum loads and stores) never vary per execution. A
  runtime count may be smaller than the static maximum, never larger.
- **Partial writes carry no fabricated merge source.** They carry the write's **extent** (the bytes or
  lanes written), so the consumer applies its own merge policy. A narrow write is the same register;
  its width travels separately `[ruling 11]`.

**SHAPE.** The instruction-facts builder turns QEMU's translation exposure into one
`InstructionFacts` per instruction. The boundary is the intended architecture: QEMU exposes the
emulation steps, and the **plugin derives** `[ruling 2026-09-24]`. Facts split into two kinds:

1. **Derived in the plugin, from the exposed pre-optimisation op stream:**
   - register read, write and kill sets;
   - per-destination provenance (which inputs produce each written register);
   - per-access address and data provenance;
   - the transfer shape.

   QEMU exposes each op's outputs and inputs, the temps' identities (which guest register a global
   is; constant temps with an identity, so a link-register constant is bindable), and the helper-call
   boundaries with argument directions. The plugin walks them. The x86 lazy-flags writes
   (`cc_src/cc_dst/cc_src2`, not `cc_op`) map to the architectural flags destination.

   **Helpers.** "We instrument the helpers" `[ruling 2026-07-28]`. A helper's body is C, not ops, so
   its effects cannot be read from the op stream. They split by the ruling that governs each (02a
   T.2):
   - **The static guest-memory envelope** (which guest memory a helper may access, relative to its
     guest-address arguments) is **QEMU-side**, declared with the helper and exposed with the helper
     set, next to R.7's architectural access shape: "Helper access envelopes: option (a), QEMU-side,
     CONFIRMED" `[ruling 2026-10-28 item 4]`.
   - **The register and env effects** (which guest registers and env fields a helper reads and
     writes, including register operands passed by pointer, whose env offset T.1 shows) live in
     **one plugin-side effect table keyed by (ISA, helper)**, on all four ISAs. That keeps derivation
     out of the translators `[ruling 2026-09-24]`. The same ruling asks for instruction information
     "from its behavior itself, rather than static decode tables", and 2026-07-28's "we instrument
     the helpers" points at observing them. The table is kept as a reading, owed to the maintainer
     (§6), for one reason: a template's static facts are fixed at translation, before any execution,
     and a helper body is C, not ops, so no behaviour is observable then. Runtime observation, once
     per distinct encoding `[memory project_behavioral_oracle]`, sees only what one execution did,
     never a write whose condition was false; it verifies the table and never supplies a template
     fact.
   - **A helper with no row** has `UNRESOLVED` effects, beyond what its TCG call flags say of TCG
     globals, which is all they bound: `gvec_add8` is flagged no-read/no-write-globals and writes a
     vector register through a pointer. It is a coverage gap, counted per helper in the coverage
     census and published `UNRESOLVED` as a named interim survivor, never the all-to-all default.
     Today's i386/arm helper-usage tables are the first rows; riscv and mips have none, and golden
     falls back to all-to-all there unless a gvec operand statement covers a helper `[R1 §4.3 item 7]`.
   - Declarations are **verified, not trusted,** against a lower bound only: a runtime state diff of
     the helper's real execution. Inside a helper nothing gives an upper bound. Golden's IR oracle
     (`accel/tcg/oracle.c`) is golden's own derivation, and the rebuild does not verify against it
     `[memory feedback_no_reference_code_when_writing, 2026-10-31]`. The diff's limits: it finds
     missing effects and is weak at disproving spurious ones; a conditional write whose condition was
     false shows nothing; a read is seen by its first byte, not its width, on an x86-64 Linux host
     only `[memory project_behavioral_oracle]`. A state the diff sees that is QEMU's own emulation
     state, not an architectural register, is mapped to the architectural register it caches or is
     dropped; it never becomes a row by itself. A row the diff cannot confirm is counted as
     unverified. The diff's cost rules it out as the tracer's own source (EVIDENCE).
2. **Exposed by QEMU as narrow statements of fact**, because no op carries them:
   - the decode rule that accepted the bytes;
   - folded immediates and displacements;
   - whether contiguous lowered accesses are one architectural access or many;
   - no-access effective-address parts, including a part folded into the displacement (RIP-relative
     prefetch), since a no-access op emits no address ops to read it from `[R1 F31]`. A folded part
     is a read and a member of the address's provenance, and is left out of the EA row's value
     terms, which already include it through the displacement `[git:2908184fb0]`;
   - vector element size and operand width where expansion loses them;
   - the delay-slot and branch-likely properties;
   - the static branch target;
   - the zero register;
   - atomicity;
   - an illegal instruction's architectural length.

   These are facts the decoder has at the decode site. They are stated once, generically where
   possible (for example once in the decodetree emitter, once in the gvec expander), never as
   per-site derivations of what the instruction "does".

**Classification** (generic opcode, branch class, atomic and conditional flags) comes from **one
plugin-side vocabulary table keyed by (ISA, decode rule)**. QEMU states the rule; the plugin says what
it means. Where one rule covers several classes (aarch64 `SYS`, which covers TLBI, AT, DC ZVA and the
system-register moves), QEMU also states the sub-identity that separates them, the system-register
encoding, as a T.4 fact. The table stays small: a class derived from the op shape where the shape
decides it, plus overrides, within the approved generic-table contract `[memory
feedback_rebuild_classification_from_qemu]`. Where one rule carries two roles (`b`/`b.cond`, `jr $ra`, riscv `jal`/`jalr` hints,
BLEZ/BGTZ `[R1 L11]`), the row refines the branch class from op-derived facts: a link write makes a
call, and an indirect read of the return-address register with no link write makes a return. Where
both happen, as in a riscv `jalr` whose rd and rs1 are both link registers and differ, it is a return
then a call (pop, then push), as the ISA's return-address-stack hints define. riscv `j` against `jal`
(F52) is owed. Profile counts launder a wrong role, so validation runs the checks that do catch
one: the entry-stream check, where an unconditional direct terminator followed by its own
fall-through PC is a misclassified conditional (999k of 6.4M successor pairs before the golden fix, 0
after); and the per-class branch asserts (BranchZoo, CallReturnLocal) with the call/return balance
check, which catch a return or call typed wrong, such as `jr $ra` `[R1 L11][memory
project_branch_taxonomy_hardening:30-37]`. The table refuses a rule it cannot read, and the build refuses a reachable rule with no
row. The vocabulary must express everything reality distinguishes:
- exception return, distinct from return;
- conditional trap, distinct from syscall;
- system/control-register move;
- vector compare, convert, reduction, widen/narrow and crypto;
- ILLEGAL/UNDEFINED, for bytes QEMU translates as an illegal-instruction raise. These are classified,
  not refused (§F).

**The dependency block.** For each instruction:
- `dst_dep[d]`: the inputs producing destination *d*;
- `store_data_dep[s]`: the inputs producing store *s*'s data;
- `load_addr_dep[l]` and `store_addr_dep[s]`: the inputs to each access's address.

All four are from provenance. Per-opcode refiners do not return: provenance already superseded them
`[src champsim_tracer_qdep.cc:935-947]`. A decode site that yields no provenance is a **coverage gap**:
counted per site, driven to zero as part of "every reachable instruction classified", and never
silently published as the all-to-all default.

**The generic register-ID space.**
- **One QEMU-side register identity serves both dependency and value.** Today there are two
  namespaces, TCG globals and gdbstub, joined by two generated maps per ISA and an alias inserter
  `[R1 U10]`. That split
  produced its own bugs `[R1 §5.4 R9-R11]`.
- **The aliasing policy is 01 §3.4 alone:**
  - control registers are split from sticky status (FPCR/FPSR, frm/fflags, x87 control vs
    status/tag, MXCSR). That departs from the earlier option-B mapping (`fpcr`/`fpsr` → `REG_FCSR`)
    `[memory project_closeout_sequence]`; 01 §3.4 governs;
  - `vstart`, `vxrm` and `vxsat` come off `vl`/`vtype`;
  - `vlenb` and FIR get no edge;
  - MIPS fcc is per code, each write a single-bit extent write;
  - one ID per physical register (MSA W = F);
  - the lost registers are filled (MXCSR, CP0, UserLocal, MSACSR, S/M-mode CSRs, SVE P0–P15 and
    FFR, SME, the AC-21 shadow-stack pointer in its reserved slots, emitted where a target uses it
    `[ruling 2026-10-28 AC-21]`, aarch64
    sysregs).
- **The budget.** Today at most 109 of the 251 allocated IDs are used (255 generic IDs is the
  declared bound, `[§3.10]`). Filling the lost registers at one ID per physical register has not been
  counted yet. Layer 3 counts it, and where the count would exceed the bound it states the folding,
  using the "what would alias what" rule. The 22 contradictions between
  today's tables and this policy `[R1 §5.4]` are requirements, and validation checks the generated
  table against the policy.

**Lanes.** The four dynamic per-slot masks (src, dst, load, store) are computed at retirement. The
kind says only where to read; each mask is computed from the operand and access layout of that
execution. A lane selector folded into an env offset is read from the ops, since a vector register's
env offset is invertible to register and element `[memory project_behavioral_oracle]`. A non-elementwise operation is never published as lane-parallel because gvec
expansion implied UNIFORM `[src include/exec/insn-dataflow.h:1171-1179]`. The active-lane gate (SVE predicate, RVV
`vl`/`v0`) is a source register value, read at retirement, and the lane masks are computed from it.
01 §3.10's bounds (the SVE predicate *value* and RVV vstart/tail) concern what the record carries as
a value, not the mask computation.

**Access shape.** The static access rows are the architectural accesses. Helper-internal accesses are
included (state areas, LDn/STn element fans, block zero, MOPS, RVV unit-stride), each with the
register it fills or drains (the memop→lane datum). A no-access op has an EA row: base,
index·scale/extend and displacement, computed at retirement. Each row has an **ordering class**:
- plain;
- acquire;
- release;
- atomic RMW;
- exclusive;
- fence.

Ordering is a natural requirement of memops for a memory-model simulator. It is not on the wire today
`[R7 §3.6]`, and it is derived from QEMU's own memop and barrier facts.

**Coverage.** Every decode path of every target states a rule. The holes owed today `[R1 §4.6][R9a
§5.1]`:
- **MIPS:** MSA (180/180 patterns with no word) and LCSR, which state a rule but no word; microMIPS,
  MIPS16e and MXU, which state no rule; **DSP has no rule at all**, so whole CP TBs are refused today;
  the 25 switch-side rows `[R1 §4.6]`. TX79, VR54xx, Octeon and Loongson are 64-bit-only models,
  unreachable in `qemu-mipsel`. Release 6, and nanoMIPS with it (its only model, the I7200, is R6),
  is out of the rebuild's scope until the rebuild succeeds `[§3.6][ruling 8]`;
- **aarch64:** SYS/MRS/MSR/TLBI/ZVA and CPY*;
- **riscv:** Zicbop `prefetch.*`, which QEMU decodes as `ori` with `rd = x0` and no prefetch rule
  `[src v10.0.8 target/riscv/insn32.decode:153-154]`;
- **x86:** `multi0F`, 3DNow, RSM, UD, and the x87 tail outside `x86_df_x87()`.

Coverage is measured, not assumed.

**QEMU NEEDS** (all at T, once per translation):
- the op-stream exposure;
- the helper set, with each helper's static access envelope (QEMU-side, ruling 2026-10-28 item 4);
- decode-rule identity;
- the decode-site-only statements;
- the static branch target;
- delay-slot properties;
- one register identity;
- translate-on-demand.

See 02a §T.

**EVIDENCE.**

*Kept:*
- the generic-opcode vocabulary;
- the branch taxonomy plus COND and ATOMIC flags;
- the dependency block (multi-limb, up to 511 positions);
- the four lane families plus VEC and LANE_PARALLEL;
- the memop→lane recipe;
- helper fans with datum;
- the synthetic EA;
- METAFLAGS;
- the immediate;
- the offline referee (Capstone, offline only).

*Lessons honored:*
- behaviour beats decoder metadata;
- IR is the upper bound and a state diff the lower bound, for the ops; inside a helper only the
  lower bound exists;
- never key dependency shape on the generic opcode;
- contiguity is not a licence to fold;
- element size is not lane identity;
- big fans are declared, never refused for capacity;
- one rule can carry two roles, and profile counts launder that;
- an anchored note is load-bearing at both ends.

All from `[R1 §5.1]`.

*Failures not repeated*, all not fixed in golden `[R8 §1.3][R1 §5.2]`:
- **GAP B:** the FLAGS ← address-register edge on imm8 memory-operand ALU and compare, ruled a golden
  bug on 2026-10-31;
- the 22 register-ID contradictions;
- RVV residues (LMUL>1 lanes, segment datum, strided/indexed/whole-register/ff/mask accesses, VLEN fan
  >255);
- the SVE predicate value as lane gate;
- the MIPS DSP poison;
- LOCK NEG under CF_PARALLEL;
- the FLDENV `MMU_DATA_STORE` upstream defect;
- the state-save datum residue (ST(i), MXCSR, PKRU, BNDCSR, XSAVE header);
- ERET/IRET typed as return `[R1 §3 item 9]`;
- the 5th immediate silently dropped `[R9a §5.1]`.

*Failure not repeated, fixed in golden:* a preserve note that erased a real architectural read
(MIPS `MTHC1`) `[git:7086ecb39a]`, fixed at `[git:a4dfbe0c50]`.

*Measured cost:* the runtime state diff measured 300–475× in-window before optimisation, and about
233 ns per armed instruction after `[memory project_behavioral_oracle]`, so it verifies and never
supplies.

*Compensations not carried:*
- the dependency-refiner library;
- the Capstone boundary;
- the delay-slot string match on rule names;
- positional memop attribution with lockstep rescan and straggler carry;
- two register namespaces;
- the dead RISCV_VTYPE kind;
- the canonical-duplicate fold;
- every statement verb that only re-states what an exposed op could show (`borrow`, and the rest below).
  The ownership facts those verbs also carried are kept as T.1's exit and lender brackets (02a T.1). Without
  them, epilogue and rewind writes land on the last instruction and a MIPS branch's transfer on its
  slot `[R1 F49, F50][R3 G21]`. Not carried: epilogue windows, `borrow`,
  `preserve_read`, `state_read`/`state_write`, `block_stop`, split/element un-folding to fit row caps.

All from `[R1 §6][R9a §8]`.

**LAYER 3.** Specify the op-walk derivation rules per op class. Specify the helper-declaration
format, the guest-memory envelope format, and their lower-bound check.
For each lowering artifact (the fold knowledge in `[R1 §6 U15]`), name which side carries it. Specify
the vocabulary table schema, the coverage census, and the extent encoding.

### C. Blocks and the dictionary — *the fetch stream*

**REALITY.**
- **What a fetch run is.** A frontend fetches a run of instructions from a redirect target (a branch
  target, an exception vector, an exception-return target, or a resume point) through the next
  control transfer. On MIPS the run continues through the delay slot. Page and cache-line boundaries
  do not end a run.
- **A mid-run entry starts a new run.** A branch into the middle of a known run starts a *new* run;
  hardware has no CFG.
- **Runs repeat.** The same static run executes many times.
- **Code changes.** Self-modifying and JIT code changes the bytes at an address. The same VA in
  different address spaces, or after `exec`, is different code. Shared libraries, and the kernel under
  KPTI-off, are the same bytes in many address spaces. `[R3 §1]`

**INTENT.** `[§3.2]`
- A deduplicated dictionary of true basic blocks, plus one record per dynamic invocation.
- Identity is `template_id`, never `start_pc`. SMC yields revisions.
- First-seen wrong-path templates are included: "The golden should be including first-seen templates
  on the wrong-path as well." `[ruling 2026-11-01T21:33]`
- Any executed code has a template, and templates have **no** minting requirement beyond mirroring a
  true BB `[ruling 2026-10-16]`.

**CORRECTNESS.**
- **A template is the static content of one fetch run as it existed at that VA when fetched.** That
  means the PCs, sizes, bytes and decoded facts from the entry through the run-ending instruction (and
  its slot).
- **The identity of "the same block"** is the start VA, plus the content over the run, plus any decode
  context that changes what identical bytes mean: x86 CS mode, MIPS ISA mode, privilege-dependent
  decode, and delay-slot state. QEMU's own TB key already separates these.
- **Identity is never an address-space label.** `(thread_id, asid)` belongs to the record, not the
  template.

**ACCURACY.**
- A template claims static extent only.
- An invocation claims exactly the extent that ran and was fully observed.
- A run whose tail could not be fetched is distinguishable from a complete block.
- The bytes an invocation names are the bytes it fetched. That holds on the wrong path too: a WP
  fetch of changed bytes names a different template. It holds for the first CP execution of a
  WP-seeded block as well.

**SHAPE.**
- **The block builder learns each true BB's content and extent from translation**, because the
  run-ender is decoded there. It does not learn them from executing TB fragments.
  - When a run spans translations, the builder assembles it across consecutive translations. Runs span
    translations on page splits, artificial ends, MMIO, size halving, and hflag ends.
  - When the full static extent is needed and the tail has not been translated, the builder uses
    QEMU's translate-on-demand (in the correct decode mode). It does this only if the fetch would
    succeed.
  - A tail whose fetch would fault leaves a template marked **"content known through instruction k;
    no run-ender observed"**. This is the one sanctioned non-terminated template. `[fmt 252-256]`
  - **Tail discovery is bounded.** A run of fetchable bytes with no transfer in it can be arbitrarily
    long: a zeroed page decodes as a slide on x86 and MIPS (`00000000` is `sll`) `[memory
    project_heap_runaway_solved:15]`, and with translation off the whole physical map is fetchable.
    So discovery stops at a stated bound on the template length, a chosen bound that Layer 3 fixes
    and the header records. It leaves the "content known through instruction k" mark with its own
    reason, discovery bound reached, distinct from a tail whose fetch would fault, so the template
    says why it stops `[R3 §3.5]`. It never drops what was fetched, and it never claims a run-ender it
    did not see. The bound applies only to bytes never executed: an executed extent always extends
    the template, whatever its length.
- **The dictionary is content-keyed, one per segment.**
  - Its key is (start VA, content bytes over the run, decode context).
  - Distinct code at one VA separates by bytes. Shared code merges by bytes.
  - A/B/A patching returns A's key, so it reuses A's template.
  - A per-PC revision cap remains, as a bug detector (`smc_revisions`, default 1024). Content identity
    makes every revision correct, so past the cap the dictionary still mints by content and the
    overflow is reported loudly. A record never names bytes it did not fetch.
- **Two stores, with two lifetimes.**
  - **The facts store** holds the full `InstructionFacts` of every live translation.
    - It is filled at T. It is freed wholesale when QEMU flushes its code buffer, through upstream's
      flush callback.
    - The store is **bounded in bytes**, not by the code buffer, because a full buffer can hold facts
      many times its own size (#91, EVIDENCE).
      - Facts are stored at their actual counts, never at fixed maximum widths.
      - When the store crosses a stated byte cap, the plugin requests a deferred flush (02a W22),
        always on the async arm, issued outside any bracket. The cap is a plugin option,
        `facts_cap=`, recorded in the header (§4). A planted positive control with a lowered cap
        exercises it.
    - Every flush runs where no TB is live and never from translation: the byte cap's deferred flush
      through `async_safe_run_on_cpu` (02a W22), and a failed code reservation's flush in the TCG
      thread's exclusive handler, outside `cpu_exec` (02a W.13). In serial (round-robin) context a
      flush requested from translation once reset the code region under the in-flight translation
      `[memory project_rearchitecture]`.
    - Every reference to a template happens while a translation containing it is live: a
      correct-path or wrong-path execution, or a translate-on-demand mint (G), which writes its
      template at once. So a segment that opens later still writes the template's full facts at its
      own first reference.
    - The in-flight block (D), and every in-flight wrong-path block, pins the facts it is assembling
      until it is emitted, so a flush between two translations of one run loses nothing.
  - **The per-segment dictionary** keeps, once a template's facts have streamed out at its first
    reference in that segment, only its content key, its id and its aggregate counters.
    - **A flush frees facts only.** The dictionary is keys-only after first emission, so a
      re-translation after a flush has the same content key, keeps the same id, and sends nothing.
      Flush placement depends on host code size, `-tb-size`, the byte cap and the wrong-path
      settings, and none of that may reach the trace `[R8 §2.2: "No tracer or qemu setting should
      leak to the structure of the trace through an unnamed or implicit path"]`. Golden's #508,
      entry counts that moved with `tb_flush` placement, is that leak `[R3 G25][R8 N26]`.
    - **The decoder's lifetime** comes from a **template-retire record**, issued by one
      deterministic rule over the segment's own record stream: when the templates whose facts the
      segment has sent and not retired pass a stated writer bound, recorded in the header, the one
      least recently referenced in that segment's stream is retired. The decoder frees its state; the
      plugin keeps the key, the id and the aggregate, and a later reference re-sends the facts under
      the same id, with that reference's observed values, with their states, as initial values. The rule reads only the segment's own stream, so a region's trace is the same alone
      or as one of N. Without a lifetime, the state of 4.1M wrong-path templates exhausted the
      decoder's RAM `[R7 L7][git:2e6e7651b9, f81dd62ad8]`. The cost of re-sending is measured.
    - **Witness:** a forced extra `tb_flush`, or a different `-tb-size`, gives a byte-identical
      trace `[R3 §5.3]`.
    - **The paging-off gate is replaced by bounds.** With paging off and in riscv M-mode nothing
      faults, so only the budget ends a walk `[R9b §1.1, §3 case 4]`. The gate stood for two recorded
      causes `[R9b W25]`: an unbounded nop slide grew one unsealed block, which the budget now bounds
      per walk (F); and wrong-path templates over garbage grew across excursions until allocation
      failed, which the keys-only retention, the facts store's byte bound and template retirement
      above now bound. R8 records "System-mode WP must not run with paging off" as evidence of that
      OOM's cause `[R8 §2.1]`; it is not adopted as a stop, because a fetch with translation off does
      not fault and 01 §3.5 never stops a wrong path for an instrument limit. The
      acceptance subject for §7 item 13 is a windowed cell whose window contains translation-off
      execution: riscv M-mode firmware work called from the gated program. A whole-run boot cell is
      outside the windowed contract `[memory
      feedback_windowed_sysmode_and_minting]`.

  Wrong-path wandering legitimately mints many templates (#91, `[R3 G16]`). Here the facts live only
  as long as their translation, and each template costs a key and counters per segment. That is the
  bound, measured as an acceptance axis. A wrong-path walk never runs past its budget, so the
  nop-slide giant templates (runaway B) cannot come from the wrong path.
  - Correct-path, wrong-path-first-seen and never-executed (G) templates live in **one dictionary**.
  - Template ids are per segment and carry no meaning beyond identity. A never-executed (G)
    template's id is from its own range (G).
  - Correct-path *content* never depends on the wrong-path setting, wherever guest execution is a
    function of its inputs. Content means the decoded correct-path facts, not their encoding: a
    renumbering, or a value carried in an entry instead of as a template's initial value, is not a
    difference. Any other difference is a containment defect, which must be zero `[ledger #513]`.
    Where it is measured is J's witness.
- **Template contents.**
  - Static shape: the per-instruction `InstructionFacts`, the run-ending flag or "tail not fetched"
    flag, the fall-through PC, and `symbol_name`.
  - **Declared field slots**: which memop, destination and lane-mask slots each instruction can
    populate. These are known at translation.
  - **Initial values, per tester (b)** (§3.3). Each slot's initial value is the value its first
    reference observed, on whichever path, **with that value's state**, `OBSERVED` or `ABSENT`. An
    initial value is an observed value, never an invented default `[R7 C8]`; a first value that is
    `TAINTED` makes the initial value `ABSENT`, and the tainted value rides in the entry. A template
    minted unexecuted (G) has every initial value `ABSENT`. This serves tester
    (c): a wrong-path-only template, which most of them are, gets its values from the template,
    not from per-entry state.
    - The decoded correct-path content does not change. A correct-path entry decodes to the same
      values whatever the template's initial values were, because a value carried in an entry rather
      than as an initial value is no content difference (above).
  - Run aggregates (the profile and the correct-path target pool) are a separate end-of-segment record
    per template (H).
- **One invocation mechanism.** An invocation is the template plus an **executed range**
  `[bb_start, bb_stop)`. That one mechanism covers fault-split prefixes and continuations, async
  departures, budget cuts on the wrong path, and closes. There are no extent-keyed partial templates.
- **REP and MOPS** are one-instruction self-loop templates (§3.2).
- **The privilege bit** (`SYSTEM`) belongs to the record of the executing context, not to the shared
  template.

**QEMU NEEDS.**
- Translation exposure with the run-ending property, and the **reason a TB ended**: transfer, page,
  budget, MMIO, halving, hflag change, or never-split retreat.
- The per-instruction delay-slot and branch-likely-nullification facts.
- Translate-on-demand in a stated mode, side-effect free (02a §T.5).
- The fetchability query (02a §W.2).
- Notification of a code-buffer flush, to free the facts store: upstream's
  `qemu_plugin_register_flush_cb`, unchanged.

All at T.

**EVIDENCE.**

*Kept:*
- the dictionary plus body;
- `template_id` identity;
- SMC revisions with cap and statistics;
- WP-first-seen templates;
- never-executed coverage;
- the profile block;
- the REP/MOPS self-loop;
- executed ranges;
- unsealed-at-close accounting;
- the per-segment dictionary with id reset;
- same-VA multi-process separation;
- flush invariance;
- `symbol_name`;
- the observability counters.

All from `[R3 §5.3]`.

*Lessons honored:*
- TBs are not BBs;
- identity is content, not a label `[git:b6a76f51cc]`;
- correct-path bytes are ground truth, and a byte change is not poison;
- a spec read never writes persistent identity state;
- the extent that ran is a fact of the execution;
- never drop executed instructions and never claim unexecuted ones;
- SMC revision is shape-agnostic `[git:ea7a3b3f5e]`;
- chain reuse verifies bytes `[git:04f93d4926]`;
- fixed-length blocks;
- delay-slot order is execution order `[git:8ea8880799]`;
- unbounded wrong-path minting with full facts retained exhausts memory (#91): at 3,272 B per
  instruction, runaway A was 2.4M templates and 8.9 GiB `[memory project_heap_runaway_solved]`. The
  fix is the keys-only retention and the facts store's byte bound above, not a cap that drops
  fetched content. #91's recorded cure was the nop-slide cap and spec-born reclaim, and the reclaim
  at the cap was never exercised (reclaims=0) `[memory project_heap_runaway_solved]`;
- a setting carried in the environment reaches a qemu-user guest's stack and moves the trace
  `[memory feedback_guest_env_pinning]`, so golden's `CST_SPEC_FLUSH_BUDGET` becomes `facts_cap=`.

*Failures not repeated:*
- **The WP loop dedup**, the maintainer's named golden bug, **not fixed in golden**
  `[src champsim_tracer_wp.cc:298-349,1893-1904]`.
- **Placeholder-byte templates**: latent in golden, which never traces a boot window `[R3 G17]`; a
  discarded rebuild measured them at 60.8% of an x86 wp16 dictionary `[R8 N11]`.
- The WP first-fetch poison refusing real code (**not fixed**).
- MIPS WP TBs crossing pages under a borrowed `CF_SINGLE_STEP`, a live golden bug (**not fixed in
  golden**) `[R3 G19]`.
- Two suspected defects (unverified):
  - a spec translation never versions, so WP-seeded confirmation names stale bytes;
  - a nullified branch-likely slot is published as executed.
- Entry counts that depend on `tb_flush` placement `[ledger #508]`.
- The CP stream depending on the WP `[ledger #513]`.

All from `[R3 §5.2]`.

*Compensations not carried:*
- the fragment splitter (its mid-TB purpose has no live producer);
- the chain assembler built from executions;
- the golden's two template stores and their lifetime apparatus (CODE/SPEC indexes, promote, scopes,
  reclaim, a budget latch, generation handles). The facts store above has one lifetime, the
  translation's;
- address-space keying with a kernel sentinel and a VA classifier;
- the slot-by-start_pc revision machinery and speculation guard;
- extent-keyed partial templates;
- translation-time poison;
- the consecutive-duplicate fold (four copies);
- executing past the WP budget to seal a block;
- the separate alternate store (G's own id range is kept);
- the per-translation privilege stamp chain.

All from `[R3 §6]`.

**LAYER 3.**
- the content-key hash and its decode-context fields;
- cross-translation assembly;
- the "tail not fetched" flag;
- the slot declaration;
- id assignment within a segment;
- the facts store and its pinning by the in-flight block;
- the tail-discovery bound;
- verifying the "no mid-TB multi-BB producer" claim with a counter.

### D. Retirement capture — *what an instruction did*

**REALITY.** At retirement an instruction has:
- **committed register values**, including implicit destinations;
- **performed its accesses**: address, size and data, per element for vector and gather/scatter, per
  iteration for REP, per implementation chunk for MOPS;
- **resolved its control flow**: direction and target; for indirect jumps and returns the target is a
  register value; a coincident-edge branch still has a direction; on MIPS the transfer follows the
  delay slot.

Some instructions do not retire, and some retire by other routes:
- re-executing faults do not retire, though their completed accesses physically happened;
- advancing traps retire;
- interrupted REP/MOPS have committed their earlier iterations;
- ERESTARTSYS rewinds;
- halt/wfi retire.

`[R2 §1]`

**INTENT.** `[§0][§3.2][§3.3][§3.5][§4.6][§4.7]`
- Committed values, addresses, sizes and data per instruction.
- The resolved direction and target on every branch-terminated block.
- The executed range.
- Never fabricate; declare what was not seen.

**CORRECTNESS.** A recorded result is the value **the instruction committed**, attributed to **that
instruction**, at **the extent that ran**. Each of these is wrong `[R2 §3.2]`:
- a value read after later state overwrote it (close-time state, a signal frame, a successor);
- a value read before the instruction's own write;
- a stale cell from a previous occupant;
- a guessed direction;
- a fall-through stored as a taken edge;
- an over-claimed or double-billed extent;
- a lost iteration;
- an access attributed to the wrong instruction.

**ACCURACY.**
- Every fact is taken **at retirement**, by a QEMU delivery that carries the instruction's identity.
  It is never read later from a single-slot "last value" field that another instruction, another TB,
  or a wrong-path excursion may have rewritten.
- With register capture off, extent, direction, target and attribution are still delivered. Only
  register *values* are gated.
- **An access issued by an attempt that faulted** is a fact of the **fault**: the address, size and
  direction the memory system saw, with no data. QEMU delivers it with the exception entry (02a E.1).
  It is recorded with the fault, never as a retired
  memop of the re-executing instruction. Retired memops ride only the retiring execution. This
  *changes* the golden rule, under which they ride the re-executing entry. The reason is reality: the
  attempt reached the MMU, and the instruction did not retire.

**SHAPE.** Per vCPU, the capture keeps **the in-flight block**: the template, plus the per-instruction
facts retired so far in this invocation.
- **Each `Retirement` delivered by QEMU** places one instruction's committed values, its successor
  and direction (if it is a transfer), and its extent at that instruction's position in the block.
  QEMU delivers a MIPS branch and its slot together after the slot, in the order [branch, slot]
  (02a R.1).
- **Each `Access` delivered by QEMU** carries the instruction's identity and **the static access row it
  realizes**. Attribution is therefore exact, not positional.
- **Value states.** QEMU delivers each access's value up to `MO_128`. An architectural access wider
  than that (an AVX `vmovdqu ymm` is two `MO_128` loads `[src v10.0.8
  target/i386/tcg/translate.c:2389-2398]`, an R.7 row built from pieces) has the concatenation of
  its delivered pieces as its value, `OBSERVED` when every piece is; on the wrong path the pieces
  already carry the store buffer's forwarding. A block-zero op (DC ZVA, CBO.ZERO) has the value its
  helper delivers, or `ABSENT` (02a R.7). Past 01 §3.10's 64-byte width the value is `ABSENT`, never
  zero. A physical page with no translation is `ABSENT`, never the last translation.
- **The invocation is emitted the moment the block is left.** That moment is one of:
  - the terminator retires;
  - a fault is entered (prefix `[0,k)`; the same template continues `[k,n)` after return);
  - an async interrupt departs (async exclusion, E);
  - a context switch;
  - a segment close: the extent that retired, with an unresolved successor declared `UNRESOLVED`,
    never guessed.

  A block whose terminator retired always has its outcome, so "unresolved" occurs only when execution
  genuinely stopped before the terminator was observed. An instruction in flight at a close (a guest
  power-off mid-block) did not retire: its accesses are not recorded as retired memops, and they are
  counted.
- **REP and MOPS iterations** arrive as **per-iteration retirements**, each with coherent registers
  (§3.2).
- **Capture follows the context verdict.** Per-instruction delivery and excursion launch are armed
  only while a per-vCPU gate flag says the context is gated. The flag is written only at E events and
  gate refreshes. Ungated contexts get only the retired count (R.4), the E.1–E.4 events and the
  thread-pointer retirements identity needs. The maintainer on per-TB filtering: "a per-TB
  verify/drop mode sounds like an awful approach" `[ruling 2026-07-11]`; the decision is
  O(context-switches) and is never made on the hot path `[memory feedback_context_gating_not_pertb]`.
- **The correct-path retirement of a branch that has a wrong side** is also the **excursion request**
  to F. Two requests ride a TB exit before their instruction retires, because their entry state
  precedes it: a taken MIPS branch-likely's, on the taken arm of the branch's own TB before the slot
  runs; and an unconditional commit-time redirect's (F), on the exit of the TB that ends just
  before it. If such an instruction does not retire (an interrupt at that TB boundary, a fault in
  the slot, a faulting `eret`), its chain is discarded and counted: one chain per retired
  instruction (02a R.1, T.8). Wrong-path retirements never request nested excursions, and a
  REP/MOPS iteration never requests one (F).

**QEMU NEEDS** (02a §R):
- **The post-retirement delivery** at every way an instruction can retire `[R2 §4.2 R1–R18]`:
  - after a non-exiting instruction;
  - on every TB-exit arm, before `goto_tb`, `exit_tb` or `lookup_and_goto_ptr`, carrying the
    successor;
  - in runtime code that completes the instruction outside TCG: helpers before `cpu_loop_exit`; the
    user-mode syscall result *after* `cpu_loop`'s writeback and *before* signal delivery;
    `exit_group` at entry; exception delivery classified by cause;
  - an extent fact when a TB is abandoned without an exception;
  - per-iteration REP/MOPS boundaries.
- Access delivery with instruction identity and row.
- One register identity for value reads.

**EVIDENCE.**

*Kept:*
- per-iteration REP/MOPS rendering;
- the architectural REP/MOPS facts;
- MOPS byte-sum verification;
- stable MOPS/DC ZVA decomposition, reshaped to the architectural shape;
- helper-access visibility;
- the direction fact and the static target;
- split emission at faults with declared ranges and the REP-split overlap;
- the unresolved marker;
- the architectural instruction clock;
- abandoned-TB truncation.

All from `[R2 §6.3]`.

*Lessons honored:*
- count what the program did, not what QEMU delivered `[git:ffc26a76b8]`;
- a dispatched TB is not proof it ran `[git:a07df2d053]`;
- bill once `[git:5a928bb6fa]`;
- in a delta encoding, omission is a repeat, not an absence;
- read values where they exist `[git:d71bb9fcaa]`;
- the direction is QEMU's, stamped per exit arm rather than inferred a dispatch late
  `[git:59f8101261]`.

*Failures not repeated:*
- **#79**, close-time register values: fixed in golden by exclusion at `[git:08bf21bb52]`;
- **#81**, the stale branch outcome: fixed in golden by a marker at `[git:08bf21bb52]`.

Both golden fixes are honest but **lossy**: at every close they drop the last retired instruction
and its outcome. Retirement delivery removes the cause.

*Compensations not carried:* see §3.1.

**LAYER 3.**
- the in-flight-block state machine;
- the per-path value gates;
- the retirement record layout;
- the fault-attempt record;
- the measured cost of per-instruction delivery against the rate bar.

### E. Context — *where and whose* (system mode is pervasive)

**REALITY.**
- **Threads are software facts.** The hardware has no notion of a thread `[R11 §3, §4]`. What the
  architecture does provide, on any OS:
  - **The psABI thread pointer** (`FS` base, `TPIDR_EL0`, riscv `tp`, MIPS `UserLocal`). Every OS
    that gives threads distinct TLS loads it per thread before that thread's user code runs. It is
    0 for TLS-less threads, it is shared by two processes of one static image, and user code can
    write it on aarch64, riscv and x86 with FSGSBASE `[R11 H3, H4, H8]`.
  - **The user stack pointer at the true endpoints** of a kernel excursion: entry from user, and
    return to user. Two live threads cannot share a user stack `[R11 §3.1, §3.5]`.
  - **Exception entry and return.** Kernel work entered from user is the entering thread's work,
    up to the first in-kernel switch.
  - **No architectural event marks an in-kernel switch.** It is stores, an SP move and a branch. So
    from the switch to the incoming thread's next return to user, and for the whole life of a kernel
    thread, no architectural state is required to name the running thread `[R11 §4.2]`.

  Which registers a given OS uses to point at its current task (Linux's `SP_EL0`, `$28`, per-CPU
  `current_task`) is that OS's convention, not architecture. The tracer uses none of them `[ruling
  2026-11-02: "any tying to Linux has been prohibited"]`.
- **Threads migrate**, and **program order is per thread**.
- **Address spaces** are created, replaced, freed and reused. That includes fork with copy-on-write,
  exec, root and ASID reuse, and KPTI. MIPS has a software TLB.
- **Kernel execution** is either synchronous on behalf of the thread (at depth ≥1; it may block and
  resume elsewhere), asynchronous on behalf of no one, or a kernel thread (possibly running on
  a user process's address space).
- **Nesting is per thread.** An exception's return context belongs to the execution that took it,
  and a switch suspends it with that thread.
- **Exceptions re-execute, advance, divert** (fixups, emulation) **or are rewritten** by a signal.
- **Async interrupts** land at any instruction boundary.
- **Across CPUs there is no total order.** Only per-thread order, coherence, and synchronisation edges
  are real.

`[R5 §1]`

**INTENT.** `[§3.6]`
- **Identity is content-at-vaddr only.** No root, ASID or pid is ever an identity.
- **Synchronous kernel work is first-class.** It is kept in program order at its depth; a fault emits
  the prefix at the fault and the remainder as a continuation.
- **Async interrupts are excluded by default.**
- **Every record carries `(thread_id, asid)` and a `SYSTEM` bit.**
  - `thread_id` is a guest thread, never a vCPU.
  - The asid is a label.
- **KPTI off is canonical.**
- **Every MIPS model is valid.**

**CORRECTNESS.**
- **Identity is the content gate's verdict**, never a root, ASID or pid comparison.
- **`thread_id` is a guest thread.** It is never a vCPU.
- **Never a join of concurrently live threads.** Two threads under one id braid two programs into one strand. The consumer then
  gets false register dependencies, a wrong branch history and corrupted per-thread state. That is
  #137's 59,470 `tid=0` records `[R11 §1.2 F, §4.3]`. A split (one thread under two ids) costs a
  fresh REGFILE, a mapping decision, and the dependency edges across it. So the record never joins where the architecture tells
  threads apart. Where it does not, the tracer alerts loudly at the condition (E rule 3).
- **The async window belongs to the thread that was interrupted.** The interrupted thread's block is
  emitted at delivery, with the departure PC as its successor. The handler borrows that task's
  kernel stack `[R5 §1.4]`. If the handler switches tasks, the interrupted task resumes at its
  departure PC later, possibly on another CPU `[R5 §1.6]`; until the handler's return pops its frame,
  what runs on that task's kernel stack is still the handler. That tail is still the interrupt's work, not the task's, so the window is a
  frame on the task's nesting and is still open when the task returns.

**ACCURACY.**
- **Every record's context is the value at the instructions it covers**, taken at retirement or
  departure, never at emission. That covers `thread_id`, the `asid` label, `SYSTEM`, and
  `fault_depth`.
- **Depth is per guest thread.**
- **An excursion that ends without a matching return ends observably.** That includes a fixup,
  emulation, a signal, and nested-EXL.
- **An async interrupt that lands mid-block is a range split**, like a fault. The interrupted block's
  successor is its architectural resume point.
- **Program order is strict within a `thread_id`.** No global order is promised. Two concurrent
  threads never share a strand, except in the silent cases of E rule 3. Those with a detectable
  condition are alerted; the rest are stated bounds.
- **The content gate's "unreadable" is not "mismatch".** A debug read is not subject to PAN or SUM.
  `[R5 §3]`

**SHAPE.**
- **Per vCPU, a `ContextState`.** It holds the current thread, the asid label, the privilege, and the
  gated/not-gated verdict. It is updated by QEMU's synchronous events:
  - address-space commit;
  - thread-pointer commit, derived at the retirement of the instruction that writes the per-thread
    register (02a E.3);
  - exception entry (user mode: signal queueing and delivery);
  - exception return;
  - async delivery.
- **Per strand, a `ThreadState`.** It holds the nesting stack (pushed on exception entry by cause, and
  popped by the nesting rule below), whether its initial register file has been emitted in each
  segment, and its end status.
- **The content gate:**
  - At every committed address-space change it re-reads the latched marker bytes through the live
    context, except a MIPS EntryHi write, which is taken as below. The read runs on the owning vCPU's
    thread.
  - A context that delivered the marker bytes at translation is admitted at translation.
  - Scope: every address space mapping the latched bytes. That includes concurrent instances,
    successors, fork children, and kernel code in a gated space, including kernel threads running on a gated address space,
    traced as their own thread.
  - The marker-page residency contract stands (mlock). Software-TLB MIPS needs no refusal, and "a
    marker page evicted from the TLB gates the context off until the next event", which "IS the
    design" `[ruling 3', 2026-10-28, memory project_rulings_2026_10_28:56][memory
    project_latch_reduction decision 5]`.
  - **An unreadable refresh gates the context off,** and counts in the residency witness (J). The
    bytes cannot be shown to be there, and a process that does not map the marker vaddr reads exactly
    so; carrying the prior verdict across it would trace a foreign process. The next event re-reads:
    the next committed address-space change, a MIPS CP0 TLB write in that context (`tlbwi`, `tlbwr`,
    02a E.4), or translate-time admission.
  - **A MIPS EntryHi write is not always a switch:** TLB maintenance rewrites it transiently `[R5 G6]`.
    So the label and verdict are taken when the new ASID next governs execution: the next fetch from a
    mapped segment, or the return to user. Until then the verdict in force is the one the running
    thread already had.
- **The async-exclusion window, a frame on the interrupted thread's nesting.**
  - It opens at async delivery. The interrupted block is emitted then, at its observed extent, with
    the departure PC as successor.
  - It closes at the exception return that pops that frame (02a E.2).
  - A context switch inside the handler suspends it. When the thread is switched back in, the rest of
    its handler stays excluded until that return. No PC, thread-pointer or root comparison is made.
  - A window abandoned without its popping return (the thread never resumes, or an OS discards the
    frame) leaves the interrupted block's successor `UNRESOLVED`, and the frame ends with the strand.
- **`interrupts=1`** traces the async window instead of excluding it: the handler's records belong
  to the interrupted thread, one frame deeper, and follow its departure record (E.9).
- **`faults=0`** excludes synchronous handlers the way the async window is excluded, from the entry
  to the return that pops its frame, with the excluded instructions counted and a REGFILE at the
  close.
- **Context records:** THREAD_SWITCH, ASID_SWITCH (the label on first sighting), REGFILE, THREAD_END,
  and DEVIO START/STOP (`devio=1`).
  - **REGFILE** carries a thread's initial registers at its first appearance in a segment. It is
    also emitted wherever a strand's registers change with no retiring instruction of its own to
    carry the destination values: user-mode signal delivery and `sigreturn`; the return that closes
    an excluded window, async or (under `faults=0`) synchronous; and a MIPS MT peer's `mttgpr` or
    `mttc0` into this VPE on the correct path. There it carries the registers whose value differs from the strand's last
    recorded state. Source values are reconstructed from REGFILE plus destination values, which
    loses nothing only if every write is observed `[R7 §3.6]`.
  - **The owner is the thread whose store published the request**: for virtio, the store that wrote
    the element's avail-ring slot entry in a split ring, or the descriptor's avail flag in a packed
    ring; for IDE/AHCI, the command write. A slot entry is written once per element and reused only
    after the pop, so its writer is unique, under batching too. QEMU states the ring range and the
    consumed slot (02a E.8), and the plugin matches them against the stores it already sees. That
    holds with or without a doorbell, and under notification suppression. Stores from ungated
    contexts are not delivered, so a request no delivered store published is `UNRESOLVED`.
  - Golden's positional fallback, `attr=pos`, is "a guess otherwise" by its own documentation
    `[docs quickstart.rst:979-992]`. It is not carried, and neither is golden's `ioeventfd=off` /
    no-iothread recipe, which existed only because golden saw requests on one QEMU path.
- **Thread identity, from architectural state only.** The standing rulings are:
  - "use the ISA way of identifying each thread. Do not rely on fungible signals or OS-specific
    interpretation" `[ruling 2026-08-06]`;
  - the thread pointer and the rev-3 endpoint design are "the previously established means" `[ruling
    2026-08-21][DB:thread_identity_note.md]`;
  - "If kernel code runs on a separate thread, then it should be treated as a separate thread. If it
    runs via taking over control of a thread, the thread id should not change" `[ruling 2026-07-30,
    memory project_handoff_2026_07_30]`, so a kworker is its own thread. Kernel work in a gated space,
    kworkers included, is traced `[ruling 2026-08-21]`; the 2026-09-24 session records the question as
    already ruled;
  - "If the OS (or the binary) does not identify threads via the arch regs, and we can't determine
    any other way to isolate a thread OS-agnostically, then we must alert loudly" `[ruling
    2026-08-18T01:05Z]`;
  - no Linux convention `[ruling 2026-11-02]`.

  Values are read value-blind and never interpreted. **Identity tracking runs for the whole run**,
  fast-forward included, so it is a function of guest execution only (02a E.3 states the
  fast-forward delivery). A segment assigns its own wire ids and decides when each strand's REGFILE is
  emitted, so every segment stays stand-alone.

  **The key.** A thread is named by `(v, root)`.
  - **The thread pointer *v*.** It is the psABI's register for the process's mode, read at the OS's
    privilege, never at firmware privilege (riscv M-mode's `mscratch` swap is OpenSBI's per-hart
    value):
    - x86: FS base for a 64-bit process. For a 32-bit compat process, the **user** GS base wherever
      it lives: GS base while not swapped, the `KERNEL_GS_BASE` shadow while swapped. SWAPGS moves it
      and never writes it, so a SWAPGS is no thread-pointer write. A `mov gs`, a `wrmsr
      KERNEL_GS_BASE` or a `wrgsbase` that changes it is a write.
    - aarch64 `TPIDR_EL0` for a 64-bit process, and `TPIDRURO` (`TPIDRRO_EL0`) for an AArch32 compat
      process; riscv `x4`; MIPS `UserLocal`.
  - **The root** is the translation base without ASID or PCID bits: x86 CR3 masked, aarch64 TTBR0
    BADDR, riscv `satp.PPN`, MIPS `PWBase` where an HTW exists. It is sampled at the user endpoints.
    It only tells threads apart; what is traced is decided by the content gate alone (§6).
  - **MIPS without HTW** (malta's 24Kf and 34Kf; among QEMU's 32-bit models only the P5600 has one)
    has no translation base; CP0 Context holds no page-table base on the 24K/34K `[memory
    project_handoff_prepush]`. What the architecture uses to tell concurrently live address spaces
    apart is the EntryHi ASID (MMID where present), the tag the TLB matches on. So that is the root
    there, sampled at the user endpoints. Using it is owed to the maintainer against the records that
    call narrow-ASID identity a non-concept (§6). An ASID can change under a live thread (rollover, or
    per-CPU assignment at migration), which splits it: a counted split class, the error E prefers to a
    join. A driven mipsel rollover run measured 17 rollovers per run `[memory
    project_handoff_2026_07_30:156]`.
  - **Degeneracy belongs to the key.** A key is degenerate if its value is 0, or once either of two
    things is observed:
    - a provable join on a strand that key named (rule 3);
    - two open entries from user under one key, at different user SPs, both resumed.

    A degenerate key names no thread at any privilege and never binds.
  - **Where the key is degenerate,** a thread at user privilege is named by its **exact user SP at the
    endpoints**. An entry from user at SP *s* is resumed by the later return to user at *s*, within
    the same root. An open entry closes at the next entry from user at the same SP and root.
    Kernel-interior SP is never a signal.

  Four rules:
  1. **User privilege.** The key names the thread. A user-privilege write of the thread pointer
     rebinds the current thread to the new value: no kernel was entered, so no thread switched.
     **Binding.** The key observed at a return to user is bound to the thread that return resumes; a
     fresh strand's return to user, under a key bound to no thread, mints a new thread.
  2. **Kernel privilege.**
     - **Entry.** A span opened by T's entry from user is T's.
     - **Every kernel-privilege write that changes the thread pointer** re-names the strand, looking
       the new value up under the root at that instant:
       - a value bound to a thread names that thread;
       - an unbound or degenerate value starts a fresh strand: a split, never a join. A change to 0
         is switch evidence like any other: "a write of 0 is still a switch"
         `[DB:thread_identity_note.md]`. A kernel thread with a zero thread pointer is therefore its
         own strand, never the thread it displaced.

       The instant root is only a lookup key and never re-keys the current strand. An OS that writes
       the thread pointer before the root misses the lookup, and that too is a split.
     - **A write that leaves the value unchanged is not switch evidence,** on every ISA. Comparing
       the new value with the old interprets neither. It covers a riscv frame restore of `x4` at a
       kernel-to-kernel return, which reloads the value the register already holds.
     - **riscv's trap-entry swap is not switch evidence.** The privileged spec describes `sscratch`
       as "dedicated for use by the supervisor", and "at the beginning of a trap handler, software
       normally uses a CSRRW instruction to swap `sscratch` with an integer register" `[R11 §3.3,
       quoting riscv-isa-manual supervisor.adoc]`. It names no register. A write of `x4` whose source is
       `sscratch` (that swap, and its re-read) moves a value into the handler and names nothing, so
       the span stays the entering thread's: the kernel taking over a thread does not change its id
       `[ruling 2026-07-30]`. Which helper call reads `sscratch` is a constant argument of the CSR
       helper, so the source is named by that helper's T.2 row, with T.1's ops. No kernel value is
       ever bound to a thread on any ISA, so nothing depends on what an OS keeps in `x4` or
       `sscratch` `[01 §4a: task-derived identity is dead]`. A changing thread-pointer write by any
       other instruction at kernel privilege (a context switch's load) is switch evidence as above.
     - **Return.** A return to user names the thread it resumes. Where an open entry at the same SP and
       root exists, that entry wins. On riscv the frame restore of `x4` before `sret` to user writes
       the user value: a bound value names its thread, and a TLS-less process's degenerate value
       starts a fresh strand for the instructions from the restore to the return.
     - **Departures from rev-3** are listed in §6.
     - **An unmatched return.** Under a degenerate key, a return to user whose SP matches no open
       entry (a signal handler's frame, for one) starts a fresh strand. Under a bound key it is
       counted.
     - **Splits are counted by class, each with its instruction count:** an unbound kernel value; a
       degenerate kernel value; a return-path restore of a degenerate value; a kernel thread whose
       value is unbound or degenerate; a constant kernel root (aarch64 software PAN); an unmatched
       return; and, on MIPS without HTW, an ASID change of a live thread. A fresh strand ends at the
       return, and its frames end with it.
     - **A REGFILE** is emitted at any return to user whose SP matches no open entry of the thread it
       names, so a thread reached by clone, exec or a reused value never has its source values
       reconstructed from another program's registers.
  3. **One join class, reported loudly.** A **provable join** is either:
     - a return to user that resumes a thread other than the one the current strand was attributed
       to, by entry or by a bound value;
     - one strand live on two vCPUs at once.

     A fresh strand claims no one, so its return is never a join. Each join is counted once, reported
     in the statistics with one stderr line per segment, and flagged in the segment end record:
     the ruled alert `[ruling 2026-08-18T01:05Z]`. The architecturally silent cases, each a stated
     bound:
     - a switch whose thread-pointer write leaves the value unchanged (two threads with one value,
       such as two TLS-less threads or two kernel threads at 0), or that writes none (an OS that skips
       an equal value; a MIPS core without UserLocal);
     - a vfork child, whose user and kernel records stay under the parent until `_exit`, or until
       `exec`, whose return to user under the new root matches no open entry and starts a fresh
       strand. Nothing architectural marks the shared span; it is owed to the maintainer (§6);
     - on MIPS without HTW, two processes under one ASID: after rollover, or at once on two CPUs,
       since the ASID is a per-TLB tag; and a guest that runs every process under one ASID, which no
       architectural event shows;
     - a reused value, stack or TLS block: the new thread continues the old id (a sequential join,
       below), and can look live on two vCPUs while the old thread's last kernel tail still runs (a
       false join).

     A silent switch does not always end in a provable join. #137's shape is a TLS-less process plus
     a kernel thread on its root: the kernel thread never returns to user, so nothing ever proves the
     join `[DB:continuity_identity_plan.md §0][R11 §1.2 F]`. So the alert fires **at the condition,
     not at the proof**, as the ruling requires; rev-3's own words are "Silent stand-down is the #137
     bug and is dead" `[DB:thread_identity_note.md]`:
     - a gated thread whose thread pointer is degenerate at a user endpoint. The user SP separates
       such threads at user privilege, but after an in-kernel switch between two of them no
       changing write is seen, so their kernel spans can braid; the condition is that exposure;
     - a CPU model with no per-thread register (MIPS without Config3.ULRI), reported once at install.
       QEMU's malta default, the 24Kf, has no ULRI, so a default mipsel guest is always in this
       class.

     Each such report gives one stderr line per segment, a statistics counter, the segment-end flag, and
     a count of kernel instructions recorded under a degenerate value. Tracing continues, per the
     kworker ruling.
  4. **Identity comes from the correct path only.** Thread-pointer commits, endpoint SPs, bindings and
     demotions come from correct-path retirements and events. A wrong-path thread-pointer write is
     renamed state and changes no identity. The wrong path's SPs exist only on the wrong path, and must
     never establish anything `[DB:continuity_identity_plan.md:511-517]`.

  **Nesting.** At user privilege the depth is 0, by architecture.
  - A return to user empties the stack of the thread it resumes, and leaves every other strand's
    stack untouched.
  - A return that stays at kernel privilege resumes the thread on that kernel stack, which is the
    current strand, and pops that strand's top frame from its own stack. It never pops another
    strand's frame: when the current strand has none (a fresh strand), the return is recorded as
    having no frame open (02a E.2), and a frame on the thread whose frame was on top stays until that
    thread's own return pops it.
  - A fresh strand has no entry, so its `fault_depth` is `ABSENT` until its return.
  - **Firmware work** is derived from QEMU's own entry and return events. A synchronous entry into
    firmware from a traced context (a riscv `ecall` from S-mode to M-mode, an aarch64 `smc` to EL3)
    is an E.1 entry that creates a return context, and its `mret`/`eret` back is its E.2 return: the
    work is traced as that strand's work, one frame deeper, with its privilege in the record. x86 SMM
    is entered only by an SMI, which is async (02a E.1), so it is excluded with the async window, and
    `rsm` is its exception return (02a E.2). The thread pointer is never read at firmware privilege
    (the key). Records executed with translation off carry the physical label, never the process's
    asid, so a consumer never keys a physical address under it. Whether synchronous firmware work is
    traced as the strand's or excluded is owed to the maintainer (§6).
  - When a thread whose async window is open is resumed into a fresh or silent strand, its handler
    tail can run outside the window. Those instructions are counted as "async tail traced" (J).

  **The wire.** Each tracer strand gets its own wire `thread_id` in the segment, so two strands never
  share an id. Order is strict within `thread_id`. The asid is a carried label: the real ASID where the
  ISA has one, and the masked root where it has none (x86 CR3, since TCG advertises no PCID `[src
  target/i386/tcg/tcg-cpu.c:127-141]`). A consumer keys memory by `(asid, vaddr)`. The label is in no
  identity key, except on MIPS without HTW, where the ASID is also the strand key's root (above). A
  fresh strand or a kernel thread has no user endpoint, so its key carries no root.

  **Thread end** is not architecturally observable in system mode. A value reused by a later thread
  in the same root continues the old id: a sequential join, stated as a bound `[R11 H10]`. It is
  sequential, not concurrent, so it is no join of concurrently live threads. The binding table's
  size is reported per segment and measured in Layer 3 (§7). **User mode** uses `cpu_index` per
  `clone`, plus THREAD_END on reuse. **MIPS MT** is one TC per VPE.

  **The identity counters** (this one list is what J and the segment end record in H carry):
  provable joins; condition alerts by class, with their segment-end flag; kernel instructions recorded
  under a degenerate value; splits by rule 2's classes, with their instruction counts; unmatched
  returns under a bound key; async tail traced; and the binding table's size.

**QEMU NEEDS** (02a §E), all synchronous at the instant, with context sampled then:
- **Exception entry with cause class** (re-execute, advance or async), handler PC, fault address,
  resume PC, the attempted access of a memory fault, and the user SP before any stack switch. Advance-past exceptions are included, and x86
  MCE is classed as async. In user mode: signal queueing and delivery (02a E.1).
- **Exception return with target, for every return.** That includes x86 real-mode `iret` and `rsm`,
  AArch32 `eret`, riscv `mnret`, MIPS `deret`, and user-mode `sigreturn`.
- **The thread-pointer commit,** derived from op exposure plus retirement. No new event (02a E.3).
- **Complete address-space-change coverage:** riscv `vsatp`, `hgatp` and V-mode transitions; MIPS
  `tlbr`, `tlbwi`, `tlbwr`, `mttc0` and MMID; aarch64 TTBR1, TCR.A1 and the EL2 regime writes, with the
  label reporting the real ASID.
- Debug reads through a context without PAN or SUM.
- Run-on-a-specific-vCPU.
- Devio ownership from the publishing store (02a E.8).

**EVIDENCE.**

*Kept:*
- marker windows;
- the gate refresh and translate-time admission;
- residency witnesses;
- `cst_attach`;
- the user-instruction clock;
- the refusals and terminators;
- `(tid,asid)` records with the opening declaration;
- per-thread REGFILE;
- THREAD_END;
- the SYSTEM bit;
- `faults=`, `interrupts=`, `fault_depth`;
- devio;
- `physaddr=1`;
- `async_run_on_vcpu`.

All from `[R5 §5.3]`. The migration warning (a traced process seen in user mode on more than one
vCPU) exposed the kernel-strand limits of golden's Linux fallbacks `[R5 §5.3]`. Migration is normal,
and what it exposed is carried by rule 3 (one strand live on two vCPUs at once) and the condition
alerts, so it is not carried.

*Lessons honored:*
- **L1 content-at-vaddr.** Root, ASID and pid identity failed through reuse, KPTI, PCID, rollover and
  fork. Reality is sometimes the hard-won answer `[ruling 2026-11-01 corollary]`.
- scope follows the bytes;
- the ASID is a label;
- KPTI is modelled by the consumer;
- markers replicate user mode;
- windowed-only system mode;
- sync is kept and async excluded;
- a kernel thread is its own thread;
- a per-vCPU fact is wrong for a per-thread concept;
- unreadable is not foreign.

All from `[R5 §5.1]`.

*Failures not repeated:*
- **Not fixed in golden:**
  - x86 MCE counted as a synchronous fault;
  - exception returns that never pop, and frames that never pop;
  - the aarch64 label being TTBR0 only.
- **#77** (riscv WP livelock): not reproducing, but not closed by mechanism; the wedge class stays
  open.
- **The riscv/mips interrupt-replay gap.** It is dissolved by construction (F, §3.4).

*Compensations not carried:*
- deferred-previous sealing, with its fault cases and successor substitution, emit-at-departure, the
  migration arrow, and suspend-or-seal;
- the plugin-side fault ledger, with dormant/live async levels, leaked-deeper sweeps, diversion
  retirement, and the depth clamp;
- async recovery at a pinned user TB, with tp/asid twin discriminators;
- label carry, with a last-gated-label root comparison;
- identity pending/commit slots, with the alias budget;
- per-vCPU `is_active` mirrors.

All from `[R5 §6]`.

**LAYER 3.**
- the `ContextState`/`ThreadState` transitions per event;
- the gate state machine;
- the async window;
- the record ordering of context records relative to invocations.

### F. Wrong path — *the fetch stream a misprediction would deliver*

**REALITY.**
- **What happens.** On a mispredict the frontend fetches and decodes down the wrong direction, and
  the back end may execute it speculatively. None of it retires.
  - Stores sit in the store queue and forward to younger loads. A write to a control register is
    likewise seen by younger reads of it. Only the effect waits for commit.
  - Loads from present pages read memory and forward from older stores.
  - A load from an absent or unreadable page produces **no architectural value**.
  - A store that would fault never executes: it writes nothing into the store buffer, it is marked
    as a faulting store, and a younger load of its bytes reads memory as it is. The consumer squashes
    its memory dependents `[memory project_handoff_prepush: "faulted store never executes, marked,
    consumer squashes memory-dependents — maintainer confirmed not a gap"]`.
  - MMIO loads are never performed speculatively.
  - Syscalls, traps, halts and exception returns are commit-time redirects. The frontend fetches past
    them.
- **Where fetch stops.** Inside a present, executable page the frontend decodes whatever bytes are
  there. It stops only when **the fetch would fault**. `[R4 §1]`

**INTENT.** `[§1][§3.5][§3.8][§4.7]`
- **The direction.** A single execution-resolved wrong-path direction, with **no predictor or BTB
  state**: "that would bake in microarchitectural mechanisms into the trace".
  `[ruling 2026-11-01T22:17]`
- **Exactly three stop reasons** `[ruling 2026-11-01T21:43]`:
  1. the budget;
  2. user mode: the fetch falls outside the process's executable mappings;
  3. system mode: the page fetched into is not a code page for that address space.

  Never the TLB, never the translation buffer, never a code-range constant.
- **Time and effect.** Zero guest time, and no architectural effect.
- **Content.** The same per-instruction content as the correct path.

**CORRECTNESS.**
- **Stop reasons 2 and 3 are answered from the mode's real mapping:**
  - user mode: the process's PROT_EXEC map;
  - system mode: the page tables at the fetching privilege;
  - translation off: the physical map and PMP.

  A fetch from a device region or from unbacked physical memory cannot be made without a bus read,
  so it produces no instruction and ends the walk with the system fetch-fault stop: an interim
  reading owed to the maintainer, since x86 with paging off reads open bus there and does not fault
  (§6, 02a W.2).
- **One criterion: would the fetch fault?** On a core with a hardware walker a TLB miss is not a fault.
  The walker services it speculatively and the fetch goes on, so the criterion is the address
  space's mappings, "which pages are code pages, effectively which would 'fault'", never the TLB
  `[ruling 2026-11-01T21:43]`.
  - On MIPS the core's segment configuration and the privilege decide first. In a mapped segment, a
    core with a hardware walker (HTW) has its page tables walked; on a core without one (malta's 24Kf
    and 34Kf) a miss in the CP0 TLB traps to the OS's refill handler, so it would fault, and the CP0
    TLB is the criterion `[ruling 2026-11-02]` (02a W.2).
- **The direction is execution-resolved** (Directions, below). For an indirect branch, the most common
  *wrong* target is an alternative the program itself has executed, not a guess `[ruling 2026-11-02]`.
- **Undecodable bytes are an instruction QEMU decodes as illegal.** They are recorded as ILLEGAL,
  with a length.
  - Where the architecture defines the length, that is the length (02a T.12).
  - Where it defines none (some x86 byte sequences), the length is the one QEMU's decoder consumed
    before raising, and it is recorded as QEMU's. It is the emulator's own delimitation: the same one
    that would decide where the next instruction starts if execution continued. So the walk continues
    from a stated fall-through, not a guessed one.

  Decoding a wrong path outside code is best-effort by nature `[§3.5]`.

**ACCURACY.**
- **The fetch check covers every byte fetched**, including page 2 of a straddling instruction.
- **A fetch that would fault produces no instruction.** Placeholder bytes are never instruction bytes.
- **Fetched instructions are always recorded.** Instructions fetched inside the budget before a stop
  are recorded, and nothing is attributed past the budget.
- **Forward progress is guaranteed by the budget.** Every step either charges at least one budget unit
  or stops. A skipped faulting instruction, each REP iteration and each MOPS unit each charge one. So
  the walk always ends, with no guard.
- **Wrong-path values are never fabricated.** A value or direction derived from an unobserved input is
  marked.
- **The entry state is per delay-slot class** (below).

**SHAPE.**
- **Launch.** The **correct-path** retirement (D) of a branch with a wrong side requests an
  excursion, and so does an unconditional commit-time redirect (below). A chain is attached at its
  instruction's retirement. A taken MIPS branch-likely and a commit-time redirect request their
  excursions before they retire, because their entry state precedes them (D); if the instruction
  does not retire, its chain is discarded and counted, as a real squash discards it, and a
  re-execution requests it again from the same state. Wrong-path branches never launch nested
  excursions `[qs]`. QEMU runs the excursion immediately after the correct-path TB returns, before
  interrupt or exception handling. The TB that carries the request is made to exit there; no
  correct-path host code is live (02a W.4).
- **Entry state and start PC, per delay-slot class:**

  | Class | Entry state | Start PC |
  | --- | --- | --- |
  | No delay slot | just after the branch retired | the other side |
  | MIPS delay slot | after the slot, which executes on both sides | the other side |
  | Branch-likely, correct path taken (slot executed) | after the branch and **before** the slot, because the not-taken side annuls it | branch + 8 |
  | Branch-likely, correct path not taken (slot annulled) | after the branch | the slot, then the taken target |
  | Unconditional commit-time redirect | **before** it executes, with the redirect not performed | its fall-through |

  R6 compact branches and forbidden slots are out of scope with R6 `[§3.6]`.

  The states "before the slot" and "before the redirect" exist because the translator is made to
  end the TB between a branch-likely and its slot, and before every unconditional commit-time
  redirect, whatever the settings, so the setting changes no correct-path structure `[R8 §2.2,
  ruling 2026-07-29]` (02a T.8). The excursion request rides that TB's exit arm, and the excursion
  launches when the TB returns, before the slot or the redirect has run (02a T.8, R.1, W.4). The TB
  break moves no true-BB boundary, because blocks are assembled across translations (C).
- **Directions.** Each case is derived from how a real frontend comes to fetch the wrong stream. The
  trace holds no predictor or BTB state `[ruling 2026-11-01T22:17]`. It records the single stream a
  mispredict of that kind would deliver, chosen from facts of the execution.

  | Correct path | How a frontend mispredicts it | Wrong path |
  | --- | --- | --- |
  | A conditional branch fell through | it predicted taken | the taken side's static target (T.7) |
  | A conditional branch was taken | it predicted not taken | the fall-through |
  | A direct jump or direct call was taken | its direction cannot be wrong. The only mispredict is a BTB miss: the frontend did not know a branch was there and fetched on sequentially | the fall-through `[ruling 2026-11-02: "It replicates a BTB miss which is the only way a call would be mispredicted"]` |
  | An indirect jump, indirect call or return went to target *t* | the target was predicted wrong | the **most common *wrong* target**: the target this branch has gone to most often on the correct path, other than *t* `[ruling 2026-11-02]` |
  | An unconditional commit-time redirect (a system-mode syscall, `svc`, `ecall`, `int n`, `break`, or an exception return: `eret`, `sret`, `mret`, `iret`, `sysret`, `sysexit`, `deret`, `mnret`) | none: it is not BTB-redirectable, so the frontend fetches past it sequentially until commit redirects | the fall-through, bounded by `wpdepth` `[§3.5][ruling 2026-09-25, memory project_wp_fault_continue_policy:36-41]` |

  Weighed for every case:
  - **REALITY.** Each row is the stream the frontend really fetches for that kind of mispredict.
  - **INTENT.** One execution-resolved direction, with no predictor state `[§3.5]`.
  - **CORRECTNESS.** The wrong stream is code the program can really reach from that point: the
    other static side, the sequential bytes, or a target the program itself executed. "Choosing no
    wrong path is worse" than the most common target `[ruling 2026-11-02]`.
  - **ACCURACY.** The choice depends only on recorded correct-path facts, never on the wrong path.

  **The target history.**
  - **What it is.** The correct-path targets of each indirect branch, with a count and a recency.
    Only correct-path observations feed it.
  - **Key.** It is keyed by the branch's code identity, its template content key and position, never
    by a bare PC. The same VA in two address spaces is two branches (C).
  - **Exact counts, no capacity.** Every distinct correct-path target of the branch is counted, with
    no per-branch capacity and no eviction. A fixed capacity with a replacement policy is predictor
    state: the choice would change with that capacity and policy, which 01 rules out ("no branch
    predictor, no BTB, no replacement policy") `[01 §1][R4 §3.1, §7.7]`. A tie goes to the most
    recent target. The memory is bounded by the segment's distinct (branch, target) pairs, which are
    reported per segment. Golden's table holds 16 per branch `[src champsim_tracer.h:1365]`.
  - **Fewer than two distinct targets.** With fewer than two distinct targets observed, the wrong path
    is the fall-through: a branch that has only ever gone one way is mispredicted only by a BTB miss.
    If the fall-through equals *t* too, there is no excursion.
  - **Lifetime.** The history belongs to the segment. It is reset at segment open, so a SimPoint trace
    never depends on an earlier region. That fixes golden bug F15 `[R6 §3.3]`. The `wpprune` counts
    have the same lifetime. Overlapping segments are handled in A.

  Golden computes these directions with these bounds `[src champsim_tracer.cc:7019-7097][src
  champsim_tracer_branch_history.cc:20-150]`, except the target capacity and the commit-time row.
  Golden launches past a correct-path syscall-class terminator from its **post**-redirect state
  (`resolve_wrong_target` returns the fall-through for every taken non-indirect terminator `[src
  champsim_tracer.cc:7064-7078]`), and types a correct-path exception return as a return, under the
  target-history rule. **This departs from golden:** the entry state is the pre-execution state, the
  rule the wrong path applies to its own redirects (below), and an exception return is a commit-time
  redirect, never a predicted return `[R1 §3 item 9]`. R4 §3.1 reads golden otherwise, and is wrong
  there. Golden's `reference.rst` direct-call sentence is a stale doc (§6).

  **No excursion** is launched when:
  - the edge is coincident, so both sides fetch the same stream;
  - the instruction is a conditional trap, which is a compare and not a branch `[git:5bf597d751]`,
    whether or not it fires;
  - the wrong side would be the stream actually taken, for example a fall-through equal to the
    actual target. In user mode a syscall's successor is its fall-through, so no excursion runs
    there;
  - the record is a REP or MOPS iteration, or its exit. The frontend fetches the instruction once.
    Its iterations are issued from the count register by the back end (the string microcode, or the
    MOPS sequence's own iteration), not by fetch. The self-loop is how the iterations are rendered
    (§3.2), not a fetch decision.
- **A fetched prefix is never dropped.** A wrong-path MIPS branch whose slot cannot be fetched is
  recorded as a partial extent ending at the branch, with the fetch-fault stop reason: "No stop drops a fetched prefix" `[R4 §7]`.
- **Steps.** QEMU executes the excursion one contained step at a time. Each step returns a
  **structured outcome**:
  - instructions retired;
  - the raising instruction and its class: fetch fault (R2/R3), a commit-time redirect (syscall,
    trap, halt, exception return, `vmrun`, `rsm`), an execution fault, or none;
  - the architectural next PC.

  WP retirements and accesses are delivered exactly as on the correct path (D), flagged as wrong path.
- **Budget.** The engine charges one budget unit per retired WP instruction, which includes each REP
  iteration and each MOPS unit. The walk ends at exactly one of the three reasons, and **that reason
  is recorded** on the chain.
- **Commit-time redirects are never performed.** The walk continues at the architectural
  fall-through, and the instruction is marked.
- **Values.**
  - An absent or unreadable-page load is recorded with its address and size, value `ABSENT`
    ("would fault").
  - Every other read follows §3.4's list: memory forwarded from older wrong-path stores, registers
    in place, time at the bracket's open, and device, device-held, side-effecting and entropy reads
    (RDRAND, RNDR, IRG, riscv `seed`) `ABSENT`.
  - The destinations of a syscall, and of an instruction whose fault QEMU raises (an undefined
    instruction, a divide fault), are `NOT-PRODUCED`, and the walk continues at its fall-through.
  - **A faulting data load continues.** QEMU writes its destination with an internal deterministic
    placeholder, keyed on the guest address and not zero, so younger instructions run and it biases
    no branch; the walk must not stop, since stopping under-modelled about 8% of pollution `[R4
    §3.3][memory project_wp_fault_continue_policy]`. The load's recorded value is `ABSENT`, and
    everything derived from it is `TAINTED`. **The placeholder is never serialized as observed.**
  - The engine propagates **taint** over each instruction's own dataflow (destination ← sources;
    stored data → store-buffer bytes → later loads). Every value derived from an unobserved input is
    `TAINTED`, and so is every branch direction resolved on such a value.
- **Content.** WP-fetched content gets its own template if its bytes differ (C). First-seen WP
  templates enter the dictionary. A WP read never mutates CP-persistent state.
- **Tester (c).** WP chain deltas are based on CP state at the branch plus template initial values.
  WP state does not persist across chains (§3.3).
- **`wpprune`** (opt-in, default 0) stays as a cost knob that omits coverage and changes no fact. Its
  counts are per segment.

**Containment** is §3.4's three rules: the CPU is closed for the excursion, a wrong-path write is
made and its effect is not, and the snapshot restores all architectural CPU state.
- Memory writes go through **one host-independent sandbox route**: the store buffer with forwarding,
  the atomic shadow, every host-pointer helper gated, and tag memory.
- The excursion is one bracket, and the CPU is closed to every other agent for it (02a W.16).

**QEMU NEEDS** (02a §W):
- the contained speculative session and its step with a structured outcome;
- the launch immediately after the correct-path TB returns, before interrupt handling (02a W.4);
- the TB break before every unconditional commit-time redirect and between a branch-likely and its
  slot (02a T.8);
- the fetchability query;
- WP retirement and access delivery;
- the commit-time-effect gates, including exception-return gates (missing today);
- one sandbox route for memory;
- per-unit REP/MOPS stepping on the WP. That means a dedicated one-iteration translation meaning,
  never the borrowed gdb `CF_SINGLE_STEP`, and MOPS helpers that yield per unit instead of the
  256-byte clamp;
- WP translation of at most the remaining budget;
- wrong-path translations cached in the shared code cache under their own cflags bit, with a reserve
  reserved atomically at launch (02a W.9, W.13);
- the lock order (02a W.14);
- the one-bracket excursion with the CPU closed, instrument time excluded, and zero cost to every
  guest budget (02a W.16, Tm.1, Tm.3).

**EVIDENCE.**

*Kept:*
- the indirect target history (most common wrong target), now per segment;
- `wp`, `wpdepth` (default 64, >0), `wpprune`, `wp_memdata`, `wp_regdata`;
- WP chains;
- WP branch outcomes;
- first-seen WP templates;
- WP profile counters;
- WP synthetic EA;
- the stats witnesses ("WP host syscalls blocked" must be 0);
- the validator WP checks;
- gem5 as the WP content arbiter, per instruction and never on the stream `[ruling 2026-10-29]`.

All from `[R4 §5.4]`; the target history is `[R4 §3.1]` and gem5's role `[R4 §5.2]`.

*Lessons honored:*
- back-end faults never stop a wrong path `[ruling 2026-07-12]`;
- commit-time redirects fall through `[ruling 2026-09-25]`;
- a cold QEMU TLB is not a fetch fault `[git:ab762d639c]`;
- zero time, and a WP-only stall is a containment defect: a restore, or an interposition on another
  agent `[memory project_livelock_theory_ledger:2077-2080]`;
- never flush the TLB at excursion end;
- WP content is load-invariant;
- the CP-only target pool;
- every host-pointer helper is a containment obligation;
- WP REP shape bugs are invisible to CP references.

*Failures not repeated* `[R4 §5.1-5.2][R9b §6.2]`. **Not fixed in golden:**
- the WP loop dedup and refund;
- the WP MOPS 256-byte clamp, which fabricates WP register results and truncates the access stream
  `[src target/arm/tcg/helper-a64.c:1843,1892,1914]`;
- the borrowed `CF_SINGLE_STEP`;
- placeholder-byte instruction fetch (latent in golden, C);
- the poison stop;
- the no-progress guard (it truncates real spin loops);
- the REP overrun nudge (it fabricates control flow);
- the nop-slide cap (it drops fetched content);
- the domain-cross VA proxy;
- the paging-off gate;
- the code-buffer cut;
- the store soft budget;
- dropping the in-flight prefix at stops;
- silent bails `[ledger #47]`;
- fault blocks attributed past the budget;
- fragment-tail register reads after the whole step;
- the exception returns not gated;
- WP store-forwarding holes D1/D2;
- an RNG read returning a constant 0;
- aarch64 wrong-path reads of every `ARM_CP_IO` register (CNTVCT, CNTV_CTL, CNTV_CVAL, ICC_*)
  returning a fabricated 0 in both modes `[R10 §8.2]`;
- x86 wrong-path port-I/O, x2APIC-MSR and MMIO reads returning 0 instead of an unresolved value
  `[R10 §3 item 1, §8.2]`.

*Compensations not carried:*
- nested-in-callback support (re-runs on a flush, kick deferral, slice save/restore). The code
  reserve is kept, but sized by construction (02a W.13). The excursion's BQL hold is not a
  compensation: it is the closed CPU (§3.4);
- outcome inference (post-PC matching, `pc+len`, side-counter causes);
- the poison family;
- forward-progress guards;
- block-atomic run-on past the budget with its caps;
- dedup and refund;
- the MOPS clamp;
- the privilege-domain check;
- the paging-off gate;
- different WP cflags beyond containment.

All from `[R4 §6][R9b §7]`.

**LAYER 3.**
- the excursion state machine;
- the taint propagation rules;
- the structured-outcome record;
- the budget accounting at TB granularity, with translate-at-most-remaining;
- the measured cost of launching after the TB returns.

### G. Never-executed coverage

**REALITY.** A frontend that models fetch from the binary needs the decoded shape of code the program
never retired. One example is the untaken side of a branch inside a wrong path.

**INTENT.** Templates that "NEVER execute on either side" are legitimate, "so that consumers can use
techniques like trace-inferred wrong-path" `[ruling 2026-10-16]`.

**CORRECTNESS.** Such a template comes only from QEMU's own decode, in the decode mode the target
would execute in. A second decoder never supplies it.

**ACCURACY.**
- It is minted only where the fetch would succeed.
- It carries no dynamic values: its slots are declared unobserved.
- Translate-on-demand is decode-only and uses no code buffer, so it never declines, and what G mints
  never depends on host code size or `-tb-size` (02a T.5).

**SHAPE.**
- **Options:** `static_templates=0|1` (default 0) and `static_depth=N` (default 4). They walk alternate
  successors through translate-on-demand into the same dictionary (C).
- **Bound:** a per-segment budget, with counters (checks, mints, depth mints, unmapped skips, budget
  hits).
- **Wire flag:** none. These templates are ordinary dictionary entries with zero executions. They
  take ids from their own range and never count toward the retire bound (C), so the body is
  byte-identical with the option on or off and only the templates differ, as golden documents
  `[docs architecture.rst:1613-1615]`. That is setting invariance: "No tracer or qemu setting should
  leak to the structure of the trace" `[R8 §2.2]`.

**QEMU NEEDS.** Translate-on-demand and the fetchability query, both from a callback, in a stated
mode (02a §T.5, §W.2).

**EVIDENCE.**
- The depth knee measured at 4 `[git:54374acde6]`.
- Golden's separate alternate store is not carried; only its id range is kept (C).

### H. The record model

**REALITY / consumer.** A simulator reads commit-order streams. The dominant pattern is sequential
correct-path replay in bounded memory. Others are:
- correct path plus wrong path on demand at mispredicts, about 1 branch in 20;
- skipping to the warm-up boundary;
- per-strand filtering;
- column scans for analysis.

Scale is hundreds of GiB, and the wrong path is about 13–15× the correct-path blocks at depth 64.
`[R7 §1]`

**INTENT.** `[§3.2][§3.9][§3.11][§3.12][§4.6][§4.7]`
- The information of the purpose statement.
- Never serialize an unobserved value.
- Lose nothing.
- Stream to disk.
- Rate and size are part of correctness.

**CORRECTNESS.** The record carries the facts of the purpose statement, and only facts that were
observed. The consumer's own policy is never baked in, so a partial write carries its extent and not
a merge.

**ACCURACY.**
- **"Absent" must be expressible for every fact that can be unobserved.** Under delta persistence an
  omission means "unchanged", so today each unobservable fact grew its own flag or convention:
  `BRANCH_UNRESOLVED`, the `data_size=0` value, ppage 0 meaning unseen, and range-based outcome
  reading. `[R7 §6.2]`
- **Per-path capture gates are in the record.** `wp_memdata=0` must not decode as values.

**SHAPE.** **One typed record model is the only thing capture produces.** Backends encode it, and no
backend feeds anything back into capture.
- **The state of every fact.** Every fact has a first-class state:

  | State | Meaning |
  | --- | --- |
  | `OBSERVED(value)` | seen |
  | `ABSENT` | not observed |
  | `NOT-PRODUCED` | the instruction made no such result |
  | `UNRESOLVED` | the outcome was never observed |
  | `TAINTED(value)` | derived from an unobserved input |

- **Record kinds:**
  - **Segment header.** It holds:
    - the ISA and feature flags;
    - per-path capture flags (memory and register data, separately for CP and WP);
    - the window facts (`start_insn`, `warmup_insns`, `total_target_insns`, `simpoint_weight`). The
      warm-up boundary index depends on executed ranges and REP fan-out, so it is not known at open:
      it rides in the segment end record;
    - **`wpdepth` as a field**;
    - the guest clock configuration: virtual clock with agency, or `-icount` with its shift and sleep
      mode, and whether record/replay is on. It states whether the bytes are load-invariant by
      construction (`-icount` with replay, or no asynchronous host input) or subject to host speed
      through the guest's clock and host I/O (§3.6);
    - provenance (command, program, comment, datetime, target);
    - the encoding maps.

    It is known at open and written first.
  - **Template.** Static shape, declared slots, and initial observed values. It is written **before**
    its first reference, at the template's first execution or first mint (tester b).
  - **Template aggregate.** The profile (CP/WP execution counts, which count invocation records: a
    fault-split block counts each part, and each REP/MOPS iteration counts one `[R3 §3.5]`; per-target taken/not-taken counts,
    per-instruction memop counts, address span, access-pattern class, data-is-address bits) and the
    correct-path target pool. Written at segment end.
  - **Context records.** THREAD_SWITCH, ASID_SWITCH, REGFILE, THREAD_END, and DEVIO START/STOP.
  - **Invocation.** The template reference, the executed range, the fault depth, flags, per-instruction
    facts (accesses with their row, value, size, ordering class and physical page; destination values
    with their width and extent; METAFLAGS; dynamic lane masks), and the branch outcome (direction,
    and target as a displacement).
  - **WP chain**, attached to its CP invocation. Its blocks are like invocations and carry taint. The
    chain ends with the excursion's single stop reason (budget, user fetch fault, or system fetch
    fault). An empty chain means the first fetch would fault.
  - **Fault record.** The cause class and the attempted access of a faulting attempt.
  - **Segment end.** Counts, the warm-up boundary index, the **close reason**, the provable-join and condition-alert flags and
    the identity counters (E), and a truncation guard.
- **Order** is strict within a `thread_id`. Records carry a global production sequence, which
  is a witness and **not** a happens-before claim.

**EVIDENCE.**
- *Kept:* self-describing numeric domains; SMC-aware identity; executed ranges; strands; the REGFILE
  seed; branch outcomes on CP and WP; WP chains; the profile; DEVIO; physical-page families; width
  families; SimPoint fields; the truncation sentinel; the CP-only skip of WP. All from `[R7 §9.3]`.
- *Lessons honored:* streaming; the rate bar; keyed WP cost (§3.3); "block facts are field records,
  not framing" `[epoch 0x1E]`; displacement targets; decode streams and never maps; decoder state has
  a lifetime; text as an interchange format is a hazard; readers resolve numbering by name.
- *Failures not repeated:* all **not fixed in golden** `[R7 §9.2, §9.4]`:
  - a failed wide read-back decoded as value 0 / width 0;
  - a WP value under `wp_memdata=0` rendered as a value;
  - a stale WP physical page;
  - silent WP bails;
  - `WP_FIRST_TARGET_UNAVAIL`'s TLB-cold rationale. Its information survives as the "empty chain"
    case, derived from the three stops.

### I. Encoding backends, writer and container

**REALITY.** The information is fixed by the record model. Writing it efficiently is a solved
problem: maintained formats and libraries handle compression, columnar layout and random access.
Traces reach hundreds of GiB, and runs end abruptly.

**INTENT.** Tester (e): keep the encoding separable, and experiment with database files, "so we don't
need to optimize for size and read efficiency" `[ruling 2026-11-02T00:53]`. Streaming body
`[ruling 2026-09-25]`, rate bar `[ruling 2026-09-26]`, decode bounded `[§3.12]`.

**CORRECTNESS.** Every backend encodes the same record model losslessly, including every value state.
A backend never changes what the trace says.

**ACCURACY.**
- The body streams to disk as records are produced.
- Close cost is not proportional to trace size.
- An abrupt end leaves what was written readable, or says plainly that it does not.

**SHAPE.**
- **Backends sit behind a seam (tester e).** Two kinds are planned:
  - **The custom `.cst` backend.** It is retained because the existing consumers read it. It encodes
    keyed deltas against the last value at the same static instruction, which is where today's size
    comes from `[R7 §8.5]`. It carries a validity state on every cell, so `ABSENT` is native. It
    implements testers (a), (b) and (c) (§3.3). IFRAMEs are this backend's optional self-check
    (`iframe_rate`): a redundant absolute copy of the entry before it, which never updates the
    decoder's persistent state `[fmt §4.5][R7 §3.3]`, so they cannot be seek points. They re-encode
    observed values only; the validity state removes their register-synthesis role. Random access
    inside a compressed body is impossible `[R7 §4.1]`, so skipping to the warm-up boundary is a
    backend requirement Layer 3 states (§7). The FID layout puts the hottest
    per-entry facts lowest: branch direction and target, block range, flags and depth, then
    N_LOADS/N_STORES/METAFLAGS, then slot-0 families. Readers resolve FIDs by name, so renumbering is
    free for readers.
  - **Database/columnar candidates**, assessed by a **measured experiment**. The experiment decides which format the tracer writes by default; this document does not:
    SQLite; Parquet/Arrow; Arrow IPC stream; DuckDB.

    The experiment measures:
    - size, against keyed deltas;
    - encode rate, which must reach roughly 1.5M instructions/s through the encoder at 13× WP;
    - decode cost and RSS;
    - kill-robustness (formats that write a footer at close lose the file on an abrupt end unless
      they roll files);
    - Python readability;
    - the dependency weight inside a QEMU plugin `.so`.

    The deciding fact the experiment must answer is that columnar delta encodings delta *adjacent rows*,
    not *the same static instruction* `[R7 §8.5 item 1]`.
- **The asynchronous writer** decouples the vCPU thread from the sink, and blocks honestly on a slow
  sink. It is kept whatever the backend, for rate.
- **The container must not force a copy at close.**
  - The header is known at open and can be written first.
  - Templates stream before their first reference.
  - Aggregates come at the end.

  Today's ustar container needs each member's size up front. With per-member compression the size
  is unknown until close, so today the body is copied into the tar at close `[R7 §4.1]`. **Which
  container satisfies this** is a Layer 3 decision (§7). Candidates: a container with trailing
  sizes, separate files per member, or the database backend's own file.
- **`compress=`** is a per-member command, any codec, as today.
- **Decoder memory is bounded.** Template state has a lifetime: the template-retire record (C), so
  no liveness pre-pass is needed.

**EVIDENCE.**
- *Compensations not carried* `[R7 §10]`:
  - IFRAME register-snapshot synthesis and ppage backfill;
  - per-fact absent flags;
  - the decoder liveness pre-pass;
  - FID stability machinery (append-only blocks, LUTs, the 180 KiB map per segment, where a backend
    allows less);
  - the tar copy at close;
  - the header written last;
  - the dictionary held whole until close;
  - the no-op BitWriter.
- *Measured costs to keep beating* `[R7 §4.8, §9.4 PERF_NOTES]` (from different runs):
  - mcf 20M full: 672 MiB, 3:22;
  - the encoder is about 38% of the run;
  - the WP dominates (CP-only 4.4 s against 128 s full).

### J. Reports and witnesses

**REALITY.** A run's health is known only through instruments that can fire. A check with no subject
reports success without verifying anything `[R8 H21]`.

**INTENT.** No silent false success; prove every instrument can fire `[CLAUDE.md standards]`.

**CORRECTNESS.** Each witness measures the property it names, and nothing else.

**ACCURACY.**
- Counts are exact, never sampled.
- A "must be 0" witness is reported even when it is 0.
- Reports appear on the clock they describe.

**SHAPE.**
- **Per segment:** a statistics report, mirrored to `<base>.stats.log`.
- **Identity witnesses:** E's identity-counter list. Its provable-join and condition-alert flags also
  ride in the segment end record.
- **Identity validation** `[DB:thread_identity_note.md][DB:continuity_identity_plan.md]`: the
  multi-thread oracle on true-`clone` fixtures, glibc and `-nostdlib`, checking the thread-to-id
  bijection with falsifiers both ways; and a planted join (two threads forced under one key) that
  the provable-join counter must catch.
- **Where witnesses live.** A must-be-0 counter QEMU keeps is a shipped witness, reported through
  the plugin API. What the ledger forbids is hunt instrumentation in shipped source `[memory
  project_livelock_theory_ledger:131]`, so every planted control exists only in test builds.
- **Must-be-0 witnesses** that can fire (this is the list):
  - WP host syscalls blocked;
  - marker residency lost;
  - CP-content dependence on WP (C). It is measured where a difference can come only from
    containment: single-vCPU user mode with the pins, the time syscalls included (§3.6), and, in
    system mode, by **replaying one QEMU recording** with `wp=0` and with `wp=1` (02a Tm.9). Replay
    fixes every device and timer event.
  - chains attached to an instruction that did not retire (such a chain is discarded and counted, F);
  - unclassified reachable rules;
  - provenance gaps;
  - truncated stores beyond the sandbox cap;
  - declared against delivered counts and widths, per instruction: a delivered access, register or
    lane beyond what the template declared `[R1 F43]`, and its under-side sibling, a declared access
    that never arrives, with the encodings whose access the architecture can suppress excluded
    `[git:c9d01eb874][git:f49bd1c188]`;
  - an END that closes no window, a hard failure (A);
  - the time witnesses of §3.4 and 02a: VIRTUAL callbacks and interrupt-line changes inside a
    bracket (02a W.16), a VIRTUAL timer armed on a non-main-loop timerlist (02a W.16), CLKEQ on one
    vCPU (02a Tm.1), a request pending at a bracket's close with `u16.high` clear (02a W.4), an
    armed deadline changed by a status read (02a Tm.10), and the code-reservation overflow (02a
    W.13).
- **Measured, with a subject:**
  - the per-segment kernel-to-user instruction ratio, which shows an escaped wedge `[memory
    project_hang_class_never_closed]`;
  - the PAN one-in-sixteen debug-read re-measure `[R5 F5][ledger #400]`;
  - a fireable instrument for the MIPS MT peer-write rows (§5.2): a peer's `mttc0 Cause` and
    `mttgpr` into a VPE inside its excursion, with a planted write as control.
- **Measured, not must-be-0: peer timing under MTTCG** (owed, §6). `-smp ≥2` on the virtual clock,
  `wp=0` against `wp=64`, measuring peers' worst user stall in timer-period units and their
  interrupts per instruction, with a planted positive control.
- **Lifecycle lines on the right clock.**
- **A sidecar log** documented as what it carries: memop-overflow and REP-piece breadcrumbs. It is not
  "Capstone-flagged".
- **Diagnostics live in the plugin and in tests**, never in base QEMU's hot paths `[R9b §7 item 9]`.
- **A check with no subject must fail.**

### K. Offline consumers

**REALITY.** Simulators and analysis tools read traces after they are written. Comparison against
reference decoders happens offline, over recorded bytes `[§3.11]`.

**INTENT.** The decoder, audit and visualizer are ported tools, not dev tools `[ruling R-1016-D]`.
Validation is external `[§3.11]`.

**CORRECTNESS.** A tool reads exactly what the record model states, value states included. It never
reinterprets an absence as a value.

**ACCURACY.** Decoding streams, in bounded memory, and never maps the whole trace `[R7 L6]`.

**SHAPE.**
- `cst_decode`, `cst_audit` and `cst_visualize` are ported; they are not dev tools `[ruling
  R-1016-D]`.
- They read through one streaming reader API per backend.
- A reference to an id that is undefined, or retired and not re-sent, is refused loudly; golden once
  let dangling template references pass unflagged `[memory project_prepush_smp_fault_churn]`.
- `cst_audit`'s question becomes per-family or per-column size under the backend in use.
- **The validator reads records through a streaming, Python-readable reader**, which retires the
  legacy-text bridge: 27 lines per instruction, and a 487 GiB OOM `[R7 §4.8]`. Until that reader
  exists, `_cst_decode_runner.py` is kept in sync with `--format=legacy` (CLAUDE.md).
- **The referee** (Capstone, offline) scores QEMU's classification from a capture corpus; Capstone
  never reaches the wire. Every wire-changing step's acceptance compares the trace's decoded facts
  against the references (LLVM MC, XED, iced, Capstone) and its execution facts against PIN, Spike
  and gem5, over the changed populations; a broken reference is repaired, never accepted `[memory
  feedback_external_truth_standing_gate]`.
- **The external references** are Capstone, LLVM, PIN, Spike and gem5, each in its own role `[§3.11]`.
  The validation layer specifies them.

---

## 3. Cross-cutting decisions

### 3.1 The deferred structure — answered

**The maintainer's direction.** "the plugin doesn't immediately capture important details, and
instead must defer to the next translation block grabbed by QEMU. Clearly that causes issues, so a
rework to create new QEMU interfaces that make this easier should be assessed."
`[ruling 2026-11-02T00:53]`

**REALITY.** An instruction's results, outcome and extent exist the moment it retires. A real
machine never learns what one instruction did by waiting for the next.

**INTENT.** Values, outcomes and extents are recorded as observed, never guessed or stale
`[§3.5][§4.7]`. Change the interface where that simplifies the plugin side `[§4.5]`.

**CORRECTNESS.** The fact is attributed to the instruction that produced it, with its identity carried
along. It is never read later from a field another instruction may have rewritten.

**ACCURACY.** It is taken at retirement, at every retirement path, so a close drops nothing and no
outcome is stale.

**The cause is in the instrument.** Upstream QEMU cannot instrument after an instruction that changes
control flow `[src accel/tcg/translator.c:457-467]`. Under plugins `CF_PCREL` is always off, so a
chained `goto_tb` never writes the PC `[R2 §4.2 R2]`. And runtime-completed instructions have no TCG
moment at all. So nine facts become knowable only one dispatch late `[R2 §4.4]`:
1. the successor, direction and indirect target;
2. the tail's register values;
3. the extent;
4. memop attribution;
5. REP/MOPS accounting;
6. the direction stamp;
7. fault and async events;
8. the clock bill;
9. the identity label.

**The answer.** QEMU delivers **retirement at the moment it happens, at every retirement path**, with
the instruction's identity (D, and 02a §R). It also delivers **context events synchronously** (E, and
02a §E). A non-last instruction's retirement is exact at the next instruction's pre-execution point.
A TB-ending instruction retires on the exit arm. 59f8101261's per-arm direction stamp is the
precedent, generalized into one retirement record and placed by a translator hook that the targets
call per exit. The hook carries the successor as a translation-time constant for direct exits and as
the PC for indirect exits. Runtime-completed instructions retire in runtime code. Abandoned TBs report
their extent. REP/MOPS report per iteration.

**What it removes.** It removes the **pending-seal slot entirely**, together with everything that
existed only to carry facts across the lag:
- seal-at-next-dispatch and its close routes;
- the tail-destination snap at the next TB, with its REG_PC override;
- successor substitution (async departure, fault resume);
- PC-compare fallbacks for the direction and REP latches;
- per-fragment scoreboard stores and their WP save/restore;
- the clock lag machinery;
- label carry;
- the deferred-close double step and the END arm;
- the REP per-iteration register FIFO;
- MOPS register rewriting per piece, as a plugin-facing fix-up. It is **reshaped**, not dropped: each
  MOPS unit commits its registers before delivery (02a R.3).

All from `[R2 §7]`. The **facts** themselves stay: the architectural REP count, the resolved
direction, the static target, the retired count, and fault and async events. The defect was in *when*
they were consumed, not in their existence.

**What it costs.** One exit-arm delivery per TB exit, and a per-instruction delivery only where
per-instruction data is needed. Layer 3 measures both against the rate bar.

### 3.2 REP and MOPS — the resolved shape, for validation

**Reality and ruling.** x86 REP and AArch64 FEAT_MOPS are interruptible. "A real processor treats REP (and
MOPS from Arm) as interruptible, and thus the register file will be changing per-iteration"
`[ruling 2026-10-28, recorded at fmt:2545-2547 and git:30e2246c0e]`. The design invariant, as the
record paraphrases the maintainer: every iteration or chunk is one entry of that single-instruction
block, never the same PC more than once inside a block, never a block whose length varies with the
iteration count `[memory project_rulings_2026_10_28:64]`. "REPs are treated as
branches, and MOPS SHOULD BE TOO" `[ruling 16]`. Tester (d) asks for exactly this.

**INTENT.** One iteration per body entry `[§3.3]`; tester (d).

**CORRECTNESS.** The count comes from architectural state. The accesses are the architectural
accesses, and the registers are each iteration's own.

**ACCURACY.**
- Every iteration is recorded, and a fault keeps the iterations that retired.
- No translation flag changes the shape.
- On the wrong path, every iteration is charged to the budget.
- No iteration, and no exit, launches a wrong path (F).

**The recorded shape, identical on the correct and wrong paths:**
- **Records.** An N-iteration instruction yields N records.
  - Iteration 1 is on the **entering block**, which terminates at the instruction (BRANCH_REP, a
    self-loop whose target is its own PC).
  - Iterations 2..N are entries of the **one-instruction self-loop template**.
  - A zero count yields one record with no accesses.
- **Accesses per record.**

  | Family | Accesses |
  | --- | --- |
  | MOVS | 1 load + 1 store |
  | CMPS | 2 loads |
  | STOS | 1 store |
  | LODS | 1 load |
  | SCAS | 1 load |
  | INS | 1 store (system mode only); golden shows two, the dummy restartable write included (02a R.7) |
  | OUTS | 1 load (system mode only) |
  | MOPS SET* | 1 store per record (one unit) |
  | MOPS CPY*/CPYF* | 1 load + 1 store per record: the unit read and the same unit written `[ruling 2026-11-02, maintainer: "AARCH64 MOPs copy will have both a load and store for each entry"]` |

  The rule is **one iteration per body entry**. For most families an iteration is one load or one
  store. A MOPS copy iteration is one load plus one store.

  A MOPS operation is three instructions: prologue, main and epilogue (CPYP/CPYM/CPYE,
  SETP/SETM/SETE). Each is fetched and retired as its own instruction, and each one that moves bytes
  is rendered as its own self-loop, so an instruction that moves N units yields N records. MOPS
  defines no architectural element, so the unit is the implementation's piece. It is naturally
  aligned and at most 16 B, because 16 B is the `MO_128` value bound `[R2 §5.2]`; upstream's
  `set_step` is page-limited `[src v10.0.8 target/arm/tcg/helper-a64.c:942-983]`, and the ≤16 B
  tiling is the fork's choice. On genuine MMIO the device really does see per-byte accesses, so the
  unit there is the byte `[git:7594901a7e]`.

  This **changes** the golden. In golden, a CPY record carries one access, and loads and stores
  alternate in runs per page chunk `[git:e1c3e4a238]`. On MOPS copies, validation expects the
  paired shape and expects golden to differ.
- **Registers per record.** The state after that iteration:
  - between iterations, REG_PC is the REP itself, with EFLAGS.RF set. On x86 that is architectural:
    an interrupted REP resumes with RF set `[R2 §1.2]`;
  - after the last iteration, REG_PC is past the instruction and RF is clear.

  The per-family register sets are in `[R2 §5.2]`.
- **Faults and window close.**
  - A fault mid-instruction keeps the retired iterations.
  - A window close never splits the instruction.
  - The position clock counts the instruction once (§A).
- **Count source.** The count comes from architectural state, never from delivered callbacks. No
  translation flag may change the shape.

**Golden status, so validation is never confused** `[R8 §1.1(2)]`:
- **Correct path: correct in golden, except MOPS copies,** since 2026-10-28/29 `[git:ffc26a76b8,
  0f68b4663b, 30e2246c0e, 5a6cb09d0a, 6217ac7b98, e1c3e4a238, 7594901a7e]`. On MOPS copies the
  rebuild's record pairs a load and a store, and golden's alternates single accesses (above), so
  validation expects them to differ on the correct path too.
- **Wrong path: wrong in golden** in three ways:
  - dedup and refund collapse iterations and refund the budget, mis-scoped to all loops (ruled
    vestigial, `[ruling GAP-2 2026-11-01]`);
  - the MOPS 256-byte clamp truncates the access stream and fabricates register results;
  - WP TBs carry gdb single-step semantics.

  Validation expects the shape above. It expects golden to differ on every wrong-path loop, REP and
  MOPS, and at loop exits.

**Entry counts, for validation.** A 1 MiB CPYM in 16-byte units is about 65,536 records under this
shape, each a load and a store. That matches format.rst's "≈ 65,000". Golden's alternating
single-access shape gives about 131k.

### 3.3 Tester corrections a–e

**REALITY.** A consumer replays commit-order streams. It pays for the facts it reads on every record
(tester a), it allocates per-block storage (b), it reads the wrong path only at mispredicts (c), it
sees bulk ops per iteration (d), and it reads through libraries it already trusts (e).

**INTENT.** The testers' corrections `[ruling 2026-11-02T00:53]`.

**CORRECTNESS.** None of them changes what the trace says. They change how cheaply it is read.

**ACCURACY.** Initial values are the values the first reference observed, with their value states.
The lazy wrong-path layer leaves the correct-path state untouched.

| Tester | Where it lands | Shape |
| --- | --- | --- |
| **a.** Branch direction/target are emitted on nearly every record, so they should be low FIDs | I | In the custom backend, the hottest per-entry facts take the lowest IDs: branch direction, branch target displacement, block range/flags/depth. Readers resolve by name, so renumbering costs readers nothing. The reason they sat high, append-only placement for byte stability, died with wire parity `[R7 §4.4]`. In a columnar backend they are columns. |
| **b.** Templates are initialized with their slots and first-allocated values, so consumers pre-allocate | C, H | A template is written before its first reference, with its declared slots (static, from translation) and, as initial values, the values its **first reference** observed, on either path, each with its value state (`OBSERVED` or `ABSENT`; a tainted first value rides in the entry, C). A template minted unexecuted has every initial value `ABSENT`. The decoded correct-path content is unchanged by where initial values came from (C). A never-observed slot is never given a default `[§4.7]`. Aggregates move to an end record. |
| **c.** The WP overlay is applied lazily on top of the CP overlay, so the WP is decoded only when needed | F, H, I | A WP chain's deltas are based on CP state at the branch plus template initial values. WP state does not persist across chains, so a chain decodes from CP state and its own bytes. CP never depends on WP. The cost against the persistent overlay is a **measured acceptance item**. The 3× measured on mcf `[git:6fd48c7aa4]` was taken *without* initial values. |
| **d.** MOPs unrolled like REPs | D, F | §3.2. |
| **e.** Encoding separable; experiment with database files | H, I | One record model, backends behind a seam, and a measured experiment on the database/columnar candidates. Which format the tracer writes by default (the custom `.cst`, or a database file) is **not** decided here; the experiment decides it. |

### 3.4 Containment, time and interrupts

The maintainer's direction: "timers must be synced to the architectural registers. Previous
implementations failed to freeze all state, it instead rolled back all the timers to the entry-point
time and then synchronized the state to that time where values weren't captured … a simpler shape is
probably warranted (but this took FOREVER to resolve in system mode, so be careful with understanding
WHAT actually matters and doesn't regarding timers)"; "The simpler the interface, the less likely
complex issues arise and the less likely for interrupts to be mismanaged" `[ruling 2026-11-02]`.
Evidence: `[R10]`.

**REALITY.**
- **A squashed path's writes.** Register writes are renamed: younger speculative instructions read
  them, and the squash discards them. Stores sit in the store queue: younger loads forward from them,
  and the squash discards them. Every **effect** on the rest of the machine waits for commit, and a
  wrong path never commits. Effects are device accesses, interrupt lines, timer re-arms, TLB changes,
  writes into other CPUs or shared state, A/D bits, the entropy pool, debug and PMU counting, and
  reads with side effects (an interrupt acknowledge, a UART receive). A real core performs none of
  them speculatively.
- **The excursion is one guest instant for its CPU.** It takes no guest time. Anything else that
  would touch the CPU meanwhile happens, in guest time, after that instant: a device raise, a timer
  firing for this CPU, a peer's move-to-thread. The machine keeps it, and the wrong path does not
  see it.
- **Memory is coherent and live.** Under MTTCG a wrong-path load may observe a peer's store that
  lands during the excursion, as a real speculative load may. That is outside the single-vCPU
  determinism pin (§3.6).
- **The required end state.** After an excursion the machine is the state at entry plus the real
  events that came after that instant, and nothing else `[R10 §1]`.

**INTENT.** Zero architectural effect and zero guest time `[§3.5][§3.8]`; no fabricated events and
none lost `[ruling 2026-08-19: "no events should be fabricated"]`; determinism `[§3.9]`. §3.8's resynchronisation means the timers
agree with the architectural registers after an excursion (§6).

**CORRECTNESS: three rules.** They replace every rollback, resync, replay and reconcile mechanism
`[R10 §7.2]`.
1. **The CPU is closed for the excursion: the excursion holds the BQL** (02a W.15). Every agent that
   could touch a CPU's architectural state is QEMU code that holds the BQL:
   - device code raising or lowering lines;
   - every VIRTUAL timer callback on the main loop's timerlists, the CPU's own included;
   - the monitor;
   - MIPS MT's cross-VPE writers, which are made to take it (they do not today): move-to/from-thread, the sibling Count re-arm of
     a peer's `mtc0 Count` (`mips_count_rearm_siblings`), and DVPE's `mips_vpe_sleep` `[src
     target/mips/system/cp0_timer.c:277-314][src target/mips/tcg/system/cp0_helper.c:75-94]`.

   In user mode no other agent writes a CPU's state, so no lock is needed there.

   **The processing stall is held for the bracket.** The stall `[git:e33fdc7e58]`, scoped to the
   excursion as the landed `63a6e21ca4` scopes it, stops every evaluation of VIRTUAL deadlines while
   a bracket is open, on every timerlist of that clock. It closes the one consumer the BQL does not:
   a VIRTUAL timer on an iothread's AioContext timerlist, which runs without the BQL (02a W.16). The
   stall was measured in the rollback world, and "Removing it under (a)+(b)+(d) is UNTESTED. It
   should not be dropped on argument alone" `[R10 §7.2 (c), caveat 1]`. Its witness and its cost are
   02a W.16's.

   So the wrong path is the only writer and reader of its CPU's state, and every real event lands
   after the instant. x86's ruled hold `[ruling 2026-10-28]` is that same lock, extended to the
   other targets; why it is required is §6's reading.
2. **A wrong-path write is made; its effect is not.**
   - Registers, all of them, are written in place, so younger wrong-path reads see them: the ruled
     forwarding `[ruling 2026-11-02]`.
   - Stores go to the store buffer, and RAM loads forward from it (02a W.5).
   - Effects are gated where QEMU performs them, by origin: the gate fires when the calling vCPU is
     on the wrong path (02a W.6).
   - Two kinds of effect need a word of their own:
     - **Translation-regime state is not written.** A real core serializes at these writes, so no
       younger instruction runs under a speculative regime. A younger read of the field is `ABSENT`
       (02a W.6).
     - **Fault state.** A real core writes fault address and syndrome only when it takes the
       exception. QEMU writes them while it detects the fault, so on the wrong path that path
       writes none of them and reports the outcome (02a W.3).
3. **The snapshot restores all architectural CPU state** (`CPUArchState`, and the architectural state QEMU keeps outside it, 02a W.1), never the request fields
   that carry kicks. Rule 1 leaves nothing in the CPU written by anyone else during the excursion,
   so there is no exclusion and no mask (02a W.1).

   **The proof is a whole-machine diff, hunted exhaustively, never by hand list** `[R8 H3, H22][memory
   feedback_enumerated_zeros]`. After an excursion, only real events may have changed the machine. Its
   zero is defined on **one vCPU with no asynchronous host backend in flight**: no iothread, no
   block or network backend, no vhost, as in an initramfs guest. Thread-pool workers, host AIO and
   vhost write guest RAM without the BQL `[src util/thread-pool.c:109-111][src
   hw/virtio/virtio.c:1589]`, so with them the zero is not exact. There the held BQL admits no real
   event, so the expected diff is exactly empty. The subjects whose raw state an excursion
   changes by design (the clock offsets in `timers_state`, the jump cache) are compared by their
   derived values instead: the clock and tick values, each timer's deadline, and jump-cache
   consistency.
   - **Subjects:**
     - `CPUArchState`;
     - `CPUState`, minus its request fields, each exclusion named;
     - guest RAM, by dirty log or hash;
     - the VMState serialization of every device;
     - the derived clock and tick values, and every armed `QEMUTimer` deadline;
     - the softmmu TLB, jump-cache consistency, and TB linkage (each jump list against the TBs it
       points to) `[memory feedback_enumerated_zeros]`;
     - the memory map's own state: dirty bitmaps, RAMBlock flags and the FlatView (the ledger's X2)
       `[memory project_livelock_theory_ledger:2068-2070]`;
     - entropy and tag state.
   - **Sync checks:** derived pairs such as hflags against CR/EFER, `cc_*` against EFLAGS, TLB
     entries against PTEs, and each `CPUTLBEntry` addend against its RAMBlock mapping `[memory
     feedback_enumerated_zeros]`.
   - **A planted positive control** for each subject.
   - **Stated blind spots:** the plugin's globals (X1), and TLS, RCU depth and the TCG context (X3).
     They are the excursion thread's own state, not the machine's, and the BQL hold protects none of
     them `[memory project_livelock_theory_ledger:1724-1726]`. The diff does not cover them, so no
     conclusion drawn from it is attributed to them.

**ACCURACY: what the wrong path reads.**
- **Memory** is forwarded from the store buffer where older wrong-path stores cover it, and read
  live otherwise. A load from an absent or unreadable page is `ABSENT`.
- **A device load is never performed or forwarded:** `ABSENT`. A device register is not memory.
- **CPU registers** are read in place: the instant plus the wrong path's own writes. That includes
  pending bits. **Comparator status** is never read from its stored bit, which QEMU updates lazily:
  a status read evaluates the status function (the counter at the bracket's open against compare,
  or the MIPS latch rule) and writes nothing (02a Tm.10).
- **Time-derived values** (counters, `time`, the tick) read the value at the bracket's open. QEMU's
  read-side updates (the lazy MIPS Count expiry, the `Random` step, the tick advance) are
  suppressed.
- **State held in a device, read through a CPU register** (`ICC_HPPIR*`, `ICC_RPR`, the x2APIC
  MSRs, `mtopi`/`stopi`) is `ABSENT`, by the device-load rule: a real wrong path never performs these
  reads, so the faithful value is unresolved `[R10 §3 item 1]`.
- **Another CPU's state** (a MIPS MT move-from-thread) is read live, like memory. A peer VPE runs its
  own correct path without the BQL. That is outside the determinism pin (§3.6).
- **A side-effecting read** is not made: `ABSENT`.
- **An entropy read** (RDRAND, RNDR, IRG, riscv `seed`) does not advance the pool: `ABSENT`.

Instruction fetch never forwards from the store buffer: a store is not visible to fetch before it
commits.

**What follows, by construction:**
- **No timer resync.** A wrong-path compare write is restored, its re-arm is gated, and the CPU's
  timer callbacks wait for the close. That removes the re-phase the resync caused on MIPS and RISC-V
  `[R10 H19]`, **not fixed in golden**.
- **No interrupt replay, no line reconcile, no carry.** No device write to the CPU happens inside the
  bracket, so none is rolled back.
- **No event is fabricated or lost.** A raise waits for the BQL and lands after the instant.

**Time.**
- **One time base on every target.** QEMU's tick counter is locked to the virtual clock at install,
  for every target. Today only x86 arms it, so riscv `mcycle` reads host cycles `[src
  target/riscv/csr.c:1280-1294][src system/cpu-timers.c:45-51]`. The RTC runs on the virtual clock.
  riscv `minstret` counts retired instructions, from R.4, where today it reads ticks.
- **Instrument time is never guest time, and no guest time passes on the wrong path.** "NO TIME
  SHOULD BE PROGRESSING ON WRONGPATH … we should be able to spend as much time in a wrong-path as we
  want, and it should cause NO issues" `[ruling 2026-08-13, R10 D4]`.
  - **One rule.** On the virtual clock, the clock advances at **(N−k)/N**. N is the number of vCPUs
    able to execute, and k is the number of them not doing guest work: in an excursion, in
    correct-path instrumentation, or blocked behind an excursion. "Blocked behind" is a state test,
    not a list of wait points: a vCPU in N that is not executing guest code while an excursion is
    open.
  - **One vCPU.** The clock stands still for the whole excursion, which is D4's freeze, and while the
    vCPU instruments. That is the machine-wide shape H4 and P3 tested `[R10 H4, §6.1 P3]`, since one
    vCPU is the whole machine. Its witness (CLKEQ) and the stamps that keep the excursing vCPU's own
    pre-bracket work in k are 02a Tm.1's.
  - **MTTCG.** One global clock cannot meet both of D4's clauses. Under (N−k)/N the excursing vCPU's
    own clock advances by (N−1)/N of the excursion's host time while it retires nothing, which
    breaks the first clause for that vCPU. A machine-wide freeze keeps the first clause and breaks the
    second: excursions are about 97% of host time, so peers' guest time would nearly stop. The tested
    record (H4, P3, `e457f63b9a`) is the machine-wide freeze. The design states (N−k)/N as its
    reading, and the choice is owed to the maintainer (§6). Measured on `-smp ≥2`, `wp=0` against
    `wp=64`: each vCPU's clock advance across its own excursions, and its arrivals within 64
    instructions of its exits.
  - **The wrong path reads time at its bracket's open,** so its own reads see no time pass.
  - **With `-icount`, a fixed shift and `sleep=off`,** all of this holds by construction: the
    instrument retires nothing. With `sleep=on` an idle guest's clock advances by host real time.
  - **QEMU's base translation time is not modified** (§6).
  - **The unfreezable components**, the parts of instrument time this design cannot keep out of
    guest time, are listed once, in §6. Each is a declared, counted deviation until measured and a
    decision owed to the maintainer, not a footnote `[ledger 38a]`. Their axis is guest timer-tick and
    interrupt counts, from an instrumented and an uninstrumented arm on the same clock, with matched
    recipes that vary one axis `[memory feedback_guest_env_pinning]`, interleaved `[memory
    feedback_no_crosswave_rates]`. A callback-only exclusion was once only a threshold shift `[memory
    project_hang_class_never_closed]`.
  - **The fixed per-TB cost** the fork adds is measured against the rate bar only. Cost is never
    offered as a cause or co-cause of a guest stall `[memory project_livelock_theory_ledger:1918-1921][memory
    feedback_time_is_never_the_cause]`.
- **Under MTTCG, peers' timers and device work wait while any vCPU is in an excursion.** Device work
  and the main loop's VIRTUAL callbacks need the BQL, and the stall hides peers' due VIRTUAL
  deadlines from their own slice-breakout checks for the bracket. Excursions are about 97% of host
  time and serialize on the BQL, so with two or more busy vCPUs a bracket is open almost
  continuously, and with `wp` on peers' timer interrupts and I/O completions arrive later in guest
  instructions. One core's speculation thus delays the others' interrupts, the peer distortion the
  machine-wide freeze was rejected for. It is owed to the maintainer (§6), and J measures it. The
  measured 30–46× suppression of bottom halves under the hold is for one x86 vCPU only `[ledger
  verdict37]`.
- **One agent evaluates VIRTUAL events: the vCPU** (system mode, virtual clock). That cured #106 on x86
  by intervention: a fix of that mechanism, and the class (#48) stays open `[git:34e55de9fc][R10
  H36]`. No VIRTUAL callback is entered inside a bracket, by the hold and the stall (rule 1); 02a
  W.16 holds the witness.
- **The wrong path consumes no guest budget.** Wrong-path TBs are `CF_NOIRQ` and unbilled, so a kick
  stays set and is served after the excursion. Debug triggers and PMU counting are effects (rule 2).
- **Host deadlines agree with the compare registers.** No re-arm is relative to now, and no device
  re-arms at now (02a Tm.8).
- **Comparator status and its line move together on the correct path.** QEMU stores the status
  lazily, so a guest can read "counter past compare, status clear" for up to a slice. A
  correct-path read therefore sets status and line from counter ≥ compare (the MIPS latch on MIPS)
  at the read instant, and never re-arms a timer: a re-arm relative to now re-phases the timer
  `[R10 H19, P6]` (02a Tm.10, with its idempotence witness) `[R10 C-status]`. Delivery keeps the
  agency bound of up to 65,535 instructions.
- **Both guest clocks are supported** `[ruling 2026-11-02]`.
  - **The virtual clock with agency** keeps MTTCG.
  - **`-icount`** runs single-threaded.
    - It needs a fixed shift: `shift=auto` re-tunes against host time and is refused at install
      `[src accel/tcg/icount-common.c:170-206]`.
    - `sleep=on` is accepted and recorded in the header. `sleep=off` is a determinism pin (§3.6).
  - Validation runs both.
- **Upstream defects a frozen clock exposes are fixed on the fork:** the MIPS GIC clamp. The RISC-V
  itrigger defects, reached only under `-icount`, are fixed too (02a §4). The timer re-arm bound is kept pending the maintainer's word (§6). The MIPS Compare-behind-Count rescue fabricates an interrupt,
  and it is a declared, counted deviation until measured (§6, 02a Tm.8).
- **The tracer runs under record/replay** (02a Tm.9).

**Locking** (02a W.14): the BQL, then page locks, then the plugin's leaf locks.
- No translation-time plugin work takes the BQL, and no translation holds a page lock while it may
  take it.
- A plugin callback dispatched with the BQL held takes only leaf locks.
- A QEMU helper the wrong path reaches takes the BQL only when it is not already held.
- The cost of holding the BQL across excursions under MTTCG is measured in Layer 3 against the rate
  bar.

**Not carried** `[R10 §8.4]`:
- every per-target resync;
- interrupt replay, device-owned masks and line carries;
- exit reconciles;
- spec gates inside shared device funnels;
- the fault-skip gap;
- the `ARM_CP_IO`-wide read returning 0;
- the hunt levers.

### 3.5 Multi-vCPU ordering

**REALITY.** There is no total order across CPUs. Only per-thread program order, coherence and
synchronization edges exist `[R5 §1.7]`.

**INTENT.** Strict order within a thread `[§3.6]`.

**CORRECTNESS.** No global order is claimed as happens-before.

**ACCURACY.** Each record's position in its strand is exact.

- Capture runs per vCPU at retirement. Per-vCPU state is keyed by `cpu_index`, never held in
  `thread_local`: round-robin TCG runs every vCPU on one thread, and cross-step TLS once corrupted a
  57,269-entry tail `[memory project_handoff_2026_07_30]`. The static-TLS guard of `[git:9f7079cf7f]`
  stays.
- Strand order is guaranteed: a thread runs on one CPU at a time, and migration passes through the
  kernel.
- Records carry a global production sequence as a witness.
- The dictionary is shared, with concurrent insertion.
- How capture is serialized is a Layer 3 choice, made against the rate bar. It is constrained by strand
  order, by correctness, and by the lock order: the plugin's capture locks are leaf locks, never
  held across an excursion launch or a debug read. Both of those take the BQL. Golden's global
  `exec_lock` held across the launch was the AB/BA cycle that killed 4 of 9 cells `[R10 H38]`. R10's
  P12 ("plugin lock → BQL; never dispatch a plugin callback under the BQL") is reversed here:
  callbacks run under the BQL, and the cycle cannot form because every plugin lock is a leaf, and no
  BQL-held callback waits on another vCPU or on a writer drain (02a W.14).
- Two concurrent threads never share a strand, outside E's silent cases.

### 3.6 Determinism and cost

**REALITY.** A trace is a function of the guest image, the inputs the guest can observe, and the
configuration. The tracer adds no host input: captured content must not change with host load
`[ruling 2026-07-29, memory feedback_load_invariant_capture][R8 §2.6]`. Under `-icount` with a fixed
shift the guest's execution is a function of image, seed and configuration only **in the absence of
external inputs** `[src docs/devel/replay.rst:53-54]`: asynchronous host I/O (thread-pool block
reads, network, host AIO) completes at a host-timed point. So the bytes are load-invariant by
construction under `-icount` with record/replay, or with no asynchronous host input. On either
clock host-timed I/O moves with the instrument factor, `wp` included (§6, host-anchored latency).
On the virtual clock host time is a guest input, by what that clock is; the tracer's own share of it is removed
(§3.4), and what remains is QEMU's base emulation speed and host I/O.
The ruled acceptance test is the idle-versus-hog byte identity on the virtual-clock recipe, and it can
come back negative. Reconciling a negative result with the 2026-11-02 ruling that both clocks are
supported is owed to the maintainer (§6). The header records the clock regime (H).

**INTENT.** Bit-determinism with the pins on `[§3.9]`; the rate bar and streaming `[§3.12]`.

**CORRECTNESS.** Every guest-visible input is pinned or recorded.

**ACCURACY.** Run and close are measured separately, on every battery.

- **What is deterministic.** With the pins on, a single-vCPU user trace is bit-deterministic,
  including the wrong path `[§3.9]`. The pins:
  - `-seed`;
  - `-pid`;
  - `getrandom` from the seed;
  - mmap placement by QEMU;
  - the deterministic tick, for the guest's counter reads and, in qemu-user, for `clock_gettime`,
    `gettimeofday`, `time` and the vDSO entries that issue them, which today return host time `[src
    v10.0.8 linux-user/syscall.c:9661-9664, 10626-10631, 13005-13019][src v10.0.8
    linux-user/x86_64/vdso.S:22-36]` (02a L.4);
  - `env -i`;
  - equal-length option strings;
  - in system mode, `-icount shift=N,sleep=off` with record/replay for the deterministic battery
    (§3.4).
- **The subject of system-mode determinism** is the canonical correct-path user slice; raw boot bytes
  differ by design `[ruling 2026-10-28, gate clarification (a)]`. The idle-versus-hog A/B compares
  that slice.
- **The guest environment is part of the input.** Harness-only settings are flags.
- **The tracer works under QEMU record/replay.** Today it crashes there `[ledger #139]`.
- **The rate bar:** 20M instructions in a few minutes, with run and close reported separately. The
  body streams. Size, decode cost and decode RSS are acceptance axes `[§3.12]`.

---

## 4. The user-interaction shape

**REALITY.** A researcher picks a region, a level of detail, and a cost, and needs to reproduce the run.

**INTENT.** "It preserves the shape of user interaction, understands the reason certain shapes are
adopted and discerns between justified choices and unjustified poor choices" `[ruling
2026-11-02T00:18]`. "If system mode is not easy to use, it will not be used." `[ruling 2026-08-17]`

**CORRECTNESS.** Each option controls exactly what it names. A setting never changes trace structure
through an implicit path `[ruling 2026-07-29]`.

**ACCURACY.** Refusals happen at install, with a message naming the problem. Nothing is reinterpreted.

Every option is accounted for `[R6 §5]`. The categories mean:
- **R**: required by reality or the intent;
- **P**: needed for reproducibility or operation;
- **W**: a workaround that is kept with its reason.

| Option / surface | Default | Class | Why it exists (reality / intent) | Disposition |
| --- | --- | --- | --- | --- |
| `trace_window=icount`, `simpoint`, `symbol` (user mode) | user: whole run | R | A researcher simulates a region named by a retired-instruction position, a SimPoint, or a function entry `[§3.7]` | Kept. Positions are exact, on the retired clock (A). |
| `trace_window=marker` (+`simulation`, `policy`), both modes | 1M user insns | R | In system mode only the marked program says whose instructions count `[§3.7]` | Kept. |
| `marker` + `simpoints=`/`interval=`/`warmup=` | — | R | SimPoint inside a whole machine: the marker anchors the clock, the schedule positions on it | Kept. |
| `marker` + an instruction range (`start=`/`stop=` on the marked program's user clock) | — | R | "marker + instruction range" is an accepted mode `[ruling 2026-11-01T23:36]`; golden has none | **Added.** One clock, so its positioning is the same as composed simpoints (A). |
| `outfile=` | `champsim_tracer_out` | P | Where the trace goes | Kept. Simpoint and composed names are documented. |
| `compress=` | unset | P | Traces reach hundreds of GiB | Kept, per member (I). |
| `wp=`, `wpdepth=` (>0) | 1, 64 | R | The wrong path, and its depth as a modelling choice `[§3.5][§3.8]` | Kept. |
| `wpprune=0/1/2` | 0 | P | The wrong path dominates run cost `[R7 §9.4 PERF_NOTES]` | Kept as a cost knob that omits coverage and changes no fact. Counts are per segment (F). |
| `memdata=`, `regdata=` | 0, 0 | R | Data values cost size; the purpose lists them as natural requirements | Kept. |
| `wp_memdata=`, `wp_regdata=` | inherit | P | Wrong-path values cost the most size | Kept. The per-path gate is in the header (H). |
| `faults=`, `interrupts=` | 1, 0 | R | Synchronous kernel work is first-class; async interrupts are excluded by default `[§3.6]` | Kept. |
| `devio=` | 1 | R | A system-mode simulator models a thread blocking on disk I/O, and the request is published by one guest store in one thread | Kept. The record names that thread (E). |
| `physaddr=` | 0 | R | Physical pages matter to caches and TLBs | Kept. No translation means `ABSENT`. |
| `static_templates=`, `static_depth=` | 0, 4 | R/P | Trace-inferred wrong path needs never-executed code `[ruling 2026-10-16]` | Kept (G). |
| `smc_revisions=` | 1024 | W (detector) | A runaway revision count is a bug signal | Kept; content identity keeps every revision correct past it (C). |
| `facts_cap=` | Layer 3 states it | P | The facts store must be bounded in bytes (C) | **Added**, replacing the `CST_SPEC_FLUSH_BUDGET` environment variable; recorded in the header. |
| `bbv_unit=` | the rebuild's unit | R | Existing `libbbv` schedules must position correctly `[R8 §2.2]` | **Added** (A): `libbbv` selects upstream's TB-billed unit; the header records the unit. |
| `histogram=` | 0 | P | Run statistics for the researcher | Kept. |
| `iframe_rate=` | 100000 | W | A self-check of the delta encoding | Kept as the custom backend's optional self-check; IFRAMEs are not seek points (I). |
| `curtask_off=` | — | — | It read Linux's per-CPU `current_task` at a per-image offset | **Removed.** Any tie to Linux is prohibited (2026-11-02, 01 §4a) |
| `latch_timeout=` | 0 | W | A wall-clock dead-latch detector for a latched process that dies without its END marker `[docs quickstart.rst:418-444]` | Kept, opt-in only, recorded as its own close reason, WALLCLOCK (A); owed (§6). |
| `latch_idle_insns=` | 0 | P | An architectural idle backstop | Kept. |
| `stall_ceiling=`, `stall_ceiling_any=` | 256M, 2e9 | W, R | A system run must be able to end `[§3.7]`: `stall_ceiling` closes an owned context alive in the kernel that never returns to user, and `stall_ceiling_any` one killed, blocked or never scheduled while the guest stays busy `[R6 §3.4]` | Kept. The ceilings are bounds, not guarantees on an idle guest (about 37 h). |
| `program=`, `comment=` | unset | P | Provenance in the header | Kept. |
| `;` separator in `trace_window` | — | P | Existing recipes use it | Kept (A): the shape of user interaction is preserved `[ruling 2026-11-02T00:18]`. |
| Install refusals (unknown key, bad value, cross-mode key, half composition, windowless system run, no live terminator, empty simpoint file, vocabulary/regmap defects) | — | R | Nothing is reinterpreted; a refusal names the problem | Kept, with targeted messages. The terminator check covers liveness per policy. |
| Runtime exit 90 (no thread identity), exit 88 (RT gate, diagnostic) | — | — | 90 refused a run that could not name threads | **Both removed.** Where the architecture cannot name a thread, the alert fires at the condition, and a provable join is reported too (E rule 3). Exiting mid-run would leave segments with no close reason |
| The user-mode end-of-windows exit status | — | P | The last window ended before the program (A) | Kept, distinct and documented. |
| Outputs: per-segment trace, `.stats.log`, sidecar log, lifecycle lines on stderr | — | P | Health must be visible (J) | Kept, and the stats log and sidecar are documented. |
| `cst_attach`, canonical guest configuration, the `target ; poweroff -f` recipe | — | P | "If system mode is not easy to use, it will not be used" | Kept. |
| The guest marker encoding (`champsim_marker.h`: START/END magics, per-ISA sequences and the register each clobbers) | — | R | It is a user-facing contract `[docs extending.rst:102]` | Kept. |
| The SimPoint workflow (`tools/simpoint_sweep.sh`) | — | P | The defining use case `[§3.7]` | Kept. The rebuild's BBV producer, which counts the tracer's retired unit (A), replaces upstream `libbbv.so` in the sweep. |
| Simpoint `.weights` sibling auto-load (`<base>.weights` / `<file>.weights`); malformed lines skipped; an empty schedule refused | — | P | SimPoint output comes in two files | Kept, and skipped lines are now counted. |
| Reproducibility flags and recipe | — | P | Bit-determinism with the pins on `[§3.9]` | Kept. Record/replay must work. |
| Production environment knobs: `CST_SPEC_FLUSH_BUDGET`, `CST_DECODE_THREADS` (tools) | — | — | The first is the facts store's byte cap `[memory project_rearchitecture]` | The first **becomes `facts_cap=`** (above, C). `CST_DECODE_THREADS` is a tool setting and reaches no guest. Diagnostic knobs are Layer 3 instruments, each with its reason. |

---

## 5. Everything already learned

### 5.1 Standing rulings and lessons folded in

Each item below is a maintainer ruling or a recorded lesson, applied in the part named. Receipts are in
`[R8 §2]`. Two rulings combine here. No plan content is taken from the discarded rebuilds, whose
content would invalidate the plan `[ruling 2026-10-28 item 10]`; and "Nothing we learned from the
previous rebuild should be lost" `[ruling 2026-11-02, L2_DIRECTIONS:125]`. So a defect is a fact
about golden or QEMU code, whoever found it, and is kept as a lesson; the discarded tree's fix,
design and plan are never taken. Where a defect's only receipt is a discarded tree's finding, the row
says so, and validation confirms the defect on golden before relying on it.

| Correction | Where |
| --- | --- |
| The three wrong-path stop reasons; WP is fetch; single execution-resolved direction; first-seen WP templates; minting has no requirement | F, C |
| Syscalls (and every commit-time redirect) fall through on the WP; on the CP an unconditional one launches its fall-through as the wrong path, by the same frontend principle `[ruling 2026-09-25]` | F |
| WP/CP equivalence: they differ only by executing around faults and by immunity to faults/interrupts. Its third clause, "WP cannot cross privilege boundaries", is superseded by 01 §3.6 (privilege follows real MMU rules) | F |
| WP acceptance = structural correctness + gem5 per-instruction content (its byte-identity clause is dead) | F, validation |
| GAP-2: no dedup, no refund, every iteration costs budget (dedup and refund are vestigial); the MOPS monolithic-hang hazard is bounded per unit, which needs no clamp (02a W.8) | F, §3.2 |
| A TLB miss never stops a speculative fetch on a core with a hardware walker; on MIPS cores without one, the CP0 TLB is the criterion (2026-11-02) | F |
| A WP never allocates pages and never writes A/D bits | §3.4 |
| The QEMU-side WP assertion suite is required | validation |
| REP/MOPS: per-iteration registers, architectural count, no setting changes structure | §3.2 |
| Branch target and direction are QEMU's; calls and conditional calls are distinct | B, D |
| Zero Capstone; the intended architecture (derivation in the plugin); x86 lazy flags; IR upper bound / state-diff lower bound; helpers instrumented; no information loss; the lane-mask model; refiner precision only for a real optimisation; ruling 15; ruling 11; GAP B | B |
| Content-at-vaddr identity; scope of a latch; kernel in a gated space; thread semantics; marker contract; never-split detection; END kills and closes its block; windowed-only system mode; termination by shutdown handler; KPTI off; async excluded and sync kept; no fabricated events; the freeze model; vCPU as the sole VIRTUAL consumer; debug reads ignore PAN/SUM; faults in program order; SimPoint in one pass; window modes; markers replicate user mode; usability | A, E, §3.4 |
| Load-invariant capture (exact under `-icount` with a fixed shift, `sleep=off`, and replay or no asynchronous host input; on the virtual clock the ruled idle-vs-hog byte-identity A/B, whose negative result is owed to the maintainer, §6); icount as a determinism foundation; time is never the cause; a WP-only stall is a containment defect (a restore, or an interposition on another agent); environment bytes are inputs; the deterministic tick; streaming body; rate bar; consumer costs; streaming decode | §3.4, §3.6, I, K |
| Process lessons: the coverage map enumerates header flags, field families and record kinds; a check with no subject must fail; prove instruments can fire; corpora need calls/returns and self-loop exits; a pass on one corpus is an existence claim about that corpus only | validation (stated here so it is not lost) |

### 5.2 Golden bugs and their status

This table is the validation layer's list of expected deviations. "Rebuild" names the behaviour the
design requires. Receipts are in `[R8 §1][R1–R9b]`.

| Bug | In golden | Rebuild |
| --- | --- | --- |
| **WP loop dedup + refund** (named) | not fixed | every iteration, charged, no collapse |
| **REP/MOPS unrolling** (named) | CP fixed; WP wrong (dedup, MOPS clamp, `CF_SINGLE_STEP`) | §3.2 on both paths |
| **Wrong branch-target criteria** (named): raw immediate, fall-through as taken | fixed `[git:4004a2c179, 22ffe52bb5]` | static target from QEMU, direction from QEMU |
| WP indirect-target history never reset across segments (F15) | not fixed | the history (most common wrong target) is kept, with a per-segment lifetime (F) |
| **GAP B** (strongest candidate for "the one more") | not fixed | FLAGS ← load data only |
| WP first-fetch poison refusing real code | not fixed | three stops only |
| Placeholder-byte instruction fetch | latent (golden never traces a boot window) `[R3 G17]` | a fetch that would fault yields nothing |
| WP `CF_SINGLE_STEP` page-discipline loss | not fixed `[R3 G19]` | one-iteration meaning |
| WP store-forwarding holes D1/D2; `cflags_next_tb` leak; WP syscall reaching the host by an omission route | not fixed; found by a discarded rebuild `[R8 §1.1 item 4, N7, N9]` | containment rule (§3.4); the syscall witness fires on the omission route, with a planted omission as its positive control (02a W.10) |
| Faulting WP store unmarked | not fixed | marked, writes nothing, younger loads read memory (F) |
| `vclock_ns` under icount | not fixed | the API is removed (02a §2.4 T3) |
| Unconditional excursion-exit timer resync re-arms relative to now and re-phases MIPS and RISC-V timer interrupts | not fixed `[R10 H19]` | no resync exists (§3.4) |
| aarch64 wrong-path reads of `ARM_CP_IO` registers (CNTVCT, CNTV_CTL, CNTV_CVAL, ICC_*) return a fabricated 0, both modes | not fixed (found by `[R10 §8.2]`) | counters read frozen, CPU-held timer state in place with comparator status evaluated (02a Tm.10), device-held state (ICC_*) and side-effecting reads `ABSENT` (§3.4) |
| x86 wrong-path port-I/O, x2APIC-MSR and MMIO reads return 0 | not fixed (by design in golden) | port, MMIO and x2APIC-MSR reads `ABSENT` (§3.4) |
| A MIPS peer's `mttc0 Cause` IPI during this VPE's excursion is erased by the restore; a peer's `mttgpr`/`mttc0` into this VPE is rolled back | not fixed, latent (no traced MT SMP cell; a fireable instrument for both rows is owed in J) | the move-to-thread helpers take the BQL, which the excursion holds, so they land after it (§3.4, 02a W.15) |
| A real DVPE aimed at a sibling that is in an excursion is dropped | not fixed (found by `[review r7]`) | DVPE takes the BQL, which the excursion holds, so it lands after it (§3.4) |
| #106 capstone: 19 unadjudicated stall-gate FAILs; class #48 | open | measured on both clocks, never called closed `[R10 H36]` |
| aarch64 no-icount stall (4/21, gt-timer-park signature) | open | no rollback exists to park (§3.4); measured |
| mipsel malta freeze (~1%) | open | measured |
| riscv `vstimer` gate (item 14b) | blocked (no guest reaches it) | owed |
| Version-floor `_exit(1)` with an old-API plugin co-loaded; shutdown/reset callbacks with id 0; `-pid` missing kill(-pgrp)/PRIO_PGRP | not fixed in golden `[R8 N9]` | carried in 02a L.2, L.1, L.4 |
| SMP-4 END/shutdown residual (L#74) | open | owed (A, Layer 3) |
| The wrong-path walk is truncated by the correct path's remaining icount slice | not fixed `[ledger #504, #507]` | wrong-path TBs are never billed, so the CP slice is untouched (02a Tm.3) |
| Translation time charged to the guest clock | not fixed (`81f5d4da58` reverted at `faf1e1aff7`; refuted as the stall's cause, open as a transparency item) | the plugin's share is excluded; base translation is still charged, by ruling (§3.4, 02a Tm.1) |
| The correct-path bracket edge leaks up to 2.13 ms per window | open `[ledger #117]` | instrument time is excluded by the (N−k)/N rule (§3.4, 02a Tm.1) |
| Spec reserve truncation under chaining (F12); WP FRSTOR wrap assert (F13) | not fixed `[R9b W21, §6.2 F13][ledger #491]` | an atomic per-excursion reservation; launch after the TB returns; slow path |
| icount slice coupling (positioning depends on WP) | open | positioning from the CP retired count |
| `rdsspq` value 0 fabricated | not fixed | SSP is its source, in its reserved ID slot, with value `ABSENT` (B) |
| MIPS DSP has no rule (TB poisoned) | not fixed | coverage owed |
| mipsel marker capture loses the process after the first context switch | not fixed | gate evaluated in the incoming address space |
| WP MIPS syscall REG_PC = its own pc | not fixed | the successor |
| WP fragment-tail registers read after the whole step | not fixed | WP retirement delivery |
| Overloaded WP flag (escape vs domain switch) | not fixed | single named stop reason |
| Register-offset load names its destination as a source | not fixed | no self-edge |
| Store-exclusive does a real load (RMW shown) | not fixed | the write only, plus status |
| Folded register ID with no member discriminator | not fixed | IDs per policy (B) |
| riscv64 and mipsel carry no REG_PC destination | not fixed | decided on reality (Layer 3) |
| RVV/aarch64 residues; LOCK NEG under CF_PARALLEL; state-save datum residue | not fixed | coverage owed |
| Entry counts depend on flush placement; icount I/O-replay memops misplaced; cross-process block-end marks | open | content identity; access identity |
| In-TB callbacks charged to guest time | open `[ledger #122]` | instrument time is excluded by the (N−k)/N rule (§3.4, 02a Tm.1) |
| Crash under record/replay | open | required to work |
| SMP: thread 0 of a two-thread mipsel workload missing | unattributed | strand order (E) |
| Overlapping simpoints (F16); terminator hole (F17); mislabel (F18); close reason absent (F19); CP depends on WP (F20/#513) | not fixed | A, H |
| Failed read-back = value 0 width 0; WP value under `wp_memdata=0`; stale WP ppage; silent WP bails | not fixed | value states (H) |
| x86 MCE as sync fault; missing exception-return pops; aarch64 label TTBR0 only | not fixed | E |
| MIPS branch-likely/nanoMIPS direction unstamped (R6 deferred with R6); x86 static target lacks EIP mask; MIPS never-taken encodings publish no target; 5th immediate dropped; dataflow handshake never called | not fixed | B, D |
| The 22 register-ID contradictions across the four ISAs `[R1 §5.4]` | not fixed | B |
| #79 / #81 | fixed by exclusion/marker (lossy) | removed by retirement delivery |
| Wrong-path reads advance the correct path's deterministic tick | not fixed (found 2026-11-02) | a wrong-path read returns the frozen tick and does not advance it (§3.4) |
| `reference.rst` direct-call sentence (§6) | stale doc (the code is right) | the fall-through, derived from the BTB-miss reality (F) |
| A correct-path commit-time redirect's wrong path starts from the post-redirect state, and a CP exception return is typed a return | not fixed | the fall-through from the pre-execution state; an exception return is a commit-time redirect (F) |
| Unimplemented x86 opcode has no length; MIPS MDMX is a silent nop; EXTRQ /0 | fixed only on `refs/arc3/monster-tip` (a ref, not a branch), **not on champsim-trace** `[git:082a999443, 06c6cf6186, acb8e9b3e0]` | carried (02a T.12) |
| Entropy and tag-memory state outside the snapshot on the wrong path (RDRAND, IRG, `stgm`) | gated in golden, but as one-off patches | the commit-time rule (§3.4); value `ABSENT` |
| Page-boundary wrong-path memop drop and shape, 4–5 instances in a shared engine `[R8 §2.1, M9]` | open; a binding hazard | one sandbox route at `do_ld*`/`do_st*_mmu` for every access, page-split as the correct path's (02a W.5); a page-straddling wrong-path access cell in validation |
| Per-translation fact variance on MIPS wrong-path retranslation `[R3 G26][ledger #502]` | open | T.1's must-be-0 counter covers any two translations of one content key whose facts differ (02a T.1) |
| Trace finalization aborts with `corrupted double-linked list` after a clean power-down under `-icount`, with `wp=0` too `[memory project_sysmode_riscv_wp_leak]` | fixed in golden at `[git:a8feec7995]`: the stats registry and graveyard are immortalized `[memory feedback_plugin_cpp_lifetimes]`, 5/5 clean after `[memory project_sysmode_riscv_wp_leak:100]` | its class is C++ lifetimes racing teardown: an aggregate first touched at `plugin_exit` on the main thread. Process-wide aggregates get process lifetime and are never destructed, and no `thread_local` is first touched at finalize; the case is a validation cell |
| `thread_stats` registry overflow at main-thread finalize `[memory project_sysmode_validator:63]` | its class fixed in golden at `[git:a8feec7995]`, which immortalizes that registry | the same lifetime rule (above), with a cell that confirms this case |
| riscv SIGABRT #66 ("free(): invalid pointer") `[memory project_round6_unverified]` | unattributed | a validation cell |
| `x86_update_hflags()` and `cpu_x86_load_seg_cache()` disagree on HF_SS32 for a null SS in long mode `[memory project_wedge_mechanism]` | upstream, not fixed | owed (02a §4) |
| The guest-poweroff direct route dispatches shutdown with the BQL held `[git:13c24d8c4e][R10 H38]` | open | owed (02a L.1, W.14) |

### 5.3 Dead rulings

These are not applied here: 01 §4a, plus the fuller table in `[R8 §4]`. Wire parity and golden
byte-identity in particular are dead: this document compares against reality and the purpose, never
against golden bytes.

---

## 6. Reconciliations owed

**In Layer 1.** The maintainer settled these readings on 2026-11-02:
- **§3.1 — no contradiction.** The flag is withdrawn.
- **§3.3 meant "one iteration per body entry".** For many instructions an iteration is just a load or
  a store, but an AArch64 MOPS copy iteration has both. Layer 1 has been corrected to that wording
  (§3.2 here).
- **§3.5 — no contradiction, and the flag is withdrawn.**
  - "Exact" means the wrong path's addresses and instructions are the evaluated ones, not guesses.
  - "Best-effort" refers to decoding a wrong path that may run outside code regions.
  - "An instruction-fetch the guest MMU cannot translate" is a fetch that would fault, in both modes.
    In user mode that is a fetch outside the process's executable mappings `[ruling 2026-11-01T21:43]`.
- **§3.8's "resynchronised to the frozen time on exit"** means that the timers agree with the
  architectural registers after an excursion `[ruling 2026-11-02]`. It does not mean "roll timers
  back and resynchronize them". The design meets that meaning by construction (§3.4): a wrong-path
  timer write is restored, its re-arm is never made, and no timer callback runs inside the bracket,
  so no resync exists. Layer 1 has been corrected to that meaning, as §3.3 was.

**Readings this document takes**: derived here, not ruled, and open to the maintainer's correction:
- **01 §3.10's "`MO_128` value read-back limit"** is read as the per-delivery bound: QEMU delivers
  each access's value up to `MO_128`, and an architectural access wider than that carries the
  concatenation of its delivered pieces, up to the 64-byte value width (D). Nothing is read back.
- **Ruling D4 and §3.8 under MTTCG**: (N−k)/N is this document's reading (§3.4); the choice is owed
  (below).
- **Departures from rev-3** (E). Rev-3 is a one-page design: the thread-pointer value first, the
  endpoint user-SP region for the degenerate case, spans ended by value-blind writes or return
  endpoints, pure kernel strands excluded, and "ONE capability check (… verified by observation at
  install)" with a loud refusal `[memory feedback_latch_process_semantics:60-62]`. Each departure,
  with its cost:
  1. A kernel-privilege write of a bound value names its thread at once, where rev-3's strand stays
     "foreign until the next endpoint" `[DB:thread_identity_note.md]`. Cost: the outgoing task's
     scheduler tail after the write is recorded under the incoming thread, "a few instructions
     early" `[R11 H1]`.
  2. The degenerate case uses the exact user SP, not an SP region, because two live threads cannot
     share one stack slot and a region is a heuristic `[R11 §1.2 H row 2]`. Cost: none known.
  3. The capability refusal is an alert at the condition. The 2026-08-18 ruling asks for an alert
     "If the OS (or the binary) does not identify threads via the arch regs, and we can't determine
     any other way to isolate a thread OS-agnostically", and tracing continues under the kworker
     ruling. The condition is observed at user endpoints, not assumed (E rule 3). Cost: a TLS-less
     cell alerts even where its user SPs separate its threads, because its kernel spans can still
     braid.
  4. Kernel threads are traced as their own strands, where rev-3 excluded pure kernel strands, per
     the 2026-08-21 ruling that kernel work in a gated space, kworkers included, is traced.
  5. A kernel-privilege write that leaves the thread pointer unchanged is not switch evidence, on
     every ISA. Cost: a switch between two threads with one value (two kernel threads at 0) is
     silent, where rev-3's "a write of 0 is still a switch" would split it.
  6. On riscv a write of `x4` from `sscratch` is not switch evidence (E rule 2). Cost: a switch
     carried only by that swap would be silent; none is known.
  7. On MIPS without HTW the EntryHi ASID is the key's root (owed, below).
- **Wrong-path reads of device-held state are `ABSENT`** (§3.4), the device-load rule applied to
  system registers backed by a device, as R10 states for x2APIC and LAPIC reads.
- **01 §3.6's "No page-table root, ASID, or process id is ever stored or compared as an identity"**
  is about **address-space identity**: what is traced is decided by content-at-vaddr alone. E's
  strand key uses the translation root, sampled at the user endpoints, only to keep the threads of
  concurrently live processes apart (a fork child, two static-image twins), which the architecture
  can tell apart in no other way. It never decides what is traced. Whether that reading stands is
  owed (below).
- **The 2026-10-28 ruling "x86 BQL hold during wrong-path excursions: KEEP for now, POST-REBUILD
  follow-up"** is extended to every target (§3.4). The hold is required by this design's choice of a
  total restore (§3.4 rule 3), not by reality: R10 holds that it is "not load-bearing for correctness
  once P4 holds" and asks that it be stated as a ruling `[R10 §6.2, §8.4 item 6]`, so §8.4 item 6 is
  carried, reshaped. Its cost is measured in Layer 3.

**Decisions owed to the maintainer** (recorded, not asked mid-work; each is a choice the rulings do
not settle):
- **The unfreezable components** of guest time (§3.4). This is the one list; every other place
  points here. Ledger entry 38a requires each to be "an explicit maintainer decision, not a footnote"
  `[memory project_livelock_theory_ledger:285-286]`. Each is a declared, counted deviation until
  measured:
  1. the execution of inline plugin ops in host code;
  2. the backend compile of injected ops, which is interleaved with QEMU's own compile and cannot
     be separated (02a Tm.1);
  3. correct-path retranslation the wrong path causes. Its two flush routes (a failed code
     reservation, 02a W.13, and the facts cap the wrong path fills, C) are counted as WP-caused
     flushes. The shared-cache pressure route measured `tb_flush` = 0 in 18 of 18 runs where it was
     tested `[memory project_livelock_theory_ledger:361-362]`. Against it stands the record that
     wrong-path-forced flushes are a correct-path-readable leak `[memory
     project_livelock_theory_ledger:196-198][git:269516e0e2]`, so each such flush is a witness, never
     an accepted cost;
  4. under MTTCG, the (N−k)/N error under unequal load;
  5. host-anchored device latency: a disk or network completion of host time *h* lands after fewer
     guest instructions when instrument time fills *h*, even on one vCPU with the clock frozen
     `[memory project_livelock_theory_ledger:1380-1383]`. It bounds every "where it would have been" (02a W.4,
     W.16) and every alone-versus-one-of-N identity off replay (A).

  A never-split sequence's under-bill under `-icount` (02a T.6) is a counted bound of at most the
  sequence's length less one, not instrument time.
- **The clock under MTTCG** (§3.4): (N−k)/N breaks D4's first clause for the excursing vCPU; a
  machine-wide freeze breaks its second for peers. Options: either of those, a peer stall for the
  excursion, or `-icount` for MTTCG with the wrong path on.
- **Peers' timer processing under MTTCG** (§3.4): the BQL hold, and the stall's hiding of peers' due
  VIRTUAL deadlines, delay every peer's timers and device work while any bracket is open. Options: a
  per-vCPU timer path that needs neither, `-icount` for MTTCG with the wrong path on, or the measured
  delay as a stated bound.
- **`-icount` in delivered captures** (§3.4, §3.6): the 2026-07-29 ruling says "icount is not
  canonical … Golden recipes may use it; delivered captures never"; the 2026-11-02 ruling supports
  both clocks. Whether the later ruling licenses `-icount` captures, or limits them to validation, is
  owed.
- **`latch_timeout`** (A): a golden user feature, a dead-latch detector for a latched process that
  dies without its END `[docs quickstart.rst:418-444]`, which the 2026-10-16 "no features should have
  been dropped" ruling keeps; against it, the 2026-07-29 load-invariance ruling, since its close point
  rides host load ("where a trace ends must not depend on what else the host happens to be doing",
  `[docs quickstart.rst:452-459][memory feedback_load_invariant_capture]`). Interim: kept as an
  opt-in close with its own reason, WALLCLOCK.
- **Load invariance on the virtual clock** (§3.6): if the ruled idle-versus-hog A/B comes back
  negative, the residual is QEMU's base emulation speed reaching a host-derived clock, and host I/O
  whose guest-instruction latency scales with the instrument factor on either clock. The 2026-07-29
  ruling calls such a change a major bug, and the 2026-11-02 ruling supports that clock.
- **The `timerlist_run_timers` re-arm bound** (02a Tm.8, §4): kept pending the maintainer's word
  `[memory feedback_fix_at_source]`.
- **The root in the thread key** (E). Without it, fork children and static twins that share a
  thread pointer and a stack address join silently: thread pointers collide across processes `[R11
  H4]`. With it, roots are compared. Against it: the 2026-08-21 record lists "root-equality as a
  cached identity layer" among the killed mechanisms, in the context of the gate, and quotes the
  maintainer that root-equality "risks all the things we are trying to avoid" `[memory
  project_latch_reduction:26-30, 49-53]`; the 2026-11-01 corollary records that "Root+ASID was tried
  multiple times in system mode and FAILED (root reuse after exit, KPTI CR3 swap, PCID variance,
  8-bit-ASID rollover, fork-COW …)" `[memory feedback_reality_is_the_ground:66-74]`. The 2026-07-13
  decision 2 keyed registers by `(asid, thread)`; it is an address-space identity by root, dead by 01
  §4a, and only its fact survives. **Within it, the MIPS EntryHi ASID as the root** on cores without
  HTW (E): against it, "Recycling, migration, and narrow-ASID identity are NON-CONCEPTS" and "ASID
  values on the wire are labels" `[memory project_latch_reduction:28-30, 58-61]`, "NOT the raw ASID
  field (MIPS 8-bit / ARM 8-16-bit roll over)" `[memory project_multiasid_plan:16]`, and a driven
  mipsel rollover run, 17 rollovers and 32 collisions per run `[memory project_handoff_2026_07_30:156-157]`. Interim
  reading: the root is kept, sampled at user endpoints, only to separate threads; on MIPS without
  HTW the ASID stands in for it, its changes counted as splits and its collisions stated as silent
  bounds (E rule 3).
- **The vfork span** (E rule 3): a vfork child's records stay under the parent until `_exit` or
  `exec`. Against it, "never a join"; design_b records the alternative as "a join … legitimised by an
  argument about a guest-OS contract" `[DB:DECISIONS.md:116-117]`, and rev-2, which raised it, was
  rejected on shape, so M7 was never answered `[memory feedback_latch_process_semantics:62-63]`.
  Interim: a stated silent bound.
- **The helper register-effect table** (B): a static plugin table, against the 2026-09-24 words
  "rather than static decode tables", because a template's facts are fixed before any helper runs.
  The record already holds a reconciliation: "we instrument the helpers … extend … env-diff
  machinery", "intelligent choke-point placement rather than a large sum of distributed listeners",
  never "a hardcoded series of per-instruction fixes", and an oracle build "per DISTINCT encoding"
  that changes what feeds the generator `[memory project_behavioral_oracle:10-14, 87-89, 178-179,
  211-216]`. Interim: the rows start from today's hand-adjudicated i386/arm tables and grow from that
  oracle-fed generator, static at run time; runtime observation verifies them.
- **A fork child of the marked program** (A): whether it is a second "marker program" under
  decision 4, which would invalidate a SimPoint segment. Interim: it is, since it is a second root
  live at user endpoints.
- **A wrong-path fetch from a device region or from unbacked physical memory** (02a W.2). Neither
  can be fetched without a device or bus read, which the wrong path never performs. Interim: the
  fetch produces no instruction, and the walk ends with the system fetch-fault stop. For an unbacked
  fetch with x86 paging off this departs from the hardware, which reads open bus and does not fault
  `[R9b §1.1]`, and from 01 §3.5's "an instruction-fetch the guest MMU cannot translate".
- **Synchronous firmware work** (E): traced as the calling strand's work, one frame deeper, against
  the record that classes riscv M-mode SBI work attributed to the process as a leak "Fixable by
  priv==M exclusion" `[memory project_kernel_asid_semantics:14]` and R5's "a fourth kind: firmware
  working for the kernel" `[R5 §1.4]`. Interim: traced, with its privilege in the record.

**Rulings folded in, 2026-11-02**, each where it is applied: both guest clocks supported (§3.4);
wrong-path writes forward (§3.4); MIPS cores without a hardware walker, with the CP0 TLB as the
fetch criterion (F, 02a W.2); QEMU's base translation time not modified, "Why make modifications we
don't need?" (02a Tm.1); the MIPS Compare-behind-Count rescue `[git:fb1cbca1bb, 1746348e32]` kept as
a declared, counted deviation until the architectural full-wrap arm is measured to wedge nothing, its
commit's emulator-time cause not accepted `[ruling 2026-08-12]` (02a Tm.8); thread identity by the
standing rulings (2026-07-30, 08-06, 08-17, 08-18, 08-21), with every Linux convention removed (E).

**In the authoritative docs** (not carried forward) `[R1 §5.5][R2 §5.4][R3 §5.2][R5 §8][R6 §9][R7 §9.2][R9a §5][R9b §5E]`:
- `qemu_modifications.rst`: version 12 (it is 25); the live description of the removed Capstone
  surface, operand metadata included; no section for the dataflow ABI; the ELF-attribute claim; the
  halt family "stops there"; "warns on -icount".
- `format.rst`:
  - writeback = INT_ADD;
  - REP identified by Capstone;
  - async on a BB boundary;
  - "a cut-short block mints no template" (the code mints partials);
  - `dst_dep` "refiner-produced";
  - the pinsrd worked example, which lists the merged register as a source `[R1 §3 item 2]`;
  - "branch … is the last instruction" against its own n−2 rule `[R1 §5.5]`.
- `limitations.rst`: Capstone operand-metadata sections; "Capstone decode failures"; "a speculative
  wander never adds a template"; the extent-only "the committed template is kept" `[R3 §5.2]`; the
  `asid_root` key; KPTI "stands down".
- `reference.rst`: a direct call "produces no wrong path" `[docs reference.rst:399-401]`, though the
  same page states the fall-through rule for direct jumps `[docs reference.rst:378-388]`; the code
  walks the fall-through, which is right (F). Also the register-ID claims that the 22 contradictions
  contradict `[R1 §5.4]`.
- `quickstart.rst`: exit 89 and CPU-model refusal; "single-address-space"; `unknown_warnings`
  "Capstone-flagged"; the per-window dead latch.
- `extending.rst`: nonexistent APIs and fields (`insn_dataflow_set_opcode`, operand fields), the
  `isa_properties` location, `branch.cond` for `jump.cond`, and a RISCV_VTYPE step the code never does
  `[R1 §5.5]`.
- `architecture.rst`: async on a BB boundary; the `asid_root` key (the code keys by window ordinal);
  `teq` as a mid-TB terminator; operand `scale`/`shift_type` `[R1 §5.5][R3 §5.2]`.
- `decoder.rst`: a `wp_event_flag` map that no longer exists `[R7 §9.2 F5]`.
- Header and source comments: "five verbs"; "NO DECODE SITE REFUSES"; `rep_*` zero-iteration
  re-entry; "slot 0..24 → 1 byte"; the encoder's per-chain WP fork and `EXTRA_*` `[R7 §9.2 F5]`;
  `cond_branch` "reads zero"; Capstone ids in `generic_ids.h` `[R1 §5.5]`, and its contrary "Fold it
  onto whichever existing ID roughly matches its role" `[R1 §5.4]`; a `borrow` comment that denies its
  own call site `[R1 §5.5]`; "Unconditional direct jump/call: resolve_wrong_target returns 0 (no wrong
  path)" `[src champsim_tracer.cc:7139-7140]`, while the code walks the fall-through (F).

---

## 7. Ready for Layer 3

Every part and data structure is introduced above. Layer 3 specifies the functions inside each
part. What remains open is a measured decision, a format, or an enumeration. Each one is named here
with the part that owns it:

1. **Retirement delivery cost** (§3.1): measure per-exit and per-instruction delivery against the rate
   bar.
2. **The cost of launching each excursion after the TB returns** (F).
3. **The backend experiment** (I, tester e), and **the lazy WP layer's size cost** with initial values
   (tester c).
4. **The op-walk derivation rules per op class**, and for each lowering artifact, the side that
   carries its fold knowledge (B).
5. **The coverage census** of rules and provenance per target, driven to zero (B).
6. **The per-target enumerations** of retirement sites, exit hooks, commit-time-effect gates, and
   fetchability walkers (02a).
7. **The vocabulary schema**, the register-ID table against the 01 §3.4 policy, and the extent
   encoding (B).
8. **The capture serialization strategy** for multi-vCPU (§3.5).
9. **The BBV producer's interval format** (A).
10. **The container** that avoids a copy at close, and how a consumer skips to the warm-up boundary
    (I).
11. **The instrument-time rule** on the virtual clock: its measured cost per callback, and its error
    under unequal MTTCG load (§3.4, 02a Tm.1).
12. **The helper-declaration and guest-memory envelope formats** and their lower-bound check (B, 02a
    T.2).
13. **The dictionary's retained-state bound**, measured, and the tail-discovery bound (C).
14. **The per-target lists** of effect choke points and of helpers that must take the BQL
    conditionally (§3.4, 02a W.6, W.14), and the measured cost of the BQL hold under MTTCG (02a W.15).
15. **Identity during fast-forward** (E): the cost of delivering E.1–E.4 and the thread-pointer
    retirements while no segment is open, and the binding table's retention bound.
16. **The freeze census** (§3.4, 02a §6 item 5): a source-derived list, per target, of every
    guest-readable clock, counter and timer path, each with one per-excursion row and a planted
    control. Any component that cannot be frozen goes to the maintainer `[memory
    project_livelock_theory_ledger entry 38a]`; five are already owed (§6).
17. **The fixed per-TB cost**, measured against the rate bar (02a Tm.1).
