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
   the previous rebuild, and the testers. It plays three roles:*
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
| D → F | "a correct-path branch with a wrong side retired, with this direction and target", which requests an excursion | R |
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
counts only user-privilege instructions of gated contexts. It is in the same unit as the BBV that
produced the schedule. Positioning must not depend on the wrong path `[ruling R-1016-C]`.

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
- **The position clock.** A per-program counter of correct-path retired instructions, fed by the
  retirement delivery (D) or by QEMU's exact retired count during fast-forward (02a §R.4). In system
  mode the count set is user privilege in gated contexts (E). Positioning, absolute from the anchor
  and monotone across segments, is a separate thing from each window's budget `[git:c360fdec50]`.
- **Multi-threaded programs.** The position is defined **once, for both modes**: the total retired
  user instructions of the traced program across all its threads. It is deterministic for a single
  thread and interleaving-dependent under MTTCG, which the documentation says.
- **The BBV producer.** The rebuild ships its own BBV producer, which counts the **same unit** from the
  same retirement count and emits one interval stream per program. Simpoint offsets therefore land by
  construction, not by imitating a producer's TB-entry billing.
- **Segments.** A segment is one stand-alone trace: its own header, dictionary, encoder state, context
  maps and register baseline. **Several segments may be open at once.** When regions overlap (cluster
  k+1's warm-up begins before k ends), every open segment covering an instruction receives its records.
  That is how N overlapping regions each get a complete stand-alone trace.
- **Overlapping segments and the wrong path.** A segment must be the trace a run of that region alone
  would produce: "A region's trace is byte-identical whether traced alone or as one of N" `[§3.7]`.
  An indirect branch's wrong target comes from the segment's own target history, and `wpprune` from
  the segment's own counts (F). Two open segments can therefore decide differently at one branch.
  The wrong path then runs **one excursion per distinct decision** and routes each chain only to the
  segments whose decision it is. An excursion takes no guest time and its state is restored, so
  running several changes nothing else. Where all open segments decide alike, one excursion serves
  them all. That is always the case for a non-indirect branch.
- **Routing.** The segment router routes every record in the record model (H) to the segments that
  cover it.
- **Terminators.** A segment is closed by exactly one of:
  - budget (OK);
  - END;
  - program EXIT (user mode);
  - SHUTDOWN;
  - RESET (the new world is never recorded);
  - CEILING (owned-context `stall_ceiling`, or any-context `stall_ceiling_any`);
  - IDLE (`latch_idle_insns`, or the opt-in wall-clock `latch_timeout`).

  **The close reason is recorded in the trace.**
- **Install-time check.** It verifies that a *live* terminator exists for the chosen policy.
- **Ending in user mode.** When the last user-mode window ends before the program, the run ends with a
  distinct, documented exit status.
- **Markers.** START/END are detected at translation of a never-split sequence: one scan, with no wait
  for execution, as the maintainer set it `[memory project_latch_reduction]`.
  - Detection counts only on **correct-path translations**. Wrong-path and translate-on-demand
    translations (C tails, G mints) never fire a marker `[src champsim_tracer.cc:10500-10505]`.
  - Never-split keeps the whole sequence in one TB, keyed by every physical page it covers. That makes
    the translate-time decision valid across a page straddle too: the 2026-08-01 design decided
    straddlers at execution only because a sequence could span TBs `[memory project_marker_detection]`.
  - A jump into the middle of a sequence is not a marker.
  - START latches the vaddr; END releases it.
- **END semantics.**
  - END closes at the end of the block the END marker fired in `[ruling 2026-08-15]`.
  - END terminates the run regardless of outstanding simpoints.
  - END always wins, even in an ungated context.
  - END is non-reentrant.
- **Policies.**
  - `policy=latch`: every address space that maps the latched marker bytes is traced.
  - `policy=trace-all`: the first START opens whole-system capture.

**QEMU NEEDS.**
- The exact retired-instruction count, correct path only, cheap enough for fast-forward
  (02a §R.4).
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

The `;` separator is dropped: it is pre-release back-compat with no consumers `[R6 §7]`.

**LAYER 3.** Specify:
- the segment router;
- concurrent-segment lifetime;
- the install-time terminator-liveness check;
- the BBV producer's interval format;
- the exit-status value.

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
  - A TCG partial-write merge read is not an architectural read `[R1 §3 item 1]`.
  - The TB-epilogue PC write belongs to no instruction.
- **Ops are read before `tcg_optimize`.** Dead-store elimination deletes real writes, and a `movcond`
  write is a real write whether or not the condition fires.
- **A false dependency edge costs as much as a missing one** `[§3.4]`. So:
  - an over-approximation is admissible only as a *declared* coarse answer, counted;
  - an empty provenance is a fact (a zeroing idiom reads nothing as data) and is published as such.
- **Access shape is the architectural shape, identical in user mode, system mode, CP and WP:**
  - DC ZVA and CBO.ZERO are one block write, not 16-byte or byte pieces;
  - x86 INS is one store. QEMU's dummy restartable write is an emulation artifact, tagged and never
    published (02a R.7);
  - nothing is clamped.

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
   its effects cannot be read from the op stream. They are **declared once per helper, where the
   helper is defined, on all four ISAs** (02a T.2): the guest registers and env fields it reads and
   writes, and the memory it may access. A declaration is exposure of the helper's behaviour, stated
   once. It is not a per-decode-site derivation.
   - Declarations are **verified, not trusted.** The behavioural oracle's runtime boundary diff
     (state diff as lower bound, IR as upper bound) checks every one in validation. The oracle cannot be
     the tracer's own source: it costs 300–475× in-window `[memory project_behavioral_oracle]`.
   - Today's i386/arm helper-usage tables are the first such declarations. riscv and mips have none,
     so every result of their env-pointer helpers is unbounded today `[R1 §4.3]`.
2. **Exposed by QEMU as narrow statements of fact**, because no op carries them:
   - the decode rule that accepted the bytes;
   - folded immediates and displacements;
   - folded lane selectors;
   - whether contiguous lowered accesses are one architectural access or many;
   - no-access effective-address parts;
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
it means. The table refuses a rule it cannot read, and the build refuses a reachable rule with no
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
  namespaces, TCG globals and gdbstub, joined by two hand-maintained tables per ISA. That split
  produced its own bugs `[R1 §5.4 R9-R11]`.
- **The aliasing policy is 01 §3.4 alone:**
  - control registers are split from sticky status (FPCR/FPSR, frm/fflags, x87 control vs
    status/tag, MXCSR);
  - `vstart`, `vxrm` and `vxsat` come off `vl`/`vtype`;
  - `vlenb` and FIR get no edge;
  - MIPS fcc is per code, or published as a merge;
  - one ID per physical register (MSA W = F);
  - the lost registers are filled (MXCSR, CP0, UserLocal, MSACSR, S/M-mode CSRs, SME, aarch64
    sysregs).
- **The budget.** Today at most 109 of the 251 allocated IDs are used (255 generic IDs is the
  declared bound, `[§3.10]`). Filling the lost registers at one ID per physical register has not been
  counted yet. Layer 3 counts it, and where the count would exceed the bound it states the folding,
  using the "what would alias what" rule. The 22 contradictions between
  today's tables and this policy `[R1 §5.4]` are requirements, and validation checks the generated
  table against the policy.

**Lanes.** The four dynamic per-slot masks (src, dst, load, store) are computed at retirement from the
stated kind and shape. A non-elementwise operation is never published as lane-parallel because gvec
expansion implied UNIFORM `[src include/exec/insn-dataflow.h:1171-1179]`. The active-lane gate (SVE predicate, RVV
`vl`/`v0`) is either exposed at execution or kept as a chosen bound: 01 §3.10 lists the SVE predicate
value and RVV vstart/tail as bounds.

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
- **MIPS:** MSA (180/180 patterns with no word); TX79, VR54xx, Octeon, Loongson, LCSR; microMIPS,
  MIPS16e, nanoMIPS and MXU (zero statements); **DSP has no rule at all**, so whole CP TBs are refused
  today. Release 6 is out of the rebuild's scope until the rebuild succeeds `[§3.6][ruling 8]`;
- **aarch64:** SYS/MRS/MSR/TLBI/ZVA and CPY*;
- **x86:** `multi0F`, 3DNow, RSM, UD.

Coverage is measured, not assumed.

**QEMU NEEDS** (all at T, once per translation):
- the op-stream exposure;
- per-helper effect declarations (verified by the oracle in validation);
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
- IR is the upper bound and a state diff the lower bound;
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
- ERET/IRET typed as return;
- the 5th immediate silently dropped `[R9a §5.1]`.

*Compensations not carried:*
- the dependency-refiner library;
- the Capstone boundary;
- the delay-slot string match on rule names;
- positional memop attribution with lockstep rescan and straggler carry;
- two register namespaces;
- the dead RISCV_VTYPE kind;
- the canonical-duplicate fold;
- every statement verb that only re-states what an exposed op could show: epilogue windows, `borrow`,
  `preserve_read`, `block_stop`, split/element un-folding to fit row caps.

All from `[R1 §6][R9a §8]`.

**LAYER 3.** Specify the op-walk derivation rules per op class. Specify the helper-declaration
format and its oracle check.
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
    long: a zeroed page decodes as a slide on x86 and aarch64, and with translation off the whole
    physical map is fetchable. So discovery stops at a stated bound on the template length, a chosen
    bound that Layer 3 fixes and the header records. It leaves the same "content known through
    instruction k" mark. It never drops what was fetched, and it never claims a run-ender it did not
    see. Discovery is a static read, so the bound changes no executed extent.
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
    - QEMU reclaims no code space for an invalidated translation until that flush, so the store is
      bounded by the code buffer.
    - Every reference to a template happens while a translation containing it is live: a
      correct-path or wrong-path execution, or a translate-on-demand mint (G), which writes its
      template at once. So a segment that opens later still writes the template's full facts at its
      own first reference.
    - The in-flight block (D) pins the facts it is assembling until it is emitted, so a flush between
      two translations of one run loses nothing.
  - **The per-segment dictionary** keeps, once a template's facts have streamed out at its first
    reference in that segment, only its content key, its id and its aggregate counters.

  Wrong-path wandering legitimately mints many templates: 2.4M one-instruction templates at fresh PCs
  reached 8.9 GiB when full facts were retained for the run `[memory
  project_heap_runaway_solved][R3 G16]`. Here the facts live only as long as their translation, and
  each template costs a key and counters per segment. That is the bound, measured as an acceptance
  axis. A wrong-path walk never runs past its budget, so the nop-slide giant templates (runaway B)
  cannot come from the wrong path. Tail discovery is bounded too (below).
  - Correct-path, wrong-path-first-seen and never-executed (G) templates live in **one dictionary**.
  - Template ids are per segment and carry no meaning beyond identity.
  - Correct-path *content* never depends on the wrong-path setting. Content means the decoded
    correct-path facts, not their encoding: a renumbering, or a value carried in an entry instead of
    as a template's initial value, is not a difference. Any other difference is a containment
    defect, which must be zero `[ledger #513]`.
- **Template contents.**
  - Static shape: the per-instruction `InstructionFacts`, the run-ending flag or "tail not fetched"
    flag, the fall-through PC, and `symbol_name`.
  - **Declared field slots**: which memop, destination and lane-mask slots each instruction can
    populate. These are known at translation.
  - **Initial values, per tester (b)** (§3.3). Each slot's initial value is the value its first
    reference observed, on whichever path, **with that value's state** (`OBSERVED`, `TAINTED`,
    `ABSENT`). A template minted unexecuted (G) has every initial value `ABSENT`. This serves tester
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
- unbounded wrong-path minting with full facts retained exhausts memory (#91). The fix is the
  keys-only retention bound above, not a cap that drops fetched content.

*Failures not repeated:*
- **The WP loop dedup**, the maintainer's named golden bug, **not fixed in golden**
  `[src champsim_tracer_wp.cc:298-349,1893-1904]`.
- **Placeholder-byte templates**: 60.8% of an x86 wp16 dictionary, **not in golden**; fixed only off
  branch at `[git:9b55be35aa]`.
- The WP first-fetch poison refusing real code (**not fixed**).
- MIPS WP TBs crossing pages under a borrowed `CF_SINGLE_STEP` (**not in golden**).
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
- the separate alternate store with ids above executed ids;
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
- **Each `Retirement` delivered by QEMU** appends one instruction's committed values, its successor
  and direction (if it is a transfer), and its extent.
- **Each `Access` delivered by QEMU** carries the instruction's identity and **the static access row it
  realizes**. Attribution is therefore exact, not positional.
- **Value states.** A value wider than the read-back bound is `ABSENT`, never zero (01 §3.10 keeps the
  bound). A failed read-back is `ABSENT`. A physical page with no translation is `ABSENT`, never the
  last translation.
- **The invocation is emitted the moment the block is left.** That moment is one of:
  - the terminator retires;
  - a fault is entered (prefix `[0,k)`; the same template continues `[k,n)` after return);
  - an async interrupt departs (async exclusion, E);
  - a context switch;
  - a segment close: the extent that retired, with an unresolved successor declared `UNRESOLVED`,
    never guessed.

  A block whose terminator retired always has its outcome, so "unresolved" occurs only when execution
  genuinely stopped before the terminator was observed.
- **REP and MOPS iterations** arrive as **per-iteration retirements**, each with coherent registers
  (§3.2).
- **The correct-path retirement of a branch that has a wrong side** is also the **excursion request**
  to F. Wrong-path retirements never request nested excursions, and a REP/MOPS iteration never
  requests one (F).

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
- the direction is QEMU's `[git:59f8101261]`;
- a deferral the instrument does not force still skews `[git:0e69c21df7, on no branch; pinned at refs/evidence]`.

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
    return to user. Two live threads cannot share a user stack `[R11 §1.2 H]`.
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
- **Never a join.** Two threads under one id braid two programs into one strand. The consumer then
  gets false register dependencies, a wrong branch history and corrupted per-thread state. That is
  #137's 59,470 `tid=0` records `[R11 §1.2 F, §4.3]`. A split (one thread under two ids) costs only
  a fresh REGFILE and a mapping decision. So where the architecture cannot tell two threads apart,
  the record never claims they are one.
- **The async window belongs to the thread that was interrupted.** The interrupted thread's block is
  emitted at delivery, with the departure PC as its successor. The handler runs on that task's
  kernel stack. If it preempts, the task resumes later, possibly on another CPU, inside that same
  handler's exit path. That tail is still the interrupt's work, not the task's, so the window is a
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
- **Program order is strict within `(thread_id, asid)`.** No global order is promised. Two concurrent
  threads never share a tid.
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
- **Per guest thread, a `ThreadState`.** It holds the nesting stack (pushed on exception entry by
  cause, popped last-in-first-out at every exception return, whatever its target), whether its initial register file has been emitted in each
  segment, and its end status.
- **The content gate:**
  - At every committed address-space change it re-reads the latched marker bytes through the live
    context. The read runs on the owning vCPU's thread.
  - A context that delivered the marker bytes at translation is admitted at translation.
  - Scope: every address space mapping the latched bytes. That includes concurrent instances,
    successors, fork children, and kernel code in a gated space, including kernel threads running on a gated address space,
    traced as their own thread.
  - The marker-page residency contract stands (mlock). Software-TLB MIPS needs no refusal
    `[ruling 3', 2026-10-28]`.
- **The async-exclusion window, a frame on the interrupted thread's nesting.**
  - It opens at async delivery. The interrupted block is emitted then, at its observed extent, with
    the departure PC as successor.
  - It closes at the exception return that pops that frame (02a E.2).
  - A context switch inside the handler suspends it. When the thread is switched back in, the rest of
    its handler stays excluded until that return. No PC, thread-pointer or root comparison is made.
  - An abandoned window leaves the successor `UNRESOLVED`.
- **Context records:** THREAD_SWITCH, ASID_SWITCH (the label on first sighting), REGFILE (a thread's
  initial registers at its first appearance in a segment), THREAD_END, and DEVIO START/STOP (`devio=1`).
  - **The owner is the thread whose store published the request to the device.** That store is a
    vCPU store in every case: the virtio doorbell, with or without ioeventfd; the IDE/AHCI command
    register write; or, under notification suppression, the ring-descriptor publish the device
    consumes. Kernel-internal I/O is published by a kernel thread, which is its own thread (above).
  - QEMU states the owning store per request (02a E.8), so the owner is exact on every path. It is
    `UNRESOLVED` only for a request that no observed store published.
  - Golden's positional fallback, `attr=pos`, is "a guess otherwise" by its own documentation
    `[docs quickstart.rst:979-992]`. It is not carried, and neither is golden's `ioeventfd=off` /
    no-iothread recipe, which existed only because golden saw the doorbell on one QEMU path.
- **Thread identity, from architectural state only.** These are the standing rulings:
  - "use the ISA way of identifying each thread. Do not rely on fungible signals or OS-specific
    interpretation" `[ruling 2026-08-06]`;
  - "threads can be identified through the previously established means" `[ruling 2026-08-21]`,
    which are the thread pointer and the rev-3 endpoint design `[DB:thread_identity_note.md]`;
  - a kworker is its own thread, and kernel work in a gated space is traced `[ruling 2026-08-21,
    reaffirmed 2026-09-24]`;
  - "If the OS (or the binary) does not identify threads via the arch regs, and we can't determine any
    other way to isolate a thread OS-agnostically, then we must alert loudly" `[ruling
    2026-08-18T01:05Z]`.

  With every Linux convention removed `[ruling 2026-11-02]`, the rules are:
  1. **User code.** A thread is named by its thread pointer's value, read value-blind. Where that
     value is degenerate (0, or not distinct), it is named by its user stack region, read only at
     the true endpoints of kernel excursions and at a thread's first user sighting (rev-3).
     Kernel-interior SP is never a signal.
  2. **The strand is the pair.** `thread_id` is unique within an address-space label, and the
     strand is `(thread_id, asid)`. So two processes of one static image, which share a
     thread-pointer value `[git:75f8e8f987]`, are two strands. The label is carried, never compared
     as an identity, and no thread key contains it.
  3. **Kernel spans** (rev-3's span rule):
     - **Opening.** A span opens at an exception entry from user and belongs to the entering thread.
     - **Switch evidence.** The retirement of any write to the thread pointer at kernel privilege is
       switch evidence. It is value-blind, so a write of 0 counts.
     - **Binding.** At switch evidence, the value written names the thread from then on:
       - a value already bound names its thread;
       - the **first** such write after an entry from user binds a value never seen before to the
         entering thread. riscv's trap entry writes `tp`, so the entering thread keeps its id;
       - a later never-seen value is a new thread. That is how a kernel thread whose pointer is
         distinct becomes its own thread;
       - a degenerate value starts a **fresh, unjoined strand**: a split, counted, never a join.
     - **Ending.** A span ends at the return to user, which names the resumed thread by rule 1.
     - **No context change.** A write that leaves the thread unchanged (riscv's entry and exit swaps)
       does not split a block.
  4. **Where the architecture is silent, the tracer says so loudly.**
     - An OS can switch threads in the kernel without writing the thread pointer. x86, aarch64 and
       MIPS kernels switching to a kernel thread whose pointer is 0 are examples. The kernel work
       after that switch stays under the previous id, and nothing architectural shows it at the
       moment `[R11 §4.2]`.
     - It does become provable at the next endpoint: **a return to user that resumes a different
       thread than the span's** proves a join. That is detected, counted, reported on stderr and in
       the statistics, and flagged in the segment end record `[ruling 2026-08-18]`.
     - Not every join is provable. Thread A switching to a kernel thread and back again leaves no
       trace at A's return. So the segment end record states whether kernel-thread attribution was
       **verified**: it is, only if kernel threads were actually named in the segment (rule 3 minted
       a kernel-privilege value). Otherwise it is stated as **unverified**, never claimed. That is
       what "a kworker is its own thread" can mean without OS knowledge.
  5. **Refusal (exit 90)** fires only for an architectural impossibility: two live user threads with
     a degenerate thread pointer that share one user stack region at their endpoints. It is
     detected when it is observed, never assumed.
  6. **Thread end** is not architecturally observable in system mode. A thread-pointer value reused
     by a later thread continues the old id. They are never concurrent, so that is a stated bound,
     not a join.
  7. **User mode** uses `cpu_index` per `clone`, plus THREAD_END on reuse.
  8. **MIPS MT** is one TC per VPE, and per-TC identity is not invented. On cores without UserLocal
     (malta's 24Kf), every thread's pointer is degenerate, so rules 1, 3, 4 and 5 decide.

**QEMU NEEDS** (02a §E), all synchronous at the instant, with context sampled then:
- **Exception entry with cause class** (re-execute, advance or async), handler PC, fault address,
  resume PC, and the attempted access of a memory fault. Advance-past exceptions are included, and x86
  MCE is classed as async. In user mode: signal queueing and delivery (02a E.1).
- **Exception return with target, for every return.** That includes x86 real-mode `iret`, AArch32
  `eret`, riscv `mnret`, MIPS `deret`, and user-mode `sigreturn`.
- **The thread-pointer commit,** derived from op exposure plus retirement. No new event (02a E.3).
- **Complete address-space-change coverage:** MIPS `tlbr`, `mttc0` and MMID; aarch64 TTBR1 and
  TCR.A1, with the label reporting the real ASID.
- Debug reads through a context without PAN or SUM.
- Run-on-a-specific-vCPU.
- Devio doorbell attribution.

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
- the migration warning;
- `async_run_on_vcpu`.

All from `[R5 §5.3]`.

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
- **One criterion: would the fetch fault?** On a core with a hardware walker a TLB miss is not a fault.
  The walker services it speculatively and the fetch goes on, so the criterion is the address
  space's mappings, "which pages are code pages, effectively which would 'fault'", never the TLB
  `[ruling 2026-11-01T21:43][ruling 2026-10-15: "TLB misses in system mode should NOT prevent
  speculative ifetch"]`.
  - On MIPS cores that describe their page tables architecturally (HTW), the query walks them.
  - On cores without a hardware walker (malta's 24Kf and 34Kf), the walk after a miss is the OS's own
    refill handler. A wrong-path fetch that misses the CP0 TLB therefore traps into the kernel and
    cannot proceed, so it would fault: that is stop 3. A context switch into the kernel is inbound
    anyway. There the CP0 TLB is the only architectural mapping state, and it is the criterion
    `[ruling 2026-11-02]`.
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
  excursion. Wrong-path branches never launch nested excursions `[qs]`. QEMU runs the excursion
  immediately after the correct-path TB returns, before interrupt or exception handling. The TB that
  retired the branch is made to exit there; no correct-path host code is live (02a W.4).
- **Entry state and start PC, per delay-slot class:**

  | Class | Entry state | Start PC |
  | --- | --- | --- |
  | No delay slot | just after the branch retired | the other side |
  | MIPS delay slot | after the slot, which executes on both sides | the other side |
  | Branch-likely, correct path taken (slot executed) | after the branch and **before** the slot, because the not-taken side annuls it | branch + 8 |
  | Branch-likely, correct path not taken (slot annulled) | after the branch | the slot, then the taken target |

  R6 compact branches and forbidden slots are out of scope with R6 `[§3.6]`.

  The state "before the slot" exists because, while the wrong path is on, QEMU ends the TB between a
  branch-likely and its slot. The excursion launches when that TB returns, before the slot has run
  or stored anything (02a T.8, W.4). The TB break moves no true-BB boundary, because blocks are
  assembled across translations (C).
- **Directions.** Each case is derived from how a real frontend comes to fetch the wrong stream. The
  trace holds no predictor or BTB state `[ruling 2026-11-01T22:17]`. It records the single stream a
  mispredict of that kind would deliver, chosen from facts of the execution.

  | Correct path | How a frontend mispredicts it | Wrong path |
  | --- | --- | --- |
  | A conditional branch fell through | it predicted taken | the taken side's static target (T.7) |
  | A conditional branch was taken | it predicted not taken | the fall-through |
  | A direct jump or direct call was taken | its direction cannot be wrong. The only mispredict is a BTB miss: the frontend did not know a branch was there and fetched on sequentially | the fall-through `[ruling 2026-11-02: "It replicates a BTB miss which is the only way a call would be mispredicted"]` |
  | A commit-time redirect (a system-mode syscall, trap or exception return) was taken | the frontend fetches past it sequentially until commit redirects | the fall-through |
  | An indirect jump, indirect call or return went to target *t* | the target was predicted wrong | the **most common *wrong* target**: the target this branch has gone to most often on the correct path, other than *t* `[ruling 2026-11-02]` |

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
  - **The chosen bounds.** They are bounds, stated as such: 16 targets per branch. A tie goes to the
    most recent target. When the table is full, the entry with the lowest count is evicted, and among
    those the least recent.
  - **Fewer than two distinct targets.** With fewer than two distinct targets observed, the wrong path
    is the fall-through: a branch that has only ever gone one way is mispredicted only by a BTB miss.
    If the fall-through equals *t* too, there is no excursion.
  - **Lifetime.** The history belongs to the segment. It is reset at segment open, so a SimPoint trace
    never depends on an earlier region. That fixes golden bug F15 `[R6 §3.3]`. The `wpprune` counts
    have the same lifetime. Overlapping segments are handled in A.

  Golden computes these directions with these bounds `[src champsim_tracer.cc:7019-7097][src
  champsim_tracer_branch_history.cc:20-150]`. Its `reference.rst` says a direct call "produces no wrong
  path" `[docs reference.rst:384-401]`, which is a stale doc, not carried (§6).

  **No excursion** is launched when:
  - the edge is coincident, so both sides fetch the same stream;
  - the instruction is a conditional trap, which is a compare and not a branch `[git:5bf597d751]`;
  - the wrong side would be the stream actually taken, for example a fall-through equal to the
    actual target;
  - the record is a REP or MOPS iteration, or its exit. The frontend fetches the instruction once.
    Its iterations are issued from the count register by the back end (the string microcode, or the
    MOPS sequence's own iteration), not by fetch. The self-loop is how the iterations are rendered
    (§3.2), not a fetch decision.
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
  - **Any read of memory or of a commit-time register that an older wrong-path instruction wrote
    is forwarded** that data, from the store buffer or the register shadow (§3.4).
  - An MMIO or port load is never performed and never forwarded; its value is `ABSENT`. A device
    register is not memory: what it returns is the device's, not the bytes last stored.
  - Otherwise, an architecturally side-effecting read is not performed; its value is `ABSENT`.
    Examples are an interrupt acknowledge or claim (ICC_IAR, PLIC claim) and a UART receive. Such a
    read is an effect (§3.4).
  - A pure read returns the architectural value **at the excursion's instant** (§3.4). That is the
    frozen time for a time-derived value (CNTVCT, `time`, RDTSC, MIPS Count), and the entry value
    for a status bit a device or peer can change (`mip`, `Cause.IP`, a GIC pending bit). MIPS Count
    is architecturally a pure counter: QEMU's lazy timer expiry inside the read is an emulation
    detail, so the expiry is suppressed and the frozen Count is returned `[R10 §3, C-expiry]`.
  - An entropy read (RDRAND, RNDR, IRG, riscv `seed`) does not advance the pool; its value is
    `ABSENT`.
  - MIPS `Random` is a free-running architectural counter, not an entropy source. A wrong-path read
    returns its value at the instant without advancing it. QEMU's per-read LCG step is an emulation
    detail, suppressed like the Count expiry.
  - The destinations of a syscall or a skipped faulting instruction are `NOT-PRODUCED`.
  - QEMU continues on an internal deterministic placeholder, because the walk must not stop: stopping
    under-modelled about 8% of pollution `[R4 §3.3]`. **The placeholder is never serialized as
    observed.**
  - The engine propagates **taint** over each instruction's own dataflow (destination ← sources;
    stored data → store-buffer bytes → later loads). Every value derived from an unobserved input is
    `TAINTED`, and so is every branch direction resolved on such a value.
- **Content.** WP-fetched content gets its own template if its bytes differ (C). First-seen WP
  templates enter the dictionary. A WP read never mutates CP-persistent state.
- **Tester (c).** WP chain deltas are based on CP state at the branch plus template initial values.
  WP state does not persist across chains (§3.3).
- **`wpprune`** (opt-in, default 0) stays as a cost knob that omits coverage and changes no fact. Its
  counts are per segment.

**Containment is one rule from reality** (§3.4). A wrong-path write is speculative: its data is held
(store buffer, register shadow) and forwarded to every younger wrong-path reader, then squashed.
**Its effect on the machine, like that of a read with a side effect, waits for a commit that never
comes, so it is never performed.**
- Memory writes go through **one host-independent sandbox route**: the store buffer with forwarding,
  the atomic shadow, every host-pointer helper gated, and tag memory.
- The defined snapshot (02a W.1) is taken and restored. It holds exactly what the wrong path can
  write and nothing a device or a peer writes.
- The excursion is one bracket. Guest time is frozen and its processing stalled for the whole
  bracket.

**QEMU NEEDS** (02a §W):
- the contained speculative session and its step with a structured outcome;
- the launch immediately after the correct-path TB returns, before interrupt handling (02a W.4);
- the fetchability query;
- WP retirement and access delivery;
- the commit-time-effect gates, including exception-return gates (missing today);
- one sandbox route for memory;
- per-unit REP/MOPS stepping on the WP. That means a dedicated one-iteration translation meaning,
  never the borrowed gdb `CF_SINGLE_STEP`, and MOPS helpers that yield per unit instead of the
  256-byte clamp;
- WP translation of at most the remaining budget;
- a code reserve sized by the budget (02a W.13);
- page-lock discipline (02a W.14);
- the one-bracket excursion, with time frozen and stalled, and zero cost to every guest budget (02a
  W.16, Tm.1–Tm.3).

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

All from `[R4 §5.4]`.

*Lessons honored:*
- back-end faults never stop a wrong path `[ruling 2026-07-12]`;
- commit-time redirects fall through `[ruling 2026-09-25]`;
- a cold QEMU TLB is not a fetch fault `[git:ab762d639c]`;
- zero time, and the restore is the suspect;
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
- placeholder-byte instruction fetch;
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
- x86 wrong-path port-I/O, x2APIC-MSR and MMIO reads returning 0 instead of an unobserved value
  `[R10 §8.2]`.

*Compensations not carried:*
- nested-in-callback support (re-runs on a flush, kick deferral, slice save/restore). The code
  reserve is kept, but sized by construction (02a W.13). The x86 BQL hold is **kept by ruling** until
  after the rebuild `[ruling 2026-10-28]`;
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
- Translation declines (a full buffer) are counted, never silent.

**SHAPE.**
- **Options:** `static_templates=0|1` (default 0) and `static_depth=N` (default 4). They walk alternate
  successors through translate-on-demand into the same dictionary (C).
- **Bound:** a per-segment budget, with counters (checks, mints, depth mints, unmapped skips, budget
  hits, declined translations).
- **Wire flag:** none. These templates are ordinary dictionary entries with zero executions.

**QEMU NEEDS.** Translate-on-demand and the fetchability query, both from a callback, in a stated
mode (02a §T.5, §W.2).

**EVIDENCE.**
- The depth knee measured at 4 `[git:54374acde6]`.
- The separate alternate store and its "byte-identical whether on or off" id scheme are dropped. They
  served the dead wire-parity goal `[R3 §6 item 10]`.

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
    - the window facts (`start_insn`, `warmup_insns`, `total_target_insns`, `simpoint_weight`, and
      the warm-up boundary index);
    - **`wpdepth` as a field**;
    - the guest clock configuration: virtual clock with agency, or `-icount` with its shift and sleep
      mode;
    - provenance (command, program, comment, datetime, target);
    - the encoding maps.

    It is known at open and written first.
  - **Template.** Static shape, declared slots, and initial observed values. It is written **before**
    its first reference, at the template's first execution or first mint (tester b).
  - **Template aggregate.** The profile (CP/WP execution counts, per-target taken/not-taken counts,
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
  - **Segment end.** Counts, the **close reason**, and a truncation guard.
- **Order** is strict within `(thread_id, asid)`. Records carry a global production sequence, which
  is a witness and **not** a happens-before claim.

**EVIDENCE.**
- *Kept:* self-describing numeric domains; SMC-aware identity; executed ranges; strands; the REGFILE
  seed; branch outcomes on CP and WP; WP chains; the profile; DEVIO; physical-page families; width
  families; SimPoint fields; the truncation sentinel; the CP-only skip of WP. All from `[R7 §9.3]`.
- *Lessons honored:* streaming; the rate bar; keyed WP cost (§3.3); "block facts are field records,
  not framing" `[epoch 0x1E]`; displacement targets; decode streams and never maps; decoder state has
  a lifetime; text as an interchange format is a hazard; readers resolve numbering by name.
- *Failures not repeated:* all **not fixed in golden** `[R7 §9.2]`:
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
    (`iframe_rate`), and they re-encode observed values only. The FID layout puts the hottest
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
- **Decoder memory is bounded.** Template state has a lifetime, with no liveness pre-pass.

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
- *Measured costs to keep beating* `[R7 §4.8]`:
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
- **Must-be-0 witnesses** that can fire:
  - WP host syscalls blocked;
  - marker residency lost;
  - CP-content dependence on WP. It is measured where a difference can come only from containment:
    single-vCPU user mode with the pins (§3.6), and, in system mode, by **replaying one QEMU
    recording** with `wp=0` and with `wp=1` (02a Tm.9). Replay fixes every device and timer event.
  - unclassified reachable rules;
  - provenance gaps;
  - truncated stores beyond the sandbox cap.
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
- `cst_audit`'s question becomes per-family or per-column size under the backend in use.
- **The validator reads records through a streaming, Python-readable reader**, which retires the
  legacy-text bridge: 27 lines per instruction, and a 487 GiB OOM `[R7 §4.8]`. Until that reader
  exists, `_cst_decode_runner.py` is kept in sync with `--format=legacy` (CLAUDE.md).
- **The referee** (Capstone, offline) scores QEMU's classification from a capture corpus, never the
  wire.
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
- MOPS register rewriting per piece.

All from `[R2 §7]`. The **facts** themselves stay: the architectural REP count, the resolved
direction, the static target, the retired count, and fault and async events. The defect was in *when*
they were consumed, not in their existence.

**What it costs.** One exit-arm delivery per TB exit, and a per-instruction delivery only where
per-instruction data is needed. Layer 3 measures both against the rate bar.

### 3.2 REP and MOPS — the resolved shape, for validation

**Reality and ruling.** x86 REP and AArch64 FEAT_MOPS are interruptible. "A real processor treats REP (and
MOPS from Arm) as interruptible, and thus the register file will be changing per-iteration"
`[ruling 2026-10-28, recorded at fmt:2545-2547 and git:30e2246c0e]`. The design invariant: "every iteration/chunk is
one ENTRY of that single-instruction block … NEVER the same PC more than once inside a block, NEVER a
block whose length varies with the iteration count" `[ruling 2026-10-28]`. "REPs are treated as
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
  | INS | 1 store (system mode only) |
  | OUTS | 1 load (system mode only) |
  | MOPS SET* | 1 store per record (one unit) |
  | MOPS CPY*/CPYF* | 1 load + 1 store per record: the unit read and the same unit written `[ruling 2026-11-02, maintainer: "AARCH64 MOPs copy will have both a load and store for each entry"]` |

  The rule is **one iteration per body entry**. For most families an iteration is one load or one
  store. A MOPS copy iteration is one load plus one store.

  A MOPS operation is three instructions: prologue, main and epilogue (CPYP/CPYM/CPYE,
  SETP/SETM/SETE). Each is fetched and retired as its own instruction, and each one that moves bytes
  is rendered as its own self-loop, so an instruction that moves N units yields N records. MOPS
  defines no architectural element, so the unit is the implementation's piece. It is naturally
  aligned and at most 16 B, the widest access one memop row carries (`MO_128`, the read-back bound
  of 01 §3.10). On genuine MMIO the device really does see per-byte accesses, so the unit there is
  the byte `[git:7594901a7e]`.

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

**Doc error not carried.** "1 MB CPYM ≈ 65,000 entries" is about 131k for a copy `[R2 §5.4]`.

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
| **b.** Templates are initialized with their slots and first-allocated values, so consumers pre-allocate | C, H | A template is written before its first reference, with its declared slots (static, from translation) and, as initial values, the values its **first reference** observed, on either path, each with its value state (`OBSERVED`, `TAINTED`, `ABSENT`). A template minted unexecuted has every initial value `ABSENT`. The decoded correct-path content is unchanged by where initial values came from (C). A never-observed slot is never given a default `[§4.7]`. Aggregates move to an end record. |
| **c.** The WP overlay is applied lazily on top of the CP overlay, so the WP is decoded only when needed | F, H, I | A WP chain's deltas are based on CP state at the branch plus template initial values. WP state does not persist across chains, so a chain decodes from CP state and its own bytes. CP never depends on WP. The cost against the persistent overlay is a **measured acceptance item**. The 3× measured on mcf `[git:6fd48c7aa4]` was taken *without* initial values. |
| **d.** MOPs unrolled like REPs | D, F | §3.2. |
| **e.** Encoding separable; experiment with database files | H, I | One record model, backends behind a seam, and a measured experiment on the database/columnar candidates. Which format the tracer writes by default (the custom `.cst`, or a database file) is **not** decided here; the experiment decides it. |

### 3.4 Containment, time and interrupts

This section is the simplest shape that keeps interrupts and timers right. The maintainer's
direction: "timers must be synced to the architectural registers. Previous implementations failed to
freeze all state, it instead rolled back all the timers to the entry-point time and then synchronized
the state to that time where values weren't captured … a simpler shape is probably warranted (but
this took FOREVER to resolve in system mode, so be careful with understanding WHAT actually matters
and doesn't regarding timers)";
"The simpler the interface, the less likely complex issues arise and the less likely for interrupts
to be mismanaged" `[ruling 2026-11-02]`. The evidence is `[R10]`.

**REALITY.**
- **What a squashed path leaves behind.** On a real machine the only speculative effects are writes
  to renamed registers, which are squashed, and memory writes held in the store queue, which are
  discarded. Every other write takes effect at commit, and a wrong path never commits:
  - system and control registers;
  - TLB writes;
  - device accesses;
  - interrupt lines and pending bits;
  - timer compares;
  - PMU counters;
  - page-table A/D bits;
  - the entropy source.

  **A read with a side effect is a write:** an interrupt acknowledge, a PLIC claim, a UART receive,
  an i8259 acknowledge, a PIT latch. A real core performs none of them speculatively.
- **What is renamed follows real cores, not QEMU's struct layout.** Flags, FP control and status,
  vector length state and user thread pointers are renamed. Per ISA:
  - x86: RFLAGS, MXCSR, the x87 control, status and tag words, and `FS`/`GS` base written by
    `wrfsbase`/`wrgsbase`;
  - aarch64: NZCV, FPCR, FPSR and `TPIDR_EL0`;
  - riscv: `fcsr`/`frm`/`fflags`, `vl`, `vtype`, `vstart`, `vxrm` and `vxsat`;
  - mips: FCSR and MSACSR.

  These are register-file writes, performed and squashed.
- **A speculative write is visible to younger speculative reads.** A wrong-path store's data is
  forwarded from the store queue to any younger wrong-path load of those bytes. A wrong-path write to
  a commit-time register is seen the same way by any younger wrong-path read of that register. What
  waits for commit is the write's **effect** on the machine: the device action, the interrupt line,
  the timer re-arm, the TLB change, the flush `[ruling 2026-11-02: "its written data must be forwarded
  to any future wrong-path instruction that may read that data"]`.
- **The excursion is one guest instant.** The wrong path takes no time the program can observe, so
  everything it reads is the machine at that instant. Meanwhile, in host time, the rest of the
  machine goes on: devices complete, host-anchored work runs, and a peer CPU may write this CPU's
  pending bits. Those are real events, and in guest time they follow the instant. The machine keeps
  them, and the wrong path does not see them.
- **The required end state.** After an excursion the machine is exactly the state at entry plus the
  real events that happened during it, and nothing else `[R10 §1]`.

**INTENT.** Zero architectural effect and zero guest time `[§3.5][§3.8]`; no fabricated events, and
none lost `[ruling 2026-08-19]`; determinism `[§3.9]`. In §3.8, "resynchronised to the frozen time on
exit" means the timers agree with the architectural registers after the excursion, as at entry
(the maintainer's clarification above, §6).

**CORRECTNESS.** Two rules replace every rollback, resync, replay and reconcile mechanism `[R10
§7.2]`.
1. **The commit-time rule: the write is speculative, its effect is never performed.**
   - Every wrong-path write is held and forwarded:
     - memory and device stores in the store buffer (02a W.5);
     - writes to commit-time registers in a **speculative register shadow** (02a W.6).
   - Every younger wrong-path read of the same bytes or register gets the written data. For memory
    that is store-queue forwarding. For a commit-time register it follows the ruling: many real cores
    serialize at such a write, so its younger instructions would be fetched but not yet executed.
    The forwarded value is what their execution would compute, which is the content the trace
    records for them `[ruling 2026-11-02]`.
   - The effect is never performed: no device sees the store, no line moves, no timer re-arms, no TLB
     entry changes, nothing is flushed. Both buffers are discarded at the bracket's close.
   - A side-effecting read counts as an effect, so it is not performed.
   - An instruction with both kinds of write does both speculatively and keeps only the effect back.
     For example, `csrrw` writes the old CSR value to `rd` and the new value to the shadow. MIPS
     `mtc0 Compare` writes Compare to the shadow and performs neither the re-arm nor the
     timer-interrupt clear.
   - The gate sits at the writing helper, decided by **where the write comes from**. A shared funnel
     that devices also drive (an interrupt-line or pending-bit setter) never consults the speculation
     flag.

   The writer classes are in 02a W.6.
2. **The snapshot rule.** The snapshot holds exactly the state the wrong path can write and that no
   device or peer can write (02a W.1). Device-, timer- and peer-written state is **never** in it: riscv
   `mip`, the MIPS `Cause` bits IP2–IP7 and TI, aarch64 `CNTV_CTL.ISTATUS`, and every comparator
   status bit. Rolling such state back erased real interrupts and caused the aarch64 storm
   `[git:9cd08d33aa][git:76a7eca0bd]`. The wrong path reads such state through a **read-only entry
   view** taken at the bracket's open, so it sees the instant while the live fields keep taking real
   events.
3. **The exception-entry rule.** The state a real core writes only when it takes an exception is a
   commit-time effect too: fault address and syndrome registers (x86 CR2, aarch64 FAR/ESR, riscv
   `stval`/`scause`, MIPS BadVAddr, Context and EntryHi). QEMU writes them while it detects a fault,
   before raising. On the wrong path the detecting path writes none of them: it reports the outcome
   (02a W.3, W.6) `[review r3 B5][src target/mips/tcg/op_helper.c:296][src
   target/mips/tcg/system/tlb_helper.c:589-603][src target/i386/tcg/system/excp_helper.c:660]`.

Rule 2 is safe only where rules 1 and 3 are complete for the field. A field written in place by both the
wrong path and a device would need a per-bit merge. Under rule 1 a wrong-path write to a
device-written field (a pending bit, say) lands in the shadow and never in the field. The design
proves this per field with a **whole-state diff test**: after the excursion only real events have
changed the machine. The test is needed because enumerated-channel zeros are survivorship bias `[R8
H22][R10 §7.2(b)]`.

**The one register-file field a peer writes.** On MIPS MT a peer VPE's `mttgpr` (and the other
move-to-thread forms) writes this CPU's renamed registers. A peer write that lands during this CPU's
excursion is a real event, and restoring the snapshot would erase it. So such a cross-CPU write is
ordered against the target's excursion bracket (02a W.16): the writer waits until the bracket
closes. The wrong path never writes a peer, so the wait never runs the other way. This is the one
place the register file is mixed `[R10 §7.2(b) item 2]`. A peer's `mttc0` writes CP0, which is
outside the snapshot, so an IPI it raises survives untouched.

**ACCURACY: what the wrong path reads**, in this order.
1. **Data an older wrong-path instruction wrote** to those bytes or that register is forwarded, from
   the store buffer or the register shadow. It is `OBSERVED` (a wrong-path value), or `TAINTED` if
   the written data was. **A device load is the exception**, and it is never forwarded. A device
   register is not memory, and a real core neither performs a device load speculatively nor forwards
   a store into one `[R10 §1.1]`. Forwarding there would fabricate a value. The bytes are `ABSENT`
   (case 3).
2. **Otherwise, a pure read** returns the architectural value at the excursion's instant. It is never
   a fabricated 0 `[R10 C-read]`. By kind of state:
   - an ordinary commit-time register (SCTLR, `mstatus`, CP0 Status) the wrong path has not written
     reads its value, which nothing else changes during the bracket;
   - a time-derived value (CNTVCT, `time`, RDTSC, MIPS Count) reads the frozen time;
   - device-, timer- or peer-written state reads the entry view (rule 2).

   Where a register has both software-written and device-driven bits (`mip`, MIPS `Cause`), the bits
   a wrong-path write set are forwarded from the shadow and the rest come from the entry view.
3. **Otherwise, an architecturally side-effecting read, or a device read,** is not performed, and its
   value is `ABSENT`. QEMU-internal side effects of a pure read (the lazy MIPS Count expiry) are
   suppressed instead, and the value is returned.

A partial overlap merges the forwarded bytes with the rest of the read's source. Where that source is
case 3, the bytes not covered are `ABSENT`. The deterministic user-mode tick is a pure counter: a
wrong-path read returns its frozen value and does not advance it.

What forwarding does not reach, by the same derivation:
- **Translation.** A TLB write, and a write to any translation-regime register (x86 CR3, riscv
  `satp`, aarch64 TTBRn/TCR, the MIPS ASID), takes effect at commit. So younger wrong-path fetches
  and accesses translate through the architectural mappings. Only an explicit read of that register
  (`tlbr`, `csrr satp`) sees the shadowed value.
- **Instruction fetch.** A store is not visible to fetch until it commits and the fetch path is made
  coherent with it. So a wrong-path fetch reads memory, never the store buffer, and a wrong-path store
  into code never changes the bytes a younger wrong-path fetch decodes (C: the bytes named are the
  bytes fetched).

**What follows, by construction:**
- **Nothing a timer depends on is rolled back.** Compare registers are never written in place (a
  wrong-path write goes to the shadow), comparator
  status bits are outside the snapshot, and the clock is frozen. So there is **no timer resync**,
  which also removes the re-phase it caused on MIPS and RISC-V (`[git:a53b5951c0, d3deb654f9]`, on
  no branch; **not fixed in golden**).
- **No pending bit is rolled back**, so there is **no interrupt replay**, no line reconcile at exit,
  and no carry. A peer's IPI during an excursion survives.
- **No event is fabricated and none is lost.** An already-due deadline is a real event. A not-yet-due
  deadline cannot come due while the clock is frozen.
- **Memory has one route**, a host-independent sandbox lowered after the op stream is exposed.

**Time: the load-bearing properties** `[R10 §6.1, P1–P13]`.
- **One time base, on every target.** QEMU's tick counter is locked to the virtual clock at install,
  for every target, not only x86. Today only x86 arms the lock, so riscv `mcycle` reads host cycles:
  the two-oscillator defect `[git:c1657092ce]` fixed for x86 remains on riscv `[src
  target/riscv/csr.c:1280-1294][src system/cpu-timers.c:45-51][src target/i386/tcg/tcg-cpu.c:377]`.
  The RTC runs on the virtual clock. A counter of retired instructions counts **retired
  instructions**: riscv `minstret` reads ticks today, an upstream fabrication fixed on the fork from
  the exact retired count (02a R.4, Tm.5). Two oscillators cannot be frozen together.
- **One bracket per excursion.** It opens before the snapshot and the entry view, and closes after
  the restore. Every exit route runs the same close. Inside it the vCPU is never non-speculative,
  so there is no fault-skip gap. The snapshot holds nothing a device writes. The entry view is
  copied under the lock its writers hold, so it is never a torn value that never existed. That is
  the BQL for interrupt-controller state, such as the multi-field GIC CPU-interface state, held only
  for the copy. The golden held the BQL to keep device raises out of a rollback window, and that
  window no longer exists. x86 holds the BQL across the excursion by ruling (W.15).
- **A value freeze and a processing stall for every excursion.** During any vCPU's excursion the
  machine's virtual clock is frozen outright: one balanced reference, on every exit route, which is
  the tested property P3 `[R10 §6.1]`. The stall is scoped to excursions only, never to
  correct-path instrument time: wired to the correct path's windows it was measured red `[R10 H16]`.
  No VIRTUAL event is processed inside an excursion `[git:e33fdc7e58]`. Under the two rules the stall's correctness role
  shrinks, but removing it is **untested**. It is cheap, so it stays `[R10 §7.2(c)]`.
- **The wrong path consumes zero of every guest budget**: the icount and its slice, the agency slice,
  instruction-count triggers, and the deterministic tick.
  - The icount and the slices hold by construction: wrong-path TBs are translated `CF_NOIRQ` and
    never billed, so there is nothing to save or restore (02a Tm.3).
  - Instruction-count triggers do not hold by construction. riscv `icount` triggers count in a
    per-instruction helper, whatever the TB's flags, and decrement `tdata1` `[src
    target/riscv/debug.c:740-765]`. A trigger counts retired instructions, and the wrong path retires
    none. So the helper is gated on the wrong path, as a commit-time writer (02a W.6): no count, no
    debug trap. PMU counters do not count wrong-path events. A
  real PMU counts speculative events, but this wrong path is the tracer's model, not the guest's
  execution, and the guest must observe no effect of it `[§3.5]`. So the PMU is held by one
  mechanism: no counting inside the bracket, and wrong-path PMU writes go to the shadow.
- **Host deadlines agree with the compare registers.** Checking never moves them, a re-arm is never
  relative to now, and no device re-arms at now (the upstream fixes in 02a Tm.8).
- **One agent evaluates VIRTUAL events: the vCPU.** In system mode without icount, the vCPU is the
  sole consumer of VIRTUAL deadlines. That is what cured #106 `[git:34e55de9fc]`. It is independent of
  rollback: #106 happened on x86, which rolled back no timer state `[R10 §7.2(d)]`.
- **A kick waits.** Wrong-path TBs never poll for exit requests, so a kick that lands during the
  excursion stays set and is served by the interrupt check right after it. No kick is deferred,
  re-armed, fabricated or lost (02a W.4, W.16).
- **Wrong-path content never depends on host timing.**
- **The instrument's cost is never guest time.** Under `-icount` with a fixed shift this holds by
  construction. On the virtual clock the derivation is about **guest time per guest instruction**,
  which is what a guest's timers measure.
  - **Excursions** freeze the clock outright, as above. The rest of this rule is about correct-path
    instrument time: plugin callbacks, and the plugin's share of translation, which golden charges
    to the guest today. QEMU's own base translation time is not modified (§6).
  - **One vCPU.** The clock stands still exactly while that vCPU is inside the instrument. That is
    exact.
  - **MTTCG.** One machine clock serves N running vCPUs. Freezing it whenever *any* vCPU
    instruments would shrink every vCPU's guest time per instruction by about (1−f)^(N−1): roughly
    1000× at f = 0.9 and N = 4. Freezing it only when *all* instrument would charge most instrument
    time. The rule that preserves time per guest instruction is that **the clock advances at the
    fraction of running vCPUs that are executing guest code**, (N−k)/N, where k vCPUs are inside
    correct-path instrumentation. With equal load per vCPU this is exact. With unequal load the error is proportional
    to the imbalance, and it is measured and reported.
  - One atomic count k and a host-clock stamp at each transition implement it, without the BQL (02a
    Tm.4). The clock never runs backward, and a guest read or deadline evaluation never sees
    instrument time beyond that bound.
  - `-icount` is the exact choice under any load. Both clocks are supported (below).
- **Lock order** (02a W.14): the bracket and the plugin's serialization lock, then the BQL, then page
  locks, then the plugin's leaf locks. No plugin callback ever acquires the BQL. Lifecycle
  callbacks run with it dropped `[git:13c24d8c4e]`, except the guest-poweroff direct route, which is
  owed (02a L.1).

**Consequences, stated:**
- **Both guest clocks are supported** `[ruling 2026-11-02: "Both clocks should be supported"]`, and
  every property above holds on each:
  - the host-derived virtual clock, with vCPU agency, which keeps MTTCG;
  - the instruction-derived clock (`-icount`), which runs single-threaded. It gives time
    transparency by construction only with a **fixed** shift. QEMU's `shift=auto` re-tunes the shift
    against host time, so instrument cost would leak into the guest's rate
    `[src accel/tcg/icount-common.c:170-206]`. The tracer therefore refuses `shift=auto` at install,
    with a message naming the fix. `sleep=on` lets idle periods warp with host time. It is accepted,
    and recorded in the header, but `sleep=off` is a determinism pin (§3.6).

  The user chooses with QEMU's own `-icount` flag. Validation runs both `[R10 §7.3]`.
- Under MTTCG, one machine clock means a freeze stops guest time for peers that are really
  executing. That is stated, not hidden.
- Delivery under agency is bounded in guest instructions (up to the 65,535 slice), not host time.
- **Comparator status and its line move together.** Hardware computes comparator status (ISTATUS,
  Sstc STIP, MTIP, MIPS TI) continuously, and the interrupt line with it. QEMU stores the status
  lazily, when a host timer fires. That lets a correct-path guest read "counter past compare, status
  clear" for up to a slice, a state no real machine is in `[R10 C-status]`. Computing only the
  status bit on read would create the opposite unreal state: status set with no line raised. So:
  - **on the correct path**, a read of comparator status first runs the device's own recalc at the
    read instant, so status and line agree, as they would in hardware;
  - **on the wrong path**, the recalc is an effect and is not run. The read returns the status that
    recalc would compute from the frozen counter and the compare register, with no line change.

  Interrupt *delivery* keeps the agency bound above, which is stated (02a Tm.10).
- **Upstream device defects that a frozen clock exposes are fixed on the fork** and labelled as such:
  the MIPS GIC clamp, the timer re-arm bound, the RISC-V itrigger. The MIPS Compare-behind-Count
  rescue is not one of them: it fabricates an interrupt, and it is a declared, counted deviation
  (§6, 02a Tm.8).
- **The tracer runs under record/replay** (02a Tm.9).

**Not carried** (each existed only to repair a rollback, or for a missing origin fact) `[R10 §8.4]`:
- every per-target timer resync;
- interrupt replay, the device-owned masks and the line carries;
- line reconciles at exit;
- spec gates inside shared device funnels;
- the fault-skip gap;
- the `ARM_CP_IO`-wide read suppression returning 0;
- the hunt levers.

**Instrument locking.**
- Wrong-path translation never blocks on, aborts on, or leaks page locks. No lock that a
  translation-time callback takes is ever held while a page lock is being acquired (02a W.14).
- The x86 BQL hold across excursions is kept, by ruling, until after the rebuild
  `[ruling 2026-10-28]`. It is a ruling, not a correctness requirement, and it suppresses bottom
  halves while held `[R10 §8.4 item 6]`.

### 3.5 Multi-vCPU ordering

**REALITY.** There is no total order across CPUs. Only per-thread program order, coherence and
synchronization edges exist `[R5 §1.7]`.

**INTENT.** Strict order within `(thread_id, asid)` `[§3.6]`.

**CORRECTNESS.** No global order is claimed as happens-before.

**ACCURACY.** Each record's position in its strand is exact.

- Capture runs per vCPU at retirement.
- Strand order is guaranteed: a thread runs on one CPU at a time, and migration passes through the
  kernel.
- Records carry a global production sequence as a witness.
- The dictionary is shared, with concurrent insertion.
- How capture is serialized (today a global `exec_lock` serializes correct path and wrong path) is a
  Layer 3 choice, made against the rate bar. It is constrained only by strand order and by
  correctness.
- Two concurrent threads never share a tid.

### 3.6 Determinism and cost

**REALITY.** A trace is a function of the guest image, the inputs the guest can observe, and the
configuration. Host state is not one of them `[R8 H15][ruling 2026-07-29]`.

**INTENT.** Bit-determinism with the pins on `[§3.9]`; the rate bar and streaming `[§3.12]`.

**CORRECTNESS.** Every guest-visible input is pinned or recorded.

**ACCURACY.** Run and close are measured separately, on every battery.

- **What is deterministic.** With the pins on, a single-vCPU user trace is bit-deterministic,
  including the wrong path `[§3.9]`. The pins:
  - `-seed`;
  - `-pid`;
  - `getrandom` from the seed;
  - mmap placement by QEMU;
  - the deterministic tick;
  - `env -i`;
  - equal-length option strings;
  - in system mode, `-icount shift=N,sleep=off` with record/replay for the deterministic battery
    (§3.4).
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
| `wpprune=0/1/2` | 0 | P | The wrong path dominates run cost `[R7 §4.8]` | Kept as a cost knob that omits coverage and changes no fact. Counts are per segment (F). |
| `memdata=`, `regdata=` | 0, 0 | R | Data values cost size; the purpose lists them as natural requirements | Kept. |
| `wp_memdata=`, `wp_regdata=` | inherit | P | Wrong-path values cost the most size | Kept. The per-path gate is in the header (H). |
| `faults=`, `interrupts=` | 1, 0 | R | Synchronous kernel work is first-class; async interrupts are excluded by default `[§3.6]` | Kept. |
| `devio=` | 1 | R | A system-mode simulator models a thread blocking on disk I/O, and the request is caused by one guest store (the doorbell) in one thread | Kept. The record names that thread (E). |
| `physaddr=` | 0 | R | Physical pages matter to caches and TLBs | Kept. No translation means `ABSENT`. |
| `static_templates=`, `static_depth=` | 0, 4 | R/P | Trace-inferred wrong path needs never-executed code `[ruling 2026-10-16]` | Kept (G). |
| `smc_revisions=` | 1024 | W (detector) | A runaway revision count is a bug signal | Kept; content identity keeps every revision correct past it (C). |
| `histogram=` | 0 | P | Run statistics for the researcher | Kept. |
| `iframe_rate=` | 100000 | W | A self-check of the delta encoding | Kept as a custom-backend self-check only. |
| `curtask_off=` | — | — | It read Linux's per-CPU `current_task` at a per-image offset | **Removed.** Any tie to Linux is prohibited (2026-11-02, 01 §4a) |
| `latch_timeout=` | 0 | W | A wall-clock backstop for a guest that never ends | Kept, opt-in only, recorded as its own close reason. |
| `latch_idle_insns=` | 0 | P | An architectural idle backstop | Kept. |
| `stall_ceiling=`, `stall_ceiling_any=` | 256M, 2e9 | W, R | A system run must be able to end `[§3.7]` | Kept. The ceilings are bounds, not guarantees on an idle guest (about 37 h). |
| `program=`, `comment=` | unset | P | Provenance in the header | Kept. |
| `;` separator in `trace_window` | — | — | Pre-release back-compat with no consumers | **Dropped.** |
| Install refusals (unknown key, bad value, cross-mode key, half composition, windowless system run, no live terminator, empty simpoint file, vocabulary/regmap defects) | — | R | Nothing is reinterpreted; a refusal names the problem | Kept, with targeted messages. The terminator check covers liveness per policy. |
| Runtime exit 90 (no thread identity), exit 88 (RT gate, diagnostic) | — | — | A run that cannot name threads must not trace | 90 is kept. 88 is diagnostic only. |
| The user-mode end-of-windows exit status | — | P | The last window ended before the program (A) | Kept, distinct and documented. |
| Outputs: per-segment trace, `.stats.log`, sidecar log, lifecycle lines on stderr | — | P | Health must be visible (J) | Kept, and the stats log and sidecar are documented. |
| `cst_attach`, canonical guest configuration, the `target ; poweroff -f` recipe | — | P | "If system mode is not easy to use, it will not be used" | Kept. |
| The guest marker encoding (`champsim_marker.h`: START/END magics, per-ISA sequences and the register each clobbers) | — | R | It is a user-facing contract `[docs extending.rst:102]` | Kept. |
| The SimPoint workflow (`tools/simpoint_sweep.sh`) | — | P | The defining use case `[§3.7]` | Kept. The rebuild's BBV producer, which counts the tracer's retired unit (A), replaces upstream `libbbv.so` in the sweep. |
| Simpoint `.weights` sibling auto-load (`<base>.weights` / `<file>.weights`); malformed lines skipped; an empty schedule refused | — | P | SimPoint output comes in two files | Kept, and skipped lines are now counted. |
| Reproducibility flags and recipe | — | P | Bit-determinism with the pins on `[§3.9]` | Kept. Record/replay must work. |
| Production environment knobs: `CST_SPEC_FLUSH_BUDGET`, `CST_DECODE_THREADS` (tools) | — | — | The first sized a reserve the budget now sizes (02a W.13) | The first goes away with its cause. Diagnostic knobs are Layer 3 instruments, each with its reason. |

---

## 5. Everything already learned

### 5.1 Previous-rebuild corrections folded in

Each correction below is applied in the part named. Receipts are in `[R8 §2]`.

| Correction | Where |
| --- | --- |
| The three wrong-path stop reasons; WP is fetch; single execution-resolved direction; first-seen WP templates; minting has no requirement | F, C |
| Syscalls (and every commit-time redirect) fall through on the WP | F |
| WP/CP equivalence: they differ only by executing around faults and by immunity to faults/interrupts; privilege follows real MMU rules | F |
| WP acceptance = structural correctness + gem5 per-instruction content (its byte-identity clause is dead) | F, validation |
| GAP-2: no dedup, no refund, every iteration costs budget; the MOPS monolithic-hang hazard is bounded per unit, never by a clamp | F, §3.2 |
| A TLB miss never stops a speculative fetch on a core with a hardware walker; on MIPS cores without one, the CP0 TLB is the criterion (2026-11-02) | F |
| A WP never allocates pages and never writes A/D bits | §3.4 |
| The QEMU-side WP assertion suite is required | validation |
| REP/MOPS: per-iteration registers, architectural count, no setting changes structure | §3.2 |
| Branch target and direction are QEMU's; calls and conditional calls are distinct | B, D |
| Zero Capstone; the intended architecture (derivation in the plugin); x86 lazy flags; IR upper bound / state-diff lower bound; helpers instrumented; no information loss; the lane-mask model; refiner precision only for a real optimisation; ruling 15; ruling 11; GAP B; FINDING-B (constant temps need identity); max_dep_loads is template-static | B |
| Content-at-vaddr identity; scope of a latch; kernel in a gated space; thread semantics; marker contract; never-split detection; END kills and closes its block; windowed-only system mode; termination by shutdown handler; KPTI off; async excluded and sync kept; no fabricated events; the freeze model; vCPU as the sole VIRTUAL consumer; debug reads ignore PAN/SUM; faults in program order; SimPoint in one pass; window modes; markers replicate user mode; usability | A, E, §3.4 |
| Load-invariant capture; icount as a determinism foundation; time is never the cause; a WP-only stall is a restore defect; environment bytes are inputs; the deterministic tick; streaming body; rate bar; consumer costs; streaming decode | §3.4, §3.6, I, K |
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
| Placeholder-byte instruction fetch | not fixed (fixed off branch `9b55be35aa`) | a fetch that would fault yields nothing |
| WP `CF_SINGLE_STEP` page-discipline loss | not fixed (off branch `7c9f44eb03`) | one-iteration meaning |
| WP store-forwarding holes D1/D2; faulting WP store unmarked; `cflags_next_tb` leak; `vclock_ns` under icount; WP syscall reaching the host by an omission route | not fixed (off branch) | containment rule (§3.4) |
| Unconditional excursion-exit timer resync re-arms relative to now and re-phases MIPS and RISC-V timer interrupts | not fixed (fixes on no branch: `a53b5951c0`, `d3deb654f9`) | no resync exists (§3.4) |
| aarch64 wrong-path reads of `ARM_CP_IO` registers (CNTVCT, CNTV_CTL, CNTV_CVAL, ICC_*) return a fabricated 0, both modes | not fixed (found by `[R10 §8.2]`) | pure reads frozen; side-effecting reads `ABSENT` (§3.4) |
| x86 wrong-path port-I/O, x2APIC-MSR and MMIO reads return 0 | not fixed (by design in golden) | `ABSENT` (§3.4) |
| A MIPS peer's `mttc0 Cause` IPI during this VPE's excursion is erased by the restore; a peer's `mttgpr`/`mttc0` into this VPE is rolled back | not fixed, latent (no traced MT SMP cell) | pending bits outside the snapshot; cross-CPU writes ordered against the bracket (§3.4, 02a W.16) |
| The wrong-path walk is truncated by the correct path's remaining icount slice | not fixed (`ade04795e1`, on no branch, leaked time and was held) `[ledger #504, #507]` | wrong-path TBs are never billed, so the CP slice is untouched (02a Tm.3) |
| Translation time charged to the guest clock | not fixed (`81f5d4da58` reverted at `faf1e1aff7`) | the clock does not advance for instrument time (§3.4, 02a Tm.4) |
| The correct-path bracket edge leaks up to 2.13 ms per window | open `[ledger #117]` | the clock does not advance for instrument time (§3.4, 02a Tm.4) |
| Spec reserve truncation under chaining; WP FRSTOR assert | not fixed (off branch) | reserve sized by the budget; launch after the TB returns; slow path |
| icount slice coupling (positioning depends on WP) | open | positioning from the CP retired count |
| `rdsspq` value 0 fabricated | not fixed | `ABSENT` |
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
| In-TB callbacks charged to guest time | open `[ledger #122]` | the clock does not advance for instrument time (§3.4, 02a Tm.4) |
| Crash under record/replay | open | required to work |
| SMP: thread 0 of a two-thread mipsel workload missing | unattributed | strand order (E) |
| Overlapping simpoints (F16); terminator hole (F17); mislabel (F18); close reason absent (F19); CP depends on WP (F20/#513) | not fixed | A, H |
| Failed read-back = value 0 width 0; WP value under `wp_memdata=0`; stale WP ppage; silent WP bails | not fixed | value states (H) |
| x86 MCE as sync fault; missing exception-return pops; aarch64 label TTBR0 only | not fixed | E |
| MIPS branch-likely/nanoMIPS direction unstamped (R6 deferred with R6); x86 static target lacks EIP mask; MIPS never-taken encodings publish no target; 5th immediate dropped; dataflow handshake never called | not fixed | B, D |
| The 22 register-ID contradictions across the four ISAs `[R1 §5.4]` | not fixed | B |
| #79 / #81 | fixed by exclusion/marker (lossy) | removed by retirement delivery |
| Wrong-path reads advance the correct path's deterministic tick | not fixed (found 2026-11-02) | a wrong-path read returns the frozen tick and does not advance it (§3.4) |
| `reference.rst` says a direct call "produces no wrong path"; the code walks the fall-through | stale doc (the code is right) | the fall-through, derived from the BTB-miss reality (F) |
| Unimplemented x86 opcode has no length; MIPS MDMX is a silent nop; EXTRQ /0 | fixed only on `refs/arc3/monster-tip` (a ref, not a branch), **not on champsim-trace** `[git:082a999443, 06c6cf6186, acb8e9b3e0]` | carried (02a T.12) |
| Entropy and tag-memory state outside the snapshot on the wrong path (RDRAND, IRG, `stgm`) | gated in golden, but as one-off patches | the commit-time rule (§3.4); value `ABSENT` |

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
  back and resynchronize them". The design meets that meaning by construction (§3.4): nothing a timer
  depends on is written or rolled back, and the clock is frozen, so no resync mechanism exists.  Layer 1
  has been corrected to that meaning, as §3.3 was.

**Rulings folded in, 2026-11-02:**
- **Both guest clocks are supported**: the virtual clock with agency, and `-icount`
  (§3.4).
- **Wrong-path writes forward**: written data reaches every younger wrong-path reader,
  and only the effect waits for a commit that never comes (§3.4).

- **MIPS cores without a hardware walker are supported**, and their CP0 TLB is the fetch criterion:
  a miss traps to the OS's refill handler (§F, 02a W.2).

- **QEMU's base translation time is not modified.** "Why make modifications we don't need?" Only the
  plugin's own time is excluded from guest time (02a Tm.4), and `-icount` is the exact clock.
- **The MIPS Compare-behind-Count rescue** `[git:fb1cbca1bb, 1746348e32]` stays a **declared, counted
  deviation until measured**. It fabricates an interrupt to cure a wedge whose cause is emulator time
  charged to the guest. It is removed once a measurement shows that cause gone (02a Tm.8).
- **Thread identity** follows the standing rulings (2026-08-06, 08-17, 08-18, 08-21, 09-24), with every
  Linux convention removed (E). Where the architecture cannot name a kernel thread, attribution is
  stated as unverified and a provable join is reported loudly, as the 2026-08-18 ruling requires.

**In the authoritative docs** (not carried forward) `[R1 §5.5][R3 §5.2][R5 §8][R6 §9][R9a §5][R9b §5E]`:
- `qemu_modifications.rst`: version 12 (it is 25); the live description of the removed Capstone
  surface; no section for the dataflow ABI; the ELF-attribute claim; the halt family "stops there";
  "warns on -icount".
- `format.rst`:
  - writeback = INT_ADD;
  - REP identified by Capstone;
  - async on a BB boundary;
  - "a cut-short block mints no template" (the code mints partials);
  - the CPYM entry count;
  - `dst_dep` "refiner-produced".
- `limitations.rst`: Capstone operand-metadata sections; "a speculative wander never adds a template";
  KPTI "stands down".
- `reference.rst`: a direct call "produces no wrong path" (the code walks the fall-through, which is
  right; F).
- `quickstart.rst`: exit 89 and CPU-model refusal; "single-address-space"; `unknown_warnings`
  "Capstone-flagged"; the per-window dead latch.
- `extending.rst`: nonexistent APIs (`insn_dataflow_set_opcode`, operand fields).
- `architecture.rst`: async on a BB boundary; the `asid_root` key; `teq` as a mid-TB terminator.
- Header and source comments: "five verbs"; "NO DECODE SITE REFUSES"; `rep_*` zero-iteration
  re-entry; "slot 0..24 → 1 byte"; `cond_branch` "reads zero".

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
10. **The container** that avoids a copy at close (I).
11. **The instrument-time rule** on the virtual clock: its measured cost per callback, and its error
    under unequal MTTCG load (§3.4, 02a Tm.4).
12. **The helper-declaration format** and its oracle check (B, 02a T.2).
13. **The dictionary's retained-state bound**, measured, and the tail-discovery bound (C).
14. **The per-ISA renamed-register boundary** and the per-field whole-state diff that proves the
    snapshot rule (§3.4, 02a W.1).
