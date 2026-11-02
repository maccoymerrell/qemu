# ChampSim Tracer — Layer 2: the SHAPE

*The shape comes from two sources: what a real machine does (REALITY), and what
the tracer must record about it (INTENT, Layer 1). It is **not** a description of
the golden plugin's modules. Every mechanism below exists because reality and
intent require it. The golden tracer is consulted only to confirm that a
mechanism can be built and to judge whether the golden's way should be kept or
changed, using one test: **does it record what actually happened, correctly?**
Every claim carries a receipt: `[§n]` = a Layer 1 INTENT section;
`[fmt]`/`[arch]`/`[qm]` = the authoritative docs; `[git:sha]` = a golden commit;
`[src file:line]` = a source line read to ground the claim; `[real]` = a fact
about the hardware being modelled.*

By the end of this document every mechanism and data structure the tracer needs
has been introduced and judged, so Layer 3 can specify the functions inside each
block. What QEMU must expose for each stage is in §H, and in detail in the
companion tab `02a_qemu_interface.md`.

---

## 0. What is being modelled, and what must be produced

**REALITY.** A real core fetches an instruction, decodes it, and executes it.
Executing it means reading and writing registers and memory at computed
addresses, with per-lane structure for vector operations. At a branch it resolves
a direction and a target. An out-of-order frontend also fetches *speculatively*
down the path a misprediction would take. That fetch is bounded, and it is
squashed at retire with no architectural effect. All of this happens as software
threads inside address spaces, at privilege levels, with synchronous faults and
asynchronous interrupts. `[real][§1]`

**INTENT.** For each executed instruction, record exactly the facts a
microarchitectural simulator needs to model that core: opcode, registers, memops,
register data, memory data, memory addresses, intra-instruction dependencies,
vector lanes, and memop→lane maps. Record them in commit order, on the correct
path **and** the wrong-path shadow, across all four ISAs. Every reachable
instruction must be classified. In system mode, every record is scoped by
`(thread, asid, privilege)`. `[§0]`

So the tracer is **a faithful recorder of that processing**, and its shape
follows the processing, not the emulator that hosts it. QEMU is the instrument
the recorder reads through (§H). It is never the backbone.

```
   A. SELECT       which execution to record                     (window/segment/marker)
         |
   B. OBSERVE      one instruction's reality, AT the instruction:
         |            classify it from QEMU's own decode, state its dependencies
         |            in a generic register space, compute its lane masks, and
         |            take its committed facts (memops, values, resolved edge)
         |            when it retires, with no deferral
         v
   C. ASSEMBLE     the per-instruction stream into TRUE basic blocks
         v
   D. REMEMBER     a deduplicated dictionary of true BBs (+ SMC revision identity,
         |            + honest cut-short extent) and one record per dynamic invocation
         v
   E. CONTROL FLOW the resolved branch edge, and the bounded, time-transparent
         |            wrong-path shadow; bulk/iterating ops recorded per access
         v
   F. SCOPE        tag every record (thread, asid, privilege); keep the workload's
         |            synchronous kernel work in program order; exclude async noise  (system mode)
         v
   G. RECORD+WRITE a typed record model  ->  a serialization backend behind a seam
         v
            consumed by the microarchitectural simulator

   H. THE INSTRUMENT (QEMU): each arrow above is a fact the recorder needs from
      QEMU at a stated moment. §H lists the seven needs; 02a lists, under each
      need, the base interfaces that already meet it and the one that must be added.
```

---

## A. SELECT — which execution is recorded

**REALITY/INTENT `[§3.7]`.** A researcher records a bounded region of a program,
or a chosen process inside a whole system. In user mode the region is named by a
position on a clock: simpoint (the defining case: N regions in one pass, each a
**stand-alone** trace), icount, or symbol. In system mode a clock cannot say
*whose* instructions it counts. There, the region is named by a **marker** that
the traced process runs, and a simpoint schedule is composed onto that marker.

**Mechanism the tracer must have.** A selector that turns capture on over exactly
the chosen span and off everywhere else. In system mode this means a
**content-at-vaddr gate**: it admits exactly the contexts that map the marker
bytes. It stores and compares no page-table root, ASID, or pid as identity
`[§3.6]`. Each simpoint region starts fresh and carries nothing from an earlier
region, so its trace is byte-identical whether it is recorded alone or as one of
N. A system run must have a terminator (END marker, shutdown or reset,
dead-latch, stall ceiling), or it is refused. The instrument side is §H.4 (gate
reads, never-split marker, ASID-write callback) and §H.7 (lifecycle).

**Judgment.** KEEP. The content gate and marker windows are forced by reality:
root/ASID identity was tried and failed `[§3.6]`. The golden's segment and
simpoint managers are one way to build "a selector that yields the chosen
execution, each region stand-alone". Layer 3 judges their internals against that
requirement, not against their current structure.

---

## B. OBSERVE one instruction — the core of the shape

**REALITY.** When an instruction executes, everything about it is known *at that
instruction*: what it is, which registers it reads and writes, the values it
writes, the memory it touches (addresses and data), which inputs feed which
outputs, and which vector lanes are involved. A real machine does not need the
*next* instruction to know what this one did. `[real]`

**INTENT `[§0, §3.1, §3.3, §3.4]`.** Record that set of facts for every
instruction, in commit order.

### B.1 Classify from QEMU's behaviour, never from a second decoder
The generic opcode, the branch type, and the register in/out sets come from the
target's own decode, through the dataflow ABI, joined against one small
vocabulary table. That table infers nothing from operands and refuses any word
the build cannot read. What the emulator refuses to execute is exactly what the
tracer refuses to record. **KEEP.** This is the zero-Capstone backbone and the
most important correctness property of the current tree `[§3.1][arch:
vocabulary, qdep]`. Capstone belongs to the offline referee alone. Instrument
need: §H.1.

### B.2 Dependencies and the generic register-ID space
**REALITY.** An out-of-order core tracks dependencies through register
*renaming*. One instruction depends on another when it reads storage the other
wrote, and inside one instruction each output depends on a specific subset of its
inputs. A store's address does not wait for its data, and a load's address does
not wait for an unrelated source. A real core exploits both kinds of structure
(early address generation, partial-register merges). `[real][§3.4]`

**Mechanisms the tracer must have:**

- **Intra-instruction dependency masks.** For each destination, the set of
  inputs that produce it (`dst_dep`). For each store, the inputs that produce its
  data (`store_data_dep`). For each memop, the inputs that feed its address
  (`load_addr_dep` / `store_addr_dep`) `[fmt §4.5]`. These come from QEMU's
  **per-destination and per-access provenance**: the sets of inputs QEMU's own
  ops read. That is "strictly finer than a per-opcode refiner"
  `[src champsim_tracer_qdep.cc:935-947]`. An **empty** provenance is a fact,
  not a gap (a zeroing idiom reads nothing), and it is published as an empty
  mask, never left to the consumer's all-to-all default.
- **A generic register-ID space with an aliasing policy.** Architectural
  registers map to generic IDs so that **two registers share an ID exactly when
  a consumer ordering one against the other is right, and get separate IDs when
  it is not** `[§3.4][arch: system-and-control-registers]`. Partial registers
  (x86 `AL/AX/EAX/RAX`, AArch64 `W/X`, vector `Q/D/S` views) take the ID of the
  storage they alias. Control registers with their own dependency populations get
  their own IDs (`REG_FLAGS` for NZCV, `REG_FCSR`, `REG_TLS`, `REG_VCTRL` for
  RISC-V `vl`+`vtype`), while `vxrm`/`vxsat` go to `REG_FCSR` and read-only
  `vlenb` goes to `REG_SYS`, so no false edge is invented. The map is generated
  from the targets' own register declarations, and generation refuses in both
  directions (§H.1).

**Judgment.** KEEP the provenance-based derivation. In the golden it already
**superseded** the per-opcode "refiners", and the rebuild does not bring the
refiner layer back. `format.rst` §4.5 still calls `dst_dep` "refiner-produced";
that wording is stale and must not carry forward. **CHANGE** one thing: a
decode site that states **no** provenance today falls back to the coarse
all-to-all mask `[fmt: lane-granularity dependency resolution]`. That
over-approximation invents edges, and a false edge costs a consumer as much as a
missing one `[§3.4, §4.6]`. In the rebuild, a missing provenance statement is a
QEMU coverage gap. It is counted per decode site, driven to zero as part of
"every reachable instruction classified" `[§0]`, and never shipped silently.

### B.3 The lane-mask model
Four dynamic masks per slot: src, dst, load, and store. The opcode kind says only
*where to read*; the actual mask is computed at execution from the operand and
memop layout. The lane masks combine with B.2's coarse masks to give precise
per-lane dependency `[fmt: lane-granularity]`. **KEEP.** This is required
`[§3.4]`.

### B.4 Take the dynamic facts when the instruction retires, in commit order
That means the memop addresses, sizes, and data (§H.3); the per-lane masks and
memop→lane map; the committed destination-register values; and the resolved
control-flow edge (§H.2). This is the reality point everything else in this
layer depends on.

**CHANGE. This is the deferred structure the mandate names as its example.**
The golden cannot see a TB's tail-instruction results until QEMU dispatches the
*next* TB. Upstream QEMU states the reason at the hook: *"We can't instrument
after instructions that change control flow"* `[src
accel/tcg/translator.c:457-467]`. So two facts become known one dispatch late:
the tail's post-write registers, and the executed fragment / branch outcome. The
second is resolved from the successor's `current_pc` store `[arch 884-893]`. The
golden's pending-seal slot owns that lag, and the same lag bills the
user-instruction clock one dispatch late `[arch 1704]`.

The lag caused two trace-invalidating fabrications. #79: a close-drained block
published register values read from vCPU state at close. #81: an unresolved
terminator published the previous block's branch `[ledger rows
98,100][git:6494135e39]`. Golden **fixed both by exclusion** (epoch 0x1E,
`[git:08bf21bb52][git:fb18a05fc6]`): a close drops the tail it never observed,
and the terminator is flagged `CST_BB_FLAG_BRANCH_UNRESOLVED` `[fmt 1203-1206]`.
That is honest, but it **loses information**. At every close the trace is
missing the last retired instruction's results and that branch's outcome,
although the machine produced both `[§4.6]`. The fault is in the instrument, not
the plugin.

**The shape:** every fact is taken at retirement and nothing waits for a
successor. The instrument provides a **post-retirement delivery** at three
QEMU-owned points: after a non-exiting instruction; at every TB-exit emission,
for the instruction that ends the TB; and where the runtime completes the
instruction (the user-mode syscall result, the system-mode exception-entry
state). The details are in §H.2 and `02a §H.2`. The direction half already
arrives this way, via `[git:59f8101261]`. The direct target comes from the
static branch-target plumbing (§H.1).

**Does it remove the pending-seal entirely? Yes.** The executed fragment is the
last instruction that retired. The branch outcome is that instruction's
direction plus its next PC. The tail registers are its committed values. Taking
those three facts at retirement removes the slot, its lag, and all the machinery
whose only job was to carry facts across the lag: label-stamp-at-promote, the
emit-label and fault-depth transfer registers `[src
champsim_tracer_path_builder.h:176][arch 739]`, and the one-dispatch clock lag.
The CP and WP paths share the same delivery.

### B.5 Synthetic effective address for memory ops QEMU lowers to no memop
Software prefetch, cache-line ops, TLB shootdowns, `DC ZVA`, `CBO.ZERO`.
REALITY: these instructions address memory, and a cache or prefetcher model has
to see the line. INTENT: surface the address `[§3.3]`. Mechanism: the EA is
stated at the decode site and computed at execution as `base + index·scale +
disp` (§H.1, §H.3). **KEEP** `[qm]`.

---

## C. ASSEMBLE into true basic blocks

**REALITY/consumer `[§3.2]`.** Fetch and the dictionary both work in basic
blocks: the run of instructions from a branch target up to and including the
next branch. A simulator replays that unit, and the dictionary deduplicates it.

**Mechanism the tracer must have.** Fold the stream of retirements into **true
basic blocks**. This is a real obligation, not something inherited from the
golden, because the instrument does not deliver basic blocks. A QEMU TB is not a
BB: it can split one BB at a page boundary, and it can hold several BBs when it
translates past a mid-block branch (a MIPS conditional trap, for example). The
recorder seals a block at its real terminator wherever the TB boundaries fall.
With retirement delivery (B.4) the terminator is known when it retires, so a seal
never waits for a later TB. **KEEP the requirement** `[arch]`. The golden's
fragment-splitter and chain-assembler are one implementation of it, kept only to
the extent that they produce exactly the true BBs that reality has. Layer 3
specifies them against that test.

---

## D. REMEMBER — the dictionary and the per-invocation record

**REALITY/INTENT `[§3.2]`.** A static block runs many times. Its static shape is
fixed and its dynamic facts change from run to run. Self-modifying code really
does replace a block's instructions. A microarchitecture needs the static shape
once and the dynamic facts every time.

**Mechanisms the tracer must have, stated as requirements:**

- **A deduplicated true-BB dictionary.** One static entry per distinct block: PC
  sequence, generic opcode, branch type, src/dst generic register IDs (B.2),
  immediate, raw bytes, the dependency block (B.2), lane-mask kinds (B.3), and a
  profile annotation a consumer may discard. A block's identity is its
  **template id, not its address**, because one address can hold several blocks
  (SMC, and in system mode the same VA in different address spaces). **KEEP**,
  forced by reality `[fmt]`.
- **SMC revision identity.** When the correct path re-executes a block whose
  bytes have changed, that is a *new block*. It gets a fresh template, and the
  old template is kept for the records that refer to it. A return to an earlier
  state reuses that state's template, matched by content signature, so A/B/A
  patching yields two blocks rather than an unbounded chain. **KEEP the
  contract** `[§3.2][fmt]`. Code mutates, and each executed state must be
  recorded as it was.
- **Honest cut-short extent.** A block that was entered but not finished (a
  fault, a control-flow discontinuity) is recorded at the extent that **ran**,
  never claimed as whole and never thrown away. With retirement delivery (B.4) a
  close cuts at the last retired instruction instead of dropping it. **KEEP**.
  ACCURACY: the trace states what executed and nothing more.
- **Tester (b): each dictionary entry declares the field slots it will populate
  and their initial values.** A consumer can then pre-allocate per-block
  storage, and a wrong-path entry that never had a correct-path visit can base
  its deltas cheaply off those initial values. **ADD**, a record-model addition
  `[§3.2]`.
- **Optional never-executed coverage** (`static_templates`): a dictionary-only
  entry for the untaken side of a branch, for a consumer that rebuilds fetch from
  the binary. QEMU's own decode supplies it through `translate_at` (§H.1).
  **KEEP as optional**, with the body byte-identical when it is off.

**Judgment on complexity.** The golden meets these four requirements with one
template vector, **eight** hash maps, and **four** commit paths (`commit_true_bb`,
`_refs`, `_partial_bb`, `_alt_bb`) linked by generation-stamped
cross-references `[src champsim_tracer_bb_template_cache.h:261-344,
640-721]`. That is an implementation, not the shape. The requirements above are
what reality demands. How many maps survive is a Layer 3 simplicity question,
and a **change candidate**: collapse whatever the record model (G) subsumes, and
keep only the identity, SMC, and cut-short semantics that reality forces.

---

## E. CONTROL FLOW — the branch edge and the wrong-path shadow

**REALITY `[real][§3.5]`.** A branch resolves a direction and a target. That is a
fetch fact belonging to the instruction itself, not something inferred from what
runs next. For a coincident-edge branch (taken target equals fall-through), only
the resolved direction tells the two apart. An out-of-order frontend fetches
down the mispredicted direction, bounded, and through syscalls and traps: it
fetches around them and squashes the result. That excursion has **zero
architectural effect**: no guest time, no memory, no device state.

**Mechanisms the tracer must have:**

- **Record the resolved edge when the branch retires.** The direction, and the
  target (static for direct branches, the next PC for indirect ones), are facts
  of the instruction itself (B.4, §H.2). **KEEP** the golden's correctness fixes
  for this: `[git:59f8101261][git:572102ab1b]` for coincident-edge, and
  `[git:adc7e2537a]` for MIPS BLEZ/BGTZ as conditional branches. Never publish an
  edge that was not observed: a terminator whose outcome is unknown is declared
  unresolved, never guessed `[§4.7][fmt]`. Under retirement delivery the
  expected unresolved count for a retired terminator is **zero**, so it becomes a
  standing check.
- **Tester (a): direction and target are emitted on almost every block, so they
  must be the cheapest fields.** In the custom encoding that means the lowest
  field IDs. In a columnar backend it means dedicated columns (G). **CHANGE**,
  hot-field placement `[§3.5]`.
- **The wrong-path shadow.** A single mispredicted direction, resolved by
  execution, bounded by `wpdepth`. It walks through a speculatively fetched
  syscall or trap at its fall-through. It stops only for a real fetch reason
  (budget exhausted, or an instruction fetch the guest MMU cannot translate),
  never because of a host-instrument limit. It consumes **zero guest time**.
  There is no predictor, BTB, or replacement policy; those belong to the
  consumer `[§1]`. **KEEP**, forced by reality `[§3.5,§3.8]`. It requires a
  contained speculative mode (§H.5) and frozen guest time (§H.6).
- **Bulk and iterating memory ops are recorded per access (tester d).**
  REALITY: an x86 `REP` and an AArch64 FEAT_MOPS copy or set move memory one
  iteration or access at a time, and a real machine issues each access. So the
  recorder **unrolls** each REP iteration and each MOPS access into its own
  one-instruction self-loop record, with that iteration's own register writes.
  **KEEP the behaviour.** The mechanism exists and its golden defects were fixed
  `[git:30e2246c0e][git:e1c3e4a238][git:6217ac7b98][git:5a6cb09d0a]`.
  **Clarified for validation:** the correct behaviour is one record per
  iteration or access, with per-iteration register writes and exactly one access
  per MOPS record. The golden's earlier failures to unroll these properly are
  *bugs fixed in golden*. Validation must expect the correct, unrolled shape,
  never the old one.

---

## F. SCOPE — identity in system mode

**REALITY `[§3.6]`.** The machine runs many threads in many address spaces at
different privileges. The traced process's syscalls and fault handlers are real
execution caused by the workload. Asynchronous interrupts (timers, device IRQs)
are unrelated OS noise.

**Mechanisms the tracer must have:**

- **Every record is tagged `(thread_id, asid, privilege)`.** `thread_id` is a
  guest-thread identity, never a vCPU index. `asid` is an address-space *label*,
  never an identity to match across time. A per-instruction `SYSTEM` bit marks
  kernel execution. **KEEP**, forced by reality `[§3.6][arch]`. Instrument need:
  §H.4.
- **Identity is content-at-vaddr only** (the Stage A gate). No page-table root,
  ASID, or pid serves as identity. **KEEP**: the alternatives were tried and
  failed `[§3.6]`.
- **The workload's synchronous kernel work is kept, in program order.** A
  faulting block emits its executed prefix *at the fault*; the handler is emitted
  at its nesting depth; the remainder is emitted as a continuation of the same
  block after the return. Each piece declares the range it is complete for.
  **KEEP**, for REALITY and ACCURACY `[§3.6][arch]`.
- **Asynchronous interrupts are excluded by default** (tracing them is opt-in).
  **KEEP** `[§3.6]`.

**Judgment tie-back.** The golden has a label-stamp-at-promote apparatus *because*
it emits one dispatch late (B.4). Once facts are taken at retirement, each record
is tagged with the context it executed in, directly. So the stamping apparatus is
**removed**, not rebuilt. This is the same change as B.4, viewed from the
identity side.

---

## G. RECORD MODEL and SERIALIZATION — separable

**REALITY/INTENT `[§3.11]` + tester (e).** The *information* a trace carries and
the *bytes* it is written as are separate concerns. The recorder's job is the
information. Writing it efficiently is a solved problem, and a maintained library
can own it.

**Mechanisms the tracer must have:**

- **A typed record model**: templates, per-invocation records (range, memops,
  register values, resolved branch), wrong-path chains, context switches, and
  profile. It is defined independently of how the bytes are laid out. Its
  invariants come from reality: **never serialize a value that was not observed,
  and lose no information a microarchitecture needs** `[§3.9][§4.6][fmt]`.
- **Serialization backends behind a seam (tester e).** The record model is the
  only source. Encoding logic lives **only** inside backends, and a backend never
  feeds anything back into capture. Two kinds of backend are planned:
  - the **custom `.cst` backend**, which implements the wire layout as revised by
    testers (a), (b), and (c). It is **retained**: the existing consumers read it,
    and the old-vs-rebuild comparison leg needs it.
  - a **database/columnar backend**, assessed so that size and read efficiency
    become a library's job: SQLite for streaming plus indexed random access, or
    Parquet/Arrow for per-column compression and predicate pushdown.

  **Which backend is primary is an open, measured experiment** (Ready for Layer
  3 item 2). It is not decided here. The simplification this layer *does* claim
  is containment: the custom encoder's complexity (per-field overlays, running
  field-ID cursor, the 8192-entry field-state table `[src
  champsim_tracer_output.cc:1288]`) sits behind the seam and touches nothing in
  capture. If a library backend wins the experiment, retiring the custom one is
  then a single, separate decision for the maintainer.
- **Tester (c): the wrong-path layer is a lazy delta on top of the
  correct-path layer, and can be decoded separately.** A consumer that does not
  model speculation never pays to parse it. A columnar backend does this
  natively with a separate column group. The custom backend does it by moving WP
  out of the inline per-record framing. **CHANGE** `[§3.5]`.
- **Tester (a) also lands here:** typed columns, or the lowest field IDs, make
  the hot branch and memop fields cheap.
- **The asynchronous writer** (the producer is decoupled from the disk sink)
  stays, whatever the backend, because a blocking sink must not distort guest
  timing. **KEEP** `[arch]`.

**Consequence for the wire-parity leg, derived and flagged.** Testers (a), (b),
and (c) are changes to the `.cst` layout that the maintainer directed. So for
those changes the rebuild's `.cst` **cannot** be byte-identical to the golden's.
The old-vs-rebuild leg therefore has to compare at the level of **decoded
records**: the same instructions, operands, values, addresses, edges, and
contexts. The (a)/(b)/(c) layout changes are the adjudicated deltas, along with
every golden bug adjudicated in the lessons doc. This follows from the
maintainer's own tester list together with `[§4.7]` (byte-identity is a check,
not the goal). The acceptance manifest is the maintainer's to edit, so this
consequence is **flagged to the maintainer, not applied** to it.

---

## H. THE INSTRUMENT — what QEMU must expose, and when

Each need below comes from a stage above. `02a_qemu_interface.md` lists, under
each need, the existing base interfaces that already meet it (the evidence that
it can be met, and the anti-drop ledger) and the one interface that must be
added. **No existing surface is dropped.**

1. **H.1 What the instruction IS: stated at translation.** (B.1, B.2, B.5, C, D)
   The dataflow ABI with per-destination and per-access provenance, the generic
   word, static branch targets, the synthetic-EA statement, operand metadata,
   register-identity sources, ELF attributes, `translate_at` for code not yet
   reached, VA TB identity (no `CF_PCREL`), and flush on demand.
2. **H.2 What it DID to registers and control flow: delivered at retirement.**
   (B.4, E) The resolved direction (existing), register reads, x86 lazy flags,
   and **the one new interface: post-retirement delivery** at three QEMU-owned
   points. This removes the pending-seal entirely (B.4).
3. **H.3 What it did to MEMORY: at execution.** (B.4, B.5, E-bulk) Per-access
   callbacks and values (bounded at `MO_128`), synthetic-EA computation, and the
   user-mode `probe_access` routing fix for correct-path memops.
4. **H.4 WHERE and WHOSE: context at execution.** (A, F) Privilege, ASID label,
   and paging; thread identity; gate plumbing (never-split marker, ASID-write
   callback, on-vCPU reads); the PAN debug read; the path-event queue, fault
   stack, and async window; disk-I/O ownership.
5. **H.5 A wrong path with no architectural effect.** (E) The spec session and
   rollback bound, containment, store buffer and atomic shadow, no speculation
   without paging, device/global suppression, unsandboxable aborts, syscalls
   fetched but never performed, the MOPS clamp, the spec reserve with deferred
   flush, the TLB-install log, signal routing, and interrupt replay.
6. **H.6 Zero guest time and deterministic guest-visible values.** (E,
   `[§3.8,§3.9]`) vclock freeze and stall, resync and TSC lock, vclock agency,
   timer re-arm bounds, deterministic ticks, and deterministic guest input.
7. **H.7 The run's lifecycle.** (A) Shutdown and reset notification, the version
   contract (bump on every signature or meaning change), and loader wiring.

---

## Ready for Layer 3

Every mechanism the tracer needs has been introduced and judged above. Layer 3
specifies the functions inside each block. It must close these remaining points
against the code, reading the code only to verify and never to source the
design:

1. **H.2 enumeration.** List, per target, every TB-exit emission site and every
   runtime completion site (syscall result, exception entry) where retirement is
   delivered. The *shape* question (does this remove the pending-seal?) is
   answered in B.4: entirely.
2. **G.** Which backend is primary, decided by a measured experiment (SQLite vs
   Parquet/Arrow vs the custom `.cst`) on size, encode rate, decode cost, and
   consumer ergonomics, with the custom backend retained either way until the
   maintainer decides otherwise.
3. **D.** How far the eight-map template store collapses once the record model
   owns what reality does not force into separate maps.
4. **H.5.** Whether the two containment paths (`CF_FORCE_SLOW` and the portable
   `TLB_FORCE_SLOW`) unify behind one host-independent mechanism.
5. **B.2.** The census of decode sites with no provenance statement, which feeds
   the classify-every-instruction work.

The verdicts carry forward on one basis. **Keep** means the golden records reality
correctly there. **Change** means it does not (B.4, and B.2's coarse fallback),
or it carries complexity reality does not force (D's maps, G's encoder
containment), or a tester correction requires it (a–e). Nothing in this document
is organized around the golden's structure. It is organized around what a real
machine does and what the intent records.
