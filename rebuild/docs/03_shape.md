# ChampSim Tracer — Layer 3: SHAPE

*Layer 3 of the design of record. 02 says what the tracer does; 02a says what the instrument must
provide; this layer says what is built: the parts, the data each holds, and how they connect, on
both sides of the plugin boundary. It is the block diagram Layer 4 fills in function by function.
Every part exists because a behaviour in 02 or 02a needs it, and §7 maps every section of 02 to the
parts that produce it. The golden tracer's shape is not the starting point: §6 lists what the
golden had that this shape does not, and why.*

---

## 0. The shape in one paragraph

QEMU states each instruction's static facts once, at decode, and delivers its dynamic facts at
the instruction, complete when it finishes. The plugin builds static **templates** from the decode
facts, accumulates each execution into an **entry** as the dynamic facts arrive, and seals the
entry at the block's terminator with the outcome QEMU delivered at the branch. Ordered **events**
from QEMU (faults, interrupts, address-space and thread-pointer writes, user-mode OS transfers) tell
the plugin where a stretch ends and whose it is. At every sealed terminator the plugin chooses the
one wrong path from the execution's own facts and runs it through QEMU's **speculative session**,
which executes the guest's code as a squashed path and leaves nothing behind. A **segment manager**
positions windows on the BBV-identical clock and closes them; an **encoder** turns records into
the container; the **writer** streams it. There is no pending block, no translation-block
splitter, no chain assembler, no poison set, no deferred capture: an instruction's facts are known
when the instruction is done, and a block is known from its bytes.

```
                 QEMU (the instrument)                          plugin (the tracer)
  ┌──────────────────────────────────────┐          ┌─────────────────────────────────────────┐
  │ decode statements ───────────────────┼─ facts ──┼─▶ vocabulary ─▶ template builder ─▶ store │
  │ execution delivery (per instruction) ┼─ facts ──┼─▶ entry builder (per vCPU) ──┐           │
  │ path-event queue (per vCPU) ─────────┼─ events ─┼─▶ context tracker ───────────┼─▶ emitter │
  │ state view ──────────────────────────┼─ reads ──┼─▶ content gate / fetch test  │     │     │
  │ speculative session ◀────────────────┼─ drive ──┼── wrong-path driver ◀────────┘     │     │
  │ time agency                          │          │ branch history, position clock      │     │
  │ never-split sequences                │          │ segment manager (windows, markers)  ▼     │
  │ lifecycle hooks (shutdown/reset/dev) ┼─ events ─┼─▶ ............................ encoder ─▶ writer ─▶ .cst
  │ determinism pins                     │          │ static-template minter, stats, alerts       │
  └──────────────────────────────────────┘          └─────────────────────────────────────────┘
```

---

## 1. The boundary

The plugin API is the only seam. Across it flow, in one direction, *facts* (per instruction, per
execution), *events* (ordered, stamped) and *reads* (state the plugin asks for); in the other,
*drive* (start, step and end a speculative session; register sequences; request a flush). Nothing
on the QEMU side knows what a template, an entry, a window or a thread id is. Nothing on the plugin
side knows what a translation block, a TLB, a TCG op or a host pointer is: where the plugin's
behaviour would depend on one of those, the boundary states the architectural fact instead
(02a §4, "judged from the real mappings and never from a cache").

Three boundary rules shape every interface:

1. **Complete at the instruction.** Every dynamic fact of an instruction is delivered before the
   next instruction begins, including the last instruction of a translation block and the
   destination values of a branch. The plugin never holds a block open waiting for the next
   dispatch.
2. **Events are stamped at the instant.** Privilege, address space and the vCPU are recorded in
   the event by QEMU, so the plugin never reconstructs context after the fact.
3. **Architectural, not emulator.** An interface answers in the architecture's terms (fetchable at
   this privilege; the committed root; the datum transferred) and never in QEMU's (a TLB hit, a
   cflag, a host address).

---

## 2. The instrument: QEMU-side parts

Each part names its data, its interface, and its standing in the golden base as an indicator of
where the work is (present / reworked / new). The behaviour each must have is 02a's.

### 2.1 Decode statements (02a §1)
- **What:** at each decode site the target's translator states the instruction's static facts:
  bytes and length, generic word, branch kind and flags with the static target, register reads and
  writes with roles, widths and extents, the dependency map (destinations ← sources and load
  positions; load and store positions ← address registers; stores ← data registers), vector
  geometry, the self-loop marking, and the undefined-encoding marking. The map names positions for
  dependency bits; accesses themselves are dynamic and arrive only as they occur (2.2).
- **Data:** `InsnFacts`, one per translated instruction, owned by the translation context and
  valid for the translation; the plugin copies what it keeps.
- **Interface:** read at the plugin's translation callback.
- **Golden:** present (the dataflow extractor, the per-target `insn_dataflow_note_*` statements,
  the sysreg roles, the static branch target, the dependency statements for helper-performed
  accesses). Reworked: branch
  type becomes kind + flags; return and return-and-call by the architected hint; nothing from a
  second decoder remains.

### 2.2 Execution delivery (02a §2)
- **What:** per executed instruction, on both paths: each access as it happens with address, size,
  direction and datum (an address-only operation's synthesized address included); the destination values **after the instruction**; the active lanes; the
  branch outcome **at the branch**; retired-or-raised with the attempt; one bulk-memory iteration
  at a time.
- **Data:** none kept by QEMU beyond the instruction's lifetime.
- **Interface:** an after-instruction callback carrying the instruction's dynamic facts, plus the
  memory callback per access. The after-instruction callback is emitted for every instruction
  including a block's last, and for a branch it carries the resolved direction and target.
- **Golden:** present for memory accesses, REP/MOPS iteration facts and the static target;
  **reworked**
  for destination values and branch outcome, which the golden read at the *next* instruction or
  the next dispatch and which forced the pending-block machinery; the rework delivers them at the
  instruction.

### 2.3 Path-event queue (02a §3)
- **What:** an ordered per-vCPU queue of events: exception entry (kind, resume PC), exception
  return (target), interrupt entry (departure PC), interrupt return, committed address-space
  change (new root), thread-pointer write at kernel privilege (new value), user-mode OS transfers
  (clone, exit, exec, signal delivery, sigreturn, syscall return) with the registers changed, and
  the user stack pointer at each true endpoint. Each event is stamped with privilege, root and vCPU.
- **Data:** `EventQueue` per vCPU, grow-only, never dropping; disabled until the plugin enables it.
- **Interface:** drained by the plugin at each instruction boundary it chooses (the after-
  instruction callback drains before the next instruction), so events sit between the
  instructions they fell between.
- **Golden:** present for faults, interrupts and address-space writes; **new** for the
  thread-pointer write, the endpoint stack pointer, and the user-mode OS transfers.

### 2.4 State view (02a §4)
- **What:** privilege; root and whether it is programmed; translation on; **fetchable(vaddr,
  privilege)** = translates with execute permission to RAM or ROM; kernel-or-user(vaddr); physical
  page(vaddr); debug read of guest bytes through the live context, unaffected by PAN/SMAP;
  **decode-only translation at an address** (for static templates, 02 §9.2); enumeration of the
  current address space's mappings with physical frames; the thread's full register file.
- **Golden:** present for privilege, root, paging, kernel/user, debug read (with the PAN fix),
  physical page, decode-at-address; **new** for `fetchable` (replacing the poison set and the
  TLB-based criteria) and for the mapping enumeration.

### 2.5 Speculative session (02a §5)
- **What:** begin(saved state), run until the plugin ends it, end(restore). While open: all writes
  go to the **session store buffer** with forwarding (atomics included); reads that would change
  the machine are not made and report absent with a stated stand-in; back-end faults are reported
  and skipped; a syscall or exception-return instruction is reported and redirected to its
  evaluated target without being performed; bulk memory runs one iteration at a time; no event is
  produced; the guest-visible clocks stand still and deadlines are not evaluated; on exit every
  clock, counter, timer, line and TLB is reconciled to the restored state and an expiry that came
  due is delivered once; a needed code-buffer flush abandons the session, flushes, and reports
  "re-run" so the plugin repeats the excursion from the same saved state.
- **Data:** `SpecSession` per vCPU: the saved architectural state, the store buffer (line-granular,
  with valid masks), the list of TLB entries installed in the session, the set-aside interrupt
  deltas to replay, the saved clock position.
- **Interface:** begin / set PC / execute one block / end; fault, absent-value and syscall reports
  arrive through the same after-instruction callback as the correct path, flagged.
- **Golden:** present (the leak coverage listed in 02a §5 is the indicator of every gate needed);
  **reworked:** faults and syscalls become reports with a redirect rather than longjmps the walker
  recovers from; the halt family no longer ends a session; the MOPS clamp, stuck-PC guard, store
  soft-budget bail and poison early-out are removed (02 §6.4: no host reason stops a wrong path),
  with the flush re-run making the chain exact; the refusal without translation stays.

### 2.6 Time agency (02a §6)
- **What:** the vCPU is the sole evaluator of virtual-time deadlines, at instruction boundaries it
  owns; the virtual clock is frozen (value and processing) across plugin instrumentation and across
  a session; the per-target resync reconciles counters, timers and lines at every thaw; a timer
  callback never re-arms at a non-advancing time; a user-mode time base per process.
- **Golden:** present (the vclock agency, the freeze brackets, `spec_clock_resync`, the re-arm
  bound, the deterministic tick); **reworked:** the tick is per process, not per vCPU (02 §7.4).

### 2.7 Never-split sequences (02a §7)
- **What:** registered byte sequences are never split across a translation block.
- **Golden:** present.

### 2.8 Lifecycle hooks (02a §8)
- **What:** shutdown and reset delivered on a vCPU with the machine readable, stating whether an
  instruction is in flight; block-device request issue and completion with the doorbell store's
  vCPU context.
- **Golden:** present.

### 2.9 Determinism pins (02a §9)
- `-seed` for `getrandom`, `-pid` naming and refusing `fork`, guest-driven `mmap` placement.
- **Golden:** present.

---

## 3. The tracer: plugin-side parts

### 3.1 Vocabulary
- **What:** one table from QEMU's generic word to the generic opcode, and from the stated branch
  kind and flags to the record's branch kind and flags. It infers nothing from operands; a word it
  cannot read is a build error, since the instrument and the tracer then disagree (02 §1).
- **Data:** a sorted static array.

### 3.2 Template builder and template store (02 §0, §1.6, §1.7, §9.1)
- **What:** turns the decode facts of translated instructions into true-block templates. A template
  starts at any PC execution reaches by a redirect and ends at the next instruction with a branch
  kind (plus the MIPS delay slot). The builder keeps, per vCPU, the **open template**: the block
  whose end has not yet been seen (a translation block ended at a page boundary or an instruction
  budget before a branch, or an instruction-fetch fault cut it). The next translation starting at
  that PC extends it under the same id; a translation starting elsewhere opens a new one. Changed
  bytes at a known start PC mint a **revision**; bytes matching an earlier revision are that
  revision. Undefined encodings are templates' instructions like any other.
- **Data:** `TemplateStore`, per segment: `start_pc → [Template]` (revisions, newest live), each
  `Template {id, start_pc, insns[Insn], content hash, profile}`, `Insn {pc, bytes, len, opcode,
  kind, flags, static target, src ids, dst ids with widths, dependency map, vector geometry,
  immediate}`. A template's id is assigned at creation; wrong-path-minted templates are
  counted against the memory limit (02 §8.6) and have their per-instruction state freed, never their
  id, when it is reached.
- **Golden:** the fragment splitter and chain assembler are gone; the open-template cursor is the
  whole replacement, because blocks are static and a translation block is only a window onto them.

### 3.3 Entry builder (02 §0, §1, §2, §3.1)
- **What:** one per vCPU; accumulates the current execution of a block. At each instruction's
  after-callback it appends that instruction's accesses, destination values, lanes and flags byte
  at the instruction's index in the template; at a terminator it takes the outcome delivered at the
  branch, seals the entry and hands it to the emitter; when an event ends the stretch (the entry
  rule, 02 §0) it seals the entry at the range that ran, unresolved, and hands it over. A
  resumption at an interior index opens a continuation entry. A self-loop instruction's iterations
  2..N are entries of the one-instruction template. In wrong-path mode the same builder produces
  the excursion's entries.
- **Data:** `Entry {template id, range, context (thread, address space, system, depth), per-insn
  dynamic {accesses[], dst values[], lane masks, flags byte, absent marks}, outcome (direction,
  target | unresolved), excursion*}`; the builder holds at most one open entry per vCPU, and the
  pending kernel span of §3.4.
- **Golden:** replaces the pending-seal slot, the deferred previous block, the positional register-
  snapshot sink and every "leaked prefix" repair: the facts arrive at the instruction.

### 3.4 Context tracker (02 §3.3, §4, §5)
- **What:** per vCPU, the context every entry is stamped with, maintained from events: the current
  thread, the address space, the privilege bit, the per-thread depth; the **content gate** verdict
  (re-read the marker bytes at each latched address through the state view at every committed
  address-space change); the interrupt exclusion window (from entry to the return to the departure
  PC in the departed context, under `interrupts=0`); the fault exclusion under `faults=0`.
- **Thread naming (02 §5.2):** the `ThreadTable` maps `(address space, entry SP) → thread` for
  threads inside the kernel and `thread → state`. A return to user at SP in address space A resumes
  the thread that most recently entered at (A, SP); no match: a new thread, recorded with its full
  register file. User code belongs to the thread the last return on that vCPU resumed. A kernel
  thread-pointer write to a different value starts a **pending kernel span**: entries after it are
  held in the entry builder until the next return to user names their thread, or until the next
  such write, which makes the held span a thread of its own. The alerts of 02 §5.2–§5.3 fire at
  the conditions named there.
- **Data:** `ThreadTable {id, address space, entry SP, depth, regfile seen}`, `AddressSpaceTable
  {root → index}`, per-vCPU `Context {thread, space index, priv, depth, gate verdict, exclusion
  window}`.
- **Golden:** the per-thread-pointer naming, the `current` fallbacks, `curtask_off`, the label
  scheme and the per-vCPU fault stack are gone; depth is kept per thread from the exception events.

### 3.5 Branch history (02 §6.2)
- **What:** per segment, per branch PC: counts per correct-path target and the most recent; read by
  the wrong-path driver to pick the most common wrong target, and by `wpprune`.
- **Data:** `BranchHistory {pc → {target → count, last}}`.

### 3.6 Wrong-path driver (02 §6)
- **What:** at every sealed terminator of a traced block, chooses the wrong path by the table of
  02 §6.2 (none for a `REP` iteration, a cut entry, a pruned branch, or the exit block). Then: asks
  the state view whether the first fetch is fetchable at the current privilege (empty excursion if
  not); begins a session; executes blocks with the entry builder in wrong-path mode, checking
  **fetchable** before each fetch and the **budget** (instructions executed, iterations counted) at
  each block end; records the stop reason; ends the session; on a "re-run" report repeats the
  excursion from the same saved state. Translation is off: no excursion.
- **Data:** `Excursion {stop reason, entries[]}` attached to the owning entry; the budget counter.
- **Golden:** the containment bails, the poison set, the chunk logic and the flush-shortened chain
  are gone; the walk is: fetchable? execute block; budget?

### 3.7 Position clock and segment manager (02 §8)
- **Position clock:** counts exactly as the BBV plugin counts, by the translated-block instruction
  count at block entry, per thread in user mode and per marked process's user instructions in
  system mode. A schedule is therefore valid for the clock mode it was cut under; the tracer records
  the mode and does not compensate (02 §8.2).
- **Segment manager:** parses every option of 02 §8.6 and the one window mode, refusing at install
  an unknown key and everything 02 §8.1 refuses; opens a
  window at the block entry whose count crosses its start and closes it on the block that completes
  its budget; keeps the **marker latch set** (`{latched vaddr}` with START/END detection over
  translated bytes, END acted on only in a latched context); runs the SimPoint schedule one region
  at a time with overlap, each region a fresh segment with its own template store, branch history
  and counts; applies every close route of 02 §8.5 with its reason, the hard-error routes marking the
  segment incomplete and exiting non-zero; alarms when the run ends with regions untraced; keeps
  the position and thread identity exact before any window opens.
- **Data:** `Window {mode, keys, start, budget}`, `Segment {id, template store, branch history,
  encoder state, writer, counters, close reason}`, `PositionClock {per thread count | per process
  user count}`, `LatchSet`.

### 3.8 Static-template minter (02 §9.2)
- **What:** on each evaluated branch (either path), decodes the untaken side's block through the
  state view's decode-at-address if no template covers it, follows static successors to
  `static_depth`, skips unfetchable addresses, and adds the templates with ids above the executed
  range.

### 3.9 Emitter, encoder, writer (02 §9)
- **Emitter:** turns sealed entries, excursions and context changes into **records**: entry,
  excursion (as a layer on its entry), thread switch and thread end, address-space change,
  register-file update, device request start/stop, segment open/close, the page-mapping snapshot
  at open. It knows nothing of bytes.
- **Encoder:** a replaceable layer from records to a container (tester (e)). The first backend is
  the `.cst` encoding of `format.rst`; a database backend is the planned experiment. The encoder
  owns delta state, field IDs, validation records and the templates section.
- **Writer:** a bounded queue and one thread per segment; a full queue blocks the producer (never
  drops); a failed write is a reported defect and the segment is marked incomplete.
- **Data:** `Record` variants; `Container {members: templates/header, body, page mappings}`; the
  stats log and alert lines as sidecars.

### 3.10 Statistics and alerts
- Counters for every "counted" in 02 (identity bounds, fetch stops by reason, absent values,
  overflows, MOPS byte checks, the MIPS rescue firings, time shift); each alert of 02 is one line
  per segment, a counter, and a flag in the segment's close record.

### 3.11 Offline tools
- `cst_decode`, `cst_audit`, `cst_visualize`, the referee and the validator keep their roles
  (01 §3.11); they consume the container and never run in-process. `cst_attach` stays the guest-side
  marker injector (02 §8.4). Unchanged in shape.

---

## 4. Data at a glance

| Structure | Owner | Lifetime | Keyed by |
| --- | --- | --- | --- |
| `InsnFacts` | QEMU translation | one translation | position in the translation |
| `EventQueue` | QEMU, per vCPU | run | order |
| `SpecSession` + store buffer | QEMU, per vCPU | one excursion | vCPU |
| `Template`, `TemplateStore` | plugin | segment | start PC, revisions by content |
| open template cursor | plugin, per vCPU | until the block's end is seen | vCPU |
| `Entry` (open), pending kernel span | plugin, per vCPU | until sealed / attributed | vCPU |
| `Excursion` | plugin | until encoded | owning entry |
| `ThreadTable`, `AddressSpaceTable` | plugin | run | (space, entry SP); root |
| `Context` | plugin, per vCPU | run | vCPU |
| `BranchHistory` | plugin | segment | branch PC |
| `PositionClock` | plugin | run | thread / process |
| `LatchSet`, `Window`, `Segment` | plugin | run / segment | — |
| `Record` stream, `Container` | plugin | segment | — |

The hot path is the after-instruction callback into the entry builder; everything else runs per
block, per event or per excursion. Concurrency: every per-vCPU structure is touched only by its
vCPU's thread. The shared structures
(`TemplateStore`, `BranchHistory`, `ThreadTable`, `AddressSpaceTable`, `LatchSet`, the segment's
encoder) are guarded by one lock taken for the duration of a mutation, never across an excursion.
An excursion runs on its own vCPU's thread; other vCPUs keep executing. The virtual clock freeze is
machine-wide, so other vCPUs' time shift during a peer's excursion is part of the measured shift
(02 §7.2).

---

## 5. Connections: the flows

1. **Translation.** QEMU decodes a translation block and states `InsnFacts` per instruction. The
   plugin, in its translation callback: tests the bytes for a marker sequence; for each
   instruction, finds or extends the template (the open cursor, or a new block at a redirect
   target) through the vocabulary; registers the after-instruction and memory callbacks with
   `(template id, index)` as their key.
2. **A correct-path instruction.** Memory callbacks append accesses to the open entry. The
   after-instruction callback: drains the event queue (events that fell before this instruction
   are applied first: they may end the open entry by the entry rule, change the context, open or
   close an exclusion window, resolve a pending kernel span); appends destination values, lanes
   and flags; advances the position clock at block entry; if the instruction is a terminator,
   takes the delivered outcome, seals the entry, updates branch history, runs the wrong-path driver
   (flow 4), and hands the entry to the emitter; if a window boundary is crossed at this block
   entry, the segment manager opens or closes it there.
3. **An event.** Exception entry: seal the open entry at the range run (entry rule), push the
   thread's depth. Exception return: pop; if the return resumes an interior index, the next
   instruction opens a continuation. Interrupt entry under `interrupts=0`: seal and start the
   exclusion window; the return to the departure PC ends it. Address-space change: refresh the
   content gate; if the verdict turns, seal the open entry (unresolved) and record the change.
   Thread-pointer write: start a pending kernel span. Return to user: resolve the thread by
   `(space, SP)`; attribute any pending span; record a full register file for a new thread. User
   mode: clone/exit/exec/signal/sigreturn/syscall-return become thread and register-file records.
4. **An excursion.** The driver picks the target; `fetchable?`; session begin; loop { execute one
   block with the builder in wrong-path mode; at each instruction's after-callback the fault,
   absent and syscall reports mark the entry; at the block end, seal with the delivered outcome,
   mint a template if first seen, check budget, check `fetchable` for the next PC }; stop reason;
   session end; the excursion is attached to the owning entry; a "re-run" report restarts from
   the saved state.
5. **Window and segment.** The segment manager watches the position at each block entry: open at
   the crossing block, close on the block completing the budget; START latches, END closes (whole
   block); each close route writes its reason; the SimPoint schedule advances to the next region
   with a fresh segment; the page-mapping snapshot is taken at open through the state view.
6. **Close.** Shutdown, reset, the ceiling and the dead latch arrive as hooks or sweeps; the entry
   rule seals every open entry; the hard-error routes mark the segment incomplete; the writer is
   drained; the stats log and alerts are written; the run exits with the status the route states.

---

## 6. What the golden shape had and this one does not

| Gone | Why |
| --- | --- |
| The pending-seal slot, the deferred previous block, capture-at-next-dispatch | QEMU delivers destination values and branch outcome at the instruction (boundary rule 1) |
| The fragment splitter and the chain assembler | Blocks are static; the open-template cursor completes a block across translation boundaries |
| The poison set and byte memo | `fetchable` from the real mappings decides what the wrong path may read; changed bytes are revisions |
| The SMC revision cap | No cap (02 §1.7) |
| Per-thread-pointer naming, `current` fallbacks, `curtask_off`, the RISC-V `tp`/`sscratch` pair | Threads are named by the stack pointer at true endpoints (02 §5.2); no OS tie |
| The address-space "label" scheme and compact index semantics | The root is carried as the address space (02 §5.4) |
| The per-vCPU fault stack read for depth | Depth per thread from the exception events |
| TLB- and translation-buffer-based fetch criteria, the CP0-TLB criterion | `fetchable` (02 §6.4); cores without a walker are refused |
| Containment bails: stuck-PC guard, store soft-budget bail, nop-slide cap, halt-ends-session, MOPS speculative clamp | No host reason stops a wrong path (02 §6.4); the budget and `fetchable` bound it |
| The flush-shortened chain | The session re-runs after a flush, so the chain is exact |
| REP chunk-boundary compensation of the clock | The clock counts as the BBV plugin counts under the same mode (02 §8.2) |
| The positional register-snapshot sink and leak trimming | Values arrive at the instruction |
| Emit-at-departure as a separate mechanism | One entry rule (02 §0) |
| The synchronous-close shapes and most of the deferred-close arming | A window boundary is a block entry; END's block is whole by the entry rule |
| The per-vCPU exclusive lock across excursions | Per-vCPU structures; one short data lock for shared ones |

---

## 7. Coverage: 02 section → parts

| 02 | Parts |
| --- | --- |
| §0 blocks, entries, entry rule, order, counts | 3.2, 3.3, 3.7, 2.2 |
| §1 instructions, registers, accesses, vectors, REP/MOPS, atomics, illegal, SMC, halt | 2.1, 2.2, 3.1, 3.2, 3.3 |
| §2 branch kinds and flags, delay slots | 2.1, 3.1, 3.2, 3.3 |
| §3 faults, syscalls, depth, signals, exit | 2.3, 3.3, 3.4 |
| §4 interrupts, `interrupts=1`, `faults=0` | 2.3, 3.4 |
| §5.1 content identity | 2.3, 2.4, 3.4 |
| §5.2–§5.3 threads | 2.3, 3.4 |
| §5.4 address space | 2.3, 2.4, 3.4 |
| §5.5 device I/O | 2.8, 3.9 |
| §5.6 firmware | 2.3, 3.4 |
| §6.1–§6.2 the wrong path and its table | 3.5, 3.6 |
| §6.3 what it records, the squash principle | 2.5, 3.3, 3.6 |
| §6.4 stop reasons, `fetchable`, no paging | 2.4, 2.5, 3.6 |
| §6.5 kernel blocks | 2.4, 3.6 (no special part) |
| §7 time | 2.6, 2.5 |
| §8.1–§8.2 windows, position | 3.7 |
| §8.3 SimPoint | 3.7, 3.9 |
| §8.4 markers | 2.7, 3.7, 2.4 |
| §8.5 closes | 2.8, 3.7, 3.9 |
| §8.6 options, output integrity | 3.7, 3.9, 3.10 |
| §9.1 templates, entries, encoding | 3.2, 3.3, 3.9 |
| §9.2 static templates | 2.4, 3.8 |
| §9.3 canonical flags | 3.3 (flags byte from the captured flags value) |
| §9.4 context records | 3.4, 3.9 |
| §9.5 determinism, performance | 2.9, 3.9, 3.10 |
| §9.6 page mappings | 2.4, 3.9 |
| §10 what is kept for QEMU/host/golden reasons | 3.6 (`wpprune`), 3.7, 3.8, 3.9 |
