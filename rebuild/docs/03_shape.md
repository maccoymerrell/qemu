# ChampSim Tracer — Layer 3: SHAPE

*Layer 3 of the design of record. 02 says what the trace contains; 02a says what the instrument
provides. This layer says what is built: every part, the fields of every structure it holds, the
signature and timing of every interface it exposes or consumes, and the procedure each part runs,
step by step, in terms of that data. A rule of 02 appears here only in its operational form; a
reference to 02 is a receipt for where the rule comes from, never a substitute for stating what the
part does. Layer 4 fills these procedures in function by function and may not reinterpret them.*

*Notation: `A → B` is a map from A to B; `[x]` a list; `x?` an optional value; `(a, b)` a tuple;
`PRIV` is the architecture's privilege level with `PRIV_USER` its least privileged value.*

---

## 0. The shape

```
                 QEMU (the instrument)                            plugin (the tracer)
  ┌────────────────────────────────────────┐          ┌──────────────────────────────────────────────┐
  │ P1 decode statements    ──InsnFacts────┼──────────┼─▶ T1 vocabulary ─▶ T2 template builder/store  │
  │ P2 execution delivery   ──InsnExec─────┼──────────┼─▶ T3 entry builder (per vCPU) ───┐           │
  │ P3 event queue          ──Event[]──────┼──────────┼─▶ T4 context tracker ────────────┼─▶ T9 emitter│
  │ P4 state view           ◀─queries──────┼──────────┼── T4 gate, T6 fetch test, T8 minter │   │     │
  │ P5 speculative session  ◀─begin/exec/end┼─────────┼── T6 wrong-path driver ◀──────────┘   ▼     │
  │ P6 time agency (no plugin interface)   │          │ T5 history (in T2), T7 clock+segments encoder │
  │ P7 never-split sequences◀─register─────┼──────────┼── T7                                    │     │
  │ P8 lifecycle hooks      ──events───────┼──────────┼─▶ T7 closes, T9 device records          ▼     │
  │ P9 determinism pins (command line)     │          │ T10 stats/alerts                      writer ─▶ .cst
  └────────────────────────────────────────┘          └──────────────────────────────────────────────┘
```

Three boundary rules every interface below obeys:

1. **Complete at the instruction.** Every dynamic fact of an instruction, including the last
   instruction of a translation block and the direction and target of a branch, is delivered in
   that instruction's `after` callback, before the next instruction begins. The plugin never holds
   a block open waiting for a later dispatch.
2. **Stamped at the instant.** Every event carries the privilege, the address-space root and the
   vCPU index at the instant it happened; the plugin never reconstructs them.
3. **Architectural, not emulator.** No interface mentions a translation block, a TLB, a cflag or a
   host address; it answers in the architecture's terms.

---

## 1. Shared definitions

```
Kind  = { NONE, DIRECT, INDIRECT, SYSCALL, ERET, SELFLOOP }        -- 02 §2
Flags = bitset { CONDITIONAL, CALL, RETURN }                        -- 02 §2
Access = { dir ∈ {LOAD, STORE}, addr, size, value?, phys_page?, absent: bool }
```

The structures below hold the facts 02 names, under plain names, and nothing derivable from
them. How each fact reaches the wire is one table, T9; the wire's tags, field ids, deltas and flag
names appear there and nowhere else, so that what is stored and what is emitted are the same facts
read in two directions. The wire changes this shape needs are `format.rst` "Planned changes"
(f)–(k), all additive.

A **block start** is a PC that execution reaches by a redirect: a branch target, a terminator's
fall-through, an exception or interrupt vector, an exception return's target, an OS transfer's
target, a program's entry. A block runs from its start to and including the first instruction with
`kind != NONE` (its **terminator**) and, on MIPS, that terminator's delay slot. `fall_through_pc`
of a template is the PC after the terminator, after the delay slot where there is one.

---

## 2. The instrument: QEMU-side parts and interfaces

Each part gives its data, its interface with signatures, and its standing in the golden base
(present / reworked / new) as an indicator of where the work lies. The behaviour is 02a's.

### P1 Decode statements (02a §1)

At every decode site, the translator fills one `InsnFacts` per instruction:

```
InsnFacts {
  pc, len, bytes[len]
  word: generic word id                 -- what the decode rule names (T1 maps it); UNDEFINED for bytes that decode to nothing
  kind: Kind, flags: Flags
  static_target?: PC                    -- DIRECT kinds only; translator-resolved
  delay_slot: bool                      -- MIPS: this instruction is the preceding branch's delay slot
  src: [RegRef], dst: [RegRef]          -- RegRef { arch reg id, role, width, extent }
                                        -- role ∈ {GPR, FPR, VEC, PRED, FLAGS, FPCTRL, VECCTRL, THREADPTR, SP, PC, LR, SYS, ...}
  imm?
  n_loads, n_stores                     -- the memory positions the instruction may fill: stated by the decode rule,
                                        --   the most it can perform (02a §1); the dependency map is sized by them
  dep {                                 -- the dependency map
    dst_dep[len(dst)], store_data_dep[n_stores],
    load_addr_dep[n_loads], store_addr_dep[n_stores]
  }                                     -- bits index src[], then load positions, then imm
  vec? { elem_width, lanes_per_operand[], pos_operand[]: load/store position → operand index,
         lane_parallel: bool }
}
```

Each fact has one home: a self-loop is `kind == SELFLOOP`; an undefined encoding is `word ==
UNDEFINED`; the slot instruction is the one with `delay_slot`. `src`, `dst` and the architectural
dependencies are the decode rule's statement (02a §1: the architecture's full operand set); the
emulator's own operations supply the dependency map's provenance (which load feeds which
destination, what an address depends on) and cross-check the statement, never shrink it.

- `kind`/`flags` come from the decode rule: a conditional branch is `DIRECT|CONDITIONAL`; a call is
  `DIRECT|CALL` or `INDIRECT|CALL`; a return is `INDIRECT|RETURN` by the architected hint (`RET Xn`,
  `JR $31`, x86 `RET`, RISC-V's link-register table over `rd`/`rs1`); the RISC-V pop-then-push
  `jalr` is `INDIRECT|RETURN|CALL`; `syscall`/`svc`/`ecall`/`int n` and every unconditional trap
  are `SYSCALL`; a conditional trap is `SYSCALL|CONDITIONAL`; `eret`/`sret`/`mret`/`iret`/`sysret`/
  `sysexit` are `ERET`.
- **Interface:** `const InsnFacts *qemu_plugin_insn_facts(const qemu_plugin_insn *)`, valid during
  the translation callback.
- **Golden:** present (the dataflow extractor and the per-target statements); reworked: kind+flags,
  the return hint, positions instead of rows (02a §1 note).

### P2 Execution delivery (02a §2)

```
InsnExec {
  key: (template id, index)             -- set by the plugin at translation (see T2)
  raise? { kind ∈ {REEXEC, TRAP, IFETCH}, attempt?: Access }     -- present: the instruction did not retire
  dst_values[len(dst)]: value?          -- after the instruction; absent where not observable (widths are static, in RegRef)
  absent: bitset over dst               -- destinations fed by a value a session did not read (02 §6.3); empty on the correct path
  lanes? { active per operand }
  outcome? { taken: bool, target: PC }  -- kind != NONE: where control went (SYSCALL/ERET: the handler/return target;
                                        --   in user mode a SYSCALL's target is NONE: the OS is outside)
  vector?: PC                           -- SYSCALL|CONDITIONAL that did not fire: the handler it would have entered
  iteration?: index                     -- SELFLOOP: which iteration this is (outcome.taken says whether another follows)
}

The canonical flags byte (02 §9.3) is not delivered: the plugin derives it from the `FLAGS`-role
destination's value with a per-ISA bit map. A session's syscall redirect is not flagged: inside a
session every `SYSCALL`/`ERET` is redirected, by definition.
```

- **Interface:** `qemu_plugin_register_after_insn_cb(insn, cb(vcpu, const InsnExec *), userdata)`,
  fired after every instruction including a block's last; the memory callback
  `qemu_plugin_register_mem_cb(insn, cb(vcpu, Access, userdata))` fires per access as it occurs,
  with the datum transferred. An address-only operation (prefetch, cache or TLB maintenance by
  address) fires one memory callback with `size = 0` and the synthesized address. A `SELFLOOP`
  instruction fires `after` once per iteration. In user mode a `SYSCALL`'s `after` fires once the
  host has completed the call; its `dst_values` are the registers the host changed.
- **Golden:** present for memory callbacks and REP/MOPS iteration facts; **reworked**: `dst_values`
  and `outcome` at the instruction (the golden read them at the next instruction or dispatch).

### P3 Event queue (02a §3)

```
Event {
  type ∈ { EXC_ENTER, EXC_RETURN, INT_ENTER, INT_RETURN, AS_CHANGE, TP_WRITE,
           THREAD_CREATE, THREAD_EXIT, EXEC, SIGNAL, SIGRETURN }
  stamp { vcpu, priv, root }            -- in force AFTER the event; the plugin holds the before
  EXC_ENTER   { kind ∈ {REEXEC, TRAP}, resume_pc, user_sp? }      -- user_sp when entered from PRIV_USER
  EXC_RETURN  { target_pc, user_sp? }                             -- user_sp when returning to PRIV_USER
  INT_ENTER   { departure_pc, user_sp? }
  INT_RETURN  { }                                                 -- the departure PC fetched again in the departed context
  AS_CHANGE   { new_root }                                        -- committed; governs execution from here
  TP_WRITE    { new_value }                                       -- kernel write of the per-thread pointer register
                                                                  --   to a different value; trap-scratch swaps excluded
  THREAD_CREATE { thread_handle }, THREAD_EXIT { thread_handle }, EXEC { }          -- user mode
  SIGNAL { target_pc, changed: [RegRef, value] }, SIGRETURN { target_pc, changed: [RegRef, value] }
}
```

- **Interface:** `qemu_plugin_cpu_events_set(vcpu, on)`; `Event *qemu_plugin_drain_cpu_events(vcpu,
  &n)` returns, in order, every event since the last drain. The queue never drops. The plugin
  drains at the start of every `after` callback, so each event is applied before the facts of the
  instruction it preceded.
- **Golden:** present for faults, interrupts and address-space writes; **new** for `TP_WRITE`,
  `user_sp`, and the user-mode transfers.

### P4 State view (02a §4)

```
PRIV   qemu_plugin_priv_level(vcpu)
bool   qemu_plugin_addr_space_root(vcpu, &root)          -- false: the core has no programmed root
bool   qemu_plugin_paging_enabled(vcpu)
bool   qemu_plugin_fetchable(vcpu, vaddr, PRIV)          -- translates for execute at PRIV to RAM or ROM
bool   qemu_plugin_vaddr_is_kernel(vcpu, vaddr)
bool   qemu_plugin_phys_page(vcpu, vaddr, &ppage)        -- false for a device or no translation
bool   qemu_plugin_read_memory_vaddr(vcpu, vaddr, buf, n) -- upstream's debug read, the tracer's own; PAN/SMAP do not apply
int    qemu_plugin_decode_at(vcpu, vaddr, max, InsnFacts out[])   -- decode only, no execution, stops at kind != NONE
void   qemu_plugin_walk_mappings(vcpu, cb(vaddr, size, perms, ppage?))
       qemu_plugin_get_registers / qemu_plugin_read_register   -- upstream's pair, over the declared register file
```

`fetchable` is decided from the real mappings at `PRIV` (U/S permission, execute permission, the
page's backing being RAM or ROM); never from a TLB or from QEMU's translation cache. In user mode
it is the guest page table's execute permission.

- **Golden:** present for all but `fetchable` and `walk_mappings`, which are **new**.

### P5 Speculative session (02a §5)

```
SpecSession {                     -- per vCPU, QEMU-owned
  saved_state                     -- architectural state at begin
  store_buffer: line → { bytes[64], valid[64] }      -- every speculative store and atomic lands here
  installed_tlb: [entry]          -- invalidated at end
  deferred_lines: [...]           -- interrupt-line changes set aside for replay at end
  clock_mark                      -- virtual clock and icount position at begin
}
Session  qemu_plugin_spec_begin(vcpu)
void     qemu_plugin_spec_set_pc(session, pc)
Result   qemu_plugin_spec_exec_block(session)        -- runs until the first kind != NONE instruction retires,
                                                     --   an IFETCH raise, or RERUN
   Result { ended_by ∈ {TERMINATOR, IFETCH_FAULT, RERUN}, insns_executed }
void     qemu_plugin_spec_end(session)               -- restore; reconcile clocks, timers, lines; replay deferred lines
```

While a session is open, on that vCPU: every store and atomic goes to `store_buffer`; a load reads
`store_buffer` first, then memory; a read that would change the machine (device, interrupt
acknowledge, entropy) performs no access, supplies the stated stand-in and sets
`InsnExec.absent` for the destinations it fed; a back-end raise is reported in `InsnExec.raise`
and execution continues at the next instruction; a `SYSCALL`/`ERET` instruction is reported with
`outcome.target` = its evaluated target, performs nothing, and the block ends there (it is a
terminator); an `IFETCH` raise ends the block with `ended_by =
IFETCH_FAULT`; a bulk-memory instruction runs one iteration per `after`; no event is queued; no
device request is issued; guest-visible clocks do not advance and no deadline is evaluated; a code-
buffer flush that becomes necessary ends the block with `RERUN`, after which the plugin calls
`spec_end` and begins again. `spec_begin` fails if `paging_enabled` is false.

- **Golden:** present (the leak coverage listed in 02a §5 marks every gate); **reworked**: raises and
  syscalls are reports, not longjmps; no halt stop, no MOPS clamp, no stuck-PC guard, no store
  soft-budget bail, no poison early-out; `RERUN` replaces the flush-shortened chain.

### P6 Time agency (02a §6)

No plugin interface. QEMU freezes the virtual clock (value and deadline evaluation) around every
plugin callback dispatch and across a session, reconciles clocks, timers and lines at every thaw
through the per-target hook, is the sole evaluator of virtual-time deadlines at vCPU-owned
boundaries, bounds timer re-arm, and serves user-mode time reads from one counter per process.
Both the host-derived clock and `-icount` are served. **Golden:** present; reworked to a
per-process user-mode counter.

### P7 Never-split sequences (02a §7)

`qemu_plugin_register_nosplit_sequences(patterns[], n, len)`, called by T7 at install with the
START and END sequences: a translation block never ends inside a registered byte pattern. The
marker is therefore indivisible at delivery: it reaches T2.6 whole, inside one translation block,
so the plugin matches it with no state carried across translation blocks, and a sequence that a
translation boundary would otherwise have cut in two cannot be missed. **Golden:** present.

### P8 Lifecycle hooks (02a §8)

```
qemu_plugin_register_vm_shutdown_cb(cb(vcpu, in_guest_insn))
qemu_plugin_register_vm_reset_cb(cb(vcpu, in_guest_insn))
qemu_plugin_register_devio_cb(issue_cb(req { id, dir, bytes, block, doorbell_vcpu? }), complete_cb(id), doorbell_cb(vcpu))
```
**Golden:** present.

### P9 Determinism pins (02a §9)

`-seed`, `-pid` (refuses `fork`), guest-driven `mmap` placement, the per-process time base of P6.
**Golden:** present.

---

## 3. The tracer: plugin-side parts

### T1 Vocabulary

```
Vocab:  word id → opcode                -- one sorted static table; a word with no row is a build error
RegMap: (role, arch reg id) → generic id -- per ISA, by the rule of 01 §3.4; a register with no row is a build error
```
`kind` and `flags` pass through from `InsnFacts` unchanged.

### T2 Template builder and template store

```
RegRef   { id, width, extent }           -- generic register id (01 §3.4); width and extent as decoded
Insn {
  pc, bytes, opcode                      -- opcode from T1
  kind, flags { CONDITIONAL, CALL, RETURN }, static_target?, delay_slot
  src: [RegRef], dst: [RegRef], imm?
  n_loads, n_stores, dep                 -- the dependency map and its positions, as P1 delivers them
  vec?                                   -- lane geometry, as P1 delivers it
}
Template {
  id, start_pc, insns: [Insn]            -- complete when the last insn's kind != NONE (and its slot, if any, is in);
                                         --   fall_through_pc = last insn's pc + len
  system: bool                           -- vaddr_is_kernel(start_pc); one value per block
  symbol?                                -- QEMU's symbol at start_pc (the `symbol` window, 02 §8.1)
  runs                                   -- correct-path executions of the terminator
  targets: pc → count                    -- where the terminator went on the correct path, in first-seen order
  hash                                   -- of insns' bytes; survives when insns are dropped (memory limit)
  origin ∈ {CP, WP, STATIC}, written: bool
}
TemplateStore (per segment) {
  by_start: start_pc → [Template]        -- revisions, most recent first (02 §1.7)
  by_id: id → Template
  by_terminator: pc → [Template]         -- every template ending at this branch (overlapping blocks share one)
  next_id                                -- executed templates: 1, 2, 3, …
  next_static_id                         -- STATIC templates: from a high base, written at close (02 §9.2)
  wp_bytes, wp_limit                     -- 02 §8.6
}
VcpuDecode { open: Template? }           -- the block whose terminator has not been decoded yet
```

`targets` is the branch history 02 §6.2 names. It is per branch instruction, so where several
templates end at one terminator (overlapping blocks) the history is the sum over
`by_terminator[pc]`. A conditional branch has two entries at most (its static target and its
fall-through), so taken and not-taken counts are these counts; no separate counters exist.

**Procedure T2.translate(vcpu, tb)** — at the plugin's translation callback, for each instruction
`f = insn_facts(i)` in order:
1. If `VcpuDecode.open` exists and `f.pc == open.next_pc()` (the PC after `open`'s last insn) and
   (`open` is not complete or `f.delay_slot`): append to `open` (step 4).
2. Else if `f.pc` is the first instruction of the translation block: look up `by_start[f.pc]`; if
   a revision whose bytes match the bytes at `f.pc` exists and is complete, select it (the
   execution callbacks will be keyed into it); if one exists and is not complete, it becomes
   `open`; otherwise create `Template{ id = next_id++, start_pc = f.pc, origin = CP|WP by session
   state }` and make it `open`. Bytes that differ from every revision at `f.pc` mint a new revision
   (02 §1.7); bytes equal to an older revision's select that revision.
3. Else (`f.pc` mid-block of the translation block and not the open template's next PC): this
   cannot happen for a correct `InsnFacts` stream; treat as step 2 with a new template (a jump
   target inside a known block is a block start of its own).
4. Append `f` as an `Insn` (`opcode = Vocab[f.word]`) to the template; register `after` and memory
   callbacks on the instruction with `key = (template.id, index)`.
5. If `f.kind != NONE` and no delay slot follows it (MIPS branches and jumps have one; traps,
   syscalls and exception returns do not), or `f.delay_slot`: the template is complete; compute
   `hash`; `by_terminator[terminator pc] += template`; `system`, `symbol` from P4; `open = none`.
6. Marker test (T7.marker): the START and END sequences arrive whole inside one translation block
   (P7), so the test is a comparison of this block's byte stream against them, and nothing is kept
   across translation blocks; a match registers the matching instruction index for T7.
7. Memory limit: if `origin == WP`, add the template's size to `wp_bytes`; if `wp_bytes > wp_limit`,
   drop `insns` of written WP templates (keep `start_pc`, `hash`, `id`); a later encounter with equal bytes at `start_pc` reuses the id (step 2's byte match uses
   the hash). Nothing on the correct path changes.

A template is **written** (handed to the encoder) the first time an entry references it (T9), so
dropping content afterwards loses nothing on the wire.

### T3 Entry builder

```
Entry {
  template, first, last                    -- the indices that ran: [first, last); last grows as instructions complete
  insn[i] for i in range {
    accesses: [Access]                     -- Access.absent: a read the wrong path did not make (02 §6.3)
    dst_values: [value], lanes?            -- regdata; vectors
    raised: bool                           -- the instruction raised and the raise was not taken (wrong path, 02 §6.3)
  }
  outcome?: { taken, target }              -- absent when the entry was cut before its terminator resolved
  ctx { thread, space, depth }             -- the context the block ran in; depth per 02 §3.3
  thread_end: bool                         -- the thread's last entry (02 §3.5)
  wrong_path?: { blocks: [Entry], fetch_faulted: bool }   -- correct path only; absent when none was chosen (T6)
}
VcpuBuild {
  open: Entry?                             -- at most one; the PC it expects next is its last insn's pc + len
  cuts: thread → (resume_pc → (template, index))   -- cut entries awaiting their continuation
  session?: Session                        -- present while an excursion runs on this vCPU (wrong-path mode)
}
```

**Procedure T3.after(vcpu, exec)** — the `after` callback for instruction `(template, i)`:
1. `events = drain(vcpu)`; apply each in order (T4.apply). An applied event may seal `open`
   (entry rule) and change `ctx`.
2. If `exec.key.index == 0` or `open == none` or `open.template != template` or `i != open.last`:
   - if `cuts[ctx.thread]` has `template.insns[i].pc` → `open = Entry{template, first = i, last = i}`
     (a **continuation**), remove the cut;
   - else `open = Entry{template, first = i, last = i}` (a block start; `i` must be 0 unless the
     window just opened mid-block, which the entry rule forbids: a window opens at a block entry).
   `open.ctx = {ctx.thread, ctx.space, ctx.thread.depth}`.
3. `open.insn[i] = { accesses collected since the previous after (the memory callbacks buffer them
   per vCPU; phys_page(addr) on each under physaddr=1), exec.dst_values, exec.lanes, raised =
   exec.raise? }`; an access whose read the session did not make is `absent` (02 §6.3). `last = i + 1`.
4. If `exec.raise?`:
   - on the correct path (`IFETCH` or `REEXEC`): `last = i` (the instruction is not in the range),
     seal `open` as CUT, record `cuts[thread][pc_i] = (template, i)`; the event stream carries the
     exception (T4).
   - on the wrong path: a `REEXEC` or back-end raise does not seal; the instruction stays in range
     with `raised` and execution continues (02 §6.3); an `IFETCH` raise seals as CUT and the
     driver stops the excursion with `fetch_faulted` (T6).
5. If `template.insns[i].kind != NONE` and it is the terminator (and, on MIPS, after its slot's
   `after` arrives): `open.outcome = exec.outcome` (user-mode `SYSCALL`: not taken, the
   fall-through); on the correct path update the history (T5) and run the wrong-path driver (T6),
   which sets `open.wrong_path`; seal `open` and hand it to T9. For `SELFLOOP`: iteration 1 is the entering
   block's terminator; each further `after` with `iteration.index > 1` opens and seals an entry of
   the one-instruction template at `start_pc = insn.pc` (created by T2 on first need); its outcome
   is the delivered one (`taken` while another iteration follows).

**Seal(entry, how)**: `how ∈ {TERMINATOR, CUT}`; a CUT entry has no `outcome` and no wrong path.
An entry with `last == first` is discarded (nothing executed is not an event). `thread_end` is set
when the thread's exit was reported in this `after` (02 §3.5). The sealed entry goes to T9, or,
inside a pending kernel span (T4), to the span.

### T4 Context tracker

```
Thread      { id, space, entry_sp?, depth }          -- entry_sp present while the thread is inside the kernel
ThreadTable { threads: [Thread], by_entry: (space, sp) → Thread, next_id }
SpaceTable  { spaces: [root] }                       -- an address space is its page-table root; `space` indexes this list
Context     { thread, space, priv, gated: bool }                                -- per vCPU
Exclusion   { departure_pc }?                                                 -- per vCPU, interrupts=0; present while excluding
PendingSpan [Entry]?                                                           -- per vCPU; present after a TP_WRITE until resolved
LatchSet    { vaddrs: set, policy ∈ {LATCH, TRACE_ALL} }                       -- shared (T7 owns)
```

`gated` (the content gate) is recomputed by **T4.refresh(vcpu)**: `gated = (policy == TRACE_ALL &&
vaddrs ≠ ∅) || ∃ v ∈ LatchSet.vaddrs : read_memory_vaddr(v, buf, len(START)) && buf == START_pattern`.
A thread's full register file is emitted when the thread is minted, so no flag records it. It is called
at every `AS_CHANGE`, at vCPU start, and at the vCPU's next tick after a latch change (T7 marks every
vCPU `refresh_owed`; the read runs on the owning vCPU through its own context). Only a gated context is traced
(entries, excursions, clock); an ungated context's `after` callbacks apply events and return.

**Procedure T4.apply(vcpu, e)**:
- `EXC_ENTER`: seal `open` as CUT if it is open and `e.kind == REEXEC` (the raise already did it in
  T3.4; this is the same cut) — for `TRAP` the terminator sealed it. `t = ctx.thread`;
  `t.depth++`. If `ctx.priv == PRIV_USER` (entered from user): `t.entry_sp = e.user_sp;
  by_entry[(ctx.space, e.user_sp)] = t`. `ctx.priv = e.stamp.priv`. `faults=0`: start
  exclusion for a REEXEC excursion exactly as INT_ENTER does.
- `EXC_RETURN`: `t = ctx.thread`; if `t.depth > 0` `t.depth--` else count "return with no open
  level" (02 §3.3). `ctx.priv = e.stamp.priv`. If `ctx.priv == PRIV_USER`: **return to user**
  (below) with `e.user_sp`, `e.target_pc`. The cut map handles continuation at `target_pc`.
- `INT_ENTER`: seal `open` as CUT; `cuts[thread][departure_pc] = (template, last)`. `interrupts=0`:
  `Exclusion = {departure_pc}`; while present, `after` callbacks for this vCPU only apply events. `interrupts=1`: `t.depth++`, handler entries traced under `t`.
- `INT_RETURN`: `interrupts=0`: `Exclusion = none` (QEMU delivers this only when the departure PC
  is fetched again in the departed context). `interrupts=1`: `t.depth--`. The next `after` at the
  departure PC is a continuation via `cuts`.
- `AS_CHANGE`: `ctx.space = index of new_root in SpaceTable.spaces` (appended if new); `was = gated`;
  `refresh(vcpu)`; if `was && !gated`: seal `open` as CUT (unresolved; the block departed into an
  untraced span); if `!was && gated`: the next `after` opens an entry at its index (a
  continuation of that block by the entry rule, `lo = i`).
- `TP_WRITE` (kernel privilege): if a `PendingSpan` is already present, its entries become a new
  thread (**mint thread** below) and are emitted; then `PendingSpan = []`; entries sealed from now
  are appended to it instead of going to T9.
- `THREAD_CREATE` (user mode): new `Thread` for the handle; its full register file goes to T9
  before its first entry. `THREAD_EXIT`: the thread's current entry seals with `thread_end`.
  `EXEC`: the thread continues under a new id with a full register file (a new program).
  `SIGNAL`/`SIGRETURN`: the changed registers go to T9 as a register-file update; the next `after`
  at `target_pc` is a continuation if `cuts` has it, else a block start.

**Return to user (vcpu, sp, target_pc)**:
1. `key = (ctx.space, sp)`; `t = by_entry[key]`.
2. If found: `t.entry_sp = none`; remove `by_entry[key]`. If a `PendingSpan` is present: stamp its
   entries with `t`, emit them, clear it. If `t != ctx.thread` and no `TP_WRITE` was seen since
   the entry: alert "return resumes a different thread with no switch seen" (02 §5.3).
   `ctx.thread = t`.
3. If not found: **mint thread**: `t = Thread{ id = next_id++, space }`; its full register file
   (`read_register` over the declared file) goes to T9; if a `PendingSpan` is present: attribute it to `t` and emit.
   `ctx.thread = t`. If the vCPU's previous thread still has an `entry_sp` and no switch was seen:
   alert.

**Mint thread for a span** (a kernel thread that reached another `TP_WRITE` before any return to
user): a new `Thread`, its full register file to T9, the span's entries stamped and emitted.

Alerts (02 §5.2–§5.3): a return resuming a different thread with no switch seen; a thread
appearing live on two vCPUs at once; a CPU model with no per-thread pointer register. Each: one
line per segment, a counter, a flag in the segment-close record.

### T5 Branch history

At every correct-path terminator seal, on the entry's template: `runs++`; `targets[outcome.target]++`
(a not-taken branch went to its fall-through). Nothing is recorded on the wrong path: the history
is correct-path only (02 §6.2) and the context is frozen inside a session (02 §6.3).

### T6 Wrong-path driver

**Procedure T6.choose(entry, insn, outcome) → PC | NONE**  (02 §6.2), with `H` = the sum of
`targets` over `by_terminator[insn.pc]`:
- `NONE` if `wp=0`; if the entry's range does not include the terminator; if `insn.kind == SELFLOOP`;
  if this is the user-mode exit block (`SYSCALL` whose `after` reported the process ended); if
  `wpprune` says so (level 1: a `DIRECT` branch never seen taken, or an `INDIRECT` with `|H| < 2`;
  level 2: also a `CONDITIONAL` branch seen going only one way).
- `DIRECT|CONDITIONAL`: `alt = outcome.taken ? fall_through_pc : static_target`; if `alt ==
  outcome.target` (both sides one PC) → `NONE`; else `alt`.
- `DIRECT` unconditional (jump or call): `fall_through_pc` (BTB miss).
- `INDIRECT` (jump, call, return, return-and-call): `cands = {t ∈ H : t != outcome.target}`; if
  empty → `fall_through_pc`; else the `t` with the highest count; a tie goes to the earliest seen.
- `SYSCALL` without `CONDITIONAL`, and `ERET`: `fall_through_pc`.
- `SYSCALL|CONDITIONAL` (conditional trap): fired (`outcome.taken`) → `fall_through_pc`; not fired
  → if `ctx.priv == PRIV_USER` → `NONE` else `exec.vector` (the handler, same privilege).

**Procedure T6.run(vcpu, entry, start)** — the budget `wpdepth` counts instructions executed:
1. If `!paging_enabled` → no excursion (02 §6.4). `priv = ctx.priv`; `space` as the entry's.
2. `wp = { blocks: [], fetch_faulted: false }`, `used = 0`. If `!fetchable(start, priv)`:
   `wp.fetch_faulted = true`; `entry.wrong_path = wp`; return.
3. `s = spec_begin(vcpu)`; `spec_set_pc(s, start)`; `VcpuBuild.session = s`.
4. Loop: `r = spec_exec_block(s)`; T3's callbacks have built and sealed the block's entry `b`
   (templates first seen here are created with `origin = WP`); `used += r.insns_executed` (each
   SELFLOOP iteration counted one); `wp.blocks += b`.
   - `r.ended_by == RERUN`: `spec_end(s)`; go to 2 (same `start`).
   - `r.ended_by == IFETCH_FAULT`: `wp.fetch_faulted = true`; break.
   - `used >= wpdepth`: break (the block ran out to its terminator; the budget never cuts a block).
   - `next = b.outcome.target`; if `!fetchable(next, priv)`: `wp.fetch_faulted = true`; break.
   - `spec_set_pc(s, next)`.
5. `spec_end(s)`; `VcpuBuild.session = none`; `entry.wrong_path = wp`.

A wrong path ends for exactly two reasons (02 §6.4): the budget, or a fetch that would fault
(`fetch_faulted`); with `blocks` empty the first fetch was the one.

Inside the session the context does not change (02 §6.3): `ctx` is read, never written, by
wrong-path callbacks; events are not produced; the history is not updated; the position clock
does not advance; a marker match on the wrong path is ignored.

### T7 Position clock, windows, markers, segments

```
PositionClock { user mode: thread → count; system mode: process clock count }   -- 02 §8.2
Window  { mode ∈ {ICOUNT, SYMBOL, SIMPOINT, MARKER}, start, stop (budget end), keys }
Segment { window, weight?                                                      -- the region it covers; SimPoint weight
          store: TemplateStore, encoder, writer, counters,
          close ∈ {BUDGET, END, EXIT, SHUTDOWN, RESET, CEILING, IDLE} }   -- SHUTDOWN, RESET, CEILING with a window open are the incomplete closes
Schedule { regions: [(start, length, weight)] }                                     -- SimPoint
```

**Clock tick** — at every translation-block entry callback (`tb_exec`, `n = tb_n_insns`): user
mode: `clock[ctx.thread] += n`; system mode: if `gated && ctx.priv == PRIV_USER`: `clock += n`
(`TRACE_ALL`: only the first marker process's user instructions). This is the BBV plugin's count,
so a schedule positions on it exactly under the same clock mode. The `symbol` window counts block
entries whose template's `symbol` is the named one and opens at the Nth.

**Window open/close** — at the same tick, before the block's instructions run: with `c` the count
before the tick and `c' = c + n`:
- if no window open and `c' > start`: open the segment now; this block is traced whole (entries
  begin at its first instruction).
- if a window is open and `c' >= stop`: this block is the last; after its terminator seals, close
  with `BUDGET`.

**Markers** (`MARKER` mode; T2.translate found the pattern at instruction `k` of a block):
- START's `after` (correct path, `k` is the last instruction of the sequence): `LatchSet.add(v)`
  where `v` is the sequence's vaddr; mark every vCPU `refresh_owed`; zero the process clock; open the
  window here (`TRACE_ALL`: the non-empty `LatchSet` gates every context). A refusal: the core reports no programmed
  root → refuse before the window opens (02 §5.4).
- END's `after` (correct path, `gated`): close the window at the end of the block END fired in:
  `LatchSet.remove(v')` for every latched `v'` the current context maps (all contexts mapping those
  bytes are un-gated: identity is content); if `LatchSet` is empty → segment close `END`, and the
  run ends. An END with nothing latched: hard failure (02 §8.4). END in an ungated context: ignored.
- A match on the wrong path or by a jump into the sequence (`k` not reached from the sequence's
  first instruction) is not a marker.

**SimPoint**: regions in ascending start; each region a fresh `Segment` (new store, history,
encoder); `warmup` moves the open earlier by `warmup` instructions (clamped at 0, recorded);
overlapping regions are open at once, each receiving every entry and excursion independently
(their histories differ, so their wrong paths may differ: each gets its own). Alarm if the run
ends with regions unopened.

**Closes** (02 §8.5):
- `BUDGET`, `END`: after a whole block (above). `EXIT` (user mode `THREAD_EXIT` of the last
  thread): after the exit instruction's `after`.
- `SHUTDOWN`, `RESET` hooks: if a window is open → seal every vCPU's `open` as CUT (if
  `in_guest_insn`, the in-flight instruction is excluded from the range); finalize with that
  close; exit non-zero naming the cause. With no window open: nothing.
- `CEILING`: a sweep at every tick: `insns_any_context_since_clock_advanced > stall_ceiling_any`
  → as SHUTDOWN. `IDLE`: `latch_idle_insns` (any-context instructions since a gated context last
  executed) or wall-clock `latch_timeout` → close `IDLE` (not a hard error: it is the configured
  expectation).
- Install refusals (02 §8.1, §8.6): unknown option; a window key from another mode; system mode
  without a marker; a composed schedule under user mode; `TRACE_ALL` with a schedule; a system
  capture with the ceiling disabled and no dead latch; a MIPS core without a hardware page walker.

**Finalize(segment)**: every thread still live ends here (`thread_end` on its final entry); the
encoder writes the end of the body, the templates not yet written (STATIC ones included) and the
header; counters, alerts and `close` go to the stats sidecar (SHUTDOWN, RESET and CEILING read as
incomplete); drain the writer; close the container.

### T8 Static-template minter (`static_templates=1`)

At every terminator seal, correct path or wrong path: `u = untaken side` (`DIRECT|CONDITIONAL`: the
side not taken; `DIRECT`: `fall_through_pc`; `INDIRECT`: `fall_through_pc`; `SYSCALL`/`ERET`:
`fall_through_pc`). If no template at `u` exists in `by_start` and `fetchable(u, ctx.priv)`:
`decode_at(u)` to the terminator → `Template{ id = next_static_id++, origin = STATIC }`; then
follow `fall_through_pc` and, for a `DIRECT` terminator, `static_target`, to `static_depth` levels,
each subject to the same test. STATIC templates are written at finalize; an executed template at
the same `start_pc` is written in its place.

### T9 Emitter, encoder, writer

- **Emitter**: receives sealed entries, register files and device requests, orders them per vCPU
  in commit order, and hands them to the encoder with the template of any entry whose template is
  not yet `written` ahead of it (planned change (f)).
- **Encoder**: `encode(datum) → bytes` into container members; replaceable (tester (e)). It owns
  everything that is encoding and not fact: delta state, field ids, tags, validation records
  (`iframe_rate`), encoding maps, the derived header counters, and the run-aggregated profile
  block (02 §9.1), which it sums from the entries it encodes. Backend 1 is `format.rst` with its
  planned changes; the table is how each fact reaches it:

| Fact (where it lives) | On the wire (`format.rst`) |
| --- | --- |
| `Template.id, start_pc, insns, symbol` | template header: `template_id`, `start_pc`, `num_insns`, `fall_through_pc`, `symbol_name` |
| `Template.targets, runs` | `target_pc[]` in first-seen order; profile `taken_cp[k] = count`, `nottaken_cp[k] = runs − count`, `exec_cp = runs`; the wp and per-instruction memory statistics of the profile block are the encoder's sums |
| `Insn.pc, bytes, opcode, imm` | `pc_delta`, `insn_size`, `insn_bytes`, `opcode`, `immediate` + `HAS_IMM` |
| `Insn.kind` | `branch_type` (`SELFLOOP` is the wire's `REP`; `ERET` added, (g)) |
| `Insn.flags` `CONDITIONAL` / `CALL` / `RETURN` | `insn_flag` `BRANCH_COND` (the existing bit) / `CALL` / `RETURN` (added, (g)) |
| `Insn.src, dst` ids; `dst[k].width` | `src_regs`, `dst_regs`; `DST_REG_WIDTH{k}` (the wire carries the static width per entry) |
| `Insn.dep` | `dep_block` + `HAS_DEP_BLOCK`; its position counts are `max_dep_loads`, `max_dep_stores` |
| `Insn.vec`; an atomic opcode | `VEC`, `LANE_PARALLEL`; `ATOMIC` |
| `Template.system` | `SYSTEM` on every insn of the template |
| `Entry.template, first, last` | `ENTRY` with `template_id` delta; `BB_START`, `BB_STOP` at the block position (omitted when the whole template ran) |
| `Entry.insn[i].accesses` | `N_LOADS`/`N_STORES`, `LOAD/STORE_ADDR{k}`, `_SIZE{k}`, `_DATA{k}` (memdata; none for an `absent` read), `_PPAGE{k}` (physaddr) |
| `Entry.insn[i].dst_values` | `DST_REG{k}` (regdata); the flags register's value also as `METAFLAGS` (02 §9.3) |
| `Entry.insn[i].lanes` | `SRC/DST_LANE_MASK{k}`, `LOAD/STORE_DATA_LANE_MASK{k}` |
| `Entry.insn[i].raised` | block position: `BB_FAULT_INSN{k}`, the raised positions in order, with `SYNTHETIC_FAULT` ((j)) |
| `Entry.outcome` | `BRANCH_TAKEN`, `BRANCH_TARGET` (target − terminator pc) on the terminator's position; a cut entry whose range includes the terminator carries `BRANCH_UNRESOLVED` instead |
| `Entry.ctx.depth` | `BB_FAULT_DEPTH` |
| `Entry.ctx.thread, space` differing from the previous entry's | `THREAD_SWITCH`; `SPACE_SWITCH` with the root on a space's first sighting ((k)) |
| `Entry.thread_end` | `THREAD_END` |
| `Entry.wrong_path` | `wp_chain_section`, one entry per block; `fetch_faulted` is `WP_FIRST_TARGET_UNAVAIL` on the entry when `blocks` is empty, else `TRANSLATION_UNAVAIL` on the last block; a chain with neither spent its budget |
| a thread's register file (T4 mint, signal, exec) | `REGFILE` |
| a device request (P8) | `DEVIO_START` (`attr` exact with its owner, or unknown ((i))), `DEVIO_STOP` |
| `Segment.window, weight`, the options, command line | header: `isa`, `CST_FLAG_*`, `start_insn`, `warmup_insns`, `total_target_insns`, `simpoint_weight`, `command`, `datetime`, `comment`, `target_name`; `warmup_end_trace_insn_idx` counted by the encoder |
| the page mappings at open (P4) | the mappings member ((h)) |
| segment finalize | `END` with the entry count |

- **Writer**: a bounded queue and one thread per segment; a full queue blocks the producer; a write
  error is reported and closes the segment with that error as its reason; the compressor command is
  applied per member.

### T10 Statistics and alerts

One counter per "counted" in 02; each alert as T4 states. Written to the stats sidecar with the
segment's `close`.

### T11 Offline tools

`cst_decode`, `cst_audit`, `cst_visualize`, the referee, the validator and `cst_attach` keep their
roles (01 §3.11, 02 §8.4) and consume the container; they never run in-process.

---

## 4. Data at a glance

| Structure | Owner | Lifetime | Keyed by |
| --- | --- | --- | --- |
| `InsnFacts` | QEMU translation | one translation | position |
| `EventQueue` | QEMU, per vCPU | run | order |
| `SpecSession` | QEMU, per vCPU | one excursion | vCPU |
| `TemplateStore` | plugin | segment | `start_pc` (revisions by bytes), `id` |
| `VcpuDecode.open` | plugin, per vCPU | until the block's terminator is decoded | vCPU |
| `VcpuBuild.open`, `cuts`, `session`, `PendingSpan` | plugin, per vCPU | until sealed / attributed | vCPU; thread, resume PC |
| `Entry.wrong_path` | plugin | until encoded | owning entry |
| `ThreadTable`, `SpaceTable` | plugin | run | `(space, sp)`; root |
| `Context`, `Exclusion` | plugin, per vCPU | run | vCPU |
| `Template.targets` via `by_terminator` | plugin | segment | branch PC |
| `PositionClock` | plugin | run | thread / process |
| `LatchSet`, `Window`, `Segment`, `Schedule` | plugin | run / segment | — |
| the encoder's delta state | plugin | segment | — |

The hot path is `T3.after`; everything else runs per block, per event or per excursion. Per-vCPU
structures are touched only by their vCPU's thread. `TemplateStore`,
`ThreadTable`, `SpaceTable`, `LatchSet` and the encoder are guarded by one lock held for the
duration of a mutation, never across a session. A session runs on its vCPU's thread; other vCPUs
keep executing; the clock freeze is machine-wide and its effect on them is part of the measured
shift (02 §7.2).

---

## 5. Flows, end to end

1. **Translation:** QEMU decodes a block → `InsnFacts` per instruction → `T2.translate` extends or
   creates templates, keys the callbacks `(template, i)`, tests for marker patterns.
2. **A correct-path instruction:** memory callbacks buffer accesses → `after(exec)`: drain and
   apply events (T4) → open/continue an entry (T3.2) → append dynamic facts (T3.3) → raise
   handling (T3.4) → at a terminator: outcome, history, wrong path (T6), seal, emit (T3.5).
3. **A translation-block entry:** `tb_exec` tick → clock, ceiling/idle sweeps, window open/close
   decision (T7).
4. **An excursion:** T6.choose → T6.run: `fetchable` → session → per block: callbacks build the
   entry in WP mode → budget → next `fetchable` → stop → attach.
5. **An event:** T4.apply as listed; return to user resolves threads and pending spans.
6. **Marker and segment:** T7 START/END/open/close/finalize; T9 writes the container.

---

## 6. What the golden shape had and this one does not

| Gone | Why |
| --- | --- |
| Pending-seal slot, deferred previous block, capture at next dispatch | `dst_values` and `outcome` arrive in `after` (rule 1) |
| Fragment splitter, chain assembler, `TbTerminus` | `VcpuDecode.open` completes a static block across translation boundaries |
| Poison set, byte memo | `fetchable` decides what the wrong path may read; changed bytes are revisions |
| SMC revision cap | none (02 §1.7) |
| Thread-pointer naming, `current` fallbacks, `curtask_off`, RISC-V `tp`/`sscratch` pairing | `ThreadTable.by_entry` on `(space, sp)` |
| Address-space "label" and compact-index rules | `SpaceTable` on the root |
| Per-vCPU fault stack read for depth | `Thread.depth` from `EXC_ENTER`/`EXC_RETURN` |
| TLB and translation-cache fetch criteria, the CP0-TLB criterion | `fetchable`; cores without a walker refused |
| Stuck-PC guard, store soft-budget bail, nop-slide cap, halt-ends-session, MOPS clamp | `BUDGET` and `fetchable` are the only stops |
| Flush-shortened chain | `RERUN` |
| REP chunk-boundary clock compensation | the tick is the BBV plugin's own count under the same mode |
| Positional register-snapshot sink, leak trimming | values arrive in `after` |
| Emit-at-departure as its own path | `Seal(CUT)` at `AS_CHANGE` |
| `qemu_plugin_request_tb_flush` for template reclaim | the memory limit drops written WP template content; no TB flush |
| Global `exec_lock` across excursions | per-vCPU structures and one short data lock |
| A branch-history structure beside the template, and the profile block kept in memory | `Template.targets`; the profile is the encoder's sum |

---

## 7. Coverage: 02 → parts

| 02 | Parts |
| --- | --- |
| §0 blocks, entries, entry rule, order, counts | T2, T3 (Seal, cuts), T7 clock, P2 |
| §1.1–§1.3 registers, accesses, vectors | P1, P2, T1, T3.3 |
| §1.4 REP/MOPS | P1 `kind == SELFLOOP`, P2 `iteration`, T3.5, T6.choose (NONE) |
| §1.5 atomics | P1 word → T1 opcode |
| §1.6 illegal | P1 `undefined`, T2 |
| §1.7 SMC | T2.2 revisions |
| §1.8 halt | P2 (ordinary instruction) |
| §2 kinds, flags, delay slots | P1, T2.5, T3.5, T6 |
| §3.1 faults | P3 `EXC_ENTER/RETURN`, T3.4, T4.apply, `cuts` |
| §3.2 syscalls | P2 `outcome`, user-mode `after` after completion, T3.5 |
| §3.3 depth | T4 `Thread.depth` |
| §3.4 signals | P3 `SIGNAL/SIGRETURN`, T4 register-file update |
| §3.5 exit | P3 `THREAD_EXIT`, T6.choose (NONE), T7 `EXIT` |
| §4 interrupts | P3 `INT_*`, T4 `Exclusion`, `faults=0` |
| §5.1 content identity | T4.refresh, P4 debug read, P3 `AS_CHANGE` |
| §5.2–§5.3 threads | T4 return-to-user, `PendingSpan`, alerts |
| §5.4 address space | `SpaceTable`, P4 root, install refusal |
| §5.5 device I/O | P8 devio, T9 |
| §5.6 firmware | P3 events at those privileges, T4 |
| §6.1–§6.2 wrong path, table | T6.choose, T5 |
| §6.3 records, squash principle | P5, T3 under a session (`raised`, `absent`) |
| §6.4 stops, `fetchable`, paging | P4 `fetchable`, P5 `IFETCH_FAULT`, T6.run (`fetch_faulted`) |
| §6.5 kernel blocks | T6 with `ctx.priv` (no special part) |
| §7 time | P6, P5 clock marks |
| §8.1–§8.2 modes, position | T7 install, tick |
| §8.3 SimPoint | T7 `Schedule`, per-region `Segment` |
| §8.4 markers | T2.6, T7 markers, P7 |
| §8.5 closes | T7 closes, P8 |
| §8.6 options, output integrity | T7 install, T9 writer |
| §9.1 templates, entries, encoding | T2, T3, T9 (profile = encoder's sum) |
| §9.2 static templates | T8, P4 `decode_at` |
| §9.3 canonical flags | T9 table (from the flags register's value) |
| §9.4 context records | `Entry.ctx`, `thread_end`, T4 register files, T9 table |
| §9.5 determinism, performance | P9, T4 (hot path), T9 |
| §9.6 page mappings | P4 `walk_mappings`, T9 table |
