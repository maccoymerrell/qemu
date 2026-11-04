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
  │ P6 time agency (no plugin interface)   │          │ T5 branch history, T7 clock+segments  encoder │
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

The records this layer produces are the wire's records, under the wire's names (`format.rst`,
Part II): the header (§3), the templates section (§6, Step 4.3–4.6), the body tags
`BODY_TAG_ENTRY`, `IFRAME`, `THREAD_SWITCH`, `ASID_SWITCH`, `REGFILE`, `DEVIO_START`, `DEVIO_STOP`,
`END` (§4), the per-instruction and block-level field families (§5.1, §5.7), the block flags
`CST_BB_FLAG_SYNTHETIC_FAULT`, `TRANSLATION_UNAVAIL`, `WP_FIRST_TARGET_UNAVAIL`, `BRANCH_UNRESOLVED`,
`THREAD_END` (§2), and the branch-outcome singletons (§5.6). An excursion's stop is carried as the
wire carries it: `TRANSLATION_UNAVAIL` on the chain's last block when the next fetch would fault,
`WP_FIRST_TARGET_UNAVAIL` on the owning entry when the first fetch would, and no flag when the
budget ended it (02 §6.4: one fact, "the fetch would fault", however the mode derives it). The
wire changes this shape needs are listed in `format.rst` "Planned changes" (f)–(j) and are additive.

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
  slot_follows: bool                    -- MIPS branch with a delay slot (the next instruction is its slot)
  src: [RegRef], dst: [RegRef]          -- RegRef { arch reg id, role, width, extent }
                                        -- role ∈ {GPR, FPR, VEC, PRED, FLAGS, FPCTRL, VECCTRL, THREADPTR, SP, PC, LR, SYS, ...}
  imm?
  dep {                                 -- the dependency map; its array lengths ARE the load/store positions it refers to
    dst_dep[len(dst)], store_data_dep[n_store_pos],
    load_addr_dep[n_load_pos], store_addr_dep[n_store_pos]
  }                                     -- bits index src[], then load positions, then imm
  vec? { elem_width, lanes_per_operand[], pos_operand[]: load/store position → operand index,
         lane_parallel: bool }
}
```

Each fact has one home: a self-loop is `kind == SELFLOOP`; an undefined encoding is `word ==
UNDEFINED`; the slot instruction is the one after a `slot_follows` branch.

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
  key: (template_id, index)             -- set by the plugin at translation (see T2)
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
bool   qemu_plugin_read_memory_debug(vcpu, vaddr, buf, n) -- the tracer's read; PAN/SMAP do not apply
int    qemu_plugin_decode_at(vcpu, vaddr, max, InsnFacts out[])   -- decode only, no execution, stops at kind != NONE
void   qemu_plugin_walk_mappings(vcpu, cb(vaddr, size, perms, ppage?))
void   qemu_plugin_read_registers(vcpu, cb(RegRef, value))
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

`qemu_plugin_register_nosplit_sequences(patterns[], n, len)`: a translation block never ends
inside a registered byte pattern. **Golden:** present.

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
Vocab: word id → opcode              -- one sorted static table; a word with no row is a build error
```
`kind` and `flags` pass through from `InsnFacts` unchanged.

### T2 Template builder and template store

```
Template {                               -- the wire's template, format.rst Step 4.3 / §6
  template_id, start_pc, insns: [Insn]   -- num_insns = len(insns); complete when the last insn's kind != NONE
                                         --   (and its slot, if any, is in); fall_through_pc = last insn's pc + len
  symbol_name                            -- QEMU's symbol at start_pc (the `symbol` window, 02 §8.1)
  target_pc: [PC]                        -- the terminator's correct-path targets in first-seen order
                                         --   (Step 4.3: one for a DIRECT kind, the distinct observed ones otherwise)
  profile {                              -- Step 4.6, written at close
    exec_cp, exec_wp,
    per target_pc[k]: taken_cp, nottaken_cp, taken_wp, nottaken_wp,
    per insn: memops_cp, memops_wp, pat_flags, lo/hi_addr_cp, lo/hi_addr_wp
  }
  -- in memory only:
  hash                                   -- of insns' bytes; survives when insns are dropped (memory limit)
  origin ∈ {CP, WP, STATIC}, written: bool
}
Insn {                                   -- the wire's per-insn descriptor, Step 4.4–4.5
  pc, opcode, branch_type = kind, flags { BRANCH_COND, CALL, RETURN, HAS_IMM, ATOMIC, VEC, LANE_PARALLEL,
                                          HAS_DEP_BLOCK, SYSTEM }
  src_regs[], dst_regs[]                 -- generic ids (01 §3.4), from RegRef roles
  max_dep_loads, max_dep_stores          -- the dependency map's positions (02a §1 note), nothing more
  immediate?, insn_bytes[]
  dep_block { dst_dep[], store_data_dep[], load_addr_dep[], store_addr_dep[] }
  -- in memory only: RegRef widths and extents, static_target, slot_follows, vec geometry (P1)
}
TemplateStore (per segment) {
  by_start: start_pc → [Template]        -- revisions, most recent first (02 §1.7)
  by_id: template_id → Template
  by_terminator: pc → [template_id]      -- every template ending at this branch (overlapping blocks share one)
  next_id                                -- executed templates: 1, 2, 3, …
  next_static_id                         -- STATIC templates: from a high base, written at close (02 §9.2)
  wp_bytes, wp_limit                     -- 02 §8.6
}
VcpuDecode { open: Template? }           -- the block whose terminator has not been decoded yet
```

`branch_type` on the wire is the kind, and `CALL`/`RETURN` join `BRANCH_COND` in the `insn_flag`
map (format.rst planned change (g)); `SYSTEM` is set from `vaddr_is_kernel(start_pc)` and is
uniform across a template. The profile block is the branch history: the template's `target_pc[]`
with its per-target counts is what the wrong-path choice reads (T6), summed over
`by_terminator[pc]` where several templates end at one branch (02 §6.2: the history is per branch
instruction). There is no second history structure.

**Procedure T2.translate(vcpu, tb)** — at the plugin's translation callback, for each instruction
`f = insn_facts(i)` in order:
1. If `VcpuDecode.open` exists and `f.pc == open.next_pc()` (the PC after `open`'s last insn):
   append to `open` (step 4).
2. Else if `f.pc` is the first instruction of the translation block: look up `by_start[f.pc]`; if
   a revision whose bytes match the bytes at `f.pc` exists and is complete, select it (the
   execution callbacks will be keyed into it); if one exists and is not complete, it becomes
   `open`; otherwise create `Template{ id = next_id++, start_pc = f.pc, origin = CP|WP by session
   state }` and make it `open`. Bytes that differ from every revision at `f.pc` mint a new revision
   (02 §1.7); bytes equal to an older revision's select that revision.
3. Else (`f.pc` mid-block of the translation block and not the open template's next PC): this
   cannot happen for a correct `InsnFacts` stream; treat as step 2 with a new template (a jump
   target inside a known block is a block start of its own).
4. Append `f` as an `Insn` (`opcode = Vocab[f.word]`, flags from `f`, `SYSTEM` from the template)
   to the template; register `after` and memory callbacks on the instruction with `key =
   (template_id, index)`.
5. If `f.kind != NONE` and (`!f.slot_follows` or the next decoded instruction, its slot, is
   appended too): the template is complete; compute `hash`; `by_terminator[f.pc] += template_id`;
   for a `DIRECT` kind `target_pc = [static_target]`; `symbol_name` from QEMU's symbol lookup;
   `open = none`.
6. Marker test (T7.marker): compare the translation block's byte stream against the START and END
   patterns; a match registers the matching instruction index for T7.
7. Memory limit: if `origin == WP`, add the template's size to `wp_bytes`; if `wp_bytes > wp_limit`,
   drop `insns` of written WP templates (keep `start_pc`, `hash`, `id`); a later encounter with equal bytes at `start_pc` reuses the id (step 2's byte match uses
   the hash). Nothing on the correct path changes.

A template is **written** (handed to the encoder) the first time an entry references it (T9), so
dropping content afterwards loses nothing on the wire.

### T3 Entry builder

```
Entry {                                    -- the wire's BODY_TAG_ENTRY (§4.2) with its field-delta content (§5)
  template_id, bb_start, bb_stop           -- [bb_start, bb_stop), §4.2a; bb_stop grows as instructions complete
  per insn in range:                       -- the per-instruction families, §5.1
    N_LOADS, N_STORES, LOAD_ADDR{k}, STORE_ADDR{k}, LOAD_DATA{k}, STORE_DATA{k}, LOAD_SIZE{k}, STORE_SIZE{k},
    DST_REG{k}, DST_REG_WIDTH{k}, SRC/DST_LANE_MASK{k}, LOAD/STORE_DATA_LANE_MASK{k}, LOAD/STORE_PPAGE{k},
    METAFLAGS (derived from the FLAGS destination, §2), RAISED (planned change (j))
  block level (§5.7): BB_FLAGS ⊆ { SYNTHETIC_FAULT, TRANSLATION_UNAVAIL, WP_FIRST_TARGET_UNAVAIL,
                                   BRANCH_UNRESOLVED, THREAD_END }, BB_FAULT_DEPTH, BB_FAULT_INSN
  on the terminator's position (§5.6): BRANCH_TAKEN, BRANCH_TARGET     -- present once the terminator has sealed the entry
  wp_chain: [Entry]                        -- §4.3; each chain block an Entry with its own block-level cells
  -- in memory only: ctx { thread_id, asid_index } for the stream's THREAD_SWITCH / ASID_SWITCH records
}
VcpuBuild {
  open: Entry?                             -- at most one; the PC it expects next is its last insn's pc + len
  cuts: thread_id → (resume_pc → (tid, index))   -- cut entries awaiting their continuation
  session?: Session                        -- present while an excursion runs on this vCPU (wrong-path mode)
}
```

**Procedure T3.after(vcpu, exec)** — the `after` callback for instruction `(tid, i)`:
1. `events = drain(vcpu)`; apply each in order (T4.apply). An applied event may seal `open`
   (entry rule) and change `ctx`.
2. If `exec.key.index == 0` or `open == none` or `open.template_id != tid` or `i != open.bb_stop`:
   - if `cuts[ctx.thread_id]` has `template.insns[i].pc` → `open = Entry{tid, bb_start = i, bb_stop = i}`
     (a **continuation**), remove the cut;
   - else `open = Entry{tid, bb_start = i, bb_stop = i}` (a block start, `i` must be 0 unless the window just
     opened mid-block, which the entry rule forbids: a window opens at a block entry).
   `open.ctx = ctx` snapshot; `BB_FAULT_DEPTH = ctx.thread.depth`.
3. Fill position `i`: `N_LOADS`/`N_STORES` and the `*_ADDR{k}`/`*_DATA{k}`/`*_SIZE{k}` slots from
   the accesses collected since the previous `after` (the memory callbacks buffer them per vCPU),
   `DST_REG{k}`/`DST_REG_WIDTH{k}` from `exec.dst_values`, the lane-mask families from
   `exec.lanes`, `METAFLAGS` from the `FLAGS` destination's value, `LOAD/STORE_PPAGE{k}` from
   `phys_page(addr)` under `physaddr=1`, `RAISED` if `exec.raise?`; a destination in
   `exec.absent` emits no `DST_REG` value and, on the first such instruction of a wrong-path block,
   sets `SYNTHETIC_FAULT` with `BB_FAULT_INSN = i` (§4.4). Set `bb_stop = i + 1`.
4. If `exec.raise?`:
   - `raise.kind == IFETCH` or `REEXEC` on the correct path: `bb_stop = i` (the instruction is not
     in the range), seal `open` as CUT, record `cuts[thread][pc_i] = (template_id, i)`; the event
     stream carries the exception (T4). On the wrong path a `REEXEC`/back-end raise does not seal:
     the instruction stays in range with `RAISED` (and `SYNTHETIC_FAULT`/`BB_FAULT_INSN` if first),
     execution continues (02 §6.3); an `IFETCH` raise seals as CUT and sets `TRANSLATION_UNAVAIL`
     (the driver stops the excursion).
5. If `template.insns[i].kind != NONE` and it is the terminator (and, on MIPS, after its slot's
   `after` arrives): `BRANCH_TAKEN = exec.outcome.taken`, `BRANCH_TARGET = exec.outcome.target -
   pc_i` (user-mode `SYSCALL`: not taken, the fall-through); update the template's profile (T5);
   on the correct path run the wrong-path driver (T6), which fills `wp_chain`; seal `open` and
   hand it to T9. For `SELFLOOP`: iteration 1 is the entering
   block's terminator; each further `after` with `iteration.index > 1` opens and seals an entry of
   the one-instruction template at `start_pc = insn.pc` (created by T2 on first need); its outcome
   is the delivered one (`taken` while another iteration follows).

**Seal(entry, how)**: `how ∈ {TERMINATOR, CUT}`; a CUT entry whose range reaches its terminator
sets `BRANCH_UNRESOLVED`; one that does not simply carries no outcome singletons (§5.6); neither
has a wrong path. An entry with `bb_stop == bb_start` is discarded (nothing executed is not an
event). The sealed entry goes to T9, or, inside a pending kernel span (T4), to the span.

### T4 Context tracker

```
Thread      { id, asid_index, entry_sp?, depth }     -- entry_sp present while the thread is inside the kernel
ThreadTable { threads: [Thread], by_entry: (asid_index, sp) → thread id, next_id }
SpaceTable  { by_root: root → asid_index, roots: [root] }
Context     { thread_id, asid_index, priv, gated: bool }                       -- per vCPU
Exclusion   { departure_pc }?                                                 -- per vCPU, interrupts=0; present while excluding
PendingSpan [Entry]?                                                           -- per vCPU; present after a TP_WRITE until resolved
LatchSet    { vaddrs: set, policy ∈ {LATCH, TRACE_ALL} }                       -- shared (T7 owns)
```

`gated` (the content gate) is recomputed by **T4.refresh(vcpu)**: `gated = (policy == TRACE_ALL &&
vaddrs ≠ ∅) || ∃ v ∈ LatchSet.vaddrs : read_memory_debug(v, buf, len(START)) && buf == START_pattern`.
A thread's full register file is emitted when the thread is minted, so no flag records it. It is called
at every `AS_CHANGE`, at every latch change, and at vCPU start. Only a gated context is traced
(entries, excursions, clock); an ungated context's `after` callbacks apply events and return.

**Procedure T4.apply(vcpu, e)**:
- `EXC_ENTER`: seal `open` as CUT if it is open and `e.kind == REEXEC` (the raise already did it in
  T3.4; this is the same cut) — for `TRAP` the terminator sealed it. `t = ctx.thread`;
  `t.depth++`. If `ctx.priv == PRIV_USER` (entered from user): `t.entry_sp = e.user_sp;
  by_entry[(ctx.asid_index, e.user_sp)] = t.id`. `ctx.priv = e.stamp.priv`. `faults=0`: start
  exclusion for a REEXEC excursion exactly as INT_ENTER does.
- `EXC_RETURN`: `t = ctx.thread`; if `t.depth > 0` `t.depth--` else count "return with no open
  level" (02 §3.3). `ctx.priv = e.stamp.priv`. If `ctx.priv == PRIV_USER`: **return to user**
  (below) with `e.user_sp`, `e.target_pc`. The cut map handles continuation at `target_pc`.
- `INT_ENTER`: seal `open` as CUT; `cuts[thread][departure_pc] = (tid, hi)`. `interrupts=0`:
  `Exclusion = {departure_pc}`; while present, `after` callbacks for this vCPU only apply events. `interrupts=1`: `t.depth++`, handler entries traced under `t`.
- `INT_RETURN`: `interrupts=0`: `Exclusion = none` (QEMU delivers this only when the departure PC
  is fetched again in the departed context). `interrupts=1`: `t.depth--`. The next `after` at the
  departure PC is a continuation via `cuts`.
- `AS_CHANGE`: `idx = SpaceTable.by_root[new_root]` (insert if new; the stream's next entry carries
  `BODY_TAG_ASID_SWITCH`, with `root_phys` on the first sighting); `ctx.asid_index = idx`; `was = gated`;
  `refresh(vcpu)`; if `was && !gated`: seal `open` as CUT (unresolved; the block departed into an
  untraced span); if `!was && gated`: the next `after` opens an entry at its index (a
  continuation of that block by the entry rule, `lo = i`).
- `TP_WRITE` (kernel privilege): if a `PendingSpan` is already present, its entries become a new
  thread (**mint thread** below) and are emitted; then `PendingSpan = []`; entries sealed from now
  are appended to it instead of going to T9.
- `THREAD_CREATE` (user mode): new `Thread` for the handle; a full `BODY_TAG_REGFILE` before its
  first entry. `THREAD_EXIT`: `THREAD_END` on its final entry. `EXEC`: the thread continues under
  a new id with a full register file (a new program). `SIGNAL`/`SIGRETURN`: a `BODY_TAG_REGFILE`
  carrying the changed registers; the next
  `after` at `target_pc` is a continuation if `cuts` has it, else a block start.

**Return to user (vcpu, sp, target_pc)**:
1. `key = (ctx.asid_index, sp)`; `tid = by_entry[key]`.
2. If found: `t = threads[tid]`; `t.entry_sp = none`; remove `by_entry[key]`. If a `PendingSpan` is
   present: stamp its entries with `t.id`, emit them, clear it. If `t.id != ctx.thread_id` and
   no `TP_WRITE` was seen since the entry: alert "return resumes a different thread with no switch
   seen" (02 §5.3). `ctx.thread_id = t.id`.
3. If not found: **mint thread**: `t = Thread{ id = next_id++, asid_index }`; a full `BODY_TAG_REGFILE`
   via `read_registers`; if a `PendingSpan` is present: attribute it to `t` and emit. `ctx.thread_id
   = t.id`. If the vCPU's previous thread still has an `entry_sp` and no switch was seen: alert.
4. The stream's next entry carries `BODY_TAG_THREAD_SWITCH` if its thread differs from the previous entry's (T9).

**Mint thread for a span** (a kernel thread that reached another `TP_WRITE` before any return to
user): a new `Thread`, a full `BODY_TAG_REGFILE`, the span's entries stamped and emitted.

Alerts (02 §5.2–§5.3): a return resuming a different thread with no switch seen; a thread
appearing live on two vCPUs at once; a CPU model with no per-thread pointer register. Each: one
line per segment, a counter, a flag in the segment-close record.

### T5 Branch history: the template profile

At every terminator seal, on the sealing entry's template `T` (Step 4.6): `exec_cp++` or
`exec_wp++`; for a `DIRECT` kind, `taken_*`/`nottaken_*` of `target_pc[0]` by `outcome.taken`; for
an `INDIRECT` kind on the correct path, `outcome.target` is appended to `target_pc[]` if new and
its `taken_cp++`, every other target's `nottaken_cp++`; on the wrong path an `INDIRECT`'s aggregate
goes to `target_pc[0]` as the wire states. Per-instruction `memops_*`, `lo/hi_addr_*` and
`pat_flags` are updated from the entry's accesses. The history 02 §6.2 names is exactly this
profile, read across `by_terminator[pc]`.

### T6 Wrong-path driver

The excursion is the entry's `wp_chain` (§4.3); the budget `wpdepth` is checked against the running
sum of the chain blocks' ranges.

**Procedure T6.choose(entry, insn, outcome) → PC | NONE**  (02 §6.2), with `H` = the union over
`by_terminator[pc]` of the templates' `target_pc[]` and summed `taken_cp` per target:
- `NONE` if `wp=0`; if `bb_stop` does not include the terminator; if `insn.kind == SELFLOOP`; if
  this is the user-mode exit block (`SYSCALL` whose `after` reported the process ended); if
  `wpprune` says so (level 1: a `DIRECT` branch with `taken_cp == 0`, or an `INDIRECT` with
  `|H| < 2`; level 2: also a `BRANCH_COND` with `taken_cp == 0 || nottaken_cp == 0`).
- `DIRECT|CONDITIONAL`: `alt = outcome.taken ? fall_through_pc : static_target`; if `alt ==
  outcome.target` (both sides one PC) → `NONE`; else `alt`.
- `DIRECT` unconditional (jump or call): `fall_through_pc` (BTB miss).
- `INDIRECT` (jump, call, return, return-and-call): `cands = {t ∈ H : t != outcome.target}`; if
  empty → `fall_through_pc`; else the `t` with the highest `taken_cp`; a tie goes to the earliest
  in `target_pc[]` order (no extra state).
- `SYSCALL` without `CONDITIONAL`, and `ERET`: `fall_through_pc`.
- `SYSCALL|CONDITIONAL` (conditional trap): fired (`outcome.taken`) → `fall_through_pc`; not fired
  → if `ctx.priv == PRIV_USER` → `NONE` else `exec.vector` (the handler, same privilege).

**Procedure T6.run(vcpu, entry, start)**:
1. If `!paging_enabled` → no excursion (02 §6.4). `priv = ctx.priv`; `space` as the entry's.
2. `chain = []`, `used = 0`. If `!fetchable(start, priv)`: set `WP_FIRST_TARGET_UNAVAIL` on the
   entry; `wp_chain = []`; return.
3. `s = spec_begin(vcpu)`; `spec_set_pc(s, start)`; `VcpuBuild.session = s`.
4. Loop: `r = spec_exec_block(s)`; T3's callbacks have built and sealed the block's entry `b`
   (templates first seen here are created with `origin = WP`); `used += r.insns_executed` (each
   SELFLOOP iteration counted one); `chain += b`.
   - `r.ended_by == RERUN`: `spec_end(s)`; discard `chain`; go to 2 (same `start`).
   - `r.ended_by == IFETCH_FAULT`: `b` already carries `TRANSLATION_UNAVAIL`; break.
   - `used >= wpdepth`: break (the block ran out to its terminator; the budget never cuts a block;
     no flag: a chain with neither flag spent its budget).
   - `next = b.BRANCH_TARGET + pc`; if `!fetchable(next, priv)`: set `TRANSLATION_UNAVAIL` on `b`;
     break.
   - `spec_set_pc(s, next)`.
5. `spec_end(s)`; `VcpuBuild.session = none`; `entry.wp_chain = chain`.

Inside the session the context does not change (02 §6.3): `ctx` is read, never written, by
wrong-path callbacks; events are not produced; `target_pc[]` is not extended (the pool is correct-
path only, Step 4.6); the position clock does not advance; a marker match on the wrong path is
ignored.

### T7 Position clock, windows, markers, segments

```
PositionClock { user mode: thread_id → count; system mode: process clock count }   -- 02 §8.2
Window  { mode ∈ {ICOUNT, SYMBOL, SIMPOINT, MARKER}, start, stop (budget end), keys }
Segment { header { isa, flags (CST_FLAG_*), start_insn, warmup_insns, total_target_insns, simpoint_weight,
                   command, datetime, comment, target_name, encoding maps, warmup_end_trace_insn_idx },   -- §3, Step 2
          store: TemplateStore, encoder, writer, counters,
          close ∈ {BUDGET, END, EXIT, SHUTDOWN, RESET, CEILING, IDLE} }   -- SHUTDOWN, RESET, CEILING with a window open are the incomplete closes
Schedule { regions: [(start, length, weight)] }                                     -- SimPoint
```

**Clock tick** — at every translation-block entry callback (`tb_exec`, `n = tb_n_insns`): user
mode: `clock[ctx.thread] += n`; system mode: if `gated && ctx.priv == PRIV_USER`: `clock += n`
(`TRACE_ALL`: only the first marker process's user instructions). This is the BBV plugin's count,
so a schedule positions on it exactly under the same clock mode; the header's `command` string
records the mode. `warmup_end_trace_insn_idx` (Step 2.13) is the sum of `bb_stop - bb_start` over
the correct-path entries emitted before the first entry at or after the clock crossed
`warmup_insns`; the `symbol` window opens at the Nth block entry whose template's `symbol_name` is
the named symbol.

**Window open/close** — at the same tick, before the block's instructions run: with `c` the count
before the tick and `c' = c + n`:
- if no window open and `c' > start`: open the segment now; this block is traced whole (entries
  begin at its first instruction).
- if a window is open and `c' >= stop`: this block is the last; after its terminator seals, close
  with `BUDGET`.

**Markers** (`MARKER` mode; T2.translate found the pattern at instruction `k` of a block):
- START's `after` (correct path, `k` is the last instruction of the sequence): `LatchSet.add(v)`
  where `v` is the sequence's vaddr; `refresh` on every vCPU; zero the process clock; open the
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

**Finalize(segment)**: set `THREAD_END` on each context's final entry; write `BODY_TAG_END` with
the entry count; write the header with the templates section (STATIC templates included, each
template with its `target_pc[]` and profile) and `warmup_end_trace_insn_idx`; write counters and
alerts to the stats sidecar, with `close` (SHUTDOWN, RESET and CEILING read as incomplete); drain
the writer; close the container.

### T8 Static-template minter (`static_templates=1`)

At every terminator seal, correct path or wrong path: `u = untaken side` (`DIRECT|CONDITIONAL`: the
side not taken; `DIRECT`: `fall_through_pc`; `INDIRECT`: `fall_through_pc`; `SYSCALL`/`ERET`:
`fall_through_pc`). If no template at `u` exists in `by_start` and `fetchable(u, ctx.priv)`:
`decode_at(u)` to the terminator → `Template{ id = next_static_id++, origin = STATIC }`; then
follow `fall_through_pc` and, for a `DIRECT` terminator, `static_target`, to `static_depth` levels,
each subject to the same test. STATIC templates are written at finalize; an executed template at
the same `start_pc` is written in its place.

### T9 Emitter, encoder, writer

The records are the wire's (format.rst §4, Step 6):

```
BODY_TAG_ASID_SWITCH (asid_index delta; root on first sighting)   -- when an entry's asid_index differs from the previous
BODY_TAG_THREAD_SWITCH (thread_id delta)                            -- when an entry's thread_id differs from the previous
BODY_TAG_REGFILE (thread_id, registers)                             -- at mint, and as the register-file update of §3.4/§4
BODY_TAG_ENTRY (template_id delta, cp_delta_section, wp_chain_section)
BODY_TAG_IFRAME                                                     -- every iframe_rate-th observation of a template
BODY_TAG_DEVIO_START (request_id, rw, bytes, block, attr, owner?) / BODY_TAG_DEVIO_STOP (request_id)
BODY_TAG_END (num_entries)
header member: §3 fields, encoding maps, templates section; third member: the page mappings (planned change (h))
```

- **Emitter**: receives sealed entries and context changes, orders them per vCPU in commit order,
  attaches each `wp_chain` to its entry, emits the switch records when `ctx` differs from the
  previous entry's, and hands records to the encoder. A `DEVIO_START` carries `attr = exact` with
  the `(thread_id, asid_index)` of the vCPU whose doorbell store published it; when no doorbell was
  observed it carries `attr = unknown` and no owner (planned change (i); 02 §5.5).
- **Encoder**: `encode(record) → bytes` into container members; replaceable (tester (e)). Backend 1
  is the `.cst` encoding of `format.rst` with the planned changes (f)–(j). The encoder owns delta
  state, field IDs, validation records and the members' layout.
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
| `wp_chain` | plugin | until encoded | owning entry |
| `ThreadTable`, `SpaceTable` | plugin | run | `(space, sp)`; root |
| `Context`, `Exclusion` | plugin, per vCPU | run | vCPU |
| `by_terminator` → template profiles | plugin | segment | branch PC |
| `PositionClock` | plugin | run | thread / process |
| `LatchSet`, `Window`, `Segment`, `Schedule` | plugin | run / segment | — |
| `Record` stream | plugin | segment | — |

The hot path is `T3.after`; everything else runs per block, per event or per excursion. Per-vCPU
structures are touched only by their vCPU's thread. `TemplateStore` (profiles included),
`ThreadTable`, `SpaceTable`, `LatchSet` and the encoder are guarded by one lock held for the
duration of a mutation, never across a session. A session runs on its vCPU's thread; other vCPUs
keep executing; the clock freeze is machine-wide and its effect on them is part of the measured
shift (02 §7.2).

---

## 5. Flows, end to end

1. **Translation:** QEMU decodes a block → `InsnFacts` per instruction → `T2.translate` extends or
   creates templates, keys the callbacks `(tid, i)`, tests for marker patterns.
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
| A branch-history structure beside the template profile | the profile's `target_pc[]` and counts are the history |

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
| §3.4 signals | P3 `SIGNAL/SIGRETURN`, T9 `REGFILE` (changed registers) |
| §3.5 exit | P3 `THREAD_EXIT`, T6.choose (NONE), T7 `EXIT` |
| §4 interrupts | P3 `INT_*`, T4 `Exclusion`, `faults=0` |
| §5.1 content identity | T4.refresh, P4 debug read, P3 `AS_CHANGE` |
| §5.2–§5.3 threads | T4 return-to-user, `PendingSpan`, alerts |
| §5.4 address space | `SpaceTable`, P4 root, install refusal |
| §5.5 device I/O | P8 devio, T9 `Devio*` |
| §5.6 firmware | P3 events at those privileges, T4 |
| §6.1–§6.2 wrong path, table | T6.choose, T5 (profile as history) |
| §6.3 records, squash principle | P5, T3 under a session (`RAISED`, `SYNTHETIC_FAULT`, absent `DST_REG`) |
| §6.4 stops, `fetchable`, paging | P4 `fetchable`, P5 `IFETCH_FAULT`, T6.run (`TRANSLATION_UNAVAIL`, `WP_FIRST_TARGET_UNAVAIL`) |
| §6.5 kernel blocks | T6 with `ctx.priv` (no special part) |
| §7 time | P6, P5 clock marks |
| §8.1–§8.2 modes, position | T7 install, tick, `symbol_name` |
| §8.3 SimPoint | T7 `Schedule`, per-region `Segment` |
| §8.4 markers | T2.6, T7 markers, P7 |
| §8.5 closes | T7 closes, P8 |
| §8.6 options, output integrity | T7 install, T9 writer |
| §9.1 templates, entries, encoding | T2, T3, T9 |
| §9.2 static templates | T8, P4 `decode_at` |
| §9.3 canonical flags | T3.3 `METAFLAGS` from the FLAGS destination's value |
| §9.4 context records | T9 (`THREAD_SWITCH`, `ASID_SWITCH`, `REGFILE`, `THREAD_END`) |
| §9.5 determinism, performance | P9, T4 (hot path), T9 |
| §9.6 page mappings | P4 `walk_mappings`, T9 mappings member (planned change (h)) |
