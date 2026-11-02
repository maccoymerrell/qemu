# R6 — Which execution is recorded, and the shape of user interaction

*Layer-2 research dossier. Written 2026-11-02T03:25Z (date(1)). Tree check passed: `/mnt/md0/QEMU/qemu`,
branch `tracer-rebuild` @ 9cd28c88b2; the golden tracer's source in this tree is identical to
`champsim-trace` @ 47e954b18e (`git diff --stat champsim-trace HEAD -- contrib/plugins/champsim_tracer`
is empty). Every `cc:` receipt below means `contrib/plugins/champsim_tracer/champsim_tracer.cc` at that
tree; `cfg.h`/`cfg.cc` = `champsim_tracer_plugin_config.{h,cc}`; `qs` = `docs/quickstart.rst`,
`ref` = `docs/reference.rst`, `arch` = `docs/architecture.rst`, `fmt` = `docs/format.rst`,
`qmod` = `docs/qemu_modifications.rst`; `mem:` = `/mnt/md0/QEMU/cst_runs/scratch/l2/memory_archive/memory/`;
`dir:` = `maintainer_directions_verbatim.md`; `L#n` = row n of `rebuild/docs/_ledger_archive_2026-11-01.md`.*

*The golden tracer appears below only as evidence. Section 1–3 are derived from reality and intent;
sections 4–7 bring in the instrument and the evidence. Dead rulings from 01 §4a are not used.
"Byte-identical" appears in this dossier only where 01 §3.7 uses it, for the stand-alone property of one
region, never as identity to the golden.*

---

## 1. REALITY

### 1.1 What a researcher studies, and how a region is named
- A microarchitecture study does not simulate a whole program. It simulates **regions**. SimPoint
  (Sherwood/Calder) divides a program's dynamic instruction stream into fixed-length **intervals** of
  `interval` instructions, builds a basic-block vector (BBV) for each, clusters them, and picks one
  representative interval per cluster plus a **weight** (the cluster's share of execution). The output
  names each region by **interval index** — an *instruction-count offset* `interval_id × interval` from
  the program's first instruction — and by cluster id. The file format is SimPoint's own
  (`-saveSimpoints` lines `<interval_id> [<cluster_id>]`, `-saveSimpointWeights` lines
  `<weight> <cluster_id>`; qs:233-261).
- A simulator replays each region with a **warm-up** prefix (cache/predictor state primed, not measured)
  followed by the **measured** interval, and recombines per-region metrics weighted by the weights
  (fmt:325-330). So the researcher needs, per region, an *independent* trace whose instruction 0 is
  "warm-up start" and which says where measurement begins.
- The offset is **positional**: it is only meaningful in the unit the BBV producer counted. Whatever
  counted the BBV (here QEMU's `contrib/plugins/bbv.c`, which adds a TB's *translated* instruction count
  at TB entry, per vCPU, and writes one `.bb` file per vCPU — bbv.c:63,117-125) defines what
  "instruction 42 billion" means. The tracer has to count the same thing (f3f6e985e9 "the window clock
  counts what the bbv plugin bills").
- In **one program** (user mode) the program's instructions are the only instructions. In a **whole
  machine** many processes and a kernel share the CPU. The region is still "instructions 42B..42.1B *of
  this program*": only the marked process's own **user-mode** instructions advance the position; its
  kernel work (syscalls, faults) is real execution that a simulator of that program wants to see, but it
  is not part of the SimPoint offset because the BBV was computed from a user-mode run of the same binary
  (mem:project_sysmode_wp_marker.md "count set = pinned ASID AND user priv"; arch:1689-1722).
- **Which instructions count**: instructions that the program actually executed on the correct path.
  An instruction that faults and re-executes is executed once. Wrong-path instructions are fetched
  and squashed by a real machine; they are not part of the program's dynamic count, and a real machine's
  wrong path takes no time from the program (01 §3.8). An x86 `REP` or AArch64 FEAT_MOPS is one
  architectural instruction whose iterations are interruptible (maintainer 2026-10-28, AC-22:
  "a real processor treats REP (and Arm MOPS) as interruptible", mem:project_rulings_2026_10_28.md:56).

### 1.2 How execution ends, starts and stalls
- **Program end (user mode):** the program calls `exit_group` (or dies on a fatal signal). In
  qemu-user both reach `preexit_cleanup` → the plugin exit hook on a guest thread
  (linux-user/exit.c:30-36; syscall.c:9635, 11576; signal.c:868). Other threads may run a few more
  uninstrumented instructions before the host reaps them (qemu-plugin.h `register_atexit_cb` comment).
- **Program end (system mode):** there is **no architectural event for process teardown**. "Dead" and
  "not scheduled for ten minutes" are the same observation; only absence is observable, and absence has
  no bound (mem:project_termination_design.md (b), maintainer 2026-08-01 verbatim: "Detecting process
  teardown must not be OS specific"). The workload itself can say "my region of interest ends here" —
  that is what an END marker is.
- **Machine shutdown**, per ISA conduit: x86-64 writes the ACPI sleep register (`outw %ax,%dx`, an MMIO/PIO
  store), AArch64 `-M virt` executes `hvc #0` answered by QEMU as PSCI `SYSTEM_OFF`, RISC-V writes the
  syscon/`sifive_test` finisher, MIPS Malta writes its power register; also monitor/QMP and
  SIGINT/SIGTERM to QEMU (qmod:2331-2364, 2420-2422).
- **Machine reset**: x86 port 92h / PIIX/ICH9 RCR / i8042 pulse / ACPI GED / **triple fault**, Arm PSCI
  `SYSTEM_RESET`, RISC-V `sifive_test` finisher, Malta `SOFTRES`, watchdog reset action, monitor/QMP
  `system_reset`. With rebooting enabled the machine boots a **new world in the same QEMU process**: new
  kernel, every address-space name recycled (qmod:2494-2520; system/runstate.c:630-655).
- **Stall**: a traced process can be alive but never return to user space (stuck in a syscall), or be
  blocked/killed/never scheduled while the rest of the guest runs, or the whole guest can sit idle. A
  real machine keeps executing *something* (other processes, the idle loop) in the first two shapes; in
  the last, almost nothing retires (measured ~15K insn/s on an idle guest, mem:project_termination_design.md
  "CRITICAL MEASUREMENT").
- **Start**: a system-mode region of a program starts only once that program exists in the machine.
  The program announces itself by executing a **marker** in its own address space. A launcher that runs
  the marker and then `execve`s the target cannot work: `execve` replaces the address space
  (qs:367-380; champsim_marker.h:17-22). An unmodified binary is marked by injecting the sequence at its
  entry after the exec-stop (`cst_attach`, ptrace) (qs:361-399).

### 1.3 Per-ISA facts that bear on this area
| | x86_64 | aarch64 | riscv64 | mipsel |
|---|---|---|---|---|
| Marker unit (START magic 0x43535401, END 0x43535402, ×3) | `mov $imm,%eax` (B8 imm32), 15 B | `movz w0`+`movk w0,lsl16` pair ×3, 24 B | `lui a0`+`addi a0` ×3 (valid only while `imm&0xfff < 0x800`) | `lui $t0`+`ori $t0` ×3, LE only | 
| Receipt | champsim_marker.h:44-82 | :110-120 | :93-95,122-132 | :134-145 |
| Marker side effect | clobbers `eax` | clobbers `w0` | clobbers `a0` | clobbers `t0` |
| User privilege test | CPL3 | EL0 | U | user mode | (`qemu_plugin_get_priv_level()==0`, cc:10511) |
| Per-thread pointer (thread identity) | `FS.base` (+ `curtask_off` for kernel tasks) | `TPIDR_EL0` | `tp` | CP0 `UserLocal` (needs `Config3.ULRI`) | arch:258-262 |
| Address-space register writes (gate refresh events) | CR3 | TTBR0_EL1 | satp | EntryHi (ASID) / PWBase | qs:849-894, b6a76f51cc |
| Guest-readable cycle/time under plugin (det tick) | RDTSC/RDTSCP | CNTVCT(SS)_EL0, PMCCNTR | rdcycle/rdtime/rdinstret | RDHWR $2 already constant in user mode | qmod:666-732 |
| Unbounded-fan-out insn affecting the clock unit | REP: BBV bills 1 + one per REP_MAX (65536) chunk | MOPS: re-entries are timing artifacts, never billed | — | — | fmt:2740-2752; f3f6e985e9 |
| Marker read hazard | — | — | — | software-managed TLB: a resident page can be unreadable to the plugin once its TLB entry is evicted | mem:project_marker_detection.md (c) |
| Reproducibility | qemu-x86_64 refuses `-R` (vsyscall page) | `-R 8G` | `-R 8G` | — | qs:1271-1274,1377 |

---

## 2. INTENT (Layer 1 citations)

- **01 §3.7 (primary).** One pass over a SimPoint file → **one stand-alone, self-contained `.cst` per
  simpoint** (own header, dictionary, body), "carrying nothing from a prior region. A region's trace is
  byte-identical whether traced alone or as one of N." User mode also offers `icount`, `symbol`,
  `marker`. **System mode requires a marker**; a bare clock window is refused at install; SimPoint is
  composed onto a marker. A system run must be able to **end**: END marker, guest shutdown, dead-latch
  backstop, or stall ceiling; a run that cannot end is refused. **END kills the tracer** regardless of
  simpoints; an END that closes no window is a trace-invalidating defect.
- Maintainer verbatim (dir:73, 2026-11-01T23:29:12Z): *"simpoint tracing, that is, tracing each simpoint
  from a loaded simpoint file in one pass is a HIGH PRIORITY USER FEATURE. Each generated trace should be
  stand-alone, unpolluted by the previously traced regions. This is not something that is unique to
  system mode, it is the well-defined standard use case of the tracer."* (dir:81, 23:30:07Z): *"This was
  the fundamental use-case of the tracer."* (dir:85, 23:36:29Z): *"Marker + simpoint, simpoint, marker +
  instruction range, and a few other user-mode-only modes are acceptable. In system mode, it is marker +
  something, having a marked program is a hard requirement."*
- mem:feedback_reality_is_the_ground.md ("THE OUTPUT CONTRACT is the primary frame … said 3×"): nothing
  carried across a segment boundary — "no template/dictionary reuse, FID/field-delta persistence,
  branch-history, or regfile baseline". History: SimPoint is in the very first extension of the plugin
  (aec7791b10, 2026-03-12, "…start/stop, and SimPoints").
- **01 §3.6** — identity is content-at-vaddr; the latch follows the process (all threads); kernel code
  in a gated space is traced; `(thread_id, asid)` per record.
- **01 §3.8** — a wrong path consumes zero guest time; time is never the cause of a stall.
- **01 §3.9** — with breakers pinned, a single-vCPU user trace is bit-deterministic, WP included.
- **01 §3.12** — cost: 20M insns in minutes; run and close reported separately; body streams to disk.
- **01 §2** — the consumer is a microarchitectural simulator; commit order, no timing.
- Standing rulings that bind this area (verbatim, still live):
  - END (2026-08-02): *"END kills the tracer, regardless of simpoints, just like a program ending in user
    mode would do."* (mem:feedback_end_marker_kills_tracer.md)
  - Marker contract (2026-08-01): *"It is not acceptable to trace an unmarked process in marker mode …
    it is not acceptable to trace beyond a marker to fulfill an instruction budget. A marker must never be
    missed, tripwires prevent out of control tracing when a user fails to include an end marker, it is not
    meant to stand on it's own."* (mem:feedback_marker_mode_contract.md). Its LATCH invariant's "fork …
    OUT" clause is **superseded** by the latch-reduction scope ruling (2026-08-21): *"either enforce one
    instance, or you are tracing all of them; whoever compiles the marker in can compile it out"*
    (mem:project_latch_reduction.md).
  - END defers (2026-08-15): *"resolving the END marker, we SHOULD delay closure until the end of the
    block once we see it."* (bf943eeada; arch:1247-1282).
  - Windowed system mode (2026-10-16): *"A, clearly. Without A, virtual addresses mean nothing. Thread ID
    means nothing, ASID means nothing."* (mem:feedback_windowed_sysmode_and_minting.md).
  - Termination (2026-08-01): *"If we cannot detect it, we must forbid any non-marker mode tracing in
    system mode … Bounded by construction, no uncertainty. Other option is to immediately close the system
    mode run after it ends via a handler … the 256M instructions idle before self-shutdown is also
    acceptable, but probably brittle without allowing a tracer cla to modify it."*
    (mem:project_termination_design.md).
  - Positioning (R-1016-C, 2026-10-16): *"Simpoint positioning must not be wrong-path dependent."*
    (mem:project_rulings_2026_10_16.md). (Its sibling clause "If its not, do what the old tracer did" is
    superseded by 2026-10-31/11-01: correctness decides, the golden is a flawed reference — 01 §1.)
  - Why markers exist (2026-08-01): *"Markers exist to replicate user mode in system mode."* Marker mode
    stays available in user mode as a plain window delimiter (mem:project_marker_detection.md).
  - No features dropped (2026-10-16): *"No features should have been dropped."*
    (mem:feedback_windowed_sysmode_and_minting.md §3).
  - Usability (2026-08-17): *"If system mode is not easy to use, it will not be used."*
    (mem:feedback_latch_process_semantics.md).

---

## 3. CORRECTNESS AND ACCURACY

### 3.1 The position clock — what counts toward "where we are"
Right:
- Counts **correct-path executed** instructions of the program; wrong-path execution never advances it
  (R-1016-C; 01 §3.8).
- In system mode counts only **user-privilege instructions in a gated (marked) address space**; kernel
  work in that space is traced but not counted (arch:1689-1722).
- Is in **the same unit as the BBV producer** that generated the simpoint file, otherwise every offset
  lands in the wrong place silently ("a mispositioned capture is still a well-formed trace of a valid
  region", c360fdec50).
- Is **monotone across segments** from the anchor (program start in user mode; the START marker in
  system mode). Per-window budgets and the schedule's absolute offsets are two different clocks
  (c360fdec50: overloading one epoch counter made every cluster after the first land early by the whole
  preceding window — "it NEVER worked", L#14).

Wrong (each observed in the golden's history):
- **Billing at TB entry** instead of execution: a TB entered and not finished is billed whole; a TB cut by
  a fault is billed twice (5a928bb6fa: mipsel 128-fork cell billed 42504 for 40581 executed — "1923
  instructions that no instruction ever ran").
- **Wrong-path leaking into the clock**: QEMU's inline per-TB add fires on spec TBs too, so the golden
  saves and restores the counter around every excursion (champsim_tracer_wp.cc:200,280). Under `-icount`
  WP consumed guest time and moved positions; the "own-quantum" fix ade04795e1 then leaked WP into guest
  time (console diverged) and was held (L#507, L#504).
- **Unit mismatch on REP/MOPS**: BBV bills one per REP_MAX chunk; a tracer that withheld every re-entry
  under-ticked >65535-iteration REPs; system-mode `-icount` BBV is "massively icount-variant" (69 vs
  200066 units for one chunked REP) — a different unit system (f3f6e985e9).

Hard cases the design must name:
1. **Two different "counts" are both real.** BBV's unit is TB-entry billing; the honest window clock is
   executed instructions. In user mode they agree except for the fault/early-exit and REP-chunk cases. The
   golden keeps *both* (`insn_count` for positioning, `insn_started` fold for budgets) and reconciles
   them with credit/un-bill terms (cc:3755-3800, 6619-6637; arch:1698-1713). Reality-first, the position
   is "executed instructions"; the BBV producer must be made to count the same thing, not the tracer
   made to imitate a producer's artifact.
2. **Multi-threaded programs.** BBV writes one file per vCPU (bbv.c:63); the sweep recipe feeds vCPU 0's
   file to SimPoint (tools/simpoint_sweep.sh:170). The golden user-mode window clock is the *firing
   vCPU's own* counter — "the segment window opens / closes when *any* vCPU crosses the threshold"
   (arch:278-284) — while the system-mode user clock *sums* all gated threads (cc:4616-4620,
   arch:1760-1764). Three different definitions of "position" for a threaded program. Unresolved; the
   design must define the position of a multi-threaded region once, for both modes.
3. **Where exactly the window opens.** User/icount/simpoint opens at the first TB whose post-add count
   crosses the start; that crossing TB is traced *whole* and its pre-start head is "credited"
   (cc:7798-7808; fmt:2778-2790) — so the header's `start_insn` and the first published instruction
   differ by up to one TB. The marker opens at **translation** of the marker TB: "the clock origin is the
   translation-time icount read — the marker TB has not executed yet, so the origin sits a sub-TB delta
   ahead" (cc:10317-10323). A START sequence that translates but faults before executing (or a TB that is
   translated and never run) is still taken as executed ("translation is execution reach — deliberate
   semantics, maintainer-set", cc:10500-10505; maintainer "No waiting for execution necessary",
   mem:project_latch_reduction.md). A TB reused from the code cache without re-translation (same physical
   page, second process) produces no detection event — handled in the golden only because the content
   gate already admits any context that maps the bytes (cc:10520-10538).
4. **Symbol mode** counts occurrences of a symbol as the *first instruction of a TB* (cc:7683-7718;
   qs:263-273); an entry that is not a TB head is invisible, and only symbols QEMU loaded are matchable.
5. **Clamped warm-up**: a simpoint closer to 0 than `warmup` opens at 0; the warm-up/measure boundary
   must cross at the simpoint, not at the configured warm-up (34a81627f1, ruled a bug 2026-10-28 item 18;
   fixed in golden).
6. **Overlapping or adjacent regions.** If cluster k+1's warm-up starts before cluster k's measured
   interval ends, a single sequential segment cannot produce both "as if traced alone". Golden system
   mode warns and opens immediately ("NOT positioned where the schedule asked", cc:8709-8724). Golden
   user mode (by reading cc:7734-7791, 8667-8732): after k closes, k+1 opens at the first TB with
   `icount ∈ [eff_start, eff_stop)` — **late and silently**, with the header still claiming `eff_start`;
   if the run is already past `eff_stop`, the condition never holds, the iterator never advances, and
   **every later simpoint is silently never traced** (not run-verified; a designer must confirm). Reality:
   N stand-alone traces of possibly overlapping regions require concurrent segments.

### 3.2 When a window opens and closes — the right moment, the right extent
- **Budget close** (icount/simpoint/marker `simulation`): the trace must cover the budget; the golden
  defers one dispatch so the crossing block seals normally (dc5bfdbc10; arch:1174-1180), cuts the final
  entry's range to bill the budget exactly in user mode (fmt:1255-1262), and never ends inside a fan-out
  instruction's iterations (fmt:2756-2766). A system budget close may overshoot by the rest of the
  crossing block (fmt:1260-1262).
- **END close**: the region ends at the marker *position*; the block the END fired in is published
  **whole**, its END index recoverable from the template bytes; nothing after that block reaches the
  wire; truncating the entry at the marker is non-conforming (fmt:1640-1662; arch:1247-1282). History of
  getting this wrong: c6ca18a0d8 deferred → bfb484278e reverted to match stale docs → bf943eeada restored
  by ruling, and states the lesson ("A behaviour change that leaves its own contract un-updated arms the
  next agent to undo it").
- **Shutdown / reset**: closes where the guest stands; a block whose instruction is in flight must not be
  published as complete (partly observed memops — caught by cst_audit memop-bimodality, cc:11679-11713),
  and a retired prefix must not be dropped (in-flight trim keyed off `in_guest_insn`). After a reset the
  new world is never recorded (cc:11723-11757). A reset with nothing open closes nothing (boot-chain
  resets are legitimate).
- **Ceiling / dead-latch closes**: truncate, finalize, and say so; they fire by a sweep when the context
  has stopped, so no `THREAD_END` can be stamped retroactively (fmt:1782-1803).
- **Accuracy gap — the close reason is not in the trace.** `OK/END/UNDER/CEILING/SHUTDOWN/RESET/IDLE`
  appear only on stderr and in the stats report (cc:6640-6698, 11677, 11783, 8806); the `.cst` header
  carries targeted window ULEBs only (fmt:322-336). A consumer handed a `.cst` cannot tell a complete
  region from one truncated by a ceiling or a shutdown. (Self-description is the format's own principle,
  fmt §3.1.)
- **Mislabel (by reading):** a wall-clock dead-latch close sets `g_seg_end_marker_close = true` and leaves
  the reason null (cc:6800-6805), so its finish line renders `END`/`OK` — contradicting the function's own
  rule that "a reader must never mistake it for an END marker actually having run" (cc:6774-6777), which
  is enforced only for the instruction arm.

### 3.3 Stand-alone and unpolluted — what must not cross a segment boundary
Required (01 §3.7; feedback_reality_is_the_ground): own header, own dictionary, own body, no delta
baselines, no branch history, no register baseline carried. Status in the golden:

| State | Golden at segment open | Receipt | Verdict |
|---|---|---|---|
| True-BB dictionary (`bb_map_`), alternates, cut-short, SMC revisions | cleared | bb_template_cache.cc:256-292 | ok |
| Template-id counter | reset to 1 | :280-288 | ok |
| Field-delta state tables | fresh `BodyStreamState` per open | cc:3680-3683 | ok |
| Register baseline | `BODY_TAG_REGFILE` captured at open (`capture_initial_regfile`) | cc:4399-4405; b1b7d1c312 | ok, but the install-time open (no vCPU yet) gets an **empty** snapshot (cc:4401-4403, 12517-12519) |
| Thread-id / ASID label maps | reset; opener seeded 0 | cc:3694-3703, 4407-4468 | ok |
| IFRAME cadence, chain assembler, memop buffer, pending reg snaps, deferred-close arms, devio ids | reset | cc:3685-3739 | ok |
| **Branch history** (`g_branch_history`: observed indirect targets + taken/not-taken counts) | **never reset** ("we never erase BranchHistory entries", cc:6977-6981) | branch_history.h:20-46; cc:7041-7056 (indirect WP target = most-frequent other observed target), cc:7114-7142 (`wpprune`) | **pollution**: segment N's wrong path (indirect targets; which branches are pruned) depends on segments 1..N-1 |
| Poison / first-insn-word caches (`g_poisoned_pcs`, `g_first_insn_word`) | persist "so SMC detection survives a flush" | cc:11600-11604, 181 | cross-segment state affecting WP entry decisions |
| TB fragment templates (`tb_templates_`) | persist (QEMU fires translate only once) | arch:485-486; cc:3666-3670 | content cache; acceptable only if nothing serialised depends on it |
| Header `datetime`, `command` | wall clock; command line incl. the schedule | fmt:331-334; trace_segment_manager.cc:283-288 | the "alone vs one of N" property can only be stated over body+templates |

- **No check enforces the property.** No validator module asserts alone-vs-one-of-N (grep of
  `validator/champsim_tracer_validator/*.py` for simpoint/alone finds none). The pinned-simpoint coarse
  fast-forward is "not re-armed between simpoint clusters" (L#32, pending) — a cost, not a pollution.

### 3.4 END, shutdown, reset, stall — what must happen
- **END (correct path, in a gated context):** finalize at the end of the marker's block and terminate,
  even with clusters outstanding, even between windows ("the workload ended … N of M scheduled
  simpoint(s) never reached", cc:10416-10447). An END in a context that maps no window still ends the
  capture (END-always-wins, counted loudly, cc:10451-10498, 10700-10713). A second END is
  non-re-entrant (`g_end_close_claimed`, cc:10397). A peer vCPU's simpoint take must not advance past a
  claimed END (cc:8649-8666).
- **No missed marker**: a fault between marker words, a cross-vCPU migration mid-sequence, page
  straddles, single-step/icount must not lose a START/END (mem:feedback_marker_mode_contract.md
  invariant 3; e4a57566a2 measured miss bound 4.7e-7 before the never-split redesign; the never-split
  translator guarantee makes the sequence atomic to translation, qmod:506-601). A jump into the middle
  of a sequence executes fewer than the full run and is **not** a marker (arch:1669-1671).
- **Marker page residency**: content-at-vaddr needs the START bytes readable at every gate refresh; an
  evicted page gates off and is counted (`gated context lost marker page residency`, must be 0). The
  workload must `mlock` the page; ops fallback `swapoff` (qs:344-359). MIPS software TLB: the plugin's
  read cannot refill the TLB (mem:project_marker_detection.md (c)); maintainer 2026-10-28: *"the marker
  page must remain resident (documented contract)"* — no refusal (mem:project_rulings_2026_10_28.md:56).
- **Stall shapes and their bounds** (all architectural, never wall-clock, except the opt-in
  `latch_timeout`):
  - alive in kernel, never returns to user → `stall_ceiling` (owned-context instructions, default 256M;
    a857918646: 9 cells that ran to their cap now terminate in 65 s; "the condition's MECHANISM is not
    settled", cfg.h:36-42);
  - killed/blocked/never scheduled, guest busy → `stall_ceiling_any` (any-context instructions, default
    2e9) or the dead latch;
  - whole guest idle → only shutdown bounds it in practice (2e9 at ~15K insn/s ≈ 37 h,
    mem:project_termination_design.md); the design must say so rather than present the ceiling as a
    guarantee.
- **Bounded by construction or refused**: a system marker capture with `stall_ceiling_any=0` and no dead
  latch is refused at install (cc:12191-12248). **Hole (by reading):** the dead latch is *disabled* in
  pinned-simpoint and trace-all (`deadlatch_enabled`, cc:6757-6767), but the install check accepts
  `latch_idle_insns`/`latch_timeout` as a terminator for any marker window (cc:12228-12230). So
  `marker:…+simpoints=…,stall_ceiling_any=0,latch_idle_insns=N` passes install with no live terminator.
- **User mode**: program exit closes the segment (plugin exit hook on a guest thread). Reaching a finite
  stop (icount `stop`, symbol `simulation`, last simpoint) makes the tracer **`exit(0)` the guest**
  (cc:7787-7789, 8632-8638, 8671-8675) — QEMU's exit status then says nothing about the workload.
- **Abandonment**: SIGKILL, crash, abort, or the realtime gate (exit 88) leave `<out>.cst.body_tmp[.ext]`
  with no archive; it is not a salvageable trace because the header member only exists at a real close
  (troubleshooting.rst:136-153; b19a3cf44c; L#86).

---

## 4. THE INSTRUMENT

### 4.1 What QEMU provides, by moment
| Moment | Fact | Interface (receipt) |
|---|---|---|
| Install | target name, system vs user, vCPU count | `qemu_info_t` (cc:12004, 12126) |
| Translation | marker bytes, whole, in one TB | `qemu_plugin_register_nosplit_code_sequences` (qemu-plugin.h:1085-1105; accel/tcg/translator.c:244-275, 360-372; qmod:506-601) |
| Translation | symbol of a TB head | `qemu_plugin_insn_symbol` (qs:271-273) |
| TB entry | translated insn count added inline (BBV unit) | `register_vcpu_tb_exec_inline_per_vcpu` ADD (bbv.c:117-125; cc:9827-9835) |
| TB entry | threshold crossing | `register_vcpu_tb_exec_cond_cb` (cc:7824-7830) |
| Per instruction | executed-slot counter (`insn_started`) | inline per-insn add (5a928bb6fa; arch:1698-1708) |
| Runtime | privilege, address-space value, thread pointer, guest memory read | `get_priv_level`, `get_addr_space_id`, `get_thread_ptr`, `read_memory_vaddr` |
| Event (system) | committed address-space write, synchronous, even with the event queue off, WP suppressed | `qemu_plugin_register_asid_write_cb` (qemu-plugin.h:1057-1080) |
| Event (system) | machine shutdown, before cleanup, on a vCPU, BQL dropped, origin + in-flight flag | `qemu_plugin_register_vm_shutdown_cb` (API 16; contract moved at 19/21; qemu-plugin.h:1250-1325; runstate.c:740-778; qmod:2282-2482) |
| Event (system) | machine reset request, same placement, re-arms per event | `qemu_plugin_register_vm_reset_cb` (API 22; runstate.c:630-655; qmod:2484-2545) |
| Exit | user: on a guest thread at `preexit_cleanup`; system: from `atexit(3)` after `qemu_cleanup()`, `current_cpu == NULL` | `register_atexit_cb` (linux-user/exit.c:30-36; qmod:2319-2329) |
| Any | guest cycle/time reads deterministic while a plugin is loaded | `cpu_plugin_user_det_ticks` (qmod:666-732) |
| Any | VA in the TB identity (no `CF_PCREL` under plugins) | qmod:483-504 |
| Guest input pinning | `-seed`, `-pid` (fork refused), `-B`, `-R`, mmap placement | qs:1219-1295; qmod:2785-2830 |

### 4.2 Where QEMU does not expose the fact when reality produces it
- **No retired-instruction count.** QEMU offers TB-entry inline adds and per-insn inline adds, not "the
  number of instructions that retired". The golden composes one from the per-insn slot with a one-dispatch
  lag and close-time folds (arch:1698-1713), plus open-credit/un-bill terms for the raw clock
  (cc:3770-3800, 6619-6637). The gap is in the plugin API (`include/qemu/qemu-plugin.h`: no such entry
  point in the full API list); a retired-count interface (correct path only) removes that machinery and
  the WP save/restore (champsim_tracer_wp.cc:200,280).
- **No correct-path-only counting.** Inline counters are attached to TBs that also execute on the wrong
  path, hence the save/restore above. The spec-mode code cache is separate
  (mem:project_specmode_codecache.md), but the counters are not segregated by path.
- **Marker detection is at translation, not execution** (cc:10500-10505). The instrument offers no
  "this sequence executed on the correct path" event that survives TB-cache reuse; the never-split
  guarantee (translator.c) is what makes the translate-time scan complete.
- **Guest-memory read cannot refill a software-managed TLB** (MIPS), so a resident marker page may read
  as unreadable (mem:project_marker_detection.md (c)). Fix path named there: "give the read a way to fill
  a software TLB", or decide by physical page.
- **No process-teardown event** — architecturally impossible OS-agnostically
  (mem:project_termination_design.md (b)); the design must rely on END, shutdown, reset and architectural
  ceilings.
- **`in_guest_insn` is inferred** from `current_cpu` and the BQL, not read from `cpu_exec`'s running
  state (qmod:2436-2458) — acceptable on every route the tree produces today.
- **Host SIGKILL** has no hook; the run is abandoned (troubleshooting.rst:136-153).
- **The atexit hook in system mode cannot close a capture** (no `current_cpu`): it crashed with
  `plugin_cpu_state: assertion failed: (current_cpu)` before the shutdown hook existed (cc:11643-11649).

### 4.3 Per-ISA instrument facts
- i386 two-page relaxation and the `gen_tb_end` icount under-bill of at most `seq_insns−1` when an icount
  deadline lands inside a marker (qmod:577-601).
- MIPS: retreat checkpoints `hflags` so a re-opened delay slot re-arms (qmod:565-575).
- RISC-V M-mode firmware commits no satp write, so the gate stands and firmware reached from a gated
  context is traced (arch:1730-1733, v4 default, maintainer-vetoable).
- x86-64 kernel-thread identity needs a per-image `current_task` offset (`curtask_off`, dce04fe6e9).

---

## 5. THE USER-INTERACTION SURFACE (complete)

Options are `key=value` after the plugin name; commas split argv in QEMU, so `trace_window` uses `+`
inside (`;` accepted, needs quoting) (cfg.cc:217-235). **Any unknown key refuses install**; a `trace_window`
inner key arriving as a top-level option (comma typo) gets a targeted message (cfg.cc:457-517).
Numbers: `atoi` for small ints, `g_ascii_strtoull` for counts (qs:87-93). Classification: **R** = reality/
intent-driven, **P** = reproducibility/operational need, **W** = workaround of the instrument or of other
machinery.

### 5.1 Option table (26 options in `cfg.cc:422-453`)
| Option | Does | Default | Why (receipt) | Class |
|---|---|---|---|---|
| `trace_window=` | picks exactly one window mode; per-mode key sets; cross-mode keys rejected | unset = whole run (user); refused (system) | 8822805b34: "warmup= can no longer silently no-op under icount" | R |
| `outfile=` | basename; trailing `.cst` stripped; simpoint files `<base>-<pos>B.cst` | `champsim_tracer_out` | b1b7d1c312 (strip `.cst.cst`) | P |
| `compress=` | shell command per member via popen; suffix from first word (zstd/xz/gzip/bzip2/lz4) | unset | a2ed2ea79b (replaced whole-file `outpipe=`); trace_segment_manager.cc:57-85 | P |
| `wp=0/1` | wrong path on/off | 1 | aec7791b10 | R |
| `wpdepth=N` | WP budget per branch; **must be >0** (`wpdepth=0` refused; use `wp=0`) | 64 | b1b7d1c312 (renamed from `depth`); cfg.cc:15-19 | R |
| `wpprune=0/1/2` | skip WP for cold branches using accumulated CP history | 0 | 4e7d052427 (size/time: p2 −16%/−17%, mem:project_wpprune_bench.md) | P (and see 3.3: cross-segment history) |
| `memdata=0/1` | load/store values (addresses always) | 0 | 96a742b2d0 | R |
| `regdata=0/1` | destination-register post-values | 0 | 8dd6a71643 | R |
| `wp_memdata=` | WP override of memdata; tristate inherit | inherit | df653c53f3 (mcf: −62% size, −37% wall) | P |
| `wp_regdata=` | WP override of regdata | inherit | df653c53f3 | P |
| `faults=0/1` | trace synchronous-fault handler excursions (system) | 1 | 5274271db2 | R |
| `interrupts=0/1` | trace async-interrupt handlers (system; forced off in user with a warning) | 0 | 5274271db2 | R |
| `devio=0/1` | DEVIO_START/STOP disk records (system) | 1 | ec81b90ca8 | R |
| `physaddr=0/1` | physical-page FIDs (system; forced off in user with a warning) | 0 | 6c7955c912 | R |
| `static_templates=0/1` | mint never-executed branch-alternate templates | 0 | 2c40b369e9 → 54374acde6 (eager sweep retired as "awkward") | R (trace-inferred WP consumers) |
| `static_depth=N` | depth of the alternate successor walk | 4 (`CST_ALT_DEPTH_DEFAULT`) | 54374acde6 (measured knee) | P |
| `smc_revisions=N` | per-PC SMC revision cap; bug detector; env `CST_SMC_REVISION_CAP` overrides | 1024 | 7503d62587 | W (detector) |
| `histogram=N` | per-segment interval histograms in the report | 0 | 32fea099ff ("spotting phase shifts within long simpoint segments") | P |
| `iframe_rate=N` | redundant absolute IFRAME every Nth CP observation | 100000 | 96c8792b3c | W (decoder self-check of the delta encoding) |
| `curtask_off=0x..` | x86-64 kernel current-task per-CPU offset for kernel-thread identity; malformed refuses | unset | dce04fe6e9 | W (x86 cannot name the kernel task from a register) |
| `latch_timeout=ms` | wall-clock dead latch | 0 | 5ea9ade109 | W (opt-in, load-variant) |
| `latch_idle_insns=N` | instruction-denominated dead latch | 0 | arrived via base import d6c3e9fef5; rationale cfg.h:263-318 ("trace validity … must NEVER depend on host load") | P/W |
| `stall_ceiling=N` | owned-context stall ceiling (alive in kernel, never returns) | 256M | a857918646 (healthy worst 2.2e5, largest recovered 1.25e8) | W (bound, mechanism "not settled") |
| `stall_ceiling_any=N` | any-context ceiling; the termination bound | 2e9 | e4a57566a2 / mem:project_termination_design.md | R (bounded by construction) |
| `program=` | friendly program name stamped into the header (qs:822-833) | unset | aec7791b10 | P |
| `comment=` | header comment | unset | 96a742b2d0 | P |

### 5.2 `trace_window` modes (cfg.cc:236-418)
| Mode | Keys | Segments | Modes allowed |
|---|---|---|---|
| `icount:` | `start`, `stop` | 1 | user only |
| `simpoint:` | `file`, `interval` (>0, default 1e8, must equal the BBV interval), `warmup` (0), `simulation` (0 ⇒ one interval) | 1 per simpoint, ascending | user only |
| `symbol:` | `name` (required), `occurrence` (>0, default 1), `simulation` (0 ⇒ until exit) | 1 | user only |
| `marker:` | `simulation` (>0; default 1M), `policy=latch|trace-all`, and composed `simpoints`, `interval`, `warmup` | 1 (plain) / 1 per cluster (composed) | plain: both; composed: **system only** |
- Simpoint file parsing: `#`/blank skipped; cluster defaults to line ordinal; weights auto-loaded from
  `<base>.weights` or `<file>.weights`; weight recorded, not used for selection
  (champsim_tracer_simpoint_manager.cc:30-110). Malformed lines are skipped silently (sscanf<1 →
  continue, :76-79); an empty result refuses install (cc:12370-12376).
- Policies: `latch` — each START joins, the segment closes when the last window ENDs; `trace-all` — the
  first START opens whole-system capture, clock and END ride the first process (qs:328-342; cfg.h:207-225).
- Output naming differs by mode: user simpoint `<base>-<N>B.cst` / `<N>_<frac>B.cst` (cc:7747-7771);
  composed system simpoint label `simpoint_<cluster>` → `<base>-simpoint_<k>.cst` (cc:7523;
  trace_segment_manager.cc:233-235). Quickstart documents only the first.

### 5.3 Refusals
At install (QEMU exits before the guest runs):
1. unknown option; bad value (e.g. `wpdepth<=0`, `wpprune>2`, `faults∉{0,1}`, malformed `curtask_off`)
   (cfg.cc:457-517).
2. `trace_window` malformed / unknown mode / foreign key (cfg.cc:249-418).
3. system mode with `icount`, `symbol`, bare `simpoint`, or no window (cc:12136-12189) — ruling A.
4. system marker window with `stall_ceiling_any=0` and no dead latch (cc:12191-12248) — see hole in 3.4.
5. marker with `interval=`/`warmup=` but no `simpoints=` (cc:12459-12469).
6. composed schedule under qemu-user (cc:12470-12480).
7. composed schedule with `policy=trace-all` (cc:12481-12491).
8. `symbol` without `name` (cc:12445-12450); marker on an ISA with no encoding (cc:12454-12458).
9. simpoint file with no valid entries (cc:12370-12376).
10. vocabulary / register-map table self-check defects (cc:12389-12427) — not this area, but install-time.
At runtime:
- START in a TLS-less process whose user SP is unreadable → `_exit(90)`, no trace written (cc:1870-1934;
  champsim_tracer.h:358-369).
- `CST_RT_GATE` (diagnostic) abandons a wedged capture → exit 88, no `.cst` (champsim_tracer.h:349-355;
  b19a3cf44c).
Warnings, not refusals: `interrupts=1`, `physaddr=1`, `curtask_off` ignored in user mode / non-x86
(cc:12291-12331).
**Stale in the docs:** qs:909-917 says a CPU model with no address-space register is refused at install
and a zero PWBase exits 89 at START. That chain was retired by the latch reduction (b6a76f51cc: "the MIPS
PWBase refusal chain retire[s] with zero consumers"); no exit 89 exists in the source (only 88 and 90,
champsim_tracer.h:355,369). Maintainer 2026-10-28: no install refusal for software-TLB MIPS
(mem:project_rulings_2026_10_28.md:56).

### 5.4 Outputs
- `<base>.cst` — POSIX ustar, members `header.cst[.ext]` (buffered whole in memory, written at finish)
  and `body.cst[.ext]` (streamed through an async writer, 64 MiB backlog then blocking). Members are piped
  to temp files and copied into the tar at finish; GNU base-256 sizes past 8 GiB
  (trace_segment_manager.cc:205-375; champsim_tracer_tar.cc:49-62,140; qs:130-149). Temp files are left in
  place if assembly fails.
- `<base>.stats.log` — mirror of the exit report, because QEMU's log fd may already be closed when the
  user-mode exit path runs (cc:11953-11962). Not listed in qs:1124-1132.
- `<base>.unknown_warnings.log` — documented as "Capstone-flagged instructions" (qs:125-128,1127), but
  today it receives memop-overflow and REP-piece-degenerate breadcrumbs (champsim_tracer_output.cc:2920-2945;
  cc:5670-5696). Stale doc.
- stderr: segment lifecycle (`starting segment`, 10% progress on the right clock, `finished segment …
  covered= budget= rep_fanout= trace_arch_insns= wire_user_insns= clock_minus_wire= <REASON>`),
  marker/close banners, final statistics (cc:4528-4538, 4622-4650, 6600-6703).
- Header provenance: `start_insn`, `warmup_insns`, `total_target_insns`, `simpoint_weight`, `command`
  (the full QEMU command line from `/proc/self/cmdline`, cc:12049-12066), `datetime` (local wall clock),
  `comment`, `target_name`, `warmup_end_trace_insn_idx` (fmt:318-405).
- Witnesses in the report (stats_report.cc:391-415): marker gate refreshes; `gated context lost marker
  page residency (must be 0)`; `gate refresh evaluated NOT traced` and its three causes; `marker END in an
  ungated context`; `marker END found its mapping context gated OFF`; `marker END forced close
  (unattributed)`; `stall ceiling closes`; `any-context stall closes`; `dead-latch closes (wall clock / idle
  insns)`; `closed by machine shutdown`; `closed by machine reset`; unsealed-at-close table; warm-up
  boundary rows; `SimPoints loaded/traced` (cc:11928-11932).
- Exit statuses: 0 (normal, including every tracer-initiated close), 88 (RT gate), 90 (no thread
  identity), nonzero QEMU exit on install refusal.

### 5.5 Environment knobs (ref:1300-1385; getenv sites)
Production-relevant: `CST_SPEC_FLUSH_BUDGET`, `CST_DECODE_THREADS` (tools). Test override:
`CST_SMC_REVISION_CAP`. Diagnostics: `CST_WRITER_NO_THREAD`, `CST_MEMSTATS`, `CST_LIFE_AUDIT`, `CST_WP_DIAG`,
`CST_BLKWATCH`, `CST_FAULT_DIAG`, `CST_JUMP_DIAG`, `CST_NO_FAULT`, `CST_NO_FAULT_WP`, `CST_RING` (dumps beside
the trace, cc:12347-12348 — ref:1376 still says `/tmp`). Undocumented in ref: `CST_TIDDIAG` (cc:1258),
`CST_RT_GATE`, `CST_RT_GATE_STREAK`, `CST_RT_STALL`, `CST_RT_TRACE`, `CST_RT_GATE_WINDOW_MS`
(cc:2730-2764), `CST_DELAY_DIAG*` (champsim_tracer_delay.cc:380-407), `CST_CAPTURE_ISA`, `CST_SLED`,
`CST_CORPUS_STAMP/NOTE` (champsim_tracer_capture.cc:149-191,377,1886). **Warning (CLAUDE.md):** in user
mode qemu-user hands the environment to the guest; any env string moves the guest stack and changes the
trace (mem:feedback_guest_env_pinning.md).

### 5.6 Reproducibility flags and recipes (qs:1196-1406)
`-seed N` (AT_RANDOM and `getrandom`), `-pid N` (thread-group renumbering; refuses fork), `-B addr`,
`-R size` (not on qemu-x86_64), `taskset -c 0`, `setarch -R`, `env -i HOME=/tmp PATH=/usr/bin LANG=C`;
same stdin/stdout; residuals: host-passthrough time syscalls, pre-segment icount drift without
`-seed/-B/-R`, multi-vCPU interleaving, WP amplification. Recipe: qs:1368-1386. System mode: same flags
on the qemu-system process, plus QEMU record/replay (the golden "crashes under record/replay", L#139,
pending).

### 5.7 System-mode user surface
- Workload markers: compiled in, or `cst_attach [--pin-cpu N|--no-pin] ./workload args` inside the guest,
  injecting after the exec-stop; static cross-build per guest ISA; big-endian MIPS refused
  (qs:361-407; mem:project_sysmode_marker_attach.md).
- Canonical guest config: `nopti`/KPTI off, traced process pinned to one vCPU, `virtio-blk
  ioeventfd=off` without iothread for exact DEVIO attribution, `-cpu` choices per ISA (qs:835-1041).
  Run recipe that is bounded by construction: `/path/to/target ; poweroff -f` (qs:540-548).
- Composition: `marker:simulation=<n>+simpoints=<f>+interval=<n>+warmup=<n>`; offsets position on the
  pinned user clock zeroed at START (qs:300-326).

---

## 6. EVIDENCE

### 6.1 Lessons (hard truths, with the why)
1. **SimPoint-in-one-pass with stand-alone traces is the reason the tracer exists**, and it was called
   bloat by an earlier audit (dir:81; mem:feedback_reality_is_the_ground.md "even called system-mode
   machinery 'bloat'"). The design must start from the output contract.
2. **A marker is a property of bytes; the whole sequence must reach one translation** — every
   execution-time adjacency scheme missed markers (ptrace single-step split runs, mem:project_sysmode_marker_attach.md;
   cross-vCPU split 0/5000, a857918646; stale-run adoption, e4a57566a2). The never-split translator change
   ended the class (b6a76f51cc).
3. **Identity is content-at-vaddr**; page-table root as identity failed through recycling (fork storm:
   recycled root re-stamped ~5700 times, counterfeited 35M user instructions and 158 MB of successor
   execution into the window, b19a3cf44c) (01 §3.6).
4. **An END is a position and a stop**; publish the marker's block whole; the position is read from the
   template bytes (bf943eeada; fmt:1640-1662). And: **a behaviour change must move its docs in the same
   change**, or the next agent reverts it (bf943eeada).
5. **Close, don't abandon**: system atexit cannot close (no `current_cpu`); the shutdown hook is the only
   cooperation-free terminator; `run target ; poweroff` bounds the real flow (mem:project_termination_design.md).
6. **A reset is a teardown nobody reported**: a marker window survived `reboot -f` and 2.04e9
   instructions (a59c043d7a, L#84).
7. **A ceiling is a bound, not a health check, and it is not a wall-clock bound on an idle guest**
   (~37 h at the default on an idle guest; mem:project_termination_design.md).
8. **Wall-clock signals make where a trace ends depend on host load**; use architectural denominators
   (cfg.h:273-281; mem:feedback_load_invariant_capture.md).
9. **The window clock must count executions, not dispatches** (5a928bb6fa) and **in the BBV's unit**
   (f3f6e985e9); positioning and budgets are two clocks (c360fdec50).
10. **Simpoint positioning must not depend on the wrong path** (R-1016-C; L#507).
11. **Env strings move the guest** (CLAUDE.md, validator section; mem:feedback_guest_env_pinning.md) —
    anything the tracer's user surface asks the user to put in the environment perturbs user-mode traces.
12. **Half a composition is refused, never reinterpreted** (cc:12459-12491) — the same principle as
    8822805b34's cross-mode rejection.

### 6.2 Failures and golden bugs (status in `champsim-trace`; every "fixed" sha verified with
`git merge-base --is-ancestor <sha> champsim-trace`)
| # | Defect | Status in golden |
|---|---|---|
| F1 | System multi-cluster simpoint never worked (epoch clock reused for absolute offsets; budget close was terminal) | fixed c360fdec50 (L#14) |
| F2 | Clamped warm-up crossed at configured warm-up, not at the simpoint | fixed 34a81627f1 (ruling 2026-10-28 item 18) |
| F3 | Window clock billed dispatches (phantom bill on unfinished/faulted blocks) | fixed 5a928bb6fa |
| F4 | Clock unit diverged from BBV on REP chunking; pinned FF folded raw executions (window ~17.6M early under icount) | fixed f3f6e985e9 |
| F5 | END close: truncated block → deferred → reverted → restored | fixed bf943eeada (ruling 2026-08-15) |
| F6 | Marker missed on vCPU migration / fault between words | fixed by a857918646, e4a57566a2, superseded by never-split b6a76f51cc |
| F7 | Guest reset not a close route | fixed a59c043d7a + b19a3cf44c |
| F8 | Dead latch inert (recycled root refreshed it; no sweep in a quiet single-process guest) | fixed b19a3cf44c (L#85, L#9) |
| F9 | Window left open at poweroff → `current_cpu` assertion crash / heap corruption | fixed by the shutdown hook (mem:project_termination_design.md; API v16, qmod:2288) |
| F10 | Shutdown dispatched under the BQL → AB/BA deadlock (riscv64 -smp 4) | fixed (qmod:2344-2356; L#78) |
| F11 | Windowless system mode allowed (in the *previous rebuild*, F19) | golden refuses (cc:12160-12189); previous-rebuild correction, ruling A (L#509, L#510) |
| F12 | Coarse fast-forward not re-armed between clusters (cost) | **not fixed** (L#32 pending) |
| F13 | SMP-4 END/shutdown user clock-vs-wire residual | **not fixed** (L#74 pending) |
| F14 | Plugin crashes under record/replay | **not fixed** (L#139 pending) |
| F15 | Branch history (indirect WP targets, wpprune) carried across segments — stand-alone violation | **not fixed** (by reading: cc:6977-6981, 7041-7056; branch_history.h); never named before this dossier |
| F16 | User-mode overlapping/adjacent simpoints: late silent open; past-`eff_stop` schedule stalls forever | **not fixed**, by reading (cc:7734-7791, 8667-8732); not run-verified |
| F17 | Dead latch accepted as terminator at install but disabled in pinned-simpoint/trace-all | **not fixed**, by reading (cc:6757-6767 vs 12228-12230) |
| F18 | Wall-clock dead-latch close rendered as END/OK | **not fixed**, by reading (cc:6800-6805, 6640-6642) |
| F19 | Close reason absent from the trace | **not fixed** (format gap; fmt:318-336) |
| F20 | Windowed-cell CP depends on WP divergence (174,780 records) | **open** (L#513 pending) |
Golden bugs the maintainer listed for the lessons doc (wp loop dedup, REP/MOP unrolling, branch-target
criteria, "one more") live in other areas; none of F15–F19 has been ruled on yet.

### 6.3 Previous-rebuild corrections that touch this area
- The previous rebuild silently allowed windowless system boot cells; ruling A restored the refusal of
  **every** system window without a marker anchor (icount, symbol, bare simpoint, default)
  (mem:feedback_windowed_sysmode_and_minting.md §1; L#509-510).
- It dropped the other-side minting mode; ruling: no feature is dropped (same file §3). The option
  inventory in 5.1 is the completeness list for this area.
- Verification fact: the golden refuses `wpdepth=0`; a CP-only comparison must use `wp=0`, not
  `wpdepth=0` (mem:project_rebuild_writing_program.md:91).
- Rebuild stage 6B landed "translate-time scan + nosplit, content-at-vaddr gate, segment-per-window, END
  semantics" (mem:project_champsim_rebuild.md:281-282) — the shape that survived; it also found
  `rr_wait_io_event runs vCPU work without current_cpu (fix owed)` in the engine.
- The pre-reduction memory `project_marker_detection.md` lists pinned-simpoint, coarse FF and the stall
  ceilings as DELETED; they exist on `champsim-trace` (g_pinned_simpoint and `CST_STALL_CEILING_DEFAULT`
  introduced by 6a28ea6c6b/b6a76f51cc and a857918646, all ancestors). That memory is **superseded** (also
  marked so in MEMORY.md).

### 6.4 Capabilities the design must account for (keep, or drop with a reason)
1. One pass, N simpoints, one stand-alone `.cst` each, ascending, with weight and warm-up boundary in the
   header — user mode (8822805b34) and system mode composed on a marker (6a28ea6c6b, c360fdec50).
2. `icount` start/stop; `symbol` Nth occurrence + simulation; whole-run default (user).
3. Marker START/END with `latch` (per process, all threads, all instances mapping the bytes) and
   `trace-all` policies (eb2dc28b6c, e778323f4a, b6a76f51cc).
4. Marker as delimiter in user mode.
5. `cst_attach` for unmodified binaries on 4 ISAs (33e09aa69a), CPU pinning.
6. Close routes: budget (OK), END, CEILING (both ceilings), IDLE (dead latch, two denominators),
   SHUTDOWN, RESET, EXIT; each named in output and stats.
7. Install-time refusals of every half-composition and of unbounded system runs.
8. Pinned-simpoint coarse fast-forward (3ca7ef1550: 119M/s vs 83M/s exact; positioning to 488B
   instructions in ~68 min, mem:project_sysmode_marker_attach.md).
9. Per-member compression with any command; async body writer; tar container; stats mirror file.
10. Per-segment statistics and histograms; progress on the right clock.
11. All capture flags in 5.1 (they are other areas' features but part of this surface).
12. Header provenance (command line, program, comment, datetime, target).
13. Determinism support (det tick, `-pid`, `-seed`, mmap placement) and the documented recipe.

---

## 7. UNNECESSARY COMPLEXITY (what not to carry)
1. **Clock reconciliation terms** — `g_seg_user_prebilled`, `g_seg_user_unbilled`, `user_raw_clock_open_credit`,
   `user_clock_close_credit`, the lagged `insn_started` fold, the "phantom bill" instrument, and the
   REP-surplus fold in `clock_minus_wire` (cc:3755-3800, 6619-6698; arch:1698-1713; fmt:2766-2795). Their
   job is to turn TB-entry billing into "what was published". They exist because the instrument has no
   retired-instruction count and because emission is deferred.
2. **WP save/restore of the position counter** (champsim_tracer_wp.cc:200,280) — compensates for inline
   counters firing on speculative TBs.
3. **The deferred-close apparatus** — `window_close_armed` second step, `icount_shutdown_pending`,
   `simpoint_close_pending`, `end_close_pending` + `end_take_vaddr` coverage wait, peer-slot ordered
   flushes by `g_promote_seq`, THREAD_END stamp prediction, close census pre/post, unsealed-at-close
   ledger (cc:8585-8734, 6158-6500; arch:1143-1243). Most of it exists because a block is emitted only
   when the *next* TB is dispatched (the deferred-emission shape the maintainer asked to rework,
   L2_DIRECTIONS item 3); with emission at the block's own end, a budget/END close is "stop after this
   block", and the SMP peer flush is "flush each vCPU's in-flight block at its retired extent".
4. **The coarse/exact positioning split with a 200M handoff margin and foreign-insn compensation cond_cbs**
   (cc:10611-10658, 7855-7880; mem:project_sysmode_marker_attach.md "EXACT COARSE FF") — compensates for
   positioning on a per-TB C callback; an inline correct-path user-clock countdown that the instrument
   provides removes the two-phase design.
5. **`stall_ceiling` (owned) next to `stall_ceiling_any`** — the owned ceiling bounds a condition whose
   "MECHANISM is not settled" (cfg.h:36-42); the any-context ceiling already bounds every not-returning
   shape it covers, at a looser bound. Keep only with a reason from reality.
6. **Wall-clock dead latch (`latch_timeout`)** — kept opt-in only because the instruction arm cannot age a
   fully halted guest (cfg.h:307-311); the shutdown route already covers that shape.
7. **`CST_RT_GATE` exit-88 abandonment** — a diagnostic that produces no trace by design
   (b19a3cf44c); the realtime-gate arms exist to detect stalls the ceilings already bound.
8. **The `;` back-compat separator** (cfg.cc:229-235, 372-379) — pre-release, no consumers (the same
   argument 8822805b34 used to drop flat flags).
9. **Per-window dead-latch prose** — the code has one global idle stamp (cfg.h:252-259 "per-window closure
   is retired"); the docs still describe per-window closes (qs:418-481; ref:1248-1270).
Not unnecessary (reality-forced, keep in some form): content gate, never-split, END-always-wins, shutdown
and reset hooks, the install-time refusals, the composition separation, warm-up boundary field.

---

## 8. Constraints the design must satisfy (no block structure proposed)
1. The position clock counts correct-path **executed** instructions, never wrong-path, in one stated unit
   that the BBV producer used; in system mode only user-privilege instructions of gated contexts. Define
   the multi-threaded position once for both modes.
2. Positioning (absolute from the anchor, monotone across segments) and per-window budgets are separate.
3. Each segment is produced exactly as if it were the only region traced: no dictionary, field-delta,
   branch-history, poison/SMC cache, identity map or register baseline carried; overlapping regions must
   still each get a complete stand-alone trace or be refused loudly — never opened late or skipped
   silently.
4. Every close route is named **in the trace** as well as in the report; a truncated region is never
   indistinguishable from a complete one.
5. END: finalize at the end of the marker's block, terminate the run, regardless of the schedule; an END
   is never missed and never double-closes; a mid-sequence entry is not a marker.
6. System runs: refused unless marker-anchored; refused unless a *live* terminator exists for the chosen
   policy; shutdown and reset always close; the reset's new world is never recorded.
7. No terminator depends on host wall-clock unless the user explicitly opts in.
8. Half-compositions and cross-mode keys are refused at install, with a message naming the composition.
9. The user surface in 5.1–5.7 is accounted for item by item; every dropped option carries its reason.
10. The tracer's own close does not decide the guest's exit status silently (document or preserve it).

## 9. Doc inconsistencies found (to reconcile, not propagate)
- qs:909-917 CPU-model refusal and exit 89 — retired by b6a76f51cc.
- qs:401 "the tracer is single-address-space" — superseded by multi-ASID (01 §4a).
- qs:125-128, 1127 unknown_warnings.log "Capstone-flagged" — no Capstone; file now carries overflow
  breadcrumbs.
- qs:1124-1132 omits `<base>.stats.log`.
- qs:418-481, ref:1248-1270 per-window dead latch — code is one global stamp.
- `stall_ceiling` has no entry in ref's option table though qs:472 points there.
- ref:1376 `CST_RING` dumps to `/tmp` — code writes beside the trace (cc:12347-12348).
- qs:117-124 documents only `<base>-<pos>B.cst`; composed system simpoints write `<base>-simpoint_<k>.cst`.
- cfg.h:199-202 comment "works in system mode (x86 only for now)" — markers exist for all four ISAs
  (33e09aa69a).
