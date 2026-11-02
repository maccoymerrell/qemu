# R11 — Thread identity from architectural state alone, with no tie to any OS

*Research dossier for Layer 2. Evidence, not design: nothing below is settled, and no candidate is
chosen. Tree check at start: `/mnt/md0/QEMU/qemu`, `git rev-parse --abbrev-ref HEAD` = `tracer-rebuild`
(HEAD `52e088425c`). Golden = branch `champsim-trace` (tip `47e954b18e`). Taken 2026-11-02 00:07 CST.*

Receipt keys used below:
- `git:<sha>` is a commit on `champsim-trace`. Its message is quoted.
- `G:<file>:<line>` is a file at `champsim-trace`, read with `git show champsim-trace:<file>`.
- `H:<file>:<line>` is a file at HEAD (`tracer-rebuild`). That is the QEMU instrument as it stands.
- `[M:<file>]` is the memory archive `/mnt/md0/QEMU/cst_runs/scratch/l2/memory_archive/memory/`.
- `[MD:<date>]` is `/mnt/md0/QEMU/cst_runs/scratch/l2/maintainer_directions_verbatim.md`.
- `[DB:<file>]` is `/mnt/md0/QEMU/cst_runs/p1/design_b/`.
- `[LR:<file>]` is `/mnt/md0/QEMU/cst_runs/p1/latchred/`.
- `[R5 §n]` is `rebuild/docs/research/R5_where_and_whose.md`.

**The question.** The maintainer, 2026-11-02T06:04: "I have told you repeatedly, any tying to Linux has
been prohibited. If thread identity is tied to linux, it is wrong. Where are you even getting that from?
What says it is tied to Linux?" `[MD:2026-11-02T06:04:20]`. `01_intent.md` §4a now lists as dead
"'Linux-specific thread-pointer tracking: KEEP what exists' (2026-10-28 record, item 7), and every
Linux-specific identity source (`curtask_off`, task-derived identity)". Its replacement: "Thread
identity is derived from architectural state every OS must go through" (`rebuild/docs/01_intent.md`
§4a, working tree).

**Note.** `01_intent.md` §3.6 still says thread_id is "read from the guest kernel's own per-thread
pointer". `02_shape.md` E (lines 894-899 and 984-987) lists Linux register conventions as REALITY and
keeps them as "Thread-identity sources … per-ISA, Linux-aware rules until the rebuild succeeds
`[ruling 7, 2026-10-28]`". That ruling is now dead. `02a_qemu_interface.md` E.3 (lines 399-412) still
names `gs:curtask_off` and "KEEP the per-ISA sources, which are Linux-aware by ruling 7". All three
passages are the text being replaced.

---

## 1. What has been ruled, and what provably failed

### 1.1 Rulings on thread identity and system-mode attribution, by date

"Status" uses `01_intent.md` §4a (the dead table) and the 2026-11-02 prohibition. Rulings are quoted
verbatim where the archive has the words.

| Date | Ruling (verbatim where available) | Source | Status |
|---|---|---|---|
| 2026-07-11 | thread_id is the guest thread, never the vCPU: "The core the traced process lands on is the consumer's concern, not ours — it must be absent from the wire." | `git:e5c05cb6e7` | **BINDING** (also §3.6) |
| 2026-07-12 | Single-address-space, pinned-process scope. A kernel-stack-derived key `(THREAD_SIZE)` is "an OS assumption forbidden by the no-OS-assumptions rule". | `[M:project_single_addrspace_scope.md]` | Scope: **DEAD** (§4a: multi-ASID). The no-OS-assumptions clause is **BINDING**: it is the earliest record of the rule now restated on 11-02. |
| 2026-07-13 | Every record carries `(thread_id, asid)`. Switches emit independently (thread-only / both / asid-only for the kthread mm-borrow). | `[M:project_multiasid_plan.md]` | **BINDING** (§3.6). The ASID-as-identity half is DEAD (§4a). |
| 2026-07-14 | "KPTI and other OS security/side-channel isolation features should be modeled externally by the consumer". KPTI off is canonical. | `[M:feedback_kpti_off_canonical.md]` | **BINDING**. The 07-14 "ctx-fold" implementation was retired 08-21 (same file, CORRECTED 2026-09-24). |
| 2026-07-31 | "a context is a thread, a single program path; kernel code taking over a thread keeps that thread's id, kernel code that is its own thread is its own thread." | `git:2039b02485`, `[M:project_smp_attribution_followups.md]` header | **BINDING** |
| 2026-08-17 | "preserving thread identity is key. If the OS (or the binary) does not identify threads via the arch regs, and we can't determine any other way to isolate a thread OS-agnostically, then we must alert loudly." | `[DB:thread_identity_note.md]`, `[M:feedback_latch_process_semantics.md]` ext. 2 | **BINDING** |
| 2026-08-17 | "Stack pointers seem sound, but they need to be resistant to any trampolines — we need to look at TRUE ENDPOINTS of a kernel excursion, and not falsely attribute any stack pointer change to a work destination." This is the **endpoint principle**: "kernel-interior SP is NEVER a signal — user SP is read only at user->kernel entry and kernel->user return endpoints". | same | **BINDING** |
| 2026-08-17 | Option B: "Thread identity = CONTINUITY (user stack region + PC — 'generically applicable, all ISAs have these, and distinct')". "Requiring TLS (Option A) REJECTED." "If system mode is not easy to use, it will not be used." | `[M:feedback_latch_process_semantics.md]` ext. 1 | **BINDING** as constraints: no TLS requirement, OS-agnostic. Its plan rev-2 was rejected (§1.2 G). |
| 2026-08-17 | "Latches are per PROCESS. NOT THREAD." / "ALL THREADS SHOULD BE CAPTURED FROM A PROCESS, PREVIOUSLY RUNNING OR NEW THREADS SHOULD BE CAUGHT." / "LAUNCHERS MUST NOT CREATE NEW PROCESSES TO EMULATE MULTIPLE THREADS." | `[M:feedback_latch_process_semantics.md]` 1-3 | Ruling 2 (all threads) and ruling 3 (true clones) are **BINDING**. The process-membership gating was superseded 08-21 by content-at-vaddr (`[M:project_latch_reduction.md]`). |
| 2026-08-17 | Rev-2 plan: "any plan that requires 15 decisions is a bad plan". | `[M:feedback_latch_process_semantics.md]` ext. 2 | **BINDING** as a shape rule |
| 2026-08-21 | RULING 2: "Thread identity STAYS by the previously established means (thread pointer, rev3 endpoint fallback)". RULING 3: "Kernel code executing in a gated address space IS TRACED — including kworkers borrowing the mm. 'That models true OS behavior, so it is acceptable.'" | `[M:project_latch_reduction.md]` | RULING 3 is **BINDING** (§3.6, `02_shape` E). RULING 2's "thread pointer" is binding only where it is architectural. Its Linux-derived fallbacks are dead. |
| 2026-08-21 | "No page-table root, ASID, or process id is ever stored or compared as an identity" | `git:b6a76f51cc` | **BINDING** (§3.6) |
| 2026-09-24 | Q20 kworker = separate thread. "tid from TP-register read at kernel priv / rev-3 endpoint rule (both OS-agnostic)". | `[M:project_champsim_rebuild.md]` :238 | The kworker-is-its-own-thread outcome is **BINDING**. The "both OS-agnostic" claim is **FALSE** for the kernel-priv read: see §3. |
| 2026-10-16 | "Without A [windowed system mode], virtual addresses mean nothing. Thread ID means nothing, ASID means nothing." | `[M:feedback_windowed_sysmode_and_minting.md]` | **BINDING** |
| 2026-10-28 #7 | "Linux-specific thread-pointer tracking in QEMU: KEEP what exists. Every guest-agnostic attempt so far was implemented wrongly; mark it for patching AFTER the tracer rewrite succeeds." | `[M:project_rulings_2026_10_28.md]` | **DEAD** (§4a). The failure history it alludes to is evidence (§1.2). |
| 2026-11-02 | "any tying to Linux has been prohibited. If thread identity is tied to linux, it is wrong." | `[MD:2026-11-02T06:04:20]` | **BINDING** |
| 2026-11-02 | MIPS cores without a hardware walker are supported: "the TLB becomes the only way for us to know … presuming a page table walk after TLB miss is OS controlled, a context switch is inbound anyways." | same | **BINDING** (§4a). Relevant: a refill trap is an architectural event on every MIPS model. |

### 1.2 Every attempt, and its concrete failure mode

The list is chronological. "Guest-agnostic" marks the attempts that tried not to depend on an OS. Those
are the ones 10-28 #7 calls "implemented wrongly". Item 7 names none, so the identification here is
this dossier's inference from the record.

**A. vCPU index as thread_id (before 07-11).** It conflated "which software thread" with "which core".
`git:e5c05cb6e7` replaced it with the per-thread pointer, and found the two decoupled in 38/50 x86
runs (21 migrations, 27 time-slices). Unpinned system mode still stamped cpu_index until
`git:359889ad79`: "every thread on vCPU N was handed thread_id N".

**B. TP sampled at user privilege only; kernel code inherits (07-11 → 07-25).** `git:359889ad79`:
"kernel code inherited the last user thread on its vCPU indefinitely … with a thread migrated off vCPU 0,
both vCPUs resolved to it, and their kernel work interleaved inside a single (thread_id, asid) context
in alternating chunks -- a cpu_stopper_thread on one and a do_page_fault on the other, braided". The
clone child's `ret_from_fork` "ran as its parent". Measured as 7/8 braided before the fix and 0/8 after
`[M:project_smp_attribution_followups.md]`. *Failure mode:* inheriting the entering thread is right only
when no in-kernel switch occurred. Endpoint-only information runs out exactly here (§3).

**C. "No ISA provides a kernel-privilege thread register" (07-12).** `[M:project_single_addrspace_scope.md]`:
"thread_ptr … is USER-privilege only; no ISA provides a kernel-privilege thread register. Correct
kernel-code thread attribution under cross-vCPU migration would need a kernel-stack-derived key
(THREAD_SIZE) = an OS assumption forbidden by the no-OS-assumptions rule." This is an architectural
statement, and it was then overridden by D.

**D. The kernel-privilege TP read with Linux `current` fallbacks (07-25 → 07-31). Not guest-agnostic.**
- `git:a632827d20` (API v13) asserts that UserLocal / TPIDR_EL0 / FS.base are what "Linux reloads from
  the incoming task in switch_to() and leaves alone in between". That is a Linux fact presented as a
  hardware fact.
- `git:2039b02485` adds the TLS-less fallbacks: "aarch64 falls back to SP_EL0 iff it holds a kernel VA
  (current …), mipsel to $28 iff kernel VA (current_thread_info), riscv64 already conformed".
- `git:dce04fe6e9` adds x86 `curtask_off=`: "reading the kernel's per-CPU current_task pointer through
  the live GS base, at a per-image offset … derive_curtask.py resolves it from the image's own symbols".
- The rev-2 plan states the verdict: "an encoding of Linux's `current` contract, not of any
  architecture" `[DB:continuity_identity_plan.md §0]`.
- Prohibited now (§4a). It is still live in golden (§2).

**E. The "inherited thread-pointer design" (withdrawn 07-31). Guest-agnostic in intent.**
`git:2039b02485`: "The inherited thread-pointer design was withdrawn after it was caught reporting a
false success (a null tp matched every task on the machine)." *Failure mode:* TP = 0 is not an
identity. Equality on 0 matches every TLS-less task and every kthread.

**F. kexc owned-thread map: process ownership from tp (07-09 → 08-21). Guest-agnostic in intent.**
`[DB:continuity_identity_plan.md §0]`: `kexc_tp_usable(tp)` is `tp != 0`, and the map is seeded only
from a user-side sample. On a `-nostdlib` guest it never armed, so "the entire task-identity arm of the
kernel-exclusion rule is inert". The other arm, `live_asid == pinned_asid`, cannot catch "a lazy-TLB
borrow [which] is the SAME page-table root by construction".

Measured (#137, verdict 35): one marker trace carried `worker_thread` 21,963 / `process_one_work`
32,210 / `virtqueue_add_split` 54,518 records "inside a trace that names that process", with "Every
record carr[ying] tid=0 (59,470, no other value)", while the trace "audits to 100.00 % with zero chain
drops". Four must-be-0 counters "read 0 because the instrument never looked". The false premise sat in
a source comment: "the pinned process demonstrably has a non-zero thread pointer … so a task executing
with none — a kernel thread — is not it."

*Failure modes:* (i) an OS-behaviour assumption stated as a fact; (ii) silent stand-down. RULING 3 later
removed the exclusion goal itself (kworkers are traced as their own threads).

**G. Design B rev-1 / rev-2: thread identity by continuity, user-SP plus kernel-stack regions
(08-17). Guest-agnostic. Never landed.**
- Rev-1's evidence point (b): "**a task returns to user space from its own kernel stack**". It was
  "measured false on the exact guest that produced #137" `[DB:continuity_identity_plan.md §0.5]`.
  `syscall_return_via_sysret+0x19 mov %gs:0x6004,%rsp -> %sp[0xfffffe0000003000]` is the per-CPU
  `cpu_entry_area` trampoline. "TSS.sp0 on x86-64 Linux points at the entry trampoline stack
  'regardless of what task is running'". That holds under `nopti` too, because the switch "is plain
  code placed **before** the PTI alternative".
- The consequences the plan lists:
  - the per-CPU trampoline page was claimed for one thread, which is a cross-thread join on SMP;
  - "region unclaimed → FOREIGN" fired on every span;
  - "claim every region the span visited" re-admits #137.
- The plan itself names the meta-failure: "an assumption about operating-system behaviour stated as an
  architectural fact … It happens to hold on riscv64 and mips … and to fail on the primary target … and
  §13's armed-ness assertion would have read GREEN."
- Rev-2's repairs and their costs `[DB:DECISIONS.md]`:
  - **M1, "settlement":** two or more consecutive blocks on a region. "A veto here ends the design".
  - **M2, `adjacent()`:** VMAP stacks are 16 KiB and four pages.
  - **M4, a SHARED class** for per-CPU, IRQ and IST stacks.
  - **M5, a first-span gap.**
  - **M6:** "blocked threads are not captured at all … **the design's clearest conflict with your
    ruling 2**" (`wait_for_completion_io`, 7,224 records).
  - **M7:** the vfork parent and child share one tid. This is "legitimised by an argument about a
    guest-OS contract — the class of argument this design set out to avoid".
  - **M10:** `cpu_plugin_fault_push` runs "before `do_interrupt64` … performs the switch", so IST
    handlers drop to UNSIGHTED.
  - **M11:** with `interrupts=1`, `__schedule` to a kworker inside an IRQ "re-admits #137".
- Rejected on shape: "any plan that requires 15 decisions is a bad plan".
- *Failure modes:*
  - **Kernel-interior SP is OS-defined.** The OS chooses per-CPU versus per-task stacks, trampolines,
    IST and IRQ stacks. Learning region ownership needs thresholds and assumptions about the OS.
  - **A block-free blocked thread never meets an endpoint.**

**H. Rev-3, "the one-page design" (08-17). Guest-agnostic. Partly landed.** Per element
`[DB:thread_identity_note.md]`, with what happened to it:

| Rev-3 element | Implemented on champsim-trace? | How it fared |
|---|---|---|
| 1. **TP value primary** | Yes. It predates rev-3 (`git:e5c05cb6e7`, `git:359889ad79`). Live at `G:contrib/plugins/champsim_tracer/champsim_tracer.cc:1320-1337` and `:1470-1484`. | It works where a runtime sets TLS. Where it is 0 it collapses (E). Two static-image processes share the same non-zero tp: "dep_tp == cur_tp == 0x402000 and DIFFERENT roots" (`git:75f8e8f987`). So a raw tp is not unique across address spaces. The tid map is keyed on the raw tp alone (`G:…champsim_tracer.cc:1464-1484`). |
| 2. **User-SP region at endpoints** (degenerate case) | Yes. `git:b6a76f51cc` (08-21, "Q8 … land with the reduction series" `[M:project_latch_reduction.md]`). `G:…champsim_tracer.cc:1339-1459` (region key = `0xEB… \| sp>>16`), read at the RETURN endpoint and at the first user sighting, `:9343-9365`. Substituted at **user privilege only**, `:1446-1453`. | The user half works. The kernel half collapses on x86 without `curtask_off`: AUDIT D1 (below). Granule 64 KiB is a constant: "Coarser bands join adjacent small stacks (musl's default pthread stack is 128 KiB); finer bands split" (`:1373-1377`). A region outlives its thread (reuse) and has no re-key rule. |
| 3. **Value-blind TP write as switch evidence; spans end at it** | **Implemented only in the delta tree** `wt_prog` @ `c212b1223d`. It was **never landed**. `[LR:AUDIT.md]` Groups 8 and 10: `QEMU_PLUGIN_CPU_EVENT_TP_WRITE`, `x86_plugin_tp_write_note`/`helper_plugin_tp_write`. | **D2:** "has a producer **only** in `target/i386` … every system-mode marker cell with a TLS-less workload on aarch64 / riscv64 / mipsel `_exit(90)`s at window open". Deleted by REDUCTION v4 Q10 ("the tp-write-evidence precondition was an implementation nicety, not mandated") and by RULING 3 (spans are no longer cut). |
| 4. **Wake-tail gap**: wake-tail kernel instructions before the return endpoint "are excluded … counted, never silent" | In `wt_prog` only (`ep_live` + wake-tail exclusion, AUDIT Group 8 :362). Never landed. | Ruled UNNECESSARY: "it *excludes* exactly the borrowed-mm and wake-tail strands RULING 3 orders traced". The gap was still real. What changed is that RULING 3 wants those instructions traced, which means they need an identity at the moment. |
| 5. **One capability check**: "verify switch-write observability … some configs skip the write when old and new values are equal (x86 legacy MSR path with dual-zero bases)" | Landed in reduced form only: the guard arms on "`sp_ok` alone" and otherwise `_exit(CST_NO_THREAD_IDENT_EXIT)` = **exit 90** (`G:…champsim_tracer.cc:1868-1958`, `G:…champsim_tracer.h:369`). | The switch-write half was deleted with element 3. What remains is "is a user SP register readable", which is true on all four targets. It no longer tests whether identity can be maintained. |

**AUDIT D1, the residual that decides the kernel half** `[LR:AUDIT.md §thread-attrib]`: "Without
`curtask_off`, every kthread and every TLS-less task reads thread pointer 0 at CPL0 and resolves to one
tid. Worse, when the marked process is itself TLS-less, the entry alias … executes
`g_thread_tid_map->emplace(0, marked_tid)` on the first kernel sample, so **for the rest of the segment
every kthread strand carries the marked thread's thread_id** … It directly violates format.rst:728 …
**Ordering constraint: Group 6 and Group 8 must not be deleted before the x86 kernel identity source is
made mandatory**."

REDUCTION v4 Q11 instead made `curtask_off` "opt-in, not refusal-grade" `[LR:REDUCTION.md:154-157]`.

The golden code matches D1 by reading:
- the x86 tracks-current returns true with value 0 when no offset is declared
  (`G:target/i386/tcg/tcg-cpu.c:258-288`);
- the entry alias emplaces a never-seen kernel value onto the entering tid
  (`G:…champsim_tracer.cc:1586-1603`).

This dossier did not run it. It is an inference from the code, and it is consistent with the golden
docs' own admission: "On x86-64 without `curtask_off` the kernel side collapses too" (`G:docs/limitations.rst:656`).

**I. Async-window close discriminators (07-29 → 09-23).** This is evidence about what the TP can and
cannot discriminate.
- PC-only close: "a peer thread running the same kernel VA could close another thread's async capture
  early (2 of 1,919)" (`git:ac237ac53f`). The fix added the tp.
- The tp twin: "Two no-TLS processes running the same static image read the SAME thread-pointer value"
  (`git:75f8e8f987`). The fix added the root.
- *Lesson:* at minimum, a TP is unique only within an address space, and only if the runtime set it.

**J. Per-vCPU state used for a per-thread concept.** This recurred:
- fault frames (`git:ecf6b985dd`);
- the async level (`git:19b3addc63`, "1,472,096 of 4,674,432 … 31.5% … went to a thread that did not
  own the level");
- `[R5 §5.1 L12]`.

These are not identity sources. They show that every per-thread fact depends on the identity being
right at the instant.

**K. The task-pin proposal (07-09). Not landed.** `[M:project_rearchitecture.md]`: "latched identity
from kernel-stack base (SP & ~(THREAD_SIZE-1), symbol-free, arch-uniform) and/or per-arch
current-register conventions … Linux-guest assumption". THREAD_SIZE alignment is a kernel build
property, so this is not architectural (C forbade it).

### 1.3 What the record proves, in one place

1. Everything that worked in golden for kernel strands came from Linux placing a task-unique value in
   an architectural register:
   - SP_EL0 (arm64);
   - tp/sscratch (riscv);
   - `$28` (mips);
   - memory at a link-time offset (x86).
   (§2 and §3.)
2. Every guest-agnostic attempt failed at one of three points:
   - the inside of a kernel excursion after an in-kernel switch (B, F, G, rev-3 elements 3 and 4);
   - TP = 0 or a TP shared across processes (E, F, I);
   - an OS-behaviour premise disguised as architecture (F, G).
3. Two failures were silent:
   - #137, where counters read 0;
   - rev-2's armed-ness, which "would have read GREEN".
   The standard of evidence ("A check without a subject must fail") applies directly.

---

## 2. What the golden does today (champsim-trace, file:line)

The plugin API:
- `qemu_plugin_get_thread_ptr` (`G:plugins/api.c:1272-1280`);
- `qemu_plugin_thread_ptr_tracks_current` (`:1282-1289`);
- `qemu_plugin_set_current_task_offset` (`:1291-1301`, stored process-globally,
  `G:plugins/core.c:239-258`);
- the TCGCPUOps slot `plugin_thread_ptr_tracks_current` (`G:include/accel/tcg/cpu-ops.h:99-128`).

Per target:

| ISA | get hook | tracks hook | What it returns |
|---|---|---|---|
| x86-64 | `G:target/i386/tcg/tcg-cpu.c:222-256` | `:258-288` | FS.base (CS64) or GS.base (compat). At CPL0 with FS.base == 0 and `curtask_off` declared: `*(GS.base + off)` via `cpu_memory_rw_debug` (`x86_kernel_current_task`, `:198-219`). It refuses when GS.base is not a kernel VA (swapgs windows). Undeclared: tracks = true, value 0. |
| aarch64 | `G:target/arm/cpu.c:2705-2747` | `:2749-2765` | TPIDR_EL0. At EL≥1 with TPIDR_EL0 == 0: SP_EL0 iff it is a kernel VA ("arm64 keeps `current` in SP_EL0"). Otherwise it declines (the early-entry window). |
| riscv64 | `G:target/riscv/tcg/tcg-cpu.c:150-202` | `:204-211` | "The current-task pointer, not the raw tp register": whichever of tp/sscratch is a kernel VA. It cites "Linux arch/riscv/kernel/entry.S, handle_exception". It is false in M-mode and under H-ext virt. |
| mipsel | `G:target/mips/cpu.c:613-652` | `:654-665` | CP0 UserLocal. In kernel mode with UserLocal == 0: `$28` iff it is a kernel VA ("Linux/MIPS dedicates $28 (gp) to current_thread_info"). |

Plugin side, `G:contrib/plugins/champsim_tracer/champsim_tracer.cc`:
- **Identity value to tid:**
  - `thread_ptr_to_tid` maps by first sighting per segment (`:1464-1484`);
  - the identity is sampled once per **TB** at the exec callback (`thread_identity_sample` `:1546-1620`,
    `_peek` `:1654`, `_commit` `:1682`);
  - the pending/commit slots exist because the seal emits the previous TB (`:1178-1194`).
- **Privileged samples:** trusted only where tracks_current holds (`thread_ptr_sample`, `:1326-1337`).
  Otherwise the kernel inherits the vCPU's committed tid.
- **Kernel-entry alias:** the first never-seen kernel value after a user sample is joined to the
  entering tid. The arm is limited by `CST_ALIAS_KSAMPLE_BUDGET = 8` kernel samples (`:1196-1225`,
  `:1567-1603`). Counted in `tid_task_aliased`, `tid_kernel_task_minted` and `tid_alias_expired`
  (`G:…champsim_tracer_stats.h:1354-1355`).
- **Endpoint identity:** `g_cst_ep_mode`, `ep_region_key`, `ep_read_user_sp` (named-register scan
  "rsp"/"sp"/"r29"), `ep_substitute_identity` (`:1339-1459`); the step glue is at `:9343-9365`.
- **Exit 90:** `marker_refuse_no_thread_identity` → `_exit(CST_NO_THREAD_IDENT_EXIT)` when tp == 0 at
  the marker **and** the user SP is unreadable or 0 (`:1868-1958`; `#define … 90` at
  `G:…champsim_tracer.h:369`).
- **User mode:** `resolve_thread_id` returns cpu_index. qemu-user allocates one CPUState per clone, and
  indices are reused after exit (`:1509-1544`).
- **Documented degradations** (`G:docs/limitations.rst:585-665`):
  - TLS-less user threads collapse to one id at user privilege;
  - x86 without `curtask_off` collapses on the kernel side;
  - RISC-V M-mode and H-ext are outside the contract;
  - the retag lands at "the `switch_to()` write, a few instructions ahead of the actual stack switch".
- **The wire contract** `G:docs/format.rst:716-752`. thread_id is "opaque"; ids are first-sighting
  small ints; "Two concurrently executing threads never share a `thread_id`"; and the consumer is
  promised "**strand sequentiality**". `:719-720` still says "the producer derives the id from the
  guest kernel's per-thread pointer register".

---

## 3. Architecturally defined per-thread state, per ISA

The question for each signal: is it defined by the **architecture**, by the **psABI**, or only by
**OS convention**? And what must *any* OS do to it at a thread switch, as distinct from what Linux does?

A preliminary fact, true on all four ISAs: **no ISA defines a hardware thread identifier for software
threads** `[R5 §1.1]`. Architectures define *registers software may use*. The only state every
preemptive multithreading OS *must* switch is **the thread's user-visible register file**:
- PC;
- SP;
- the GPRs, including the psABI TP;
- the user-writable system registers that are part of the user context;
- and, when the process differs, the address-space root.

The OS must restore all of it before returning to that thread, because otherwise the thread's own
computation breaks. What it may do *inside* the kernel (its stacks, its `current`) is its own choice.

### 3.1 x86-64

| Signal | Defined by | What any OS must do at a switch | What Linux happens to do | What breaks it |
|---|---|---|---|---|
| **FS.base / GS.base** (MSR C000_0100/0101, WRFSBASE/WRGSBASE with CR4.FSGSBASE; written at `H:target/i386/tcg/system/misc_helper.c:313-320`, `gen_WRxxBASE` `H:target/i386/tcg/emit.c.inc:4982`) | **Architecture** defines the registers. **psABI** (SysV x86-64) defines FS as the TLS base, and i386 uses GS. | Restore the incoming thread's value **iff** threads' values differ. An OS may skip the write when the values are equal. Rev-3's note: "some configs skip the write when old and new values are equal (x86 legacy MSR path with dual-zero bases)". | Reloads FS.base per task. User GS ↔ kernel GS via SWAPGS. | TLS-less threads, kernel threads and idle tasks all read 0. Two processes of one static image share a value (`git:75f8e8f987`, 0x402000). User code can rewrite it at CPL3 when FSGSBASE is enabled, and a user-level thread runtime can switch it without the kernel. |
| **KERNEL_GS_BASE + SWAPGS** (`H:target/i386/tcg/system/misc_helper.c:319,558`; `translate.c:4834`) | Architecture defines the mechanism. Its **content** is OS-defined. | Nothing is required. | Holds the **per-CPU** base, not per-thread. `current` lives in memory at a link-time offset (`git:dce04fe6e9`). | Not a thread signal on any OS. The golden's use is pure Linux (prohibited). |
| **CR3 (+PCID)** | Architecture: the translation root. | Write it when switching between processes. Threads of one process share it. | — | Never a thread identity, and not an identity at all (§3.6, `git:b6a76f51cc`). It is a label only. |
| **TSS.RSP0 / IST** | Architecture. On an interrupt or exception to an inner privilege, or through an IST gate, hardware loads RSP from the TSS (`H:target/i386/tcg/seg_helper.c:1009-1012`, `get_rsp_from_tss` `:892-922`). **SYSCALL does not switch RSP** (`helper_syscall`, `H:target/i386/tcg/system/seg_helper.c:30-` loads CS/SS/RIP/RFLAGS only). | Nothing per thread. One RSP0 per CPU is legal, and so is per-task RSP0 updated at each switch. | Points TSS.sp0 at the **per-CPU** `cpu_entry_area` trampoline (`0xfffffe0000003000`), measured on the correct path `[DB:continuity_identity_plan.md §0.5]`. | Killed rev-1. The entry stack is per-CPU on Linux and per-thread on other kernels. That is OS choice, not architecture. |
| **User RSP at the entry/return endpoints** | Architecture. At SYSCALL, RSP is still the user value. At an interrupt or exception from CPL3, the old RSP is pushed on the new stack. At SYSRET/IRET to CPL3, RSP is the restored user value. | Restore the thread's own SP at return. Concurrent threads cannot share one stack. | — | Fibers and sigaltstack move SP within a thread. Stacks are reused after thread exit. Kernel threads have no user endpoint. The region granule is a heuristic (§1.2 H row 2). |

### 3.2 aarch64

| Signal | Defined by | What any OS must do | What Linux does | What breaks it |
|---|---|---|---|---|
| **TPIDR_EL0** (`H:target/arm/helper.c:2222-2227`, `PL0_RW`) | **Architecture** defines it as the "EL0 Read/Write Software Thread ID Register". **psABI** (AAPCS64 TLS) uses it as the TLS base. | Restore it per thread if values differ, because it is user context. | Reloads per task. A kthread's is 0 (`G:target/arm/cpu.c:2718-2721` comment). | TLS-less threads read 0. Static-image twins share a value. **EL0 can write it directly** (`PL0_RW`), so a user runtime can change it without a kernel event. |
| **TPIDRRO_EL0** (`:2233-2238`, `PL0_R \| PL1_W`) | Architecture: written by EL1 and read-only to EL0. | Nothing is required. Its meaning is OS-defined. | It is OS use (this dossier did not verify the exact Linux usage). | Not a psABI thread pointer. If an OS set a per-thread value here, it would be the one register EL0 can read and **not forge**. Any such use is OS choice. |
| **TPIDR_EL1** (`:2245-2249`) | Architecture: an EL1 software ID register. | Nothing. | The per-CPU offset (per-CPU, not per-thread; `git:05bf0ea716` names it REG_SYS "kernel … per-CPU state"). | Not a thread signal. |
| **SP_EL0 vs SP_EL1, PSTATE.SPSel** (`H:target/arm/internals.h:530-546`; exception entry saves the current SP, `H:target/arm/helper.c:11053`, and selects SP_ELx for the target EL, `:11125`) | **Architecture.** On entry to EL1, hardware switches to SP_EL1. SP_EL0 is preserved and **holds the user SP at the entry endpoint** until software changes it. | Restore SP_EL0 = the thread's user SP before ERET to EL0. **SP_EL1** is the stack the kernel enters on: per-thread or per-CPU is OS choice. | Writes `current` into SP_EL0 while in the kernel (`G:target/arm/cpu.c:2722-2727`), and runs EL1h on a per-task SP_EL1 stack. | Golden's SP_EL0-as-`current` is Linux convention, now prohibited. The architectural part is "SP_EL0 = user SP at entry, until software repurposes it". |
| **TTBR0/TTBR1 + ASID, TCR.A1** | Architecture. | Switch on a process change. | A1=1, so the ASID lives in TTBR1 `[R5 §1.2]`. | A label only. Golden reports TTBR0 only `[R5 §4 table]`. |
| **CONTEXTIDR_EL1** (`H:target/arm/helper.c:450`) | Architecture: a software "process identifier" register exported to trace and debug hardware. | Nothing is required. | Writes the PID only with `CONFIG_PID_IN_CONTEXTIDR` (not verified this session). | OS-optional. Present here because it is the one architectural register *designed* for a software context ID. It is not mandatory, and its content is OS-chosen. |

### 3.3 riscv64

| Signal | Defined by | What any OS must do | What Linux does | What breaks it |
|---|---|---|---|---|
| **tp (x4)** | The **ISA** defines x4 as a plain GPR. Only the **psABI** names it `tp`, the thread pointer. | Restore it as part of the user GPR file at return to U. | Restores user tp. In S-mode tp = `current` (swapped with sscratch) (`G:target/riscv/tcg/tcg-cpu.c:150-180`). | It is an ordinary GPR, so any user code may clobber it. TLS-less threads read 0. Static-image twins share a value. |
| **sscratch** | **Privileged spec**, verbatim (riscv-isa-manual `src/priv/supervisor.adoc` §"Supervisor Scratch (`sscratch`) Register", main @ `8fb3965fe4`): "The `sscratch` CSR is an SXLEN-bit read/write register, dedicated for use by the supervisor. Typically, `sscratch` is used to hold a pointer to the hart-local supervisor context while the hart is executing user code. At the beginning of a trap handler, software normally uses a CSRRW instruction to swap `sscratch` with an integer register to obtain an initial working register." | Nothing per thread. The spec's *typical* use is **hart-local**, which means per-CPU. | Holds the **per-task** `current` while in U, zeroed in S (`G:…tcg-cpu.c:158-170`). That departs from the spec's typical per-hart use. | Golden's "task-derived identity" is Linux convention, now prohibited. An OS following the spec's typical use would make it per-hart, which is useless as a thread signal. No architectural write to sscratch happens at trap entry: the swap is software's CSRRW. |
| **satp (ASID, PPN)** | Architecture. | Switch on a process change. | — | A label only. M-mode firmware does not use it. |
| **User sp (x2) at the endpoints** | ISA GPR, psABI sp. RISC-V does not bank or hardware-switch SP at a trap. | Restore at sret. | Restores the user SP inside the final kernel block (`[DB:continuity_identity_plan.md §0.5]`: rev-1's premise "happens to hold on riscv64 and mips"). | The same as x86 user RSP: fibers, reuse, kthreads without endpoints. With no banking, the "user SP at the entry endpoint" is the live x2 at the first trap instruction, before software overwrites it. |

### 3.4 mipsel

| Signal | Defined by | What any OS must do | What Linux does | What breaks it |
|---|---|---|---|---|
| **CP0 UserLocal** (`H:target/mips/cpu.h:531`; `rdhwr $29` `H:target/mips/tcg/translate.c:11636-11651`) | **Architecture** (Release 2, present iff Config3.ULRI, `cpu.h:930`). `rdhwr $29` reads it when enabled (HWREna.ULR) and otherwise raises a **Reserved Instruction** trap. The psABI uses it as TLS. | Restore it per thread if values differ, when ULRI exists. | Writes it per task when ULRI exists. Otherwise it emulates `rdhwr` from memory `[R5 §1.3]`. | ULRI-less models (24K/34K class) have no register at all (`G:target/mips/cpu.c:615-622` comment). TLS-less threads read 0. Static twins share a value. |
| **$28 (gp)** | **psABI** (o32 global pointer). | Restore it as a user GPR. | In the kernel, `$28` = `current_thread_info` (`G:target/mips/cpu.c:623-635`). | Kernel use is Linux convention, now prohibited. |
| **$26/$27 (k0/k1)** | **psABI**: reserved for the kernel. | — | Scratch in the exception vectors. | Not per-thread. |
| **KScratch** (`H:target/mips/cpu.h:1100`) | Architecture: kernel scratch registers (Config4). | Nothing. | Used by the TLB refill handler (not verified this session). | Its content is OS-defined. |
| **EntryHi.ASID / MMID** | Architecture: the TLB tag. | Write on a process change. TLB maintenance rewrites it transiently `[R5 §1.2]`. | — | A label only. Its 8 bits roll over. |
| **Stack** | MIPS has **no** hardware stack switch or banking. EPC/ErrorEPC are saved, and SP is untouched at an exception. | Restore the user sp before eret. | — | The same as riscv. |

### 3.5 Summary of category

| Signal family | Architecture | psABI | OS convention only |
|---|---|---|---|
| User TP register (FS.base, TPIDR_EL0, UserLocal) | the register exists | it means the TLS base | whether a thread *has* a distinct value |
| riscv `tp` | no (a plain GPR) | yes | — |
| Kernel `current` in SP_EL0 / tp-sscratch / `$28` / `gs:off` | — | — | **all of it** (Linux) |
| User SP at the entry/return endpoints | yes: the register, and what is live at the trap or return | the stack discipline | per-thread distinctness is a necessity of concurrent execution, not of any OS |
| Kernel SP at entry (TSS.RSP0, SP_EL1) | the hardware-loaded value | — | per-CPU vs per-thread is OS choice (Linux x86 per-CPU, measured) |
| sscratch | the register | — | its content (the spec's typical use is per-hart) |
| Address-space root/ASID | yes | — | its reuse policy; it is never an identity |
| CONTEXTIDR_EL1 | yes, designed for a context ID | — | whether it is written, and what goes in it |

**Hard environments, per signal:**
- **TLS-less threads** (TP = 0): the TP is void, so only the SP family remains.
- **Kernel threads:** no user endpoint, ever. Only OS-convention kernel registers name them, and those
  are prohibited.
- **OSes with one kernel stack** (event-driven or continuation kernels): no in-kernel blocking, so
  switches happen at the kernel exit and endpoint identity is complete. This is stated from general
  knowledge, not verified this session.
- **Unikernels and single-privilege OSes:** no user↔kernel endpoints at all. A switch is ordinary code,
  and only TP writes (if TLS) and SP jumps are visible.
- **Hypervisors** (VMX/SVM, EL2, H-ext): guest threads under a guest OS under a host OS. Golden already
  excludes riscv H-ext (`G:…tcg-cpu.c:184-190`). x86 VMRUN funnels into the CR3 path `[R5 §1.2]`.
  Nothing for nested thread identity was investigated in the record.
- **RISC-V M-mode firmware:** it runs below the OS on its own tp `[R5 §1.4]`.

---

## 4. Event structure: can kernel work be attributed from events alone?

### 4.1 The architectural events that exist on all four ISAs

1. **Exception entry from user** (sync: syscall, fault, refill; async: interrupt). The user register
   file is live and complete at this instant: TP, user SP, PC. On aarch64 the user SP sits in banked
   SP_EL0. On x86 it is pushed to the new stack or still in RSP (SYSCALL). On riscv and mips it is
   still in the GPR. Every kernel instruction in this excursion **up to the first in-kernel switch** is
   the entering thread's work at depth ≥ 1. That holds on any OS: the exception is taken by the thread
   that was running.
2. **Exception return to user.** At the return instruction's retirement the user register file is the
   thread being resumed. Its identity is architecturally present *at that instant*.
3. **Privileged writes:** the TP write (MSR/WRFSBASE, `msr tpidr_el0`, `mtc0 UserLocal`; for riscv a GPR
   write to x4, indistinguishable from any other GPR write), the address-space root write, and SP_EL0
   writes (`msr sp_el0`).
4. **Exception entry from the kernel** (nested) and return to the kernel.

### 4.2 Where the information runs out, exactly

- **Before any in-kernel switch:** attribution to the entering thread is exact from events alone
  (4.1-1). Golden's alias rule (`G:…champsim_tracer.cc:1567-1603`) is a TB-granular approximation of it.
- **The in-kernel switch is not an architectural event.** It is a store of callee-saved registers, an
  SP move to another kernel stack (or none, on a one-stack kernel) and a branch. Linux also writes the
  TP register and SP_EL0/tp/`$28`. Any OS whose threads have distinct TLS values *must* write the TP
  register before that thread runs user code, but:
  - **it may defer the write to the exit path** (it need not happen at the switch);
  - **it may skip the write when the values are equal** (rev-3's note on x86 dual-zero bases);
  - **TLS-less threads have no write at all**.

  So "value-blind TP write = switch" is neither necessary (no write for equal or zero values) nor
  sufficient (user-mode writes on aarch64 EL0, riscv x4, x86 FSGSBASE; `arch_prctl`). This is rev-3
  element 3, deleted (§1.2 H).
- **From the in-kernel switch to the incoming thread's next return to user** ("the wake tail" and any
  kernel thread's entire life): **no architectural register is required to name the running thread.**
  - The kernel SP *changes*, but SP changes are also caused by trampolines, IRQ/IST stacks and VMAP
    multi-page stacks (rev-2 M2/M4/M10). At the moment of the change nothing architectural distinguishes
    "switched to a thread" from "switched stacks" (`[DB:DECISIONS.md]` M5: "nothing architectural
    distinguishes them at the moment they happen").
  - Identity becomes provable only at the next return-to-user endpoint, which is **later**. Using it
    would be deferred attribution, which is forbidden ("attribution must be taken at the moment, never
    deferred to a later event", brief; `[R5 §3]` "It must not be the fact at the next callback, at the
    close").
  - A thread blocked across the whole window never reaches an endpoint (rev-2 M6, 7,224 records).
- **Kernel threads** (RULING 3 says they are traced as their own threads) never reach a user endpoint.
  From architectural state alone, only the kernel SP and their PCs exist.

**Conclusion of the event analysis (evidence, not a choice).** Without OS knowledge, the instructions
between an in-kernel switch and the next return-to-user, and all kernel-thread instructions, cannot be
given a thread identity *at the moment* that is **provably** the same thread across time. What the
architecture does provide at that moment:
- **(a)** the fact that a discontinuity of some kind happened (an SP jump outside the current frame's
  stack, but per-CPU stacks produce the same signature);
- **(b)** raw values (kernel SP, PC) that a design could mint a *fresh* strand label from without
  claiming it is any known thread;
- **(c)** the option to declare the owner absent.

"Never guessed" rules out joining such a span to a known thread on a heuristic. It does not by itself
rule out (b) or (c). Those trade split against coverage (§5).

### 4.3 The asymmetry the record establishes

- **A split** (one thread given two ids) costs a consumer continuity: a new REGFILE, the per-thread
  overlays restarting, and a core-mapping decision. It is "honest, counted"
  (`G:…champsim_tracer.cc:1373-1377`; `[DB:continuity_identity_plan.md §4.2]` "SPLIT-SAFE, JOIN-UNSAFE").
- **A join** (two threads under one id) violates `format.rst:752` and braids two programs into one
  strand. The consumer gets false register dependencies, a wrong branch history and wrong per-thread
  state. This is #137's 59,470 `tid=0` records and AUDIT D1.

---

## 5. What a design must satisfy: constraints, hard cases, trade-offs

### 5.1 Hard constraints (each with its receipt)

1. **No Linux, no OS structure, no per-image offset.** `[MD:2026-11-02T06:04:20]`; §4a;
   `[M:project_single_addrspace_scope.md]` (07-12 no-OS-assumptions). This excludes `curtask_off`,
   SP_EL0-as-`current`, the tp/sscratch kernel-VA selection, `$28`-as-`current_thread_info`, THREAD_SIZE
   masking, and "kernel VA ⇒ task pointer" tests used as identity proof.
2. **thread_id is a guest thread, never a vCPU, stable across migration** (`git:e5c05cb6e7`; §3.6;
   `G:docs/format.rst:716-723`).
3. **Never a join:** "Two concurrently executing threads never share a `thread_id`"
   (`G:docs/format.rst:752`).
4. **Program order is strict within `(thread_id, asid)`** (`02_shape.md` E ACCURACY). Strand
   sequentiality is the consumer's guarantee (`G:docs/format.rst:747-751`).
5. **Attribution at the instant of the instructions it covers**, never at emission and never at a
   later endpoint (`02_shape.md` E ACCURACY; `[R5 §3]`).
6. **Nothing guessed:** an unobservable owner is declared absent (`[R5 §2]` "§4.6 / §4.7 … an
   unobservable fact is declared absent, not guessed").
7. **Kernel on behalf of a thread keeps its id. A kernel thread is its own thread. Kernel work in a
   gated space is traced, kworkers included** (07-31 ruling; RULING 3).
8. **All threads of the process are captured, including new ones**, and test fixtures use true clones
   (`[M:feedback_latch_process_semantics.md]` 2, 3).
9. **No TLS requirement** (Option A rejected, 08-17).
10. **Alert loudly; no silent stand-down** (08-17; #137). Every armed rule needs an instrument proven
    able to fire (CLAUDE.md "A check without a subject must fail").
11. **The endpoint principle:** kernel-interior SP is never a signal (08-17).
12. **Shape:** not a 15-decision plan (08-17).
13. **Root, ASID and pid are never identities**, labels only (`git:b6a76f51cc`). A TP is unique only
    within an address space (`git:75f8e8f987`), but the address space may not be compared as an
    identity either. That is a tension a design must resolve, for example through the window or gate
    rather than the root.
14. **User mode:** cpu_index per clone, with THREAD_END on reuse (`G:…champsim_tracer.cc:1509-1544`).
    This is architecture-free and not in question.

### 5.2 Hard cases

| # | Case | What reality does | What the record shows |
|---|---|---|---|
| H1 | In-kernel switch, then the wake tail before return-to-user | Program order passes to the incoming thread at the switch; no architectural event marks it | §4.2. Golden retags at Linux's TP write, a few instructions early (`G:docs/limitations.rst:658-665`). Rev-3 excluded the tail (deleted). |
| H2 | Kernel thread (kworker, idle) on a borrowed mm | Its own thread with no user endpoint | RULING 3 traces it. Golden names it via SP_EL0/tp/`$28`/`curtask_off` (prohibited). Without them, x86 → D1 join. |
| H3 | TLS-less multi-threaded process | TP = 0 for every thread | E (null tp matched every task). Rev-3 element 2 handles user code. Kernel code reopens H1/H2. |
| H4 | Two processes of one static image | Identical TP values (0x402000) and identical VAs | `git:75f8e8f987`. Golden's tid map is keyed on the raw tp, so on its face it would mint one tid for both. The asid label separates the `(tid, asid)` context, but labels recycle. This merge was not measured in this session. |
| H5 | Migration mid-kernel | The thread resumes on another vCPU inside its handler | B (braids). Any per-vCPU inheritance is wrong (J). |
| H6 | x86 entry/return on per-CPU trampoline and IST stacks | Kernel SP at the endpoints is per-CPU on Linux | G (rev-1 killed). The endpoint principle exists because of it. |
| H7 | A thread blocked for the whole window | No endpoint is ever observed | Rev-2 M6: "may disqualify the design against ruling 2". |
| H8 | User-space TP or SP changes without the kernel | aarch64 EL0 `msr tpidr_el0`, riscv x4, x86 FSGSBASE, fibers, sigaltstack | Rev-2 M8 (fibers unseparated, "correct rather than merely convenient": the OS sees one thread). A TP rewrite at user level breaks TP-value identity silently. |
| H9 | vfork | The parent is suspended on the child's stack | Rev-2 M7: shared id, "legitimised by an argument about a guest-OS contract". |
| H10 | Thread exit and reuse of a stack region or task address | A new thread at an old value | Golden: "a recycled task address inherits the dead thread's tid" (`G:…champsim_tracer.cc:1219-1222`). No re-key rule for SP regions. |
| H11 | One-kernel-stack OS / unikernel / hypervisor / M-mode firmware | §3.5 | No golden coverage. Endpoints are complete on one-stack kernels, absent on unikernels. |
| H12 | Async interrupt, then a context switch inside the handler | The window is a frame of the interrupted thread; its tail is the interrupt's work | `02_shape.md` E CORRECTNESS. It depends on the thread identity being right when the thread is switched back in. |
| H13 | Retag granularity | A switch lands mid-TB | Golden samples per TB (`[R5 §4]` G5). 02a E.3 already moves the commit to retirement. |

### 5.3 Candidate signals compared

These are trade-offs, not a recommendation.

| Candidate | What it gets right | Where it fails | OS-agnostic? |
|---|---|---|---|
| **S1. psABI TP value** (FS.base / TPIDR_EL0 / UserLocal / tp), at any privilege | Exact for TLS-ful threads in user code. A kernel-privilege read is exact *if* the OS reloads it at the switch, which every TLS-ful OS must do before the thread's user code, but not necessarily *at* the switch. | 0 for TLS-less threads and kthreads (E). Shared across static twins (H4). User-writable (H8). Its moment is OS-chosen in the kernel. Absent on ULRI-less MIPS. | The register is architectural and its meaning is psABI. Reading it *in the kernel* as "current" assumes OS timing. |
| **S2. User SP region at the endpoints** (rev-3 element 2) | Needs no TLS. It is a necessity of concurrent execution. Trampoline-resistant by construction. Landed in golden for user code. | Kernel spans after a switch (H1), kthreads (H2), blocked threads (H7), fibers and altstack (H8), the granule heuristic, reuse (H10). | Yes for user code. It says nothing in the kernel. |
| **S3. TP-write event as switch evidence** (rev-3 element 3) | Event-shaped and synchronous. | Skipped writes, TLS-less threads, user-level writes. Its producer existed on x86 only, giving exit 90 on 3 ISAs (D2). | The event is architectural. Its meaning is not guaranteed. |
| **S4. Kernel SP region (learned)** (rev-1/2) | Per-thread on OSes with per-thread kernel stacks. | Per-CPU trampolines, IST and IRQ stacks (G). It needs thresholds (M1) and adjacency (M2). 15 decisions. | No. Kernel-interior SP is OS-defined, and it violates the endpoint principle. |
| **S5. Linux `current` registers** (golden today) | Exact on Linux, per task, including kthreads. | Prohibited. Build-specific on x86 (`curtask_off`). It assumes `kernel VA ⇒ task`. | **No.** |
| **S6. Declared-absent owner** for unattributable kernel spans | Never guesses and never joins. | Coverage: the RULING 3 kworkers and wake tails would carry no thread. It needs a wire representation (02_shape has `UNRESOLVED` for successors and devio owners only). It is in tension with "ALL THREADS SHOULD BE CAPTURED" and "kworker = own thread". | Yes. |
| **S7. Fresh strand label minted at an observed discontinuity, not joined** | Never joins. Keeps strand sequentiality for what it covers. Taken at the moment. | Detecting the discontinuity in the kernel uses SP (S4's problem). It splits threads (cost §4.3). Its thread semantics are weaker than "guest thread". | Yes, if the discontinuity signal is architectural. Whether one exists in the kernel is exactly the open question (§4.2). |
| **S8. CONTEXTIDR_EL1 / TPIDRRO_EL0 / KScratch** written by an OS | Architected for OS-supplied IDs, and not forgeable from EL0 (TPIDRRO). | Optional. The content is OS-chosen. aarch64 only (CONTEXTIDR). | The register is architectural; using it depends on the OS writing it. |

### 5.4 What a consumer needs the thread id for

`[R5 §2]`; `G:docs/format.rst:731-751`.
- **Program order:** split the body into per-thread streams and map them onto simulated cores. A join
  corrupts this. A split costs a mapping decision.
- **Per-thread state:** the initial REGFILE and the field-delta overlays keyed on the id. A split needs
  a fresh REGFILE (available). A join corrupts register values.
- **The trace's own strand order:** strict order within `(thread_id, asid)`. Nesting depth is per
  thread (`02_shape.md` E). The async window is a frame on the thread's nesting (H12). Every per-thread
  mechanism in E inherits the identity's errors (J).

### 5.5 Open questions this evidence leaves for the design (not answered here)

1. Is a kernel span that no architectural state can name at the moment (H1, H2) represented as (S6)
   absent, as (S7) a fresh unjoined strand, or by some combination? Only the maintainer's standing
   rulings 07-31 and RULING 3, read against "never guessed", constrain this.
2. Does reading S1 at kernel privilege count as "architectural state every OS must go through"? The
   register is; its timing in the kernel is not.
3. How is H4 (static twins sharing a TP) discriminated, given that no root, ASID or pid may be an
   identity?
4. What is the loud refusal or alert condition under the 08-17 "alert loudly" rule, now that exit 90's
   remaining test (SP readable) can no longer fail on the four targets?
