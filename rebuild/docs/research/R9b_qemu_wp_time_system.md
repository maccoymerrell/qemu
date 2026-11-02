# R9b — The QEMU instrument: wrong-path, guest time, system context, lifecycle

Dossier for Layer 2 / 02a. Researched 2026-11-01 under `RESEARCH_BRIEF.md`.

**Tree check.** `cd /mnt/md0/QEMU/qemu && test -d contrib/plugins/champsim_tracer && git rev-parse --abbrev-ref HEAD` printed `tracer-rebuild`. The base-QEMU directories (`accel include plugins target linux-user system util tcg hw`) are identical between `champsim-trace` and HEAD (`git diff champsim-trace tracer-rebuild --stat -- …` is empty), so every file:line below is valid on both.

**Baseline correction.** The brief's `git diff master...champsim-trace` cannot run: there is no local `master`. `origin/master` is a v11-era upstream, and its merge base with `champsim-trace` is `7c949c53e9` "Update version for the v10.0.0 release", so that diff is polluted with 10.0.x stable backports. The local `stable-10.0` branch contains fork commits. The fork's real upstream base is the tag **`v10.0.8`**: it is an ancestor, and every commit in `v10.0.8..champsim-trace` is authored by Maccoy Merrell or copilot-swe-agent (64 + 501 + 762). All diffs here are therefore `git diff v10.0.8 champsim-trace`. That diff touches 246 non-plugin files, +45,272/−3,687 lines, excluding `CLAUDE.md` and `.github`. `accel/kvm/kvm-all.c` shows up in the other diffs but has **no** fork change against v10.0.8.

**Scope.** Every base-QEMU modification for:
- running a contained wrong path;
- keeping guest time transparent;
- observing system-mode context and path events;
- running the trace's lifecycle;
- the user-mode determinism pins.

The data-path family is left to its researcher, and is named here only where it is entangled: the dataflow ABI, decode trees, the oracle, REP/MOPS iteration accounting, bulk-memory reporting, x86 lazy flags, and the static branch-target plumbing.

Receipt keys used below:
- `[qm:N]` = `contrib/plugins/champsim_tracer/docs/qemu_modifications.rst` line N.
- `[hdr:N]` = `include/qemu/qemu-plugin.h` line N.
- `[mem:file]` = `/mnt/md0/QEMU/cst_runs/scratch/l2/memory_archive/memory/file`.
- `[led:#N]` = row N in `rebuild/docs/_ledger_archive_2026-11-01.md`.
- `[mdv:time]` = `/mnt/md0/QEMU/cst_runs/scratch/l2/maintainer_directions_verbatim.md` at that timestamp.
- `[I:§]` = `rebuild/docs/01_intent.md`.

---

## 1. REALITY

### 1.1 The wrong path is a fetch stream with no architectural effect

A real out-of-order core resolves a branch late. Between prediction and resolution its front end fetches and decodes down the predicted direction, and the back end may execute what was fetched. At resolution the work is squashed, and none of it retires. Concretely:
- No store reaches the memory system: stores sit in the store queue and are discarded.
- No device is touched.
- No syscall, trap or fault is taken: exceptions are only raised at retire.
- No system register commits a change: serializing or system-register writes take effect at commit.
- No guest time passes that the program can observe as a consequence of the wrong path itself.

Maintainer, on the fetch nature of this ([mdv:22:07:02]):

> "Is wrong-path an execute-only phenomenon? NO. IT involves FETCH. It involves DECODE, BRANCH PREDICTORS, BTBS."

Maintainer, on redirects that happen at commit ([mem:project_wp_fault_continue_policy.md], RULED 2026-09-25):

> "We are meant to replicate the fetch behavior of a real frontend on the wrong-path, which to me suggests that syscalls would be treated as fall-through, since taking them via the btb redirecting the frontend is likely not possible, it is probably done at commit."

**What stops a real wrong-path fetch stream.** A real front end keeps fetching until one of three things happens:
1. The squash arrives. The trace's stand-in for the squash point is the `wpdepth` budget.
2. Or the next fetch cannot be translated. The front end cannot obtain bytes, so it stalls until the squash.

The maintainer's three stop reasons [mdv:21:43:46], [mdv:21:58:06] are exactly this:
1. budget;
2. user mode: the fetch falls outside the code that is actually mapped executable for the process;
3. system mode: the page is not a code page for that address space, so the fetch would fault.

He added, on 2026-10-15 (quoted in commit `9b55be35aa`'s body):

> "If it's in system mode, if it's unmapped, it would fault, and the instructions would not be fetched ... Note that TLB misses in system mode should NOT prevent speculative ifetch."

Inside a present, executable page a real front end decodes whatever bytes are there [L2_DIRECTIONS:137-142].

**Per ISA, what "the fetch would fault" means architecturally.**

**x86_64.** The fetch walks CR3's 4-level (or 5-level) tables.

It faults when any of the following holds:
- the entry is not present;
- the U/S bit is 0 and CPL=3;
- the NX bit is set and EFER.NXE=1;
- CR4.SMEP=1 and the page is a user page at CPL<3.

There is no SMEP fault when SMEP is off. QEMU models these permission checks: `target/i386/tcg/system/excp_helper.c:394-396`. With paging off (CR0.PG=0), a fetch from any physical address "succeeds". An unbacked physical address reads as open bus, and nothing faults ([commit 8ba1c29954 body]: "With x86 paging off, a fetch from unassigned physical memory does not fault, it reads garbage").

**aarch64.** The fetch walks TTBR0/TTBR1 at the current EL.

It faults on any of these:
- a translation fault: the entry is invalid;
- an access-flag fault, when the hardware AF update (HAFDBS) is not present;
- permission: UXN at EL0, or PXN at EL1.

The architecture also forces PXN for EL1 on EL0-writable pages, and Linux sets PXN on user mappings. With SCTLR.M=0 (MMU off), there is no translation fault.

**riscv64.** The fetch walks SATP (Sv39/48/57).

It faults on any of these:
- V=0;
- X=0;
- U=1 at S-mode. S-mode can **never** execute a U page, whatever the value of SUM (`target/riscv/cpu_helper.c:1677-1691`: "SUM allows only read+write, not execute");
- U=0 at U-mode;
- a PMP denial.

M-mode, and SATP=Bare, do not translate.

**mipsel.**
- kseg0/kseg1 (kernel, unmapped) are always fetchable in kernel mode.
- Kernel mode may also fetch kuseg through the TLB. MIPS has **no SMEP equivalent**.
- A kuseg/kseg2 fetch that misses the **architectural** JTLB raises a TLB-refill exception. On cores without the hardware page-table walker (`34Kf`, `24Kf`) the OS page table is a software convention. The architectural mapping state the core itself can see is the CP0 TLB [qm:376-380].
- With RIXI, `XI` makes a fetch fault (`target/mips/tcg/system/tlb_helper.c:453`). Without RIXI, a readable page is executable in hardware.
- On P5600 (Config3.PW, PWCtl.PWEn) the hardware walker refills a miss from the page table [qm:341-361].

**User mode (all ISAs).** The process's mappings are what `mmap`/`mprotect` made them. A fetch from an address without `PROT_EXEC` gets SIGSEGV. On a real kernel the `READ_IMPLIES_EXEC` personality, and cores without NX/XI, would allow a fetch from a readable page.

### 1.2 Guest time is the machine's, not the instrument's

A real machine has one time base per clock domain:
- x86 TSC, LAPIC, HPET, PIT, ACPI PM, RTC;
- Arm generic timer CNTVCT/CNTPCT with CVAL/TVAL compares;
- RISC-V `mtime`/`time`/`cycle`/`instret` with `mtimecmp`/`stimecmp`;
- MIPS CP0 Count/Compare, and the GIC timer on malta P5600.

Each core is the sole, synchronous evaluator of its own pending interrupts at instruction boundaries [qm:1165-1173]. A tracer that observes the machine is not part of it. So neither its correct-path instrumentation cost nor its whole wrong-path excursion can advance any of those clocks, move a compare deadline, or change which instruction an interrupt lands on [I:§3.8].

### 1.3 System-mode context

A real system runs software threads in address spaces at privilege levels:
- Address-space switches commit through a privileged register write: CR3, TTBR0_EL1, SATP, EntryHi.ASID, and on P5600 the walker inputs (PWBase/PWCtl).
- Synchronous exceptions are caused by the instruction stream: syscall, page fault, TLB refill, lazy-FPU trap. A re-executing fault returns to the faulting instruction.
- Asynchronous interrupts arrive at a time set by devices.
- The guest kernel keeps a per-thread pointer the hardware context-switches on its behalf: FS.base, TPIDR_EL0, UserLocal, and on RISC-V the sscratch/tp pair. That pointer is the only architectural thread identity, and it is not the vCPU [I:§3.6].

### 1.4 Lifecycle

A real machine powers off, resets, or keeps running forever. A program's death is architecturally invisible: only absence is observable ([mem:project_termination_design.md]: "OS-AGNOSTIC TEARDOWN DETECTION — PROVEN NOT POSSIBLE"). A trace must therefore end on an architectural event:
- the END marker;
- a guest shutdown;
- a reset, which tears the world down;
- or a ceiling [I:§3.7].

It must also close while the machine is still readable.

---

## 2. INTENT (what Layer 1 requires of this instrument side)

- **§3.5.** The wrong path is a single execution-resolved alternate direction, bounded by `wpdepth`.
  - It walks past a speculatively fetched syscall or trap at its fall-through.
  - It stops **only** for a real fetch reason: the budget, or an instruction fetch the guest MMU cannot translate. It **never** stops for a host-instrument limit.
  - WP control flow and addresses are exact. WP instruction identity down arbitrary bytes is best-effort.
- **§3.6.** System mode is pervasive.
  - Identity is content-at-vaddr only; no root, ASID or pid is an identity.
  - Synchronous kernel code is kept at its nesting depth, and an interrupted block emits its prefix at the fault.
  - Async interrupts are excluded by default.
  - Every record carries `(thread_id, asid)` and a SYSTEM bit, where thread_id is a guest-thread identity and never the vCPU.
  - **"The wrong path crosses the privilege boundary under the same MMU rules a real speculative fetch obeys."**
  - All MIPS models are valid.
- **§3.7.**
  - SimPoint regions are stand-alone.
  - System mode requires a marker.
  - A system run must be able to end: END marker, shutdown, dead-latch backstop, or stall ceiling.
  - END kills the tracer.
- **§3.8.**
  - CP instrumentation and the whole WP run with the guest clock frozen.
  - Every clock, timer and interrupt line is resynchronised on exit.
  - A WP consumes exactly zero guest time.
  - Time is never the cause of a stall.
- **§3.9.** A single-vCPU user trace is bit-deterministic with the pins on. A guest cycle/time read is inside the pin.
- **§4.6.** No information loss.
- **§4.7.** Never fabricate; declare absent.
- **§4.5.** Change the QEMU interface where that simplifies the plugin side.
- **§3.12.** Cost is correctness: 20M instructions in minutes.

The intent's consumers:
- The microarchitectural simulator needs the WP fetch stream: addresses, bytes and branch outcomes, which drive branch prediction, BTB and I-cache pollution modelling.
- It needs the WP data addresses, which drive cache and TLB pollution.
- It needs the `(thread_id, asid)` strands.

---

## 3. CORRECTNESS and ACCURACY — hard cases in this area

1. **Fetchability must come from the mode's real mappings, at the WP's privilege, and not from instrument caches.**
   - The QEMU softmmu TLB and the TB cache are host caches. Answering "would this fetch fault" from either can be *wrong-extent*: a stale or missing entry. It can also be a *fabrication*: a TB reused across mappings, as CF_PCREL did (§5 S9).
   - MIPS without HTW is the hard case. There, the **architectural** CP0 TLB is the mapping state the core can see, and it is distinct from QEMU's softmmu TLB. A JTLB miss on fetch is a real fault on that core.
2. **The second page of a straddling instruction.** x86 instructions can straddle pages, and so can RISC-V 32-bit instructions under RVC and MIPS microMIPS/nanoMIPS instructions. The fetch of page 2 must be checked exactly like page 1, which the golden fails to do (§6.2 F1).
3. **Privilege-domain crossing.** This must use the real permission rule, not a VA-range test:
   - kernel→user fetch is legal on MIPS, and on x86 without SMEP;
   - S→U is never legal on RISC-V;
   - user→kernel faults everywhere by U/S/PXN.

   The golden's `DOMAIN_CROSS` uses `vaddr_is_kernel`, a VA range test (§6.2 F14).
4. **Paging off.** Under reality, nothing faults, so stop reason 3 never fires and only the budget bounds the walk. The golden declines to launch any WP at all (`qemu_plugin_paging_enabled`, [qm:1528-1549]). The previous rebuild found that dropping the gate is unbounded *across* excursions: it hit bad_alloc at SeaBIOS ([commit 8ba1c29954]).
5. **Back-end faults on the WP are not stops.** On a mispredicted path nothing retires ([mem:project_wp_fault_continue_policy.md]). A WP load to an absent page has no value: the trace must declare it absent or placeholder [I:§4.7] and continue. The value a QEMU sandbox returns is synthetic.
6. **Undecodable bytes.** This is open for the design. The maintainer asked:

   > "Does QEMU not decode every instruction, and stop when it finds an unsupported instruction?"

   [mdv:22:02:24]. The golden stops at bytes QEMU refuses to decode (poison, via `qemu_plugin_insn_undecoded`, `champsim_tracer_wp.cc:483-507`). Whether that is stop reason 3 or a fourth reason has not been adjudicated in any receipt I found.
7. **Zero time.** This holds only if every clock source and every armed deadline returns to the same phase:
   - The golden's *unconditional* per-target resync re-phased MIPS timer interrupts on every excursion, which is a WP effect on the correct path ([commit a53b5951c0], not on golden).
   - Under `-icount`, retired WP instructions are guest time unless the counter is checkpointed ([commit 800106129c]: "11-27x the physically correct tick count at wpdepth 64").
8. **SMP time.** `cpu_ticks_enabled` is machine-global. A freeze taken by one vCPU stops guest time for peers that are really executing (cpu-exec.c:2583-2584 comment: "a VM-global boolean, not per-vCPU"). A peer's window closing used to restart the clock under another vCPU's excursion ([commit e457f63b9a]).
9. **Context at the event instant.** asid, priv and thread pointer must be sampled when the fault, interrupt or ASID write happens, not when the plugin next runs. The golden's event queue stamps at the producer ([qm:650-664]) but is drained at the next TB ([hdr:1922-1929]). Kernel-privilege thread identity is real only where the register still names `current` ([hdr:2446-2470]).
10. **Close position.** A shutdown delivered mid-instruction must not publish a half-observed instruction ([qm:2402-2418]). A reset must close before the world is torn down ([qm:2494-2506]).

---

## 4. THE INSTRUMENT — what QEMU knows, when, and what it exposes

### 4.1 Q1: "Would this instruction fetch fault, per the real mappings of this mode?" without the TLB or the TB

**User mode — QEMU knows it exactly, and does not expose it.**
- `page_get_flags(addr) & PAGE_EXEC` (`accel/tcg/user-exec.c:328`) is the guest process's own mapping state. Every guest `mmap`/`mprotect` sets it through `page_set_flags` (`user-exec.c:598`; prot→flags conversion at `linux-user/mmap.c:121-151`).
- It is consulted for `MMU_INST_FETCH` in `probe_access_internal` (`user-exec.c:889-929`, `acc_flag = PAGE_EXEC` at :903-905), with no TLB in sight.
- This is stop reason 2 as the directions state it: "code actually mapped executable for the process", including ld.so, libc, vdso and JIT pages.
- **It is not a plugin API.** The golden reaches it only implicitly, through `cpu_plugin_exec_tb`'s probe (`accel/tcg/cpu-exec.c:888-892`), and its answer comes back as `exec_tb` → false.
- Gaps against reality:
  - `READ_IMPLIES_EXEC` is defined (`linux-user/elfload.c:74`) and never applied, so a readable non-exec page is never executable.
  - Cores without NX or XI are modelled as if they had them.

  Both are QEMU-user modelling facts the design must state, not work around.

**System mode — QEMU knows the walk, but answers through the TLB.**
- The only fetch check today is `probe_access_flags(env, pc, 1, MMU_INST_FETCH, cpu_mmu_index(cpu,true), nonfault=true, …)` at `cpu-exec.c:889-892`. It is also used by `cpu_plugin_translate_tb`, per the comment at cpu-exec.c:1058-1065.
- That probe goes through the **softmmu TLB first**: `cputlb.c:1680-1697`, `tlb_hit_page`, then `victim_tlb_hit`, then `tlb_fill_align`.
  - On a hit, the cached `addr_code` comparator answers. It was computed from the page-table walk at fill time (`cputlb.c:1400-1401`, `tlb_set_compare(..., MMU_INST_FETCH, prot & PAGE_EXEC)`).
  - On a miss, it runs the target's real walker with `MMU_INST_FETCH` at the fetch `mmu_idx`, in probe mode. That walk applies NX, SMEP, U/S, PXN/UXN, X, PMP and XI correctly, but it **installs a softmmu TLB entry** as a side effect. The golden logs that entry and invalidates it at exit (`cputlb.c:1065-1107`, `:1181-1203`; [commit c62bcd2fad]).
- So today's answer is *cached-TLB-or-walk*. The maintainer forbids exactly that:

  > "THIS SHOULD NEVER BE CONFLATED WITH THE TLB"

  [mdv:21:43:46].
- The TB cache (`tb_lookup`, cpu-exec.c:950) is consulted only after the probe for page 1. **Page 2 of a straddling instruction is never probed by `exec_tb`.** Its fetch happens inside translation (`accel/tcg/translator.c:658-673`, `get_page_addr_code_hostp`) and, on a cached TB, not at all. The golden's handling of that fetch is the bug in §6.2 F1.

**What exists per target that answers the question without the TLB, side-effect-free, and what is missing (file:line):**

| Target | Debug (side-effect-free) walk today | Takes an access type? | Exec permission checked? | Missing |
|---|---|---|---|---|
| x86 | `x86_cpu_get_phys_page_attrs_debug` (`target/i386/helper.c:263`) is its own walker | no | **no** (ignores NX/SMEP/U/S) | `mmu_translate` (`target/i386/tcg/system/excp_helper.c:151`) has the right checks (:394-396) but no debug mode. Its A/D writeback (`ptw_setl`, :106-137) is suppressed only under `plugin_spec_mode` |
| aarch64 | `arm_cpu_get_phys_page_attrs_debug` (`target/arm/ptw.c:3653-3675`), `in_debug=true` | internal `get_phys_addr_gpc` takes one; the debug entry hard-codes `MMU_DATA_LOAD` (:3669) | in the internal walk, yes | a public `MMU_INST_FETCH` debug entry point. PAN is already skipped for debug (`get_S1prot`, [commit 1ea6a3af21]) |
| riscv64 | `riscv_cpu_get_phys_page_debug` (`target/riscv/cpu_helper.c:1839-1860`) calls `get_physical_address(..., access_type=0, ..., is_debug=true)` | internal `get_physical_address` (:1351-1356) takes one; the debug entry passes 0 = load | yes (`:1697`, the prot/access check; S cannot execute U, :1677-1691) | a public fetch entry. The fork already skips SUM for debug (:1679-1687) |
| mipsel | `mips_cpu_get_phys_page_debug` (`target/mips/system/physaddr.c:232-257`) calls `get_physical_address(..., MMU_DATA_LOAD, ...)` on the **architectural** TLB, plus `mips_htw_translate_debug` on HTW cores | internal yes | XI check at `tlb_helper.c:453` for `MMU_INST_FETCH` | a fetch entry. On non-HTW cores the answer *is* the architectural TLB, and the design must state that this is the real mapping state, not QEMU's softmmu TLB |

The plugin API has nothing that answers it:
- `qemu_plugin_paging_enabled` is a mode bit ([hdr:2386-2397]).
- `qemu_plugin_vaddr_is_kernel` is a VA-range test ([hdr:2399-2419]).
- `qemu_plugin_read_memory_vaddr` goes to `cpu_memory_rw_debug`, which is data-load debug.

**The gap, stated precisely:** there is no `SysemuCPUOps`/`TCGCPUOps` hook and no plugin API that runs the target's walker, side-effect-free, for `MMU_INST_FETCH` at a given privilege/regime, and returns fault versus no fault. Three of the four targets already have the internal walker with an access-type parameter and a debug flag; x86 needs a debug mode added to `mmu_translate`. User mode needs only `page_get_flags & PAGE_EXEC` exported.

### 4.2 Q2: Could `CF_FORCE_SLOW` (x86 host) and the portable `TLB_FORCE_SLOW` be one? (facts only)

**What both are for.** Every WP data access must reach the slow-path `do_ld*`/`do_st*` helpers, because that is where the spec store buffer, the load overlay and the placeholder logic live (`cputlb.c:62`, `:2694-2708`, `:2829-2843`). An inline fast-path store would commit to guest RAM.

That is not hypothetical: it is the **golden's worst containment defect**. CF_FORCE_SLOW was honoured only in user mode, so every TLB-hit WP store in system mode wrote real kernel stacks, causing a #PF/#DF cascade ([commit 86b593fac2]; [mem:project_sysmode_wp_storm_eliminations.md]).

**CF_FORCE_SLOW**
- *What it is:* a TB cflag (`include/exec/translation-block.h:83`), set on every spec dispatch (`cpu-exec.c:884-886`, `:769-770`).
- *Where it is honoured:* only in the i386 backend's `prepare_host_addr`, by an unconditional jump to the slow-path label. Softmmu arm: `tcg/i386/tcg-target.c.inc:2170-2177` ([commit 86b593fac2]). User arm: `:2228-2240` ([commit 31a47b5484]). Advertised by `TCG_TARGET_HAS_SPEC_FORCE_SLOW 1` (`tcg/i386/tcg-target.h:41`, [commit 41e8d318a2]).
- *Costs and properties:*
  - It covers user **and** system mode.
  - It needs no TLB flush.
  - Spec TBs become distinct TB-cache entries, because cflags are in the hash key. They are distinct anyway, because `exec_tb` also sets `CF_SINGLE_STEP|CF_NO_GOTO_TB|CF_NO_GOTO_PTR` and clears `CF_PARALLEL` (`cpu-exec.c:880-882`).

**TLB_FORCE_SLOW**
- *What it is:* an upstream per-entry comparator flag (`include/exec/cpu-all.h:144`, part of `TLB_FLAGS_MASK` :150-152). Every backend's inline compare already treats it as a miss.
- *What the fork adds* ([commit ecf936a638]):
  - a stamp on the data-load/store comparators of every entry installed while spec is active (`cputlb.c:1403-1419`, compiled only when `!TCG_TARGET_HAS_SPEC_FORCE_SLOW`);
  - a **full `tlb_flush` at every excursion entry**, so resident correct-path entries, which lack the stamp, refill with it (`cpu-exec.c:2985-3014`, `cpu_plugin_spec_tlb_flush_enter`);
  - removal of the flag from effective flags in the slow path (`cputlb.c:2100`).
- *Costs and properties:*
  - System mode only: user mode has no softmmu TLB.
  - Hence the gate `cpu_plugin_spec_mode_supported` (`cpu-exec.c:3027-3036`), and `_exit(1)` for user-mode WP on non-i386 hosts (`plugins/api.c:1440-1447`).
  - It is validated only by forcing the macro to 0 on an x86 host (ecf936a638 body).

**Shared machinery both depend on:**
- the spec TLB-install log and exit invalidation (`cputlb.c:1065-1107`, `cpu-exec.c:2946-2980`);
- victim-TLB promotion denied under spec (`cputlb.c:1606-1617`, "#77");
- large-page mask save/restore (`cputlb.c:1140-1149`, `:1198-1203`, [commit 414e236e20]).

**Facts bearing on "one mechanism":**
1. A backend-independent lowering already has upstream precedent. `tcg/tcg-op-ldst.c` emits guest memory ops as helper calls (`gen_helper_ld_i128` :652, `gen_helper_st_i128` :768) when the backend cannot. The helpers `helper_ld*_mmu`/`st*_mmu` exist for both modes (`accel/tcg/ldst_common.c.inc:15-51`). A CF_FORCE_SLOW lowering at that level would work on every host and in both modes. The TLB_FORCE_SLOW stamp, the per-excursion entry flush, `cpu_plugin_spec_mode_supported` and the `_exit(1)` refusal would then have no job.
2. **Hazard for (1):** the fork's dataflow extractor reads `INDEX_op_qemu_ld/st` off the op stream at translation (`accel/tcg/insn-dataflow.c:846-854`, called per insn from `accel/tcg/translator.c:589`). A tcg-op-level helper lowering would hide WP memops from that reader. This is the same class as the CF_PARALLEL atomic-helper blind spot documented at [qm:2759-2783]. Lowering would have to happen after extraction, for example in the generic code-generation stage rather than at `tcg_gen_qemu_ld_*`. The plugin mem-callback insertion (`plugin_gen_mem_callbacks`, `tcg-op-ldst.c:165-233`) is at tcg-op level and is unaffected either way.
3. Per-host porting of the i386 branch to other backends' `prepare_host_addr` is the alternative the doc names [qm:2121-2125]. TCI already always calls helpers.
4. The two paths do not differ in correctness when implemented; they differ in host coverage, per-excursion cost, and user-mode coverage.
5. **The spec-TB cache split is not caused by CF_FORCE_SLOW alone.** `CF_SINGLE_STEP` and friends split it too. Whether WP needs single-step at all was an open question ([mem:project_specmode_codecache.md]: "is CF_SINGLE_STEP … necessary — does it bloat WP TB count/footprint?"). REP/MOPS accounting relies on single-iteration WP translation ([qm:124-146]).

### 4.3 What QEMU knows at each moment, for this area, against what is exposed

- **Translation.**
  - *Known:* code-fetch permission for page 0 and page 2, and whether a decode rule accepted the bytes.
  - *Exposed:* the translate-time callback; `qemu_plugin_insn_undecoded` (data-path); `qemu_plugin_translate_at` (translate-without-execute, [hdr:2257-2286]).
  - *Not exposed:* a fetch-fault verdict for page 2.
- **During execution.**
  - *Known:* each WP data access's fault (absent, permission, MMIO).
  - *Exposed:* `qemu_plugin_spec_mem_faulted_take` ([hdr:2304-2318]), per access, in the mem callback.
  - *Not exposed:* the kind of fault.
- **At a TB exit.**
  - *Known:* the resolved conditional direction.
  - *Exposed:* `qemu_plugin_cond_branch_taken/_pc` ([hdr:2166-2208], [commit 59f8101261]). This is a *latched last-value* interface: the consumer must compare the PC to know the value is still its own.
- **In runtime code outside TCG.**
  - Exception entry: target `do_interrupt` pushes a fault frame, sets the async window, and pushes an event ([qm:612-664]).
  - Exception return: pop.
  - ASID commit: event plus synchronous callback ([qm:74-85]).
  - Syscall dispatch in user mode: barrier and counter ([qm:1701-1714]).
  - Shutdown/reset requests ([qm:2282-2546]).
- **What arrives late.**
  - All path events are **queued and drained at the next TB entry** ([hdr:1922-1929]: "the event is drained at the next executed TB, by which point the vCPU is already inside the handler"). That is why the producer stamps asid/priv/tp *at the instant*.
  - The plugin needs `cpu_events_pending_slot` to make a drain point at every TB entry; without it, the queue length is unbounded ([qm:53-67]).
  - This is the event-side face of the maintainer's "defer to the next translation block" concern [L2_DIRECTIONS:89-92].

---

## 5. INVENTORY — every modification in this area

Each entry records:
- **What** it is;
- **When** (the moment it acts);
- **Reality** (what it serves);
- **Why** (the introducing sha and the reason);
- **Upstream?** (whether it fixes an upstream defect);
- **Problems**;
- **Class**: (a) forced by the reality of a contained, zero-time WP or of system observation; (b) only because of how the existing plugin works; (c) an upstream defect fix.

### 5A. Wrong-path execution and containment

**W1 — `qemu_plugin_cpu_state_save/_restore/_free`** ([hdr:1647-1687]; sized by `end_reset_fields`)
- *What:* a raw memcpy snapshot and rollback of `CPUArchState` up to `end_reset_fields`.
- *When:* excursion open and close, and the intermediate fault-skip restore.
- *Reality:* the WP leaves no register effect.
- *Why:* `7d9f5b3854` "Add plugin API for CPU state save/restore, register write, PC set, and inline execution" (2026-03-12, copilot). Coverage was broadened by `11709a7cc3`.
- *Upstream?* no.
- *Problems:* state past `end_reset_fields` escapes rollback, so its writers must be gated (W18). Device state, file statics and armed QEMUTimers are outside it by construction ([mem:feedback_wp_leak_priors.md]: "`CST_STATEDIFF` … cannot see items 1, 3, or 5 by construction").
- *Class:* (a) for the rollback need. The memcpy-of-env shape is a choice, and it creates the escape class handled by W18, W13 (T13) and T6.

**W2 — `qemu_plugin_set_pc/get_pc`, `qemu_plugin_write_register`** ([hdr:1632-1710])
- *What:* redirect and observe the PC.
- *When:* excursion open.
- *Reality:* steers fetch to the alternate direction.
- *Why:* `7d9f5b3854`.
- *Upstream?* no. `write_register` has **0 plugin consumers** (grep of `contrib/plugins/champsim_tracer/*.cc,*.h`).
- *Class:* (a) for set_pc; write_register is unused.

**W3 — `qemu_plugin_exec_tb` / `cpu_plugin_exec_tb`; `qemu_plugin_exec_inline_insn` / `cpu_plugin_exec_inline`** (`cpu-exec.c:749-866`, `:868-1036`)
- *What:* run one TB at the current PC, nested inside a plugin callback, with a local `sigsetjmp` covering `tb_lookup`+`tb_gen_code`+exec. It probes fetch first. On longjmp it releases `gen_tb` and page locks (`tcg_ctx_drop_gen_tb`, :1031; [commit 3cf3af787d] 2026-09-17).
- *When:* each WP step.
- *Reality:* the WP is executed by QEMU itself, not re-derived.
- *Why:* `28fdadf5fa` "further improvements - complete bb tracing" (exec_tb); `31a47b5484` (the guard).
- *Upstream?* no.
- *Problems:*
  - Nesting WP inside a CP callback is the root of W21 (a flush mid-walk clobbers the CP TB), the page-spinlock leak (cpu-exec.c:1016-1030 comment: "a 100%-utime vCPU freeze"), the kick deferral (T-K below), and the slice save/restore (T10).
  - `exec_inline_insn` has **0 plugin consumers**.
- *Class:* the capability is (a). The **nested-inside-a-CP-callback** placement is (b): a plugin-structure decision whose consequences several fixes repair.

**W4 — `qemu_plugin_spec_mode_begin/_end`, `cpu->plugin_spec_mode`, `qemu_plugin_in_spec_mode`** (`plugins/api.c:1395-1472`, `:1761-1807`)
- *What:*
  - Begin installs the sandbox and calls the TLB entry flush (W8).
  - End clears the sandbox, clears `plugin_spec_mem_faulted`, and invalidates logged TLB entries.
  - `in_spec_mode` lets the marker callbacks drop spec-fired invocations ([hdr:1861-1873]).
- *When:* the excursion bracket.
- *Reality:* the WP has no effect.
- *Why:* `b7fb921722` "Implement speculative store buffer for wrong-path memory isolation".
- *Problems:* the API version gate `_exit(1)` for plugins below v6 (api.c:1409-1417; [hdr:81-90]).
- *Class:* (a).

**W5 — spec store buffer**
- *Where:* `include/exec/plugin-spec.h`; `spec_store_bytes` in `accel/tcg/internal-common.h`; `spec_load_bytes` at `cputlb.c:62`; `spec_load_bytes_user` in `user-exec.c`; pool at `plugins/api.c:1358-1393`.
- *What:* a 64-byte-line sandbox, store-to-load forwarding, a hard cap `PLUGIN_SPEC_STORE_LINE_MAX`, and a soft budget that flags `plugin_spec_store_overflow` (api.c:1369-1375).
- *When:* every WP store and load.
- *Reality:* the store queue discards WP stores, and WP loads see older WP stores.
- *Why:*
  - `b7fb921722` (2026-03-12);
  - `21be6dc61b` "plugins: cache-line spec store buffer for wrong-path execution" (2026-05-23);
  - soft budget in `b9ea45af68` (2026-07-08);
  - pool index-not-pointer UAF fix (api.c:1346-1357 comment, measured under ASAN).
- *Upstream?* no.
- *Problems:*
  - Past the hard cap, stores are **not forwarded**: a silent value-loss on the WP.
  - The soft budget exists so the walker can stop "a wild excursion … before the hard cap starts dropping stores" ([qm:1467-1473]). That is a **host-instrument stop**, which §3.5 forbids.
- *Class:* the sandbox is (a). The soft-budget stop is (b).

**W6 — atomic sandbox** (`atomic_mmu_lookup` both copies; `spec_atomic_shadow`; `plugin_spec_atomic_scratch`; `spec_atomic_absent` at `cputlb.c:2253-2276`)
- *What:* redirect host-atomic RMW into a shadow line. It never returns the real pointer.
- *When:* WP atomics.
- *Reality:* a WP atomic is squashed.
- *Why:* `1204246742` "accel/tcg: sandbox wrong-path speculative atomics"; `56b89345b2` "never bypass the spec sandbox on a capped line pool"; `74ac19eb61` "a capped speculative atomic discards, it does not fall through".
- *Problems:* this is **currently unreachable**. CF_PARALLEL is cleared on every WP TB, so `atomic_mmu_lookup` is never entered (74ac19eb61 body: "measured at 5,994,807 denied line allocations with zero speculative atomics").
- *Class:* (a) as a guarantee. It is reachable only if CF_PARALLEL is kept on the WP.

**W7 — CF_FORCE_SLOW** — see §4.2.
- *Why:* `31a47b5484` (user arm, 2026-03-12); `86b593fac2` "tcg/i386: honor CF_FORCE_SLOW under softmmu" (2026-06-04); `41e8d318a2` capability macro.
- *Class:* (a). It is the routing every containment needs.

**W8 — portable TLB_FORCE_SLOW, entry flush, supported-gate, `_exit(1)`** — see §4.2.
- *Why:* `ecf936a638` (2026-07-16).
- *Class:* (b) relative to W7. It exists only because W7 is implemented per host backend.

**W9 — WP TLB-install log** (`cputlb.c:1065-1107`, `:1181-1203`; `cpu-exec.c:2946-2980`)
- *What:* invalidate only the pages the WP installed (keyed by mmu_idx). It falls back to a full flush on overflow or a large page. Includes victim-TLB promotion denial (#77) and large-page mask restore.
- *When:* WP TLB fill; excursion exit.
- *Reality:* a WP leaves no TLB state behind. This is softer in reality: a real WP *does* pollute the TLB, which is exactly what the trace records for the consumer. But the instrument's own TLB must not change CP behaviour.
- *Why:* `c62bcd2fad` "invalidate only wrong-path-installed TLB pages on excursion exit"; `414e236e20` (large-page save).
- *Problems:* the existence of the fill side effect follows from the TLB-based fetch probe (§4.1) and the TLB-filling data path.
- *Class:* (b). It repairs a side effect of using the softmmu fill path on the WP. Maintainer: "never propose flushing the TLB at excursion end" ([mem:feedback_wp_leak_priors.md]).

**W10 — host-pointer denial under spec**
- *Where:* `probe_access*` NULL under spec (`cputlb.c:1745-1779`, `cpu_plugin_spec_redirect_probe`; `user-exec.c:939-946`); user `tlb_vaddr_to_host` NULL (`include/exec/cpu_ldst.h`); bulk-helper fallbacks (DC ZVA, `access_prepare_mmu`, ppc dcbz).
- *When:* WP helpers that would memset or memcpy through a host pointer.
- *Reality:* no WP store reaches memory.
- *Why:* `34e7987262` "name the probe_access spec-mode redirect decision"; `e438724c13` (access_prepare_mmu); `12e6f61f33` (MOPS clamp `MOPS_SPEC_MAX_BYTES=256`).
- *Problems:* the MOPS 256-byte clamp **changes the WP's memory footprint** (a WP `SETM` of N bytes is truncated). [qm:1430-1433] justifies it as "indistinguishable to any consumer", which is false for a consumer modelling WP cache pollution. It exists because a MOPS helper "does not return to the plugin mid-operation" [qm:1424-1428].
- *Class:* denial is (a). The MOPS clamp is (b): it serves the walker's host-time bound and is an instrument-limit truncation.

**W10u — user-mode `probe_access` drops `TLB_MMIO`** (`user-exec.c:913-916`) **plus `access.c` page-2 probe**
- *Why:* `c9d01eb874` "accel/tcg: user-mode probes answer NULL under memory callbacks, and a lint for what never arrives" (2026-09-24) [qm:1316-1345]; [led:#473] (row 514 "upstream probe_access defect").
- *Upstream?* **yes.** Stock QEMU with any memory-callback plugin misses FXSAVE/XSAVE/CBO.ZERO/lmw memops on the CP.
- *Class:* (c). It is data-path-adjacent.

**W11 — linux-user signal paths**
- *What:*
  - `cpu_loop_exit_sigsegv/_sigbus` longjmp under spec (`linux-user/signal.c:753-783`).
  - `host_sigbus_handler` treats a code-read SIGBUS as the guest's, and leaves via the BUS_ADRALN route under spec.
- *When:* WP fault in translation or execution (user mode).
- *Reality:* the WP never delivers a signal.
- *Why:* `31a47b5484`; `a6afde0d48` "linux-user: a host fault on a guest code read is the guest's fault to take" (2026-08-11); [led:#29] "FIXED (upstream QEMU): host_sigbus_handler MMU_INST_FETCH guard".
- *Upstream?* the sigbus code-fetch exemption is **(c)**: a stock guest using RISC-V `cm.jalt` into a past-EOF file page is killed by QEMU, which treats it as a host bug [qm:1357-1384]. The spec route is (a).

**W12 — WP data fault → placeholder** (`plugin_spec_absent` sentinel in `tlb_fill_align`, `cputlb.c:1501-1556`; `TLB_SPEC_ABSENT`, `cpu-all.h:182`; do_ld* placeholder; `plugin_spec_garbage_fill`; `qemu_plugin_spec_mem_faulted_take`)
- *What:* a WP load to an absent, unreadable or MMIO page gets deterministic per-address pseudo-random bytes. The access is tagged and execution continues.
- *When:* the WP data access.
- *Reality:* back-end faults on a squashed path are never taken.
- *Why:* `8d2212437b` "continue wrong-path memory faults on synthetic data (core seam)" (2026-07-12); policy in [mem:project_wp_fault_continue_policy.md].
- *Problems:* the **same branches serve instruction fetches**. See §6.2 F1.
- *Class:* (a) for continuing. The placeholder *value* is a declared non-observation, and §4.7 demands it be marked, which the take-API does for data. MMIO loads also return placeholders, because a WP device read must not have side effects.

**W13 — `qemu_plugin_spec_clear_exception`** (api.c:~1740-1759; [hdr:2341-2359])
- *What:* drop the pending `exception_index` after a WP execution-time exception (x86 #DE/#UD/#GP/#AC, INTO/BOUND; MIPS overflow/teq), so the walker can skip the instruction and continue.
- *When:* after `exec_tb` returns false.
- *Reality:* the exception is not taken; the front end continues.
- *Why:* `914d452978` "continue wrong-path execution-time faults to the wpdepth budget".
- *Upstream?* no.
- *Class:* (b). It exists because a speculative exception longjmps out of a whole TB, and the walker must reconstruct which instruction faulted and re-dispatch at PC+len. A QEMU interface that continued at the fall-through itself would remove it.

**W14 — x86 `raise_interrupt2` under spec** (`target/i386/tcg/excp_helper.c:104-113`)
- *What:* longjmp before `check_exception` (double-fault escalation) and before the SVM intercept.
- *Other targets:* arm, riscv and mips need no gate. Their raises longjmp with `exception_index` set, and delivery happens only in `cpu_handle_exception` in the outer loop, which `exec_tb`'s own `sigsetjmp` pre-empts.
- *Why:* `763a94ac5b` "plugins, target: bound and seal plugin wrong-path execution in system mode" (2026-05-31).
- *Class:* (a).

**W15 — abort the unsandboxable**
- *What:* the halt family (x86 `hlt`/`mwait`, Arm `wfi`/`wfit`, RISC-V `wfi`, MIPS `wait`) and x86 SVM `vmrun`/`vmload`/`vmsave`/SMM `rsm` call `cpu_loop_exit` under spec [qm:1666-1689].
- *When:* WP execution of those instructions.
- *Reality:* a WP halt has no effect.
- *Why:* `763a94ac5b`.
- *Problems:* `exec_tb` returns false. The walker's tb_ok=false handler treats a match on an executed-instruction PC as skip-and-continue (914d452978 body). Whether a given abort ends the walk depends on that plugin-side reconstruction.
- *Class:* (a) for "no effect". Ending by longjmp is the instrument's shape.

**W16 — WP syscalls**
- *What:* the `do_syscall` barrier plus counter (`linux-user/syscall.c`, `qemu_plugin_spec_syscall_blocked_count`, [hdr:2320-2339]), and x86 `helper_syscall`/`helper_sysenter` doing `cpu_loop_exit_restore` under spec.
- *When:* a WP syscall.
- *Reality:* a syscall is a commit-time redirect, so the walk continues at the fall-through.
- *Why:* `f90462bfa5` "the wrong path walks past a syscall, it does not stop there" (2026-07-26), carrying the 2026-09-25 ruling.
- *Upstream?* no.
- *Class:* (a). The counter is a must-be-0 tripwire.

**W17 — device and global side-effect suppression under spec**
- *What, per target:*
  - x86 port I/O, `mov cr8`, `wrmsr` to the APIC base and x2APIC (`target/i386/tcg/system/misc_helper.c`);
  - Arm `ARM_CP_IO` writefns skipped (`target/arm/tcg/op_helper.c`), plus the gt-timer IRQ and timer gates (`target/arm/helper.c`);
  - RISC-V `riscv_cpu_interrupt`, `timecmp`, PMU, ACLINT and IMSIC gates (`cpu_helper.c`, `time_helper.c`, `pmu.c`, `hw/intc/riscv_aclint.c`, `riscv_imsic.c`);
  - MIPS Count/Compare, VPE wake/sleep, MVPControl, DVPE/EVPE, and `cpu_mips_get_random` not advancing the LCG (`target/mips/tcg/system/cp0_helper.c`, 30 sites).

  Plus WP MMIO reads returning a placeholder (`cputlb.c:2499-2505`). [qm:1551-1606]
- *When:* WP execution of a privileged instruction.
- *Reality:* a WP touches no device.
- *Why:* `763a94ac5b`; `9cd08d33aa` (arm gt-timer); `158d0e2c80` (riscv/mips timers); `ec81b90ca8` "WP MMIO-load fix".
- *Problems:* this is an **enumerated** gate list. The prior-ranking memory says leaks were "DEVICES that held state" ([mem:feedback_wp_leak_priors.md]). There is no whole-state proof.
- *Class:* (a).

**W17r — Arm translation-regime freeze** (`arm_spec_freeze_regime`, `target/arm/helper.c`)
- *What:* drop WP writes to TTBR/TCR/SCTLR/VBAR.
- *When:* WP `msr`.
- *Reality:* system-register writes commit at retire, so a real WP fetches under the old regime. The KPTI-trampoline escape ran "millions of speculative insns that never return" (helper.c comment).
- *Why:* `9cd08d33aa` "system-mode wrong-path tracing (async exclusion, spec containment, timer-desync fix)" (2026-06-06).
- *Problems:* only Arm has it. x86 CR3 and RISC-V satp writes on the WP are not frozen; their effects are rolled back at exit, but they take effect *during* the WP. No receipt shows whether WP fetches after a speculative `mov cr3`/`csrw satp` use the new regime.
- *Class:* (a).

**W18 — writers of state past `end_reset_fields`**
- *What:* x86 MTRR/MCE `wrmsr` gated; Arm PMSA `arm_pmsa_write_discarded`, with `QEMU_BUILD_BUG_ON` offset checks in `target/arm/cpu.c` [qm:1607-1650].
- *Why:* `eeab4e8b4b` "target/arm: the MPU is not rollback-eligible, so a discarded path must not program it" (2026-08-11).
- *Class:* (b). It exists because rollback is a memcpy of a prefix of env (W1). [led:#27] is still pending: "second snapshot region for WP fidelity of reset-surviving state".

**W19 — page-table A/D writeback suppressed under spec** (`target/i386/tcg/system/excp_helper.c:106-137` `ptw_setl`; `target/arm/ptw.c` `arm_casq_ptw`; `target/riscv/cpu_helper.c:1728`)
- *When:* a WP page walk.
- *Reality:* a real WP may or may not set A bits (implementation-defined); the guest-memory write must not survive.
- *Why:* `763a94ac5b`.
- *Class:* (a).

**W20 — MIPS TLB-write family gated under spec** (`target/mips/tcg/system/tlb_helper.c`, 5 sites)
- *Class:* (a). TLBWR/TLBWI are commit-time.

**W21 — code-buffer spec reserve** (`tcg/region.c` `tcg_region_open_spec_reserve` ≤2 MiB; `tb_gen_code` overflow under spec; `cpu->plugin_flush_pending` honoured in `cpu_exec_loop`; `qemu_plugin_spec_reserve_opens/_exhausted` [hdr:2225-2254])
- *What:* a WP cannot `tb_flush` under the CP TB it is nested in, so it gets a reserve and the flush is deferred.
- *When:* WP translation when the buffer is full.
- *Reality:* none. This is entirely host-side.
- *Why:* `23e2456ec9` "flush-invariant wrong-path tracing (deferred TB-flush + spec reserve)" (2026-05-31); `d6025b6f74` "a wrong path the code buffer cut short said the guest cut it" (2026-08-10).
- *Problems:*
  - When exhausted, the WP is **cut at a host-dependent depth** ([hdr:2242-2254]: "MUST BE 0"). That is a host-instrument stop, which §3.5 forbids.
  - The previous rebuild found that no finite reserve holds a window's walks under `-icount` chaining ([commit 097da13ee7], not on golden; [led:#504]).
- *Class:* (b). It exists only because the WP runs nested inside a CP TB callback (W3).

**W22 — `qemu_plugin_request_tb_flush` + `tb_flush_deferred`** ([qm:31-45])
- *What:* a plugin-initiated flush, deferred to a safe point.
- *When:* plugin request (SPEC-template reclaim).
- *Why:* `11709a7cc3` "qemu: expose tb_flush to plugins, drop redundant spec-mode flushes, broaden end_reset_fields coverage"; `b9ea45af68`.
- *Class:* (b). It exists to free the plugin's WP-minted templates ([mem:project_heap_runaway_solved.md], "spec-born reclaim").

**W23 — `qemu_plugin_translate_at` + `qemu_plugin_decode_only_nobuf`** (`cpu-exec.c:1038-~1120`; [hdr:2256-2301])
- *What:* translate and keep a block without executing it, firing every translation-time callback. It uses the same non-faulting fetch probe.
- *When:* a plugin exec callback, for a never-executed alternate block.
- *Reality:* static knowledge of code the frontend could fetch.
- *Why:* `9936716463` "accel/tcg: a block the guest has not reached, translated so its facts exist" (2026-09-16); [led:#200]. Consumer: never-executed alternate minting (`champsim_tracer.cc:4064-4100`, `alt_assemble_bb`).
- *Problems:*
  - The translation context is the current vCPU state, so it is wrong for a target in another mode ([hdr:2273-2276]).
  - It declines when the buffer is full.
- *Class:* (a) for "QEMU states facts about code it has not run". The intent relevance is that first-seen WP templates must be included [L2_DIRECTIONS:143].

**W24 — BQL held across every WP excursion, x86 only** (`cpu-exec.c:2580-2677`)
- *Why:* `b9ea45af68`.
- *Problems:* the comment itself records that both original reasons are paid off elsewhere (ticks refcount, `c1657092ce` TSC lock, the shutdown BQL drop). The hold "stays for now, and deliberately … it gets its own commit and its own A/B" (:2658-2664). It has an env A/B lever `CST_NO_BQLHOLD` (:2668-2671).
- *Class:* (b). It is residual.

**W25 — `qemu_plugin_paging_enabled` launch gate** (`get_plugin_state`'s `mmu_on`, [hdr:2386-2397])
- *What:* no WP at all while the guest MMU is off.
- *When:* WP launch.
- *Reality:* **deviates.** With the MMU off a real fetch never faults, so the budget alone bounds the WP (§3 case 4).
- *Why:* `763a94ac5b` ("without an MMU there is no instruction-fetch fault to stop a wrong-path branch into non-code, which would decode data as an endless no-branch run"). The previous rebuild re-instated it after dropping it caused bad_alloc ([commit 8ba1c29954]).
- *Class:* (b). It exists because an unbounded nop-slide grew host memory: the plugin's unsealed-BB accumulation, with the nop-slide cap at 2048 ([mem:project_heap_runaway_solved.md]).

**W26 — `qemu_plugin_vaddr_is_kernel`** ([hdr:2399-2419]; per-target `TCGCPUOps::vaddr_is_kernel`)
- *What:* a VA-range test, kernel half versus user half.
- *Consumers:* kernel-template dedup, and the WP `DOMAIN_CROSS` terminate (`champsim_tracer_wp.cc:575-606`, :2046).
- *Why:* `5f643f0915` "WP kernel-template dedup via a QEMU VA-domain hook" (2026-07-16).
- *Problems:* used as the domain-cross *stop*, it is a proxy for the MMU permission rule. It is **wrong on MIPS** (kernel may fetch kuseg) and on x86 without SMEP, and redundant elsewhere, because the fetch probe at the WP's mmu_idx already applies U/S, SMEP, PXN and S-cannot-exec-U (§1.1, §4.1). See F14.
- *Class:* (b) as a stop. As a template-sharing classifier it is a separate (a)-adjacent use.

**W27 — WP kick deferral** (`cpu-exec.c:961-982`, re-arm `:2809-2843`)
- *What:* clear `icount_decr.u16.high` on each WP dispatch so a host IRQ kick cannot truncate the walk, and reconstruct the kick at exit only if one was actually consumed.
- *Why:* `d977e4b2a5` "a kick reconstructed from standing flags is a kick nobody sent" (2026-08-19).
- *Reality:* the WP's content must not depend on host IRQ timing.
- *Class:* (b). It exists because the WP is run as real TCG dispatch under the live CPU loop's exit protocol (W3).

### 5B. Guest time and event evaluation

**T1 — CP instrumentation freeze** (`CPUState::plugin_vclock_depth`; `cpu_plugin_vclock_pause/_resume`, `cpu-exec.c:2850-2930`; `qemu_plugin_vclock_pause/_resume` [hdr:1809-1826])
- *What:* a nestable, value-only freeze. It takes one reference on a machine-wide refcounted freeze (`cpu_plugin_ticks_freeze`/`_thaw`) and never re-enables a clock that `vm_stop` owns.
- *When:* around plugin translation-time decode and per-TB emission. There is one plugin consumer (`VClockPauseGuard`, `champsim_tracer.cc:8342-8343`).
- *Reality:* instrument cost is not guest time.
- *Why:* `b9ea45af68` (2026-07-08); peer-thaw fix `e457f63b9a` "a clock one vcpu freezes is not a clock another may restart" (2026-08-12) [led:#98].
- *Problems:* [led:#122] is pending: "in-TB plugin callbacks are still charged to the guest clock" (per-insn and mem callbacks are outside any freeze). The freeze is machine-global (§3 case 8).
- *Class:* (a).

**T2 — WP whole-excursion freeze** (`plugin_spec_vtime_paused`; `cpu_plugin_spec_vtime_pause/_resume`, `cpu-exec.c:2466-2848`; [hdr:1785-1807])
- *What:* an idempotent, balanced freeze at the OUTER excursion boundary, so fault-skip re-entry cannot leak. The resume side is where the resync (T6), the icount thaw (T5), the slice restore (T10) and the kick re-arm (W27) run.
- *Why:* `9cd08d33aa` (2026-06-06).
- *Reality:* a WP takes zero guest time.
- *Problems:*
  - It is entangled with diagnostic apparatus: `#77` wprot, sdiff, tlbsave, clkeq/clkaudit, `CST_RUNTIMERS`, `cst_nofreeze` (cpu-exec.c:2483-2489, :2574-2579, :2753-2807); 17 `getenv("CST_…")` in `cpu-exec.c`.
  - RISC-V and MIPS interrupt-replay record resets live here (:2533-2571).
- *Class:* (a).

**T3 — `qemu_plugin_vclock_ns`, `qemu_plugin_icount_enabled`** ([hdr:1828-1844], [hdr:2506-2518]; `plugins/api-system.c`, `api-user.c`)
- *Why:* `946382786f` "cheaper unpaused paths, and wedges detected in a minute" (2026-07-31).
- *Consumers:* vclock_ns is used by the guest-progress detector (`champsim_tracer.cc:2593`, :2817). `icount_enabled` has **0 consumers**. [qm:195-198] says the plugin "warns at install" — that is stale. [hdr:2512-2514] says "should refrain from speculating under icount", which is stale after IcountFreeze (T5).
- *Class:* vclock_ns is (b): a stall-detector input (backstop and ceiling). icount_enabled is unused.

**T4 — processing stall** (`qemu_clock_plugin_stall_set`, `util/qemu-timer.c:196-~300`; `cpu_plugin_spec_ticks_freeze/_thaw`, `system/cpu-timers.c:288-319`)
- *What:* while the WP bracket is open, `QEMU_CLOCK_VIRTUAL` reports no deadline and runs no callback. Timers stay armed, and are evaluated once after the thaw. Dekker handoff with the main loop [qm:785-832].
- *When:* WP bracket only. It was measured red on the CP window [qm:807-815].
- *Reality:* "there is no legal position here for an event derived from guest time" (cpu-exec.c:2492-2496).
- *Why:* `e33fdc7e58` "util/qemu-timer: a clock whose value is fixed is not a clock that has stopped" (2026-08-15).
- *Class:* (a). It is what makes T6's "re-deliver" obligation unnecessary.

**T5 — IcountFreeze** (`icount_plugin_freeze/_thaw`, `accel/tcg/icount-common.c:528`)
- *What:* checkpoint and restore the per-vCPU and global icount across the WP.
- *Why:* `800106129c` "freeze the instruction counter across speculation too" (2026-07-25): "a wrong-path excursion advanced guest time in direct proportion to its speculation depth — measured at 11-27x".
- *Problems:* the previous rebuild adjudicated the original's `-icount` slice coupling to be a bug ([led:#504], [led:#507]; R-1016-C). Its own fix `ade04795e1` was defective ("leaks WP into GUEST TIME", [led:#507]). Neither is on golden.
- *Class:* (a).

**T6 — `TCGCPUOps::spec_clock_resync`** (`include/accel/tcg/cpu-ops.h:151-189`; x86 `target/i386/tcg/tcg-cpu.c:312-402`; arm `target/arm/cpu.c:2839-2881` + `arm_cpu_plugin_resync_timers`; riscv `target/riscv/tcg/tcg-cpu.c:242-285`; mips `target/mips/cpu.c:698-738`)
- *What:* at the end of both freezes, re-derive every clock, re-arm every host QEMUTimer from the restored compare registers, and re-derive the IRQ line. This is unconditional.
- *Why:* `dba5b90256` "one per-target hook resynchronises every guest clock after speculation" (2026-07-25). It replaced "three per-ISA point patches behind an event-driven 'dirty' gate" [qm:871-876].
- *Problems:* **golden bug, fixed only in the previous rebuild.** The MIPS unconditional re-arm through `cpu_mips_timer_update` re-phases every timer interrupt by up to one count period. On the CP of a wp=1 run, that diverges from wp=0 after 2.0e9 instructions ([commit a53b5951c0], NOT on champsim-trace).
- *Class:* (b). It exists because rollback (W1) rewinds compare and pending registers underneath host QEMUTimers that do not rewind. Reconciliation is a repair of the memcpy-rollback model.

**T6x — x86 TSC locked to the virtual clock** (`cpu_plugin_tsc_lock_to_vclock`, `system/cpu-timers.c`)
- *What:* make `cpu_get_ticks()` an affine function of `cpu_get_clock()` after a 0.2 s measurement, so one freeze stops both [qm:886-929].
- *Why:* `c1657092ce` "a counter and a clock on two oscillators cannot be frozen together" (2026-08-13) [led:#110].
- *Upstream?* the two-oscillator split is upstream design. It only becomes a defect under freeze.
- *Class:* (a). Zero time requires one time base.

**T7 — MIPS GIC `gic_vptimer_update` clamp** (`hw/timer/mips_gictimer.c`)
- *Why:* `964fbeb09a` "hw/timer/mips_gictimer: a timer that re-arms at now never lets go" (2026-08-10); `2bb3b88946` "the same clamp, in the device that copied it".
- *Upstream?* **yes**: "the guest programming that triggers it is legal" [qm:959-962].
- *Problems:* it only bites with a frozen clock.
- *Class:* (c). It was made fatal by the fork's freeze.

**T8 — `timerlist_run_timers` no-progress bound, per-pass ceiling, `armed_by`** (`util/qemu-timer.c`; `include/qemu/timer.h`; `tests/unit/test-timer-rearm-bound.c`)
- *Why:* `4f01146454` "a rule enforced in one device is not enforced"; `78cec2d8b6`; `ae3255a211`; `df63f5ddde`; `5a5d5d8ef4` (2026-08-10/11).
- *Upstream?* a defensive upstream fix.
- *Problems:* [qm:1039-1041]: "Deferral buys the diagnosis … only repairing the device buys the guest". It is a **backstop**.
- *Class:* (c), diagnostic.

**T9 — RISC-V itrigger** (`target/riscv/debug.c`; `tests/tcg/riscv64/itrigger-priv.S`)
- *Why:* `346910c7c5` "an instruction count is not a nanosecond, and a timer read it as one"; `aad4c7800d` "a one-bit enable and a two-bit privilege level are not comparable" (2026-08-11).
- *Upstream?* **yes**, four defects [qm:1053-1131].
- *Class:* (c).

**T10 — Event-evaluation agency** (`util/vclock-agency.c`, `include/qemu/vclock-agency.h`, `include/qemu/cst_bqslice.h`, `util/cst_bqslice.c`; slice breakout in `cpu-exec.c`; exclusion in `util/qemu-timer.c` and `system/cpu-timers.c`; halt rule in `system/cpus.c` and `accel/tcg/tcg-accel-ops-rr.c`/`-mttcg.c`; armed at the plugin-loader edge, `plugins/loader.c`)
- *What:* while a plugin instruments in system mode:
  - the vCPU class is the sole consumer of VIRTUAL deadlines at slice breakouts;
  - every TB bills `icount_decr.u16.low`;
  - each WP dispatch gets its own full quantum, and the CP's quantum is saved and restored.
- *Reality:* "A real core has no such second agent: it is the sole, synchronous evaluator of its own pending events" [qm:1165-1169].
- *Why:* `34e55de9fc` "the vCPU class becomes the sole consumer of VIRTUAL deadlines while a plugin instruments" (2026-08-20); discharged #106 [led:#106].
- *Problems:* it carries 5 tripwire counters, an override `CST_BUDGET_QUANTUM`, and a "witness" slot that "nothing … consumes" [qm:1224-1230]. Its header calls it "icount's deadline-consumption discipline WITHOUT icount's timekeeping" (vclock-agency.h:18-20).
- *Class:* (b) in origin, because it removes a race the nested-WP structure exposes. The stated reality argument is (a). **Fact for the designer:** `-icount` already provides synchronous, in-vCPU deadline evaluation and time = f(retired instructions). Under it, CP instrumentation needs no value freeze, and the WP needs only T5. Its costs are round-robin TCG (no MTTCG) and the coupling the previous rebuild adjudicated ([led:#507]).

**T11 — deterministic user-mode ticks** (`CPUState::plugin_det_ticks`, `cpu_plugin_user_det_ticks`, `accel/tcg/cpu-exec-common.c`; x86 `cpu_get_tsc`, `linux-user/i386/cpu_loop.c`; arm `gt_virt_cnt_read`/`cycles_get_count`, `target/arm/helper.c`; riscv `user_counter_ticks`, `target/riscv/csr.c`)
- *Why:* `e693a93374` "a deterministic, host-independent user-mode cycle/time tick" (2026-10-29) [mem:project_wp_rdtsc_nondeterminism.md].
- *Reality:* a user-mode program has no guest clock; the host oscillator is outside the trace.
- *Class:* (a) for §3.9. Gated on `qemu_plugin_any_loaded()`.

**T12 — RTC on the virtual clock under plugins** (`rtc_adopt_vm_clock_for_plugin`, `system/rtc.c`, called from `system/vl.c`; `hw/rtc/mc146818rtc.c`)
- *Why:* `de9a3c59ce` "the board that has no mc146818 kept its rtc on host time" (2026-08-13).
- *Class:* (a). Every guest clock must freeze together.

**T13 — interrupt replay across rollback**
- *What:*
  - Arm carries `irq_line_state` across the restore.
  - RISC-V `riscv_cpu_update_mip` logs the external delta and replays it.
  - MIPS `cpu_mips_irq_request` records set/clear masks past `end_reset_fields` (`hw/mips/mips_int.c`) [qm:1133-1160]. The records are reset at excursion open (cpu-exec.c:2533-2571).
- *Why:* `76a7eca0bd` "target/riscv: replay the interrupts a wrong-path rollback would swallow" (2026-07-25); `44ade24280` "target/mips: a device raise the excursion rewinds is a raise still owed to the guest" (2026-08-20). The latent gap in [mem:project_smp_attribution_followups.md] item 4 is closed by these two.
- *Class:* (b). It exists because W1's memcpy rollback rewinds device-written pending bits.

### 5C. System-mode context and path events

**S1 — `TCGCPUOps::get_plugin_state` + `get_priv_level/get_addr_space_id/paging_enabled`** (per target: `target/i386/tcg/tcg-cpu.c`, `target/arm/cpu.c`, `target/riscv/tcg/tcg-cpu.c`, `target/mips/cpu.c`; [qm:316-339])
- *When:* any call from a vCPU, and the event-instant stamps.
- *Reality:* the privilege level and the address-space register are what the hardware uses.
- *Why:* `763a94ac5b`.
- *Problems:* introduced for ASID **pinning** (superseded, [I:§4a]). Today the ASID is a **label** for `(thread_id, asid)` on every record [I:§3.6], with 17 plugin uses. MIPS reports an 8-bit EntryHi.ASID label, which recycles ([mem:project_kernel_asid_semantics.md]).
- *Class:* (a).

**S2 — ASID-write events + `qemu_plugin_register_asid_write_cb`** (producers: `cpu_x86_update_cr3`, arm `vmsa_ttbr_write`, riscv `write_satp`, mips EntryHi and `mips_htw_inputs_committed`; [qm:74-85], [qm:363-374])
- *When:* the architectural commit, suppressed on the WP.
- *Reality:* every OS switches address space through this privileged write.
- *Why:* KEXC wave 2026-07-09 ([mem:project_kernel_asid_semantics.md]). The callback fires even with the event queue off, for the fast-forward countdown.
- *Consumers:* the content-at-vaddr gate refresh: "At every committed address-space change the tracer re-reads" [I:§3.6].
- *Class:* (a). The callback form is the right shape for an event (synchronous, at the instant).

**S3 — guest-thread identity: `get_thread_ptr`, `thread_ptr_tracks_current`, `set_current_task_offset`** ([hdr:2421-2504]; `TCGCPUOps::get_plugin_thread_ptr` / `plugin_thread_ptr_tracks_current`)
- *Why:*
  - `740b8e446f` (2026-07-11), originally for "physical-page process identity for narrow-ASID system pins" — a superseded identity model, repurposed;
  - `a632827d20` "report whether the thread pointer names the current task in-kernel" (2026-07-25);
  - `dce04fe6e9` "x86-64 kernel threads get their own identity" (2026-07-31, `curtask_off=`).
- *Reality:* the kernel's per-thread pointer is the only architectural thread identity.
- *Problems:*
  - x86-64 needs a per-image link-time offset passed by the user.
  - RISC-V M-mode and H-ext answer no.
  - [mem:project_smp_attribution_followups.md] 1b: the SMP interrupt-depth feature is "silently inert" (owner unsighted).
- *Class:* (a).

**S4 — synchronous fault stack** (`CPUState::plugin_fault_stack/depth`, `cpu_plugin_fault_push/pop`; producers `target/arm/helper.c`, `target/i386/tcg/seg_helper.c`, `target/riscv/cpu_helper.c`, `target/mips/tcg/system/tlb_helper.c`; `qemu_plugin_fault_depth`)
- *What:* push the resume PC on a *re-executing* fault. Pop only when the exception-return target equals the top frame. This is suppressed on the WP [qm:612-628].
- *Why:* `b9ea45af68` (2026-07-08) [mem:project_sysmode_fault_merge_robust.md].
- *Reality:* re-executing faults nest LIFO.
- *Problems:* pop requires an exact PC match. A handler that resumes elsewhere — an exception-table fixup, or a signal-frame redirect — never pops. No receipt measures that case.
- *Class:* (a).

**S5 — async-interrupt window** (`plugin_in_async_int`, `plugin_async_departure_pc` plus the thread pointer and root recorded at departure; cleared in `cpu_exec_loop` on return to the departure PC in the departed context; `qemu_plugin_in_async_int/_async_int_reset`)
- *Why:* `9cd08d33aa` (2026-06-06) [mem:project_async_interrupt_exclusion.md].
- *Reality:* async interrupts are environment noise [I:§3.6].
- *Problems:*
  - It needs a manual reset for abandoned windows [qm:99-104].
  - It compares an address-space **root** at the re-fetch to discriminate twin processes [qm:640-645]. That is a root equality used as a discriminator, adjacent to the superseded identity model.
- *Class:* (a). The reset API is (b).

**S6 — ordered path-event queue** (`CPUState::plugin_evq`, `cpu_plugin_evq_push` in `plugins/core.c`, `qemu_plugin_cpu_events_set/drain/pending_slot/stats`, `CPU_PLUGIN_EVQ_STRUCTURAL_MAX`)
- *When:* produced at the instant; consumed at the next TB entry.
- *Why:* `b9ea45af68`. `pending_slot` came in via `d6c3e9fef5`, titled "BASE IMPORT (not authored here): in-flight pidprim identity arc" (2026-08-06); [hdr:170-179].
- *Problems:* the queue's bound depends on the plugin placing a JIT drain at every TB entry [qm:53-67]. `stats` exists to witness it.
- *Class:* event production is (a). The **queue + pending_slot + stats** shape is (b): it exists because the consumer is a heavy, gated, TB-entry callback rather than a callback at the event.

**S7 — `qemu_plugin_async_run_on_vcpu`**
- *What:* run on a specific vCPU's thread at its next safe point.
- *Why:* `b6a76f51cc` "the marker follows the process — content replaces every identity" (2026-08-21).
- *Consumer:* the content-gate refresh must read memory through *that* vCPU's address space.
- *Class:* (a).

**S8 — `qemu_plugin_current_vcpu_index`**
- *Why:* `820ee716af` "a vcpu borrowed to carry a shutdown is not the vcpu that caused it" (2026-08-11).
- *Class:* (a), lifecycle-adjacent.

**S9 — no `CF_PCREL` under plugins** (`tcg_cflags_set_pcrel`, `accel/tcg/cpu-exec-common.c`; callers i386, arm, riscv)
- *Why:* `968348d80a` "a plugin's instruction record needs the virtual pc in the TB identity" (2026-09-23) [qm:483-504].
- *Reality:* an instruction's vaddr is the executing mapping's.
- *Upstream?* it is a latent upstream plugin-API defect: every plugin's insn vaddr is wrong under CF_PCREL.
- *Class:* (c)/(a).

**S10 — MIPS HTW debug translation** (`mips_htw_translate_debug`, `target/mips/system/physaddr.c:232-257`; `page_table_walk` split in `tlb_helper.c`; `mips_htw_inputs_committed` ASID-write producer)
- *Why:* `51ecd23f90`, `3282e2983c` "a debug read sees what the walker would refill, at the moment the walker can" (2026-10-18).
- *Upstream?* a debug-read defect on HTW cores.
- *Class:* (c)/(a). It is needed by the content gate. Relevant to Q1: it is already a side-effect-free walk.

**S11 — AArch64 PAN skipped for `in_debug`** (`target/arm/ptw.c` `get_S1prot`); **RISC-V SUM skipped for `is_debug`** (`cpu_helper.c:1679-1687`)
- *Why:* `1ea6a3af21` "a debug read is not an architectural access, so PAN must not stop it" (2026-09-16), with the measured truncation [qm:1734-1761].
- *Upstream?* **yes**.
- *Class:* (c).

**S12 — devio** (`qemu_plugin_register_devio_cb`; `block/block-backend.c`; `hw/virtio/virtio.c` doorbell; `stubs/plugin-devio.c`)
- *What:* block I/O issue and complete records, attributed to the kicking vCPU's `(thread, asid)` through a per-vCPU FIFO [qm:298-312].
- *Why:* `ec81b90ca8`, `88d9b7e526` (2026-07-16).
- *Reality:* a device request is caused by a guest store (the doorbell) in a thread.
- *Problems:* the version-13 INSERTED argument trap [hdr:129-142].
- *Class:* (a) for a devio feature. Note: the intent (§0, §3) does not name disk-I/O records. This is a capability to account for in the design (§6.3).

**S13 — never-split code sequences** (`plugins/core.c` pattern store; `accel/tcg/translator.c` continue-through and retreat ring; `TranslatorOps::nosplit_checkpoint/_retreat`; i386 `nosplit_extend` in `advance_pc`, `target/i386/tcg/translate.c:2084-2107`; `gen_tb_end` billing)
- *When:* translation, at a clean TB end.
- *Reality:* none at the hardware level. This is instrument-side: it guarantees a marker is visible in one TB.
- *Why:* `b6a76f51cc` (2026-08-21), the maintainer's latch reduction ([mem:project_latch_reduction.md]: "Base QEMU translator NEVER splits a magic sequence").
- *Problems:*
  - the RETREAT is "maintainer-vetoable" [qm:546];
  - the icount under-billing [qm:595-601];
  - a gdb single-step steps over a whole sequence.
- *Class:* (b) in mechanism, (a) in purpose. It exists because detection is done "in the bytes, at translation time, from one TB" [qm:509-512].

**S14 — `qemu_plugin_in_spec_mode`** — see W4. Consumers: the marker callbacks.

**S15 — MIPS MT `evp_owner` + `MIPS_MVP_DEBUG`** (`target/mips/cpu.h`, `internal.h`, `cpu.c`, `cpu-defs.c.inc`, `tcg/system/cp0_helper.c`, `system/machine.c`; `system/cp0.c`)
- *Why:* `bf7a505c97` "the vpe that disabled the processor is the one vpe it does not disable"; `94c44adaa2` (instrument) (2026-08-13).
- *Upstream?* **yes**: it reproduces "on a stock build with no plugin loaded", 30/40 boots [qm:2554-2557].
- *Problems:* 3 of 320 boots still stop, by a different, unclosed mechanism [qm:2616-2621].
- *Class:* (c). The instrument is diagnostic.

### 5D. Lifecycle

**L1 — `qemu_plugin_register_vm_shutdown_cb`** (`plugins/core.c`, `plugins/system.c`, `system/runstate.c`; `in_guest_insn`, `QEMU_PLUGIN_VCPU_UNNAMED/NONE`; `tests/plugin-shutdown/`)
- *When:*
  - Guest poweroff is queued to the requesting vCPU's next TB boundary, with the BQL dropped around the callback.
  - A host signal is marshalled to every live vCPU; first wins; unbounded wait [qm:2331-2400].
- *Reality:* the machine ends while still readable.
- *Why:*
  - `bdaf5a7f13` "plugins: a machine that shuts down closes its trace" (2026-08-01): before it, poweroff "aborts in plugin_cpu_state on a null current_cpu and writes no trace at all";
  - `d48cf66587` (in_guest_insn); `820ee716af`;
  - BQL AB/BA fixes `13c24d8c4e`, `9769e43f2b`, `27dd82583e` [led:#78].
- *Problems:*
  - Three signature/semantics changes forced version gates [qm:2291-2317].
  - `in_guest_insn` is *inferred* from current_cpu+BQL [qm:2436-2458].
- *Class:* (a). §3.7 requires that a run can end.

**L2 — `qemu_plugin_register_vm_reset_cb`** (`qemu_plugin_vm_reset_wait_placed`)
- *Why:* `a59c043d7a` "plugins: a machine reset is a teardown a plugin must be told about" (2026-08-12): "a marker window that survived a guest reboot -f and 2.04e9 post-marker instructions" [led:#84].
- *Class:* (a).

**L3 — per-entry-point version gates** (`plugins/loader.c` `plugin_note_declared_version`; gates at `spec_mode_begin` v6, `devio` v13, `vm_shutdown` v21; [hdr:260-266])
- *Class:* (b). These gates exist only because signatures changed without a version bump. A clean interface would not carry them.

**L4 — user-mode determinism pins**
- *What:*
  - `-pid`/`QEMU_PID` vpid bijection (`linux-user/main.c`, `syscall.c`, `elfload.c`, `user-internals.h`);
  - `getrandom` from `-seed` (`util/guest-random.c`, `include/qemu/guest-random.h`);
  - non-fixed mmap placed by `mmap_find_vma` (`linux-user/mmap.c`);
  - `do_fork` stack fallback.
- *Why:*
  - `07fb07507f` "linux-user: pin the pid and the getrandom stream so a trace can be taken twice" (2026-08-12);
  - `89ef914bae` "linux-user: every guest's non-fixed map is placed by QEMU, not by host mmap order" (2026-10-28) [mem:project_user_stack_placement_race.md];
  - `1a87be9109` "a thread stack the host library will not place a thread in is a preference, not a size" (2026-08-11).
- *Upstream?* the `do_fork` fallback is (c). mmap placement restores pre-`ad87d26e6b` upstream behaviour [qm:2876-2879]. The pid/random pins are (a) for §3.9.
- *Class:* (a) for §3.9; (c) for `do_fork`.

### 5E. Reconciling the three inventory sources

**In the header with no `qemu_modifications.rst` entry (or only a passing one):**
- `qemu_plugin_exec_inline_insn` — 0 consumers;
- `qemu_plugin_write_register` — 0 consumers;
- `qemu_plugin_spec_mem_faulted_take`;
- `qemu_plugin_spec_clear_exception`;
- `qemu_plugin_translate_at`;
- `qemu_plugin_decode_only_nobuf`;
- `qemu_plugin_cond_branch_taken/_pc`.

**Documented, but the doc is stale:**
- [qm:16] still says `QEMU_PLUGIN_VERSION = 12`; the header has 25 ([hdr:271]).
- [qm:195-198] says the plugin warns on `-icount`; there are 0 consumers.
- [qm:2892-2896] says the build has "the right Capstone dependency", which contradicts `CLAUDE.md`.

**In the diff stat, in my scope, documented only as a mechanism and not as a file list:**
- the `CST_*` diagnostic apparatus in `accel/tcg/cpu-exec.c` (wprot, sdiff, tlbsave, clkeq, clkaudit, clkprobe, fetchgate diag at :893-930, specescape diag at :3357-3363).

**In the diff stat, out of my scope (the data-path family):**
- `accel/tcg/insn-dataflow.c`, `oracle.c`, the `*.decode` trees, `translate*.c` dataflow notes, `tcg-op-gvec.c`, `scripts/*`, `tests/oracle/*`, `gdbstub` `gdb_write_register`, `gdb-xml/mips*`, `configs/targets/mips*.mak`, and the one-line additions to `target/*/cpu.h`.

---

## 6. EVIDENCE

### 6.1 Lessons (hard truths, with the WHY)

1. **Containment must be total and structural, never enumerated per store path.** The softmmu inline fast path wrote WP stores straight to kernel RAM for months, while every probe looked clean, because those stores "never REACHED do_st" ([mem:project_sysmode_wp_storm_eliminations.md]; 86b593fac2).
2. **The usual cause of a leak is a clock, a device, or an unenumerated register — not the TLB.** Maintainer, 2026-08-13 ([mem:feedback_wp_leak_priors.md]):

   > "I honestly don't think it's the tlb … Previously, this has been clock sync issues over and over, either registers you weren't considering or DEVICES that held state."

   The design must make rollback whole-state by construction.
3. **Freezing a clock's value is not freezing time.** Processing must stop too, but only on the WP: on the CP the stall was measured red (e33fdc7e58; [qm:807-815]).
4. **Two oscillators cannot be frozen together** (c1657092ce). Zero time requires one time base.
5. **Reconcile unconditionally — but a reconcile that re-derives a deadline relative to "now" re-phases it.** This is the MIPS case (a53b5951c0). The second half is a lesson golden never learned.
6. **`-icount` hides WP clock desync** while charging WP instructions to guest time (800106129c).
7. **A frozen clock turns latent re-arm-at-now device bugs into hangs** (964fbeb09a, 4f01146454). Those are upstream bugs to fix at source.
8. **WP back-end faults continue; only front-end fetch faults stop** ([mem:project_wp_fault_continue_policy.md], 2026-07-12). Syscalls fall through (ruling of 2026-09-25).
9. **A host-buffer cut must never be reported as an unfetchable guest target** (d6025b6f74).
10. **atexit cannot close a system trace** ([qm:2319-2329]). Teardown is architecturally invisible ([mem:project_termination_design.md]).
11. **Callbacks dispatched under the BQL deadlock against WP excursions that take the BQL** (13c24d8c4e; cpu-exec.c:2602-2623).
12. **Thread identity must be re-read at kernel privilege where the register names `current`**, or kernel work braids across vCPUs (a632827d20; [mem:project_smp_attribution_followups.md]).
13. **Debug reads must not apply PAN or SUM**, or the content gate latches off silently: 19 of 384 instructions recorded, yet the trace "closed cleanly on END" [qm:1738-1742].

### 6.2 Failures (golden bugs and previous-rebuild corrections) with status in golden

| # | Failure | Status in golden (`champsim-trace`) |
|---|---|---|
| F1 | **A WP instruction fetch from an absent, non-executable or unbacked page is served placeholder bytes, which are decoded and executed (system mode).** Path: `translator_ld` page 2 → `get_page_addr_code_hostp` returns −1 under spec (`cputlb.c:1696-1710`, `:1955-1966`) → `translator_ldub` → `cpu_ldub_code` → `do_ld1_mmu(MMU_INST_FETCH)` → `mmu_lookup1` `TLB_SPEC_ABSENT` (`cputlb.c:2077-2092`) → `do_ld_1` placeholder (`:2829-2843`). The same happens through the `TLB_MMIO` branch for a valid translation to unbacked RAM. `plugins/api.c:1785-1790` admits "an instruction FETCH raises it with no memory callback behind it". Measured by the previous rebuild at "60.8% of the x86 wp16 dictionary, 3.04 M templates every byte of which is the placeholder" | **NOT FIXED in golden.** Fixed only in the previous rebuild, `9b55be35aa` (2026-10-15), not an ancestor of champsim-trace; [led:#506]. Its body says: "The same branches exist in the original; they are latent there because the original never traces a boot window." I re-traced the code path on the golden tree for this dossier and it is still present. The straddle-into-absent-page-2 arm is not boot-specific |
| F2 | CF_FORCE_SLOW ignored under softmmu, so WP stores hit real RAM | fixed `86b593fac2` (2026-06-04) |
| F3 | WP atomics bypass the sandbox; a capped pool falls through to the real pointer | fixed `1204246742`, `56b89345b2`; contract comment fixed `74ac19eb61` |
| F4 | `tb_flush` mid-walk clobbers the CP TB (JIT SIGSEGV) | fixed `23e2456ec9` |
| F5 | Code-buffer exhaustion reported as an unfetchable target | fixed `d6025b6f74`. The host cut itself remains, as a "must be 0" counter |
| F6 | Page spinlock and `gen_tb` leak on a translation-time WP fault (100% utime freeze) | fixed (cpu-exec.c:1016-1031); `3cf3af787d` for user mode |
| F7 | Kick reconstructed from standing flags, a fabricated kick every excursion | fixed `d977e4b2a5` |
| F8 | A peer's CP window restarts the clock mid-excursion | fixed `e457f63b9a` [led:#98] |
| F9 | TSC versus virtual clock drift | fixed `c1657092ce` [led:#110] |
| F10 | `-icount` advances guest time per WP instruction (11–27x) | fixed `800106129c`. The `-icount` slice coupling was adjudicated a bug by the previous rebuild (R-1016-C, [led:#507]); its fix `ade04795e1` was defective and is not in golden. **Open in golden** |
| F11 | MIPS unconditional timer resync re-phases the guest's timer interrupts, so the CP diverges with WP on | **NOT FIXED in golden**; fixed in the previous rebuild `a53b5951c0` (2026-10-14), not on champsim-trace |
| F12 | Spec reserve cannot hold a window's walks under chaining (299 truncations a run) | **NOT FIXED in golden**; previous rebuild `097da13ee7` (not on champsim-trace) [led:#504] |
| F13 | WP FRSTOR wrap asserts (rc=134) instead of taking the slow path | **NOT FIXED in golden**; previous rebuild `3f8b044eb7` (not on champsim-trace) [led:#491] |
| F14 | `DOMAIN_CROSS` stops a WP on a VA-range domain change (`vaddr_is_kernel`), not on the real fetch permission. This contradicts §3.6 "same MMU rules": wrong for MIPS kernel→kuseg and x86 without SMEP | not fixed; no receipt of adjudication found ([led:#56] lists DOMAIN_CROSS as intended) |
| F15 | No WP while paging is off (`paging_enabled` gate), whereas reality continues to budget | golden behaviour. The previous rebuild re-instated it (`8ba1c29954`, not on golden) after bad_alloc |
| F16 | Soft store budget, nop-slide cap (2048), poison and no-progress stops, and the reserve-exhausted cut are host or plugin stops outside the three reasons | golden behaviour (`champsim_tracer_wp.cc:167-176`, :483-607, :791-803) |
| F17 | MOPS WP size clamped to 256 B, which truncates the WP footprint | golden behaviour (`12e6f61f33`) |
| F18 | aarch64 no-icount system stall, 19% of cells | recorded OPEN 2026-07-25 ([mem:project_smp_attribution_followups.md] item 3). No closing receipt found in my sources. #106 (x86) closed by `34e55de9fc` |
| F19 | In-TB plugin callbacks are charged to guest time | OPEN [led:#122] |
| F20 | Shutdown aborts (null current_cpu); reset never seen; AB/BA deadlocks | fixed `bdaf5a7f13`, `a59c043d7a`, `13c24d8c4e` and following |
| F21 | Kernel thread identity stale (read only at user privilege) | fixed `a632827d20`, `dce04fe6e9` |
| F22 | PAN blocks the debug read, so the gate latches off | fixed `1ea6a3af21` |
| F23 | CF_PCREL reports another mapping's vaddrs | fixed `968348d80a` |

### 6.3 Capabilities the design must account for (kept, reshaped, or dropped with a reason)

| Capability | What / why | Receipt |
|---|---|---|
| Contained WP execution by QEMU itself | the WP is QEMU's execution of the alternate direction, never re-derived | W3/W4, [I:§3.1] |
| WP data fault continues with a declared-synthetic value | §3.5, §4.7 | W12, `qemu_plugin_spec_mem_faulted_take` |
| WP syscall and exception fall-through | maintainer ruling 2026-09-25 | W13, W16 |
| WP and CP zero guest time, all four ISAs, `-icount` too | §3.8 | T1–T6, T6x, T11–T13 |
| Deterministic user ticks; pid, getrandom and mmap pins | §3.9 | T11, L4 |
| Privilege, ASID label, paging bit | `(thread_id, asid)` and the SYSTEM bit | S1 |
| ASID-write event and callback | content-at-vaddr refresh | S2, S7, S10 |
| Guest-thread identity at every privilege | §3.6 | S3 |
| Fault depth and async exclusion | §3.6 | S4–S6 |
| Correct vaddrs under shared code | CF_PCREL off | S9 |
| Marker never split across TBs | marker detection in one TB | S13 |
| Never-executed block translation | first-seen WP and alternate templates | W23 |
| Shutdown and reset close routes | §3.7 | L1, L2 |
| Disk I/O records (`devio=1`) | owner-attributed block I/O | S12. Not named by Layer 1; the design must keep or drop it explicitly |
| Upstream defect fixes | must survive any reshape. Report them as bugs with a fix path (CLAUDE.md) | W10u, W11, T7, T8, T9, S11, S15, `do_fork` |

---

## 7. UNNECESSARY COMPLEXITY (exists only to compensate; candidates not to carry)

Each item names what it compensates for, and the receipt.

1. **The nested-in-callback WP.** The WP runs as a real TCG dispatch nested inside the CP TB's `vcpu_tb_exec` (W3). Directly downstream of that placement:
   - the spec code reserve, owed flush and two counters (W21);
   - `tcg_ctx_drop_gen_tb` cleanup;
   - kick deferral and re-arm (W27);
   - slice-budget save, own-quantum and restore (T10, cpu-exec.c:983-1004);
   - the x86 BQL hold (W24);
   - `RETRY_SESSION` on flush (`champsim_tracer_wp.cc:171`, :712-718).
2. **memcpy-prefix rollback.** Rollback is a memcpy of `CPUArchState` up to `end_reset_fields` (W1). It generates:
   - the past-marker writer gates (W18);
   - the interrupt-replay records (T13);
   - the unconditional per-target clock resync (T6), which itself caused F11;
   - [led:#27].

   Each is a hand-enumerated patch for state the snapshot does not cover.
3. **TLB-based fetch probe plus TLB-filling data path.** These create side-effect TLB installs. Hence:
   - the spec TLB log and selective invalidation;
   - victim-promotion denial;
   - large-page save (W9);
   - and, in TLB_FORCE_SLOW builds, a full flush per excursion (W8).
4. **Two containment routings** (W7 and W8), plus a capability gate and `_exit(1)`. §4.2 lists the facts.
5. **Plugin-side WP stops that stand in for the missing fetch-fault answer**, or for host-memory limits:
   - `DOMAIN_CROSS` via a VA-range test;
   - the paging-off launch gate;
   - the nop-slide cap;
   - the soft store budget;
   - the MOPS 256 B clamp;
   - poison and no-progress bails (F14–F17).
6. **Exception longjmp out of a whole TB, followed by plugin reconstruction** of which instruction faulted:
   - `spec_clear_exception`;
   - DIRECT and POST-COMPLETION match logic;
   - re-dispatch at PC+len (W13, 914d452978).
7. **Event queue, pending scoreboard slot and stats witness** (S6). These exist because events are consumed at the next TB entry by a gated heavy callback, not at the event. `cond_branch_taken/_pc` is the same "latched last value plus compare the PC" shape (§4.3).
8. **Signature-change version gates** (L3), and `CF_FORCE_SLOW`-era docs claims (§5E).
9. **Diagnostic apparatus compiled into base QEMU's hot paths:**
   - 17 `getenv("CST_…")` levers in `accel/tcg/cpu-exec.c` (#77 wprot, sdiff, tlbsave, clkeq, clkaudit, clkprobe, `CST_NO_BQLHOLD`, `CST_RUNTIMERS`, `CST_WP_FULLFLUSH` in cputlb-adjacent code, fetchgate and specescape diags);
   - the agency's 5 tripwires and its unconsumed witness slot (T10);
   - `MIPS_MVP_DEBUG` (S15).

   They are instruments of past hunts, not mechanisms.
10. **Unused API:** `exec_inline_insn`, `write_register`, `icount_enabled` (0 consumers).

---

## 8. Constraints the design must satisfy (derived; not a block structure)

1. Stop reasons 2 and 3 must be answered by an instrument query that is explicitly not the softmmu TLB and not the TB cache:
   - user mode: the process's PROT_EXEC map;
   - system mode: a side-effect-free walk for instruction fetch, at the WP's regime.

   It must cover **every byte fetched**, including page 2 of a straddler. MIPS non-HTW cores answer from the architectural TLB, and the design states why that is the real mapping state.
2. **A fetch that would fault produces no instruction.** Placeholder bytes are never instruction bytes (F1).
3. **No WP stop for a host or instrument reason.** Where QEMU cannot continue — code buffer, sandbox cap, an unbounded helper loop — the interface changes; the trace does not truncate silently. A forced instrument stop must be declared on the wire as such.
4. WP containment is whole-state by construction:
   - memory;
   - atomics;
   - devices;
   - every clock and armed deadline at the **same phase**;
   - interrupt lines;
   - TLB effects on the CP;
   - state past any snapshot boundary.
5. Guest time:
   - one time base;
   - processing stalled during the WP;
   - CP instrumentation cost excluded, including in-TB callbacks ([led:#122]);
   - `-icount` handled;
   - SMP semantics of a machine-global freeze stated.
6. Context facts are delivered at their instant, with asid, priv and thread pointer as of that instant. Whether that is by callback or by queue is the designer's choice. If it is a queue, the bound must not depend on plugin gating.
7. Upstream defect fixes (§6.3) are kept and reported as upstream bugs with a fix path.
