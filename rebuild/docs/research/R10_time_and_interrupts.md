# R10 — Guest time, timers and interrupts across a wrong-path excursion (system mode, four ISAs)

*Layer 2 research dossier. Reality first, then intent, then correctness, then the instrument, then the
history as evidence. The existing tracer appears only as evidence. This dossier states constraints. It
does not propose a block structure.*

**Tree check.** `cd /mnt/md0/QEMU/qemu && test -d contrib/plugins/champsim_tracer && git rev-parse
--abbrev-ref HEAD` printed `tracer-rebuild`. `git diff --stat champsim-trace tracer-rebuild -- accel
util system target hw include plugins` is empty, so every QEMU `file:line` below holds in both the
working tree and the golden tree.

**The maintainer's statements on this area, verbatim (2026-11-02, from the brief):**
> "Interrupts are incredibly important, they were the cause of the entire livelock arc. It is
> incredibly important they are managed properly. The simpler the interface, the less likely complex
> issues arise and the less likely for interrupts to be mismanaged."

> On 01 §3.8's "resynchronised": "This is referring to the fact that the timers must be synced to the
> architectural registers. Previous implementations failed to freeze all state, it instead rolled back
> all the timers to the entry-point time and then synchronized the state to that time where values
> weren't captured. ... a simpler shape is probably warranted (but this took FOREVER to resolve in
> system mode, so be careful with understanding WHAT actually matters and doesn't regarding timers)."

**Earlier standing rulings that bind this area**, verbatim with receipts:
- D4, 2026-08-13 (quoted in `git:ade04795e1`): "The wrong-path returns should be rolling the clock
  BACKWARDS to when it began on return. NO TIME SHOULD BE PROGRESSING ON WRONGPATH. Any ruling that
  blames wp execution time as a immutable defect is WRONG, we should be able to spend as much time in a
  wrong-path as we want, and it should cause NO issues."
- 2026-08-12 [memory `feedback_time_is_never_the_cause.md`]: "there is no mechanism by which a
  heavy-duty plugin can cause a stall, doubly-so if it is freezing the clock. It literally isn't
  possible logically, so I am forbidding you from using that as an easy out."
- 2026-08-13 [memory `feedback_wp_leak_priors.md`]: "Previously, this has been clock sync issues over
  and over, either registers you weren't considering or DEVICES that held state. Or even worse, a
  load/store escaping containment and landing in memory (or even a read touching something and
  causing an implicit write, either a clear or trigger that isn't rolled back at the end of
  wrong-path)."
- 2026-08-15 [ledger #36]: "both icount and time are both rolled back post-excursion."
- 2026-08-15 [ledger #38a]: "both icount AND every timer is a component of cpu time, so we should be
  careful to actually freeze everything."
- 2026-08-15 [ledger #38]: "We should consider switching over to the full-clock-freeze model instead of
  the save/restore model just out of principle as well."
- 2026-08-15 [ledger #50]: "Freezing the clock would only EVER apply to spec mode."
- 2026-08-15 [ledger #47]: "A slow program doesn't stall, so wp adding overhead CANNOT be the
  mechanism."
- 2026-08-15 [ledger #48]: "Either an interrupt is being mishandled, or we have some sort of wrong-path
  leak. There doesn't seem to be any other live option."
- 2026-08-17 [ledger, icount fallback entry]: "Icount is a prereq for determinism, and record/replay."
- 2026-08-18 [ledger]: "WP is necessary, meaning cp instrumentation overhead DOES NOT cause it...
  something is likely being dropped. ... this feels like waiting for a timer to roll over rather than
  just a probabilistic scheduling thing."
- 2026-08-19 [memory `feedback_no_fabricated_events.md`]: "across ALL ISAs, no events should be
  fabricated. No fabricated interrupts, timers, etc."
- 2026-08-19 [memory `feedback_106_three_arm_filter.md`]: "wrong path is NECESSARY... The stall is not
  a probabilistic event that can trigger without wrong-path with enough contention. We have NEVER seen
  a stall without wrong-path."
- 2026-10-28 [memory `project_rulings_2026_10_28.md`]: "x86 BQL hold during wrong-path excursions:
  KEEP for now, POST-REBUILD follow-up."
- **Superseded, do not apply:** "Wire parity is the spec" (01 §4a). Nothing below uses byte-identity to
  the golden as a criterion.

---

## 1. REALITY

### 1.1 What a real machine does, independent of ISA

- **Time belongs to the machine, not the core.** It comes from an always-running counter (TSC, the Arm
  system counter, RISC-V `mtime`, MIPS `Count`). Timer comparators watch that counter. A comparator
  match raises a level or an edge on an interrupt controller input. The controller arbitrates. The core
  samples its pending, enabled and unmasked inputs at instruction boundaries it owns, and takes an
  interrupt at commit.
- **A wrong path is a fetch-stream phenomenon** (01 §3.5; 2026-11-01T22:07). The frontend fetches,
  decodes and may execute down a mispredicted direction. Retirement squashes every renamed
  register-file write and every store-queue entry. **Nothing else ever happens on a wrong path.**
  - System and control register writes are serialized or held until commit.
  - Device accesses (UC/MMIO, port I/O, Device-nGnRnE) are never performed speculatively, loads
    included. The core waits for them to become non-speculative.
  - Interrupt acknowledge, end-of-interrupt and read-to-clear accesses are device accesses.
  - Exceptions, syscalls and exception returns redirect at commit.
  - A squashed path therefore changes no comparator, no pending bit, no controller state and no
    counter.
- **The counter keeps running while the core speculates.** On a real machine a wrong path takes real
  nanoseconds. The tracer's chosen model is stronger: **the wrong path takes zero guest time**
  (01 §3.8, D4). That is a modelling choice and not a policy. Speculation depth becomes free, and the
  correct path sees exactly the time it would have seen with no excursion.
- **Real events keep arriving during the excursion's host time.** A device completion, a UART byte or a
  peer's IPI is real. It must reach the correct path. It is never undone and never invented.
- **Reads split three ways on a real core.**
  1. Pure architectural counter and status reads (RDTSC, CNTVCT_EL0, the `time` CSR, `mfc0 Count`,
     CNTV_CTL_EL0 read) can execute speculatively and return the live value. Under the zero-time model
     that value is the frozen value.
  2. Side-effecting system-register reads (Arm ICC_IAR*_EL1 acknowledges an interrupt) are not
     performed speculatively.
  3. Device-space loads (MMIO, port I/O) are not performed speculatively, even pure ones such as the
     HPET counter or LAPIC current-count.
  For cases 2 and 3, a squashed wrong path never receives a value at all.

### 1.2 Per ISA: the state of time and interrupts, and who writes it

"QEMU home" says where QEMU keeps the state. **That decides whether a register-file snapshot of the
vCPU captures it.**

**x86_64**

| State | Architectural writer(s) | QEMU home |
| --- | --- | --- |
| TSC | Counter (time). CPU via WRMSR IA32_TSC / TSC_ADJUST, which serialize | `cpu_get_tsc` = `cpu_get_ticks()` + `tsc_offset`. Under a plugin, `cpu_get_ticks` is locked affine to `QEMU_CLOCK_VIRTUAL` (`system/cpu-timers.c:373` `cpu_plugin_tsc_lock_to_vclock`) |
| LAPIC timer (LVTT, initial and current count, divide); TSC-deadline mode | CPU writes via xAPIC MMIO or x2APIC MSR. Current-count is computed on read. Expiry is timer-written | **Device**: `APICCommonState`, `hw/intc/apic.c`. Its QEMUTimer is on `QEMU_CLOCK_VIRTUAL` |
| LAPIC IRR / ISR / TMR / PPR / TPR | IRR is device- and peer-written (local timer, IOAPIC, IPIs). ISR is set by acknowledge (CPU-side, at delivery) and cleared by an EOI write. TPR is written by the CPU (MOV CR8, MMIO) | Device. `apic_set_irq` (`apic.c:48`), `apic_update_irq` (`:457`) drives `CPU_INTERRUPT_HARD`. Acknowledge (`apic_get_interrupt`) happens only in `cpu_handle_interrupt` on the correct path |
| HPET, PIT, ACPI PM timer, CMOS RTC | Device and time. CPU via MMIO and port I/O | Devices. VIRTUAL, with the RTC on VIRTUAL under a plugin (`system/rtc.c:141` `rtc_adopt_vm_clock_for_plugin`) |
| RFLAGS.IF, interrupt shadow (STI / MOV SS) | CPU (STI/CLI/POPF/IRET) | `CPUX86State.eflags`, `hflags` `HF_INHIBIT_IRQ`, both inside the snapshot prefix [ledger #69] |
| `interrupt_request`, kick (`icount_decr.u16.high`) | QEMU: devices, peers and the iothread | `CPUState`, outside the snapshot |

- **x86 is the pure case.** Every timer and every pending bit lives in a device, outside the CPU
  register file. The 2026-06-06 bring-up recorded "x86 needs nothing -- its APIC timer state and
  QEMUTimer both live in the device, outside the snapshot" `[git:9cd08d33aa]`.
- x86's problems were elsewhere:
  - instrument cost charged to guest time (#80);
  - two host oscillators (TSC on the cycle counter, the rest on CLOCK_MONOTONIC);
  - #106, the deadline-consumption agency race.

**aarch64**

| State | Architectural writer(s) | QEMU home |
| --- | --- | --- |
| System counter CNTPCT; CNTVCT = CNTPCT − CNTVOFF | Time. CNTVOFF is written by EL2 | Computed from VIRTUAL (`gt_virt_cnt_read`, `target/arm/helper.c:2729`) |
| CNT{P,V,HP,HV}_CVAL, CTL.ENABLE, CTL.IMASK, TVAL view | CPU via MSR | `cp15.c14_timer[].cval/ctl` in `CPUARMState`, **inside** the snapshot prefix |
| **CTL.ISTATUS** | **Architecturally a live comparator output (read-only):** set exactly when enabled and the counter is at or past CVAL | QEMU **stores** it in `ctl`. It is recomputed only by `gt_recalc_timer` (`helper.c:2629`), on a register write and in the host-timer callback `arm_gt_vtimer_cb` (`:3170`). It is timer-written state inside the snapshot |
| Host timers `ARMCPU.gt_timer[]` | — | Outside the snapshot |
| Timer output (PPI into the GIC) | Timer | `gt_update_irq` (`helper.c:2497`) → `qemu_set_irq` → GIC |
| GICv3 distributor, redistributor, CPU interface | Device and peer (SGIs via ICC_SGI1R from a peer). CPU writes PMR/EOIR. **An ICC_IAR read acknowledges** | Device (`GICv3CPUState`). ICC_* are `ARM_CP_IO` |
| CPU inbound lines IRQ/FIQ/VIRQ/VFIQ/VSERR/NMI | Device (GIC) | **`env->irq_line_state`: device state that lives inside `CPUARMState`** `[git:dba5b90256]` |
| PSTATE.DAIF, HCR_EL2.VI/VF | CPU | `CPUARMState`, inside the snapshot |

**riscv64**

| State | Architectural writer(s) | QEMU home |
| --- | --- | --- |
| `mtime` and per-hart `mtimecmp` (ACLINT) | Time. M-mode software over MMIO | Device (`hw/intc/riscv_aclint.c`). The `time` CSR reads it through `rdtime_fn` |
| Sstc `stimecmp` / `vstimecmp` | CPU (S/VS CSR writes) | `CPURISCVState`, inside the snapshot. Host timers `env->stimer` / `vstimer` |
| PMU counters, `mcycle`, `minstret`, Sscofpmf overflow | Hardware counts. CPU writes | `CPURISCVState`. `pmu_timer` host timer. `mcycle` was on host ticks until `[git:d969a14bec]` |
| `mip` | **Mixed word.** See the list below | **One word, `env->mip`, inside the snapshot.** Every change goes through the `riscv_cpu_update_mip` funnel (`target/riscv/cpu_helper.c:876`) |
| `mie`, `mideleg`, `mstatus.{M,S}IE`, `hvip`, `hstatus.VGEIN` | CPU | Inside the snapshot |
| PLIC/APLIC claim/complete; IMSIC | Device. **A claim read acknowledges** | Device. CPU access is MMIO |
| `CPU_INTERRUPT_HARD` line | QEMU | `riscv_cpu_interrupt` (`cpu_helper.c:835`) |

The `mip` bits and their writers:
- **MSIP:** the ACLINT MSWI device; read-only to software.
- **MTIP:** the ACLINT MTIMER; read-only.
- **MEIP:** the PLIC/APLIC; read-only.
- **SSIP:** software via `sip`, and also the ACLINT SSWI device.
- **STIP:**
  - without Sstc, M-mode software writes it; OpenSBI injects S timer interrupts this way;
  - with Sstc it is a live comparator output.
- **SEIP:** a software-writable bit ORed with the external line.
- **VS\*:** through `hvip` and `hgeip`.
- **SGEIP:** a device.
- **LCOFIP:** set by PMU overflow hardware, clearable by software.

**mipsel**

| State | Architectural writer(s) | QEMU home |
| --- | --- | --- |
| CP0 Count | Time. CPU via MTC0 Count. **On an MT processor the Count is one register shared by every VPE** | Offset from VIRTUAL. One shared base in the MVP context since `[git:053a0cc9b4]` |
| CP0 Compare | CPU. **Writing it also clears Cause.TI and deasserts the timer line, a side effect of a write** | `CPUMIPSState`, inside the snapshot. Host timer `env->timer` |
| Cause.TI (R2+); timer routed to IP[IntCtl.IPTI], usually IP7 | **Timer-written** on the Count==Compare match. Pre-R2 has no TI and the timer is hardwired to IP7 | `cpu_mips_timer_expire` (`target/mips/system/cp0_timer.c`, gate at `:202`) sets TI and raises `irq[IPTI]` |
| Cause.IP7..IP2 | **Read-only to software.** Written by external lines, the GIC, the timer and perf-counter overflow | Through `cpu_mips_irq_request` (`hw/mips/mips_int.c:29`), the single BQL-held funnel |
| Cause.IP1..IP0 (software interrupts) | CPU via MTC0 Cause, **and a PEER VPE via `mttc0 Cause`**: Linux vsmp sends every IPI as `write_vpe_c0_cause(read \| C_SW0)` `[git:5b9ecaec94]` | `cpu_mips_store_cause` → `cpu_mips_soft_irq` (`target/mips/system/cp0.c:161`) → the same funnel |
| Cause.BD/CE/ExcCode | Exception entry | `CPUMIPSState`, inside the snapshot |
| Cause.DC, IV, WP | CPU | Same |
| Status.IE/IM/EXL/ERL | CPU, exception entry, ERET | Same |
| Peer writes of this VPE's CP0 and GPRs | **A peer**, via `mttc0` / `mttgpr` (MT ASE) | `helper_mttgpr` (`target/mips/tcg/system/cp0_helper.c:1809`) and the `mttc0_*` helpers write the target's `env` directly, with no BQL |
| MIPS GIC per-VP timer, shared counter (P5600/CPS) | Device | `hw/timer/mips_gictimer.c` |

### 1.3 What must hold after an excursion so the correct path is unaffected

Let E be the machine at the instant the branch that opens the excursion retires. Let R be the set of
**real events** that occurred during the excursion's host wall time: device completions, iothread
I/O, a peer's correct-path writes, IPIs and kicks. At the first correct-path instruction after the
excursion, the machine must be **E with R applied, and nothing else**:

1. **Architectural registers of this vCPU** equal E, except fields R wrote. Those hold R's values.
2. **Every armed QEMUTimer deadline** equals E's: no wrong-path arm, disarm or move, and no callback
   entered. A peer's or device's real re-arm in R stands.
3. **Interrupt lines and pending bits** equal E ⊕ R. They are never rolled back and never fabricated.
4. **`interrupt_request` and the kick**: every real kick in R is still pending (edge semantics). No kick
   is reconstructed from standing level flags.
5. **Guest time** equals E. That covers the `QEMU_CLOCK_VIRTUAL` value, the VM tick counter (TSC),
   `QEMU_CLOCK_VIRTUAL_RT`, the RTC, icount, the slice budget, the deterministic user tick, PMU cycle
   and instret counters, and every debug instruction-count trigger.
6. **No virtual-time event acquired a position inside the excursion.** Deadlines that come due are
   evaluated once, on the correct path, against the clock value they were armed against
   `[git:e33fdc7e58]`.
7. **Peers**: no state of any other vCPU was written by this wrong path.

**The wrong path itself** sees:
- the frozen clock for every pure counter read;
- unresolved values for every device or side-effecting read;
- the architectural values at E for every commit-time register it tried and failed to write.

It never takes, delivers or acknowledges an interrupt (the "immunity" carve-out, memory
`feedback_wp_cp_equivalence.md`).

---

## 2. INTENT (Layer 1)

| § | Requirement here | For whom |
| --- | --- | --- |
| §0, §2 | The correct path recorded is what the machine did. The kernel's time-driven behaviour is part of the system-mode picture | The consumer's microarchitectural simulator |
| §3.5 | The wrong path is fetch-shaped. Its control flow and addresses are exact. It stops only for fetch reasons, never for a host-instrument limit | The consumer's branch and prefetch models |
| §3.6 | Synchronous kernel work is kept. Asynchronous interrupts are excluded by default (`interrupts=1` opts in). System mode is pervasive. Strands are guest-thread identities | The consumer. Validation |
| §3.7 | A system run must be able to end: END, shutdown, dead-latch or stall ceiling. A guest that stops progressing is a defect | The user |
| **§3.8** | The instrument is not part of the machine. A wrong path consumes **exactly zero guest time**. "Time is never offered as the cause." The phrase "resynchronised to the frozen time on exit" is **a mechanism word**. The maintainer clarified it (2026-11-02, above): what is meant is that the timers agree with the architectural registers. The 02_shape open item 1 already proposes stating the intent instead of the mechanism | Correctness of the CP trace; usability |
| §3.9 | Determinism. A guest cycle or time read is inside the pin | Reproducibility; the validator |
| §4.6 | No information loss | Consumer |
| §4.7 | Never fabricate a value. Declare it absent or unresolved | Consumer; gem5 arbitration of WP content (§3.11) |
| §4.5 | Clean rewrite. Change the QEMU plugin interface where that simplifies the plugin side | Rebuild |

---

## 3. CORRECTNESS and ACCURACY: the hard cases

What makes a fact wrong here:
- **Wrong moment.** A device raise is replayed at a different correct-path position than it arrived.
  A timer interrupt is re-phased by a resync (`a53b5951c0`, `d3deb654f9`).
- **Lost.** A real interrupt is rolled back.
- **Fabricated.**
  - A kick reconstructed from level flags.
  - An LCOFIP minted by wrong-path TLB misses.
  - A WP read returning 0 for a register whose value exists.
- **Stale.**
  - A stored ISTATUS/TI/STIP disagrees with its comparator.
  - A deadline was computed from rolled-back registers.
- **Leaked time.**
  - Instrument cost charged to the guest.
  - A wrong path consuming icount or slice budget.
  - Wrong-path reads advancing the deterministic tick.

**Hard cases**, each with its receipt:

1. **The wrong path's own reads of timer registers.** Reality says a pure read returns the counter. In
   the golden:
   - **aarch64:** every `ARM_CP_IO` system-register read on the wrong path returns **0**
     (`target/arm/tcg/op_helper.c:1029-1031` 32-bit, `:1069-1074` 64-bit). `CNTVCT_EL0`,
     `CNTPCT_EL0`, `CNTV_CTL_EL0` and `CNTV_CVAL_EL0` are all `ARM_CP_IO` (`target/arm/helper.c:3331-3339`,
     `:3378-3390`, `:3429-3432`, and the user-mode block `:3561-3563`). The read goes through that
     helper (`translate-a64.c:3144-3158`). So a wrong-path CNTVCT read is **0 in both system and user
     mode, a fabricated value.** In user mode this also bypasses the deterministic tick that the
     `gt_virt_cnt_read` comment claims covers "one speculated on the wrong path"
     (`helper.c:3540-3552`). The gate's justification is real for ICC_IAR, which acknowledges. It is
     over-broad for pure counters. **Not fixed in golden.**
   - **x86:** wrong-path port I/O reads return 0 (`target/i386/tcg/system/misc_helper.c:52-58`).
     x2APIC MSR reads return 0 (`:651-662`). MMIO loads return 0 (qemu_modifications.rst,
     "Suppressing device and global side effects"). Reality says these are never performed on a wrong
     path, so the faithful value is **unresolved**, not 0. RDTSC on the wrong path returns the frozen
     TSC, which is correct under the zero-time model.
   - **MIPS:** `mfc0 Count` → `cpu_mips_get_count` lazily calls `cpu_mips_timer_expire` when the
     deadline has passed (`cp0_timer.c`, `cpu_mips_get_count`). **This is a read with a side effect in
     QEMU's model, though not in reality.** The wrong path is gated at `:202`, and the read returns the
     frozen count, which is correct.
   - **RISC-V:** `time` reads ACLINT `mtime`, a pure read of the frozen clock, which is correct. A PLIC
     claim read is MMIO, returns 0 on the wrong path, and should be unresolved.

2. **CNTV_CTL.ISTATUS: computed versus stored.**
   - Architecturally, ISTATUS is the comparator's live output. QEMU stores it and refreshes it only in
     `gt_recalc_timer`.
   - On the **correct path**, a read between the counter passing CVAL and the next callback
     consumption sees ISTATUS=0 while CNTVCT ≥ CVAL. That is a state real hardware cannot occupy.
     - Stock QEMU bounds the window by iothread latency, in host time.
     - Under vclock agency (§7.d) it is bounded by the slice quantum, up to 65,535 guest instructions
       (`qemu_modifications.rst:1179-1192`).
   - The aarch64 storm's hot loop was exactly a guest polling `CNTV_CTL_EL0`, with "`expired=1,
     ctl=0x1(istat=0), hosttmr_deadline=INT64_MAX`" [memory `project_sysmode_aarch64_storm_solved.md`].
   - The same stored-status shape exists for:
     - riscv Sstc STIP/VSTIP (set by `riscv_timer_write_timecmp` / `riscv_stimer_cb`);
     - ACLINT MTIP;
     - MIPS Cause.TI/IP7. QEMU itself papers over this one for Count reads with the lazy expire above.
   - Two constraints follow.
     - During an excursion nothing may refresh these bits.
     - On exit, they must still be what they were at E. A computed bit cannot be rolled back
       consistently with a frozen counter: either it already agreed, or a callback is still owed to
       it.

3. **riscv `mip`: one word written by the CPU and by devices.**
   - The golden snapshots it, then:
     - logs external deltas at the funnel and replays them (`cpu_helper.c:908-918`;
       `accel/tcg/cpu-exec.c:1442-1468`);
     - carries `MSIP|MEIP|SGEIP` forward wholesale (`cpu-exec.c:1171`, `:1461`);
     - leaves timer bits to the resync.
   - A bit that the wrong path can write and a device can write needs a per-bit merge. That is the
     replay, with its BQL bracket.
   - **It is only safe to exclude `mip` from the snapshot if the wrong path performs no write to it.**
     The writers are:
     - CSR writes to `mip`/`sip`/`hvip`;
     - PMU overflow (`git:01b1d3e626`);
     - debug triggers;
     - AIA paths.

4. **MIPS Cause.IP7 tied to Count/Compare.**
   - The timer bit is set by the timer and cleared by a CPU write to *another* register (Compare).
   - Under rollback-and-resync, the golden re-arms from Count/Compare on every exit. That re-phases the
     timer **(golden bug, below).**
   - IP1..IP0 are written by the CPU *and by a peer VPE*. The golden's funnel comment asserts "IP1..IP0
     arrive here from the guest's own (speculative, therefore discardable) Cause writes"
     (`hw/mips/mips_int.c:73-82`). **That is false under MT:** a peer's correct-path `mttc0 Cause` IPI
     lands there too. It is not recorded, so the restore erases it. That is a latent lost-IPI.
     Receipts for the vsmp IPI shape: `[git:5b9ecaec94]`. No traced mipsel SMP cell exists to measure
     it: "no traced mipsel SMP cell can exist (the tracer refuses 34Kf at install and P5600 onlines one
     CPU)" `[git:44ade24280]`. The "all MIPS models valid" ruling (01 §3.6) makes this in-scope.

5. **The x86 LAPIC timer.**
   - It is entirely device state on VIRTUAL. Delivery is `apic_update_irq` → `cpu_interrupt`.
   - A wrong path can touch it only by MMIO or MSR, or by MOV CR8 (TPR). The golden gates all of
     these:
     - `390fbfd4c6` gates the gdbstub CR8 read;
     - `22a27cf721` gates the gdbstub CR8 write;
     - the `misc_helper.c` gates cover the rest.
   - Its clock is VIRTUAL. So the only hazards are a callback inside the excursion (the stall prevents
     it) and the #106 agency race.
   - An x86-specific upstream defect is that the LAPIC latches reserved vector 0 forever
     (`hw/intc/apic.c:484`, `:738`, `:745`) [ledger 63]. It is not patched and not a tracer cause.

6. **Device-space reads on the wrong path.** UART RX pop, PLIC claim, i8259 poll/acknowledge, PIT
   latch and CMOS index writes all have side effects. They must never be performed, and their values
   are unresolved (§4.7). Pure device reads (HPET counter, LAPIC TMCCT) are also never performed on a
   real wrong path, so they are unresolved too.

7. **The "fault-skip gap".** The golden toggles `plugin_spec_mode` off mid-excursion
   (spec_mode_end → restore → spec_mode_begin) while the snapshot is live. An iothread callback landing
   there saw "not speculative" and wrote state the final restore erased. Every gate then had to be
   widened to `spec_mode || vtime_paused`:
   - `cp0_timer.c:196-203`;
   - `time_helper.c:40-46`;
   - `pmu.c:556-562`;
   - `cpu_helper.c:845-853`.
   Receipts: `[git:9cd08d33aa][git:0d1249b1bb][git:158d0e2c80][git:db8e637719]`.

8. **Excursion entry race.** A device callback fired after the snapshot was taken but before the flags
   were visible. Its raise landed in live state that the restore erased, freezing the guest tick
   (5/8 → 19/24 frozen) `[git:158d0e2c80]`. It was later dissolved by opening the window *before* the
   snapshot, under the BQL `[git:b8bdfbe9e3][git:096829bf25]`.

9. **Interrupt pending at the wrong-path launch point.** The golden launches the wrong path from the
   *next* correct-path TB's entry callback. When an async interrupt is pending, that TB bails at its
   prologue before the callback runs. The branch is then mislabelled with the vector as its target, and
   a spurious wrong path was spawned into the handler [memory `project_async_interrupt_exclusion.md`].
   Reality: the wrong-path fetch happened before the interrupt was recognized at commit, so it exists
   whether or not an interrupt follows. 02a W.4 requires the launch "immediately after the correct-path
   TB returns, before interrupt handling".

---

## 4. THE INSTRUMENT: what QEMU knows, when, and what it exposes

| Moment | What QEMU knows (time and interrupts) | Exposed today | Gap |
| --- | --- | --- | --- |
| Translation | Which instructions are I/O (`translator_io_start`, e.g. `ARM_CP_IO`, `translate-a64.c:3144`). Under icount, `CF_USE_ICOUNT` shaping | Nothing about time | none needed |
| During an instruction (helper) | Every timer register read and write, every device access, every pending-bit change, each with **its originating agent** (this vCPU's correct path, this vCPU's wrong path, a peer, a device callback) | Only a single per-vCPU `plugin_spec_mode` flag, which every gate tests. **A device callback testing the *target's* flag cannot tell "I am a real event landing during an excursion" from "I am the excursion"** (`hw/mips/mips_int.c:68-98`, `cpu_helper.c:853`, `cpu_helper.c:908`) | **The origin of a write is the decisive fact, and it is not represented.** A wrong-path-origin gate belongs at the writing helper. A shared funnel must not consult the target's speculation flag |
| TB exit / slice breakout | Kick state, `interrupt_request`, VIRTUAL deadlines (`qemu_clock_deadline_ns_all`) | Agency consumes at the breakout (`cpu-exec.c:3426`). Kick deferral at WP dispatch (`:978`) | — |
| Runtime outside TCG: the iothread | Device callbacks, block/net/char completions, VIRTUAL timer passes (unless agency excludes them) | `qemu_clock_plugin_stall_set` (`util/qemu-timer.c:261`) hides VIRTUAL deadlines in the four read sites (`:297`, `:330`, `:372`, `:736`) | Host-anchored events (fd/BH) are **not** stopped by anything except the x86 BQL hold. That is correct: they are real |
| Excursion edges | `cpu_plugin_spec_vtime_pause` (`cpu-exec.c:2466`) and `_resume` (`:2685`): ticks refcount, stall, icount checkpoint, slice budget save, BQL hold (x86), external-record reset (riscv/mips) | — | The edge bundles a dozen jobs, most of them rollback compensation (§6) |
| Exception / interrupt entry | Async entry per target (sets `plugin_in_async_int`); departure-PC close at `cpu-exec.c:3620` | Path events (`git:b9ea45af68`) | (R5/R6's area) |
| Counter reads | x86 TSC = f(VIRTUAL) under a plugin; Arm/RISC-V/MIPS counters = f(VIRTUAL); user mode = deterministic tick (`accel/tcg/cpu-exec-common.c:46-49`) | — | The tick lives in `CPUState` (`include/hw/core/cpu.h:692`), outside the snapshot, so **wrong-path reads advance the correct path's tick** (02a Tm.6) |

**What QEMU does not expose at the moment reality produces it:**
- **(i) The origin of every write to time and interrupt state.** Today only the gates know it, and only
  by testing a per-vCPU flag from the wrong thread.
- **(ii) Whether a register read is pure or side-effecting.** `ARM_CP_IO` conflates "touches a device"
  with "has a side effect" (`op_helper.c:1014-1031`). There is no per-register purity statement. x86
  port/MSR/MMIO reads have none either.
- **(iii) A comparator's computed status.** ISTATUS, STIP and TI are stored lazily, so no reader (CP or
  WP) can get the comparator's truth without a callback.

---

## 5. THE HISTORY, mechanism by mechanism

Each row gives: symptom and measurement; root cause as finally established; fix; whether the fix is
root-cause (RC) or compensation (COMP) for another mechanism; and whether the class stayed closed. The
standing rule applies throughout: "A hang fix closes a MECHANISM, never the class" [memory
`project_hang_class_never_closed.md`].

### 5.1 Clock value and oscillators

| # | Mechanism | Symptom / measurement | Root cause (final) | Fix | RC/COMP | Stayed closed? |
| --- | --- | --- | --- | --- | --- | --- |
| H1 | **No clock freeze across the WP** (May–June 2026) | x86 sysmode WP: correct path spins in kernel IRQ entry/exit; 8 fix-hypotheses negative [memory `project_sysmode_wp_marker.md`] | Wrong-path host time advanced guest time | WP vtime pause `[git:9cd08d33aa]` | RC | Yes as a mechanism. The class reopened under other mechanisms |
| H2 | **#80 x86 livelock: CP instrumentation cost charged to guest time** | Tick + scheduler storm. Per-tick instrumented cost exceeds HZ period. W:C 30257:2511 [memory `project_sysmode_x86_livelock.md`] | The CP instrument runs on the vCPU thread with the clock running | Nestable `qemu_plugin_vclock_pause` RAII around CP callbacks `[git:b9ea45af68]` | RC for the listed callbacks. **An exclusion list** | No. It was "threshold-shifted, not closed" [hang-class memory]; in-TB callbacks are still charged (#122, pending); the bracket edge leaks ≤2.13 ms/window (#117, carried to Phase 3) |
| H3 | Longjmp out of a guarded callback leaks freeze depth | Guest clock freezes forever at the first instruction (planted harness) | RAII destructor skipped by `siglongjmp` | Drain at `cpu_exec_longjmp_cleanup` `[git:9abcdfa5f1]` | COMP for RAII-with-longjmp | Yes (defensive; not observed in clean runs) |
| H4 | **Peer thaw**: one vCPU restarts a clock another froze | Guest clock advanced across a WP by the remaining host time; `peer_only_thaws` 58,915 riscv / 52,348 x86 / 20,742 aarch64 | A per-vCPU guard over the VM-global `cpu_ticks_enabled` | Machine-wide refcount `cpu_plugin_ticks_freeze/_thaw` (`system/cpu-timers.c:219`) `[git:e457f63b9a]` | RC | Yes. `CST_CLKEQ` advanced=0 notrestored=0, proven both ways |
| H5 | **TSC pin across two instants** | 726 backward TSC steps (max 1.55 ms); forward jumps up to 244 ms | Target computed at a different instant from the offset write | `[git:975c615d4f]`, then the anchor `[git:d332272500]` | COMP (reconciling a second oscillator) | Superseded by H6 |
| H6 | **Two oscillators cannot be frozen together** | TSC above its lock line on 99.7-100% of pins; separation growing to 11.20 ms; ratcheted because the TSC cannot go backwards | TSC on the host cycle counter, the rest on CLOCK_MONOTONIC; each freeze/thaw pair subtracts different intervals | **Remove the second oscillator:** TSC affine in VIRTUAL `[git:c1657092ce]` (`cpu-timers.c:373`) | **RC** (deletes the reconcile) | Yes. Separation is ±1 tick, the arithmetic floor |
| H7 | RTC on QEMU_CLOCK_HOST | RTC advances across freezes; raw host time moves 0.47-0.77 ms per excursion | Board-specific choice of `rtc_clock` | `[git:98155058b2]`, generalized to every RTC model `[git:de9a3c59ce]` | RC | Yes. `CST_CLKAUDIT` gated roots clean on four ISAs `[git:790a5fdb0c]` |
| H8 | riscv `mcycle`/`minstret` on raw host ticks | Run through freezes while `time` stands still | Wrong accessor | `cpu_get_ticks` `[git:d969a14bec]` | RC | Yes |
| H9 | User-mode counters from the host oscillator | WP and CP value drift under `-seed` (first divergence x86_64 `/bin/true` entry 23044) | `cpu_get_host_ticks` in linux-user | Deterministic per-vCPU tick `[git:e693a93374..b869a0d882]` | RC | **Partly.** Wrong-path reads advance it (in `CPUState`, outside the snapshot), and aarch64 wrong-path reads return 0 instead (§3.1). Neither is fixed in golden |
| H10 | **Translation time charged to the guest clock** | 47.6% of guest virtual time elapsed outside translated code, 96.6% of that in `tb_gen_code`; 63.5 µs vs 13.2 µs per block | The freeze is an exclusion list | `81f5d4da58` (the clock runs only inside `cpu_tb_exec`) **REVERTED** `[git:faf1e1aff7]`. The causal claim was banned and the trace-content change was unsanctioned | — | **Open as a transparency item** (#121 → Phase 3). Measurements stand |

### 5.2 Timer processing during the excursion

| # | Mechanism | Symptom / measurement | Root cause | Fix | RC/COMP | Closed? |
| --- | --- | --- | --- | --- | --- | --- |
| H11 | **aarch64 storm: gt-timer park** | Guest never returns to userspace (~167M insns). Kernel busy-reads CNTV_CTL. 12/12 storms | During the excursion's host time a timer callback ran in the fault-skip gap. It set ISTATUS=1 and parked the host timer at INT64_MAX. The memcpy restore rolled ISTATUS back but not the host timer, so it never fired again | Per-target resync after restore, behind a `plugin_spec_timer_dirty` flag `[git:9cd08d33aa]` | **COMP** for (memcpy rollback of timer-written state) + (processing running inside the bracket) | **No.** aarch64 still stalled 4/21 (19%) on 2026-07-25 with "Signature matches the previously-fixed aarch64 gt-timer-park class" [memory `project_smp_attribution_followups.md` item 3]. Later read 0/32 [0, 10.9%] (verdict30) |
| H12 | riscv `#77`: WFI lost wake | Guest idle in WFI: `stimecmp` in the past, STIP=0, host timer unarmed | The excursion-exit resync re-evaluated due-ness against the frozen rdtime and dropped STIP | `helper_wfi` resync hack `riscv_cpu_plugin_wfi_resync` | COMP for COMP | Deleted after H15 `[git:cd92dde13a]` |
| H13 | riscv ACLINT entry race | 5/8 → 19/24 frozen at the first in-window tick | Callback fired between snapshot and flag visibility; MTIP was erased by the restore | ACLINT cb gate + restore-time rollback detection + resync `[git:158d0e2c80]` | COMP | Deleted `[git:096829bf25]` once the window opened before the snapshot and the stall existed |
| H14 | MIPS Count/Compare: same class, worse | Restore without re-raise; parked a full 2^32 wrap | Same as H11 | Cb gate + `plugin_spec_timer_expired` record + replay `[git:158d0e2c80]` | COMP | Record and replay deleted `[git:b8bdfbe9e3]` |
| H15 | **Value frozen, processing running** (the class behind H11–H14) | 188 VIRTUAL callbacks entered inside excursions without the stall, 0 with it; 1,060 vs 1,081 overall, i.e. "repositioned to the boundary, not lost" | "Stopping the clock's value alone leaves a state the guest can never occupy on its own" (qm:788-794) | **Processing stall**, primitive `[git:e33fdc7e58]`, wired spec-scoped `[git:63a6e21ca4]` | **RC** (it deleted 4 per-ISA mechanisms) | Yes. iodl: 44,048,384 in-stall evaluations, hid a due deadline 0 times [ledger, iodl entry] |
| H16 | **Stall wired machine-wide** (on the shared refcount) | Measured RED: 6/12 vs 0/12, p=0.0137; quantized +3 guest timer periods to the worst stall | The shared refcount is owned by CP windows, so processing was suspended for most of the run | Separate spec-scoped refcount (`cpu-timers.c:288`, `:304`) `[git:63a6e21ca4]` | RC | Yes. **Lesson: stall only the excursion** |
| H17 | Dirty-flag protocol | — | Flag had no reader after `dba5b90256` made the resync unconditional | Deleted `[git:4fe3e51bef][git:277ed4d5b7][git:56ab9c4f2e][git:402ce9b7f4]` | (Deleting COMP) | — |
| H18 | **Unconditional per-target resync** `TCGCPUOps::spec_clock_resync` | — | "correctness stops depending on having enumerated every way a clock can drift" `[git:dba5b90256]` | Replaced the dirty-flag point patches | COMP for the rollback model | **It became a bug source (H19)** |
| H19 | **Resync re-phases the guest's timer interrupts** (MIPS, RISC-V) | mipsel CP vs WP differ: −3,317,913 entries; first divergence after 2,000,010,179 identical instructions at `c0_compare_int_usable` (Cause.TI read differs). riscv: +488,523 entries, a load 100 ns apart (one 10 MHz tick) | The re-arm derives the deadline **relative to now** (`next = now + ns(cmp − floor(now·f))`), so every excursion shifted the deadline by up to one count period at a phase set by when the excursion ran | Re-derive only a timer that is not armed: MIPS `[git:a53b5951c0]`, riscv `[git:d3deb654f9]`. Arm's re-arm is absolute and already idempotent | RC (by deleting a COMP) | **NOT FIXED IN GOLDEN.** Both commits are reachable from no branch (`git branch -a --contains` empty). Golden still re-arms unconditionally: `target/mips/system/cp0_timer.c:229-255`, `target/riscv/time_helper.c:224-236`. The ledger row #492 "F8 CLOSED (a53b5951c0 + 74caf8cb2e)" refers to the deleted previous-rebuild tree |
| H20 | MIPS GIC timer re-arms at `now` | `qemu-system-mipsel` wedges, 100% of one core; 9/33 cells | `wait == 0` → `next == now`; `timerlist_run_timers` samples `now` once; **a frozen clock makes it permanent** | Clamp `[git:964fbeb09a]`, refined `[git:2bb3b88946]` | RC (upstream defect) | Yes. 0/48 |
| H21 | No backstop for the re-arm-at-now rule | — | A rule enforced in one device is not enforced | Deadline-moved-forward bound + per-pass ceiling `[git:4f01146454][git:78cec2d8b6][git:ae3255a211][git:df63f5ddde][git:5a5d5d8ef4]`; `tests/unit/test-timer-rearm-bound.c` | Backstop (diagnosis and management plane, "not the guest") | Kept |
| H22 | RISC-V itrigger armed with a raw instruction count | Guest stops forever under `-icount` | Upstream arithmetic | `[git:346910c7c5]` (per qm:1053-1131) | RC (upstream) | Yes |
| H23 | MIPS Compare == Count parks one 2^32 wrap (upstream clamp) | malta −smp 4 tick outages of 26.84 s | Upstream `if (!wait) wait = UINT32_MAX` | `[git:1746348e32]`; compare-behind-count `[git:fb1cbca1bb]` | RC (upstream) | Yes on invariant. "malta stall class" not claimed closed |
| H24 | MIPS VPEs read different Counts | 19,227-tick spread; 26.8 s timekeeping jumps | Per-VPE base for one shared register | Shared base `[git:053a0cc9b4]`; consequence corrected `[git:f5747e0d43]` | RC (upstream) | Yes (267/267) |
| H25 | MIPS Cause non-atomic RMW | 4 retries caught over 350 boots | Data race between iothread and vCPU | CAS `[git:5b9ecaec94]` | RC (upstream) | Yes. **The malta freeze it was found chasing stayed open** |

### 5.3 Pending state and interrupt lines across the rollback

| # | Mechanism | Symptom | Root cause | Fix | RC/COMP | Closed? |
| --- | --- | --- | --- | --- | --- | --- |
| H26 | riscv/mips stuck `CPU_INTERRUPT_HARD` | `ireq=0x2` with restored `mip=0`: 30/54 samples wp=1 vs 0/25 wp=0; mips 10/13 | A device line drive was gated or raced while a snapshot was live; the restore rewound the pending bit, not the line | Line recompute at exit `[git:0d1249b1bb][git:506ae8cc00]` | COMP | Non-lethal ("costs the TB loop its BQL fast path"). Kept unconditional |
| H27 | **riscv device interrupts rolled back** | PLIC SEIP/MEIP, ACLINT MSIP/SSIP, SGEIP and LCOFIP raises landing in-window "dropped for good" | `mip` is inside the snapshot | Funnel-logged external delta + replay `[git:76a7eca0bd]`; device-owned bits carried | COMP | Golden carries it. "a lost MIP_MSIP deadlocks the guest" (`cpu-exec.c` comment) |
| H28 | **Arm `irq_line_state` rolled back** | Every later `arm_cpu_update_virq` read a stale value | Device state inside `CPUARMState` | Carried across the restore `[git:dba5b90256]` | COMP | Golden carries it |
| H29 | **MIPS device IP rolled back** | "a device that waits for an acknowledgement waited forever" | `Cause` is inside the snapshot | Record + replay at `cpu_mips_irq_request` `[git:44ade24280]` | COMP | IP1..IP0 peer writes not covered (§3.4) |
| H30 | WP PMU counting mints LCOFIP | Fabricated LCOFIP with `scountovf` showing no cause | WP TLB-fill counted, overflow raised through the funnel without the guest-write bracket, then replayed | Gate the increment `[git:01b1d3e626]`; deferred-overflow payback from counter truth `[git:db8e637719]` | RC (01b1) / COMP (db8e) | Yes |
| H31 | x86 gdbstub CR8 read/write paths reach the APIC | Latent (vAPIC only arms on Windows) | Two of three doors gated | `[git:390fbfd4c6][git:22a27cf721]` | RC | Yes |

### 5.4 Kicks, icount, agency, locks

| # | Mechanism | Symptom | Root cause | Fix | RC/COMP | Closed? |
| --- | --- | --- | --- | --- | --- | --- |
| H32 | Host kicks truncate the WP | WP content rode host IRQ timing | A mid-excursion `cpu_exit` sets `u16.high`; the WP TB bails at its prologue | Clear the kick per WP dispatch, re-arm at exit `[git:a2712d64b2]` | RC for WP content | Re-arm was level-triggered (H33) |
| H33 | **Fabricated kicks** | 99.92-99.93% of re-arm sets reconstructed a kick nobody deferred | Reconstructed from standing `interrupt_request` levels | Edge semantics: re-arm iff this excursion consumed one (`cpu-exec.c:978`, `:2832-2843`) `[git:d977e4b2a5]` | RC | Yes. 0/333,026 real deferrals lost. **#106 unaffected** (10/10 vs 10/10) |
| H34 | **icount advanced by WP instructions** | 11-27× the physically correct tick count at wpdepth 64 | Under `-icount`, time is retired instructions | Checkpoint per-vCPU counters + global accumulator `[git:800106129c]` (`accel/tcg/icount-common.c:528`, `:545`) | RC | Yes |
| H35 | **WP walk truncated by the CP's remaining icount slice** | x86_ct `-icount` r1/r2 differ (bail stall 191,154 vs 191,180) | A WP TB inherits whatever the CP had left | `ade04795e1` (own quantum) **HELD**: it "leaks WP into GUEST TIME — console diverges from line 306; D4 violated" [ledger #507] | — | **NOT FIXED IN GOLDEN** (R-1016-C adjudicated a bug) |
| H36 | **#106: x86 system-marker stall** | 60/1920 vs 0/1920 wp0 (p=1.09e-18); bimodal minutes-or-hour; guest kernel never returns to user | **The iothread as a concurrent VIRTUAL-deadline consumer racing the WP's per-excursion interposition (freeze/stall/hide/notify cycling)**. "The harmful part of the race is in an uninstrumented aspect" [ledger locus entry] | **vCPU class becomes sole VIRTUAL consumer**: slice bounding, consumption at the breakout, iothread exclusion, halt rule `[git:34e55de9fc]` | RC by intervention (removes the race) | Product 0/24 (x86). "Capstone NOT adjudicated": 19 `stall_gate_FAIL` unadjudicated [ledger closing entry]. **Class #48 stays OPEN** |
| H37 | x86 BQL hold across each excursion | Introduced against #80-era drift; later the only thing keeping VIRTUAL callbacks out of x86 excursions (0 vs 27-73 per boot) | — | Kept. Its three original reasons were paid off elsewhere `[git:620cc7a01c]`; the stall now does its third job `[git:63a6e21ca4]` | Now redundant for correctness | Ruling: keep until post-rebuild. **It suppresses BH execution 30-46×** (verdict37) |
| H38 | AB/BA deadlock: shutdown callback under BQL vs excursion's plugin lock → BQL | 4/9 cells dead at zero CPU | Excursion order is plugin lock then BQL; a seam dispatched the callback with the BQL held | Drop the BQL around the dispatch `[git:13c24d8c4e]`; measured A/B `[git:9769e43f2b]`; comment `[git:783f6b139c]` | RC at the seam | The guest-poweroff direct route is "marked as the open case" |
| H39 | Per-excursion BQL-held flag was file-scope | Another vCPU could drop A's BQL | Storage class | `__thread` `[git:a61f147a70]` | RC | Yes (not reachable at −smp 1) |

**Refuted #106 theories that bear on this area**, each with its killing evidence (ledger):
- The freeze stops the guest clock while the guest executes: D1=0 over 2.9M dispatches.
- Guest clock stopped, backward or discontinuous: 0 of 2,751.
- Translation time ⇒ quantum spent: banned and reverted.
- Guest-visible time steps: +1..+100 ms injected, all closed.
- Improper rollback on normal exits:
  - CPUState and env tail;
  - all writable globals including `timers_state`;
  - every armed QEMUTimer;
  - 299 QOM devices;
  - guest RAM;
  - result: all clean.
- WP eats the interrupt request.
- Tick saturation: ticktax ≤0.7938, lower in the condition.
- Tick double-delivery at the boundary (#37): 0 duplicate pairs.
- Delivery-positioning as DOS: rejected by the slow-program razor (#47).
- Phase-lock: the margin is a code-path constant.
- BQL-hold starvation: the completion path owes nothing; the ±hold A/B is NULL.
- Timer-arm drop: 392,757,140 pairs, 0; hpet tracked VIRTUAL to <1 ms.
- LAPIC pending words and `interrupt_request` across the bracket: 344.8M pairs, 0.
- Kick re-arm: 693.6M decisions, 0 mis-decisions.
- The CPUArchState prefix across the true boundary: 61,194,240 boundaries, 0 leak rows (#69).
- Guest-visible time derivation: rtbisect ALL-wall arm on the icount engine, 0/6.
- MTTCG threading: `thread=single` on the default clock stalls 12/12.
- Slice budget alone (5/5 STALL) and io-translation discipline alone (6/6 STALL).
- The locus wave: in-thread consumption with the iothread still consuming, LA 6/6 STALL; exclusive,
  LX 6/6 CLOSED.

**What #106 teaches this area.**
- It is **not** a rollback defect. Every restore, leak and fabrication channel was excluded with
  liveness on x86, the one ISA with no resync and no replay at all.
- It was cured only by removing a second agent from event evaluation.
- So simplifying rollback (§7 a, b) **does not touch #106**. Only (d) or icount does.

---

## 6. WHAT ACTUALLY MATTERS vs WHAT DOES NOT

### 6.1 Load-bearing properties (each traced to the breakages that violated it)

| P | Property | Breakages that violated it |
| --- | --- | --- |
| P1 | No instrument host cost reaches guest time, in every CP window and callback | H2 (#80). Residual H10, #117, #122 |
| P2 | Every guest-visible clock derives from one oscillator, so one freeze stops all of them | H5, H6, H7, H8, H9 |
| P3 | The freeze is one machine-wide reference, balanced on every exit including longjmp | H3, H4 |
| P4 | **No virtual-time event gets a position inside an excursion** (value frozen AND processing stalled, spec-scoped only) | H11, H12, H13, H14, H15; scope H16 |
| P5 | **State a device or peer writes is never rolled back** | H11 (ISTATUS), H13, H26, H27, H28, H29; latent §3.4 |
| P6 | Host-timer deadlines agree with the architectural compare registers at exit, **and are not moved by the act of checking** | H11 (parked), H19 (re-phased) |
| P7 | No event is fabricated (interrupts, kicks, overflows, expiries); a real one is never lost | H30, H33; the replay-provenance rule |
| P8 | The wrong path consumes zero of every instruction-denominated budget (icount, slice, triggers, PMU, tick) | H34, H35, H9-residual |
| P9 | WP content is independent of host timing (kicks, slice remainder, host IRQs) | H32, H35 |
| P10 | **One agent evaluates guest events: the vCPU, synchronously, at boundaries it owns** | H36 (#106) |
| P11 | A frozen clock must not wedge a legal guest (devices never re-arm at `now`) | H20, H21, H22, H23 |
| P12 | Lock order: plugin lock → BQL; never dispatch a plugin callback under the BQL | H38, H39 |
| P13 | Wrong-path reads return what a real squashed read returns: the frozen value for pure counters, unresolved for device and side-effecting reads, **never a fabricated 0** | §3.1 (golden bug, not fixed) |

### 6.2 What did NOT matter

These were tested and refuted, so do not design for them:
- **The amount of time** a wrong path takes (D4; #45: clock/insn flat across a 3.10× WP-volume sweep).
- Excursion count as exposure (#21).
- Timebase jump size or mass (progcatch).
- Delivery position at a legal boundary (#47).
- BQL starvation (verdict37).
- Threading model (thr wave).
- Device-timer derivation (rtbisect).
- TLB flushing ([memory `feedback_wp_leak_priors.md`]: never the bug).
- **The x86 BQL hold is not load-bearing for correctness** once P4 holds. It stays by ruling.

### 6.3 Mechanisms that existed only because of HOW rollback was done

The golden's rollback is:
- a memcpy of `CPUArchState[0, end_reset_fields)` (`plugins/api.c:1086-1177`) with per-target carve-outs;
- clock value frozen;
- processing originally left running;
- `spec_mode` toggled off in fault-skip gaps;
- then an unconditional per-target re-derivation.

Each item below compensates for one of those choices:

| Mechanism | Compensates for | Receipt |
| --- | --- | --- |
| `plugin_spec_timer_dirty`, `plugin_spec_irq_dirty`, `plugin_spec_timer_expired` | Callbacks running inside the bracket + rollback | deleted: `277ed4d5b7`, `402ce9b7f4`, `b8bdfbe9e3` |
| riscv stimer, ACLINT and WFI resync and gates | Same | deleted: `542188dbe9`, `096829bf25`, `cd92dde13a` |
| **`TCGCPUOps::spec_clock_resync` (unconditional)** | memcpy rolling back compare/status registers under live host timers | still in golden (`cpu-exec.c:2781`); **caused H19** |
| riscv `mip` external record + replay + device-owned carry | `mip` in the snapshot | `cpu_helper.c:908-918`, `cpu-exec.c:1442-1468` |
| MIPS ext-IP record + replay | `Cause` in the snapshot | `mips_int.c:68-98`, `cpu-exec.c:1537-1546` |
| Arm `irq_line_state` carry | Device field in the snapshot | `cpu-exec.c:1357-1363` |
| Line reconciles (`riscv_cpu_update_mip(env,0,0)`, `cpu_mips_plugin_reconcile_irq`) | The line drive deferred or raced while the snapshot was live | `time_helper.c:284`, `mips_int.c:106` |
| Gates on shared funnels keyed on the *target's* spec flag (`riscv_cpu_interrupt` `:853`, `cpu_mips_irq_request` `:68`) | The inability to tell a device event from a WP event | — |
| Every `spec_mode \|\| vtime_paused` widening | The fault-skip gap | §3.7 |
| Entry-race detection at restore | The window opened after the snapshot | deleted `096829bf25`, `b8bdfbe9e3` |
| x86 BQL hold | Two oscillators (H6), the unbalanced freeze (H4), processing in-bracket (H15) | all three paid off `[git:620cc7a01c]` |
| The deferral of the resync to vtime_resume "not at intermediate restore" | Fault-skip intermediate restores | `cpu-exec.c` resume comment |

**The pattern.** Each item is the price of *putting device- and timer-written state into a snapshot and
then letting time-derived processing or device callbacks touch it during the bracket.* The maintainer's
own diagnosis (2026-11-02) names exactly this: "rolled back all the timers to the entry-point time and
then synchronized the state to that time where values weren't captured."

---

## 7. THE SIMPLEST CORRECT SHAPE: constraints, not a design

### 7.1 Constraints by topic

**C-dev: Interrupts raised by devices during an excursion are real.**
- They are applied to live state immediately.
- They are never rolled back and never replayed. Replay is unnecessary if they are never rolled back.
- Their effect reaches the correct path at the first correct-path boundary after exit. The kick is
  preserved edge-wise.
- A device-side path must never consult *this vCPU's* speculation flag to decide whether to apply
  itself. Origin decides. A real event is real whenever it lands.

**C-wpraise: Interrupts the wrong path's own instructions would raise are commit-time effects, never
performed.**

| Class | Instructions |
| --- | --- |
| Software interrupts | MIPS `mtc0 Cause.IP0/1`, riscv `sip.SSIP`, Arm ICC_SGI1R, x86 self-IPI / ICR |
| Priority/mask changes that would unmask | x86 MOV CR8, ICC_PMR, riscv `mie`/`sie`, MIPS Status.IM |
| Counter overflows | PMU, LCOFIP |
| Debug triggers | itrigger decrement |
| Halts | WFI, HLT, WAIT, MWAIT, WFE |
| Exceptions, syscalls, exception returns | commit-time redirects: not performed, fetch continues |

The wrong path never evaluates, delivers or acknowledges an interrupt. A register destination of such
an instruction (the `rd` of `csrrw`) still receives the architectural old value. It is a pure read.

**C-expiry: Timer expiry during the frozen clock is impossible by construction.**
- A not-yet-due deadline cannot come due while the value is frozen.
- An already-due, unconsumed deadline is a real event belonging to E. If any agent processes it during
  the excursion, its writes are device writes (C-dev).
- QEMU's lazy-on-read expiries (MIPS `cpu_mips_get_count`) must not run on the wrong path.

**C-hosttimer: Host QEMUTimers are never armed from rolled-back registers, because no timer register is
ever rolled back.**
- The wrong path writes no compare or control register.
- Device- and timer-written status is not in the snapshot.
- Therefore no host timer needs re-arming at exit.
- Any exit-time "re-derive" must be a provable no-op on an armed timer. **A relative re-arm is
  forbidden.** It re-phases the guest's timer interrupts (H19).

**C-kick: Kicks and exit requests.**
- A kick landing during the excursion must not truncate the wrong path (P9).
- It must survive to the correct path exactly once (edge).
- No kick is reconstructed from level flags (P7).
- `exit_request`, `interrupt_request` and `cflags_next_tb` are never rolled back.

**C-icount: Under `-icount`:**
- the wrong path consumes zero icount (checkpoint/restore or no accounting);
- its own budget is independent of the CP's remaining slice (H35, open);
- an excursion consumes no record/replay events (Tm.9, #139 open).
Under the default clock the same holds for the slice budget (`git:34e55de9fc` save/restore).

**C-mttcg: MTTCG peers.**
- Guest time is one machine clock. A freeze stops it for peers that really execute. That consequence is
  stated (02a Tm, end).
- A peer's correct-path writes to this vCPU's state during the excursion are real events (C-dev).
  - The MIPS MT `mttc0` / `mttgpr` case writes CPU fields that are otherwise WP-writable (GPRs) or
    WP-unwritable (CP0).
  - The design must state whether excursions exclude such peers or whether those fields are merged.
  - The golden does neither (latent).
- The wrong path never writes a peer (golden gates `helper_mttgpr`, `cp0_helper.c:1814-1818`).

**C-io: The iothread.**
- Host-anchored work (fd handlers, BHs, block/net/char completions) is real and runs during
  excursions. On x86 the BQL hold blocks it.
- It must never evaluate VIRTUAL deadlines while the plugin instruments (P10).
- It must never observe or overwrite wrong-path-written state. That holds if the wrong path writes
  nothing a device reads (C-wpraise).

**C-bracket: The excursion is one bracket.**
- It opens before the snapshot, under the lock that orders device writers.
- It closes after the restore.
- It has no internal window in which the vCPU appears non-speculative (the fault-skip gap is
  forbidden).
- Every exit route (normal, longjmp) runs the same close.

**C-read: Wrong-path reads.**
- Pure counter and status reads return the frozen architectural value.
- Device-space reads (MMIO, PIO) and side-effecting system-register reads are not performed. Their
  values are **unresolved** (§4.7), not 0.
- This needs a per-register purity fact from QEMU, which is exposed nowhere today (§4 gap ii).

**C-status: Comparator status bits** (ISTATUS, Sstc STIP, MTIP, TI/IP7).
- They must not change during an excursion.
- At exit they must equal their value at E.
- Whether QEMU should compute them on read (reality) instead of storing them lazily is an interface
  question. Today's lazy store makes a correct-path guest observe "counter past compare, status clear"
  for up to one slice quantum under agency.

### 7.2 Candidate simplifications: the evidence for and against

**(a) The wrong path performs no commit-time writes, so timer compares and pending bits are never rolled
back and no resync or replay is needed.**

FOR:
- It is reality (§1.1).
- Every resync and replay mechanism in §6.3 exists only because some state was written or rolled back.
- The golden already gates most writers individually. 02_shape §3.4 generalizes them.
- The unconditional resync is itself a bug source (H19, not fixed in golden). Removing it fixes a
  defect rather than merely simplifying.
- `git:a53b5951c0` / `d3deb654f9` prove the precondition in their own words: "helper_mtc0_count and
  helper_mtc0_compare return in spec mode, so no speculative write reaches the timer, and the
  excursion's clock freeze stalls virtual-clock processing, so no deadline expires inside it."

AGAINST / where (a) is wrong or incomplete:
1. **Reads with side effects are writes.** ICC_IAR, PLIC claim, UART RX, i8259 acknowledge, PIT latch,
   and QEMU's own lazy expire in `cpu_mips_get_count` must all be in the commit-time class. The
   prior is explicit: "a read touching something and causing an implicit write" (2026-08-13).
2. **(a) must not over-reach onto pure reads.** The golden's `ARM_CP_IO` gate returns 0 for
   CNTVCT/CNTV_CTL/CVAL (§3.1), which fabricates a value. "Not performed" applies to writes and to
   side-effecting reads only.
3. **Instructions that mix a register-file write with a commit-time effect** must be split:
   - `csrrw` (rd receives the old CSR value; the CSR write is not performed);
   - MIPS `mtc0 Compare` (two effects: Compare and the TI clear);
   - `mtc0 Cause` (software bits plus line drive).
4. **The "register file" boundary must follow real renaming,** not QEMU's struct layout: flags,
   FP status (FPCR/FPSR, `fcsr`, MXCSR) and thread pointers are renamed on real cores. IF and DAIF
   are moot for interrupts, because the wrong path never polls, but they matter for wrong-path values.
5. **A wrong-path read of a register whose wrong-path write was not performed** sees the value at E.
   A real core would have stalled at the write. That value is a WP-content fact for gem5 arbitration.
   It may warrant the taint 02_shape already defines for unobserved inputs.
6. **(a) does not by itself cover state written by others during the excursion.** That is (b).

**(b) The snapshot excludes device-written state.**

FOR:
- Every lost-interrupt and storm defect in §5.3 and H11 is a device- or timer-written field inside the
  snapshot.
- Excluding them deletes:
  - the riscv replay, the MIPS record/replay and the Arm carry;
  - the line reconciles;
  - the entry-race detection;
  - the BQL brackets inside the restore (H38's third lock acquisition is "RISC-V's alone").
- 02a W.1 states the definition: "exactly the state the wrong path can write and that no device or
  peer can write".

AGAINST / where (b) is wrong:
1. **(b) is only correct for a field the wrong path does not write.** A field written by both is
   *genuinely mixed* and needs a per-bit merge (the golden's replay). Under the golden's gating, the
   following were all wrong-path-written: riscv `mip` (CSR writes, PMU overflow); MIPS `Cause` (mtc0
   IP0/1, DC, exception-entry fields if ever run); Arm `ctl` (MSR CVAL/CTL → `gt_recalc_timer`).
   **(b) is safe if and only if (a) is complete for that field.** The design must prove per field
   that the wrong path cannot write it. A whole-state diff verifies it (02_shape §3.4).
2. **"Device" must include peers and timers.** A MIPS peer's `mttc0 Cause` IPI (IP0/IP1) is
   peer-written CPU state that the golden snapshots and does not record (§3.4). **`mttgpr` makes
   GPRs peer-writable**, the register file itself. That is the one case where the register file is
   mixed. It needs either peer exclusion during excursions or a stated limitation.
3. **Computed bits stored lazily** (ISTATUS, Sstc STIP, TI) are timer-written. Excluded is correct.
   Excluding them changes nothing only if nothing writes them during the bracket (C-status).
4. **The snapshot can no longer be a contiguous memcpy prefix.** The golden's prefix forced carve-outs
   (breakpoints, `irq_line_state`, the `mip` device mask). A field-enumerated snapshot (02a W.1) is
   the consequence. Its completeness has to be shown by a whole-state diff, since "Enumerated zeros
   are survivorship bias" (ledger #69's scope note: 86 of 101 prefix segments were "untested-because-
   never-written").

**(c) A value freeze plus a processing stall.**

FOR:
- H15: it deleted four mechanisms. 188 → 0 callbacks entered inside excursions, with events
  repositioned rather than lost.
- iodl: 0 hidden due deadlines over 44M evaluations.
- Ledger #38's "full-clock-freeze model ... no time-derived event can fire, so there is nothing to
  reconcile".
- H16 proves the *scope* constraint: spec-scoped only, never machine-wide or CP-window.

AGAINST / caveats:
1. **Under complete (a)+(b), the stall's correctness role shrinks to almost nothing.**
   - A not-yet-due deadline cannot come due while the value is frozen.
   - An already-due one is a real event (C-expiry), and processing it during the excursion is
     harmless if its writes are excluded from the snapshot.
   - The stall's measured value (H15) was earned in the rollback world, before (a) and (b).
   - **Removing it under (a)+(b)+(d) is UNTESTED.** It should not be dropped on argument alone. The
     maintainer warns this took forever.
   - It is cheap: four read sites and a refcount.
2. The stall's Dekker re-notify handshake exists because the iothread is a VIRTUAL consumer
   (`git:e33fdc7e58`: "a deadline hidden from a main loop that is never re-notified is a hang"). Under
   (d)'s exclusion, the iothread is not that consumer while engaged. The handshake matters only across
   the halt-rule lift. The designer should account for which agent the hidden deadline is hidden
   *from*.
3. The stall/freeze cycling is itself part of #106's race habitat ("the race between the iothread's
   asynchronous VIRTUAL timer consumption and the WP machinery's per-excursion interposition on it
   (stall/hidden/notify/freeze cycling)", ledger locus entry). (c) without (d) on the default clock is
   **measured unsafe** (stock: 12/12 STALL, sepwave S).
4. Under MTTCG the freeze is machine-wide. A peer's guest time stops while it executes. That is a
   stated consequence, not a defect (02a Tm).

**(d) The vCPU as the sole VIRTUAL consumer.**

FOR:
- The only intervention that cured #106 on the default clock: LX 6/6 closed vs LA 6/6 stall,
  "REMOVING THE IOTHREAD AS A VIRTUAL CONSUMER does" cure it.
- Product: 0/24.
- Reality: "A real core has no such second agent: it is the sole, synchronous evaluator of its own
  pending events" (qm:1165-1169).
- Determinism: delivery is bounded in guest instructions, not host time.
- 2.4× faster than icount in the locus cells.
- `-icount` is the same property by construction.

AGAINST / caveats:
1. **Complexity**:
   - a duplicate of icount's prologue billing (`u16.low`);
   - unwind refunds;
   - the halt-rule park/lift;
   - notify redirection;
   - five tripwires;
   - a shipped env lever `CST_BUDGET_QUANTUM` (02a moves the levers out).
2. **Delivery lag up to 65,535 guest instructions.** A real core takes an interrupt within a few
   instructions of assertion. That widens the stored-status staleness (§3.2) and moves where kernel
   timer work lands. Async handlers are excluded by default, but their *consequences* are traced.
3. **Not fully adjudicated.** "PENDING — the capstone is NOT adjudicated ... stall_gate_FAIL=19 ... with
   NO verdict file" [ledger closing entry]. The micro-mechanism is unnamed ("in an uninstrumented
   aspect").
4. **(a) and (b) do not replace (d).** #106 occurred on x86, which had no rollback of timer or pending
   state at all, with every rollback channel excluded at full power. Rollback simplification and agency
   are independent axes.

### 7.3 A further observation for the designer (evidence, not a proposal)

**On the default clock, guest time is host wall time divided by the freezes.**
- A traced guest runs at 0.072-0.111× realtime [hang-class memory].
- The #106 fixture retired ~2,800 instructions per 1 ms tick, with 64-70% of all retired instructions
  in interrupt context [ledger CONFIRMED list].
- "~100-250x too many [ticks] without [icount]" against physically correct counts under
  `-icount shift=0,sleep=off` [memory `project_smp_attribution_followups.md`, interrupt-volume
  verdict].
- By reality's measure, the kernel's time-driven behaviour on the default clock is wrong by two orders
  of magnitude in interrupts per instruction. Every freeze mechanism in this dossier exists to keep a
  *host-derived* clock from absorbing non-guest work.

**An instruction-derived clock (`-icount`)** satisfies P1, P4, P8 and P10 by construction. The
maintainer has called it "a prereq for determinism, and record/replay". The recorded costs:
- it forces `thread=single`, so there is no MTTCG (`tcg-all.c:74-78` per the rtbisect entry);
- it is slower than agency (52 s vs 21.6 s);
- the plugin crashes under rr (#139);
- the I/O-replay memop attribution issue (#497);
- the held own-quantum bug (H35);
- "-icount MASKS the aarch64 stall and does not fix it", so icount can guarantee a property but must
  never substitute for finding a leak [hang-class memory].

Which clock is the default is a maintainer decision. It is recorded here because it is the largest
reality lever in this area.

---

## 8. EVIDENCE

### 8.1 Lessons (hard truths, with the WHY)

1. **Freezing a clock's value is not freezing time.** Processing must stop too, and only for the
   excursion. Receipts: `git:e33fdc7e58`, `git:63a6e21ca4`; H16 (6/12 red when machine-wide).
2. **Two oscillators cannot be frozen together.** Remove one; don't reconcile them. A monotone counter
   corrected only upwards ratchets (`git:c1657092ce`).
3. **Device state that lives inside the CPU struct is still device state** (`git:dba5b90256`). Rolling
   it back loses real interrupts (`git:76a7eca0bd`, `git:44ade24280`).
4. **A resync that re-arms relative to now is not idempotent.** It re-phases every timer interrupt
   (`git:a53b5951c0`, `git:d3deb654f9`). "Unconditional because idempotent" was false for two of the
   four targets.
5. **A gate that only declines needs no record** once processing is stalled: "A spec gate only declines
   ... because the firing it declines was never taken off the timer list" (qm:871-884).
6. **The excursion window must open before the snapshot, under the BQL.** Entry races erase raises
   (`git:158d0e2c80` → `git:b8bdfbe9e3`).
7. **No fabricated events.** Replay only a recorded real event with single-shot semantics, or
   re-derive from counter truth (`git:d977e4b2a5`, `git:db8e637719`; ruling 2026-08-19).
8. **A frozen clock turns latent device bugs into permanent wedges.** They are upstream defects fixed on
   the fork, not tracer limitations (`git:964fbeb09a`; qm:959-962).
9. **#106 was an agency race, not a leak.** The second evaluator had to go (`git:34e55de9fc`). The
   three-arm filter must be applied before proposing any stall mechanism [memory
   `feedback_106_three_arm_filter.md`].
10. **Time is never the cause** of a stall. "if the clock is frozen, time is not the issue" (2026-08-12).
11. **A hang fix closes a mechanism, never the class.** Size the evidence against ~19% rates; a quoted
    "8/8" is 19% luck [memory `project_hang_class_never_closed.md`].
12. **Instrument the condition, prove the instrument can fire, beware structural nulls.**
    - The x86 BQL hold made pendcatch's zeros "substantially structural".
    - SUPPAUDIT samplers were "CORRECT-PATH ONLY BY CONSTRUCTION" (ledger 58).
    - The env statediff was blind to the CPUArchState prefix until #69.
13. **Translation-time guest probes are re-executed by the wrong path.** Filter on spec mode (ledger,
    survivor-B entry).
14. **An escaped wedge writes a trace that passes every check** (53× kernel work at correct user
    coverage). Raising timeouts converts hangs into silently corrupt deliverables [hang-class memory].

### 8.2 Failures and golden bugs, with golden status

| Failure | Golden status | Receipt |
| --- | --- | --- |
| Unconditional resync re-phases MIPS and RISC-V timer interrupts | **NOT FIXED** (fix commits on no branch) | `a53b5951c0`, `d3deb654f9`; golden `cp0_timer.c:229-255`, `time_helper.c:224-236` (re-arms at :227, :231) |
| aarch64 wrong-path reads of `ARM_CP_IO` registers (CNTVCT, CNTPCT, CNTV_CTL, CNTV_CVAL, ICC_*) return 0, a fabricated value, in system and user mode | **NOT FIXED** (found by this research) | `op_helper.c:1029-1031`, `:1069-1074`; `helper.c:3331-3339`, `:3378-3390`, `:3561-3563` |
| x86 wrong-path port-I/O, x2APIC-MSR and MMIO reads return 0 (should be unresolved) | **NOT FIXED** (by design in golden) | `misc_helper.c:52-58`, `:651-662`; qm "Suppressing device..." |
| Wrong-path reads advance the deterministic user tick | **NOT FIXED** | `cpu-exec-common.c:46-49`, `cpu.h:692`; 02a Tm.6 |
| WP walk truncated by the CP's remaining icount slice | **NOT FIXED** (`ade04795e1` held: it leaks into guest time) | ledger #504, #507 |
| MIPS peer `mttc0 Cause` IPI (IP0/IP1) during this VPE's excursion is erased by the restore | **NOT FIXED, latent** (unmeasurable: no traced MT SMP cell) | `mips_int.c:73-82` comment; `git:5b9ecaec94`, `git:44ade24280` SMP note |
| MIPS `mttgpr`/`mttc0` from a peer into this VPE during its excursion is rolled back | **NOT FIXED, latent** (target side unguarded) | `cp0_helper.c:1809-1821` gates only the writer |
| In-TB callbacks charged to the guest clock | **NOT FIXED** (#122 pending) | ledger closing entry |
| CP bracket-edge leak ≤2.13 ms/window | **NOT FIXED** (#117 → Phase 3) | ledger #117 |
| Translation time charged to the guest clock | **NOT FIXED** (revert) | `81f5d4da58` / `faf1e1aff7` |
| Plugin crashes under record/replay | **NOT FIXED** (#139) | ledger |
| #106 capstone: 19 unadjudicated stall-gate FAILs | **OPEN** | ledger closing entry |
| mipsel malta freeze (~1%, sleeping to the 13.42 s ceiling) | **OPEN** | `git:5b9ecaec94` |
| aarch64 no-icount stall 4/21 (2026-07-25); later 0/32 [0, 10.9%] | **OPEN / unmeasured at power** | memory `project_smp_attribution_followups.md` item 3; hang-class verdict30 |
| riscv `vstimer` gate (item 14b) | **BLOCKED** (no guest reaches it) | `git:ab96872703` |
| LAPIC reserved-vector-0 latch (upstream) | **NOT PATCHED** | ledger 63 |
| Guest-poweroff direct route under the BQL (AB/BA shape) | **OPEN** (marked) | `git:13c24d8c4e` |
| aarch64 gt park, x86 #80, peer thaw, TSC two oscillators, RTC host, riscv mcycle, kick fabrication, LCOFIP, icount advance, GIC/CP0 re-arm-at-now, Count shared base, Compare wrap, Cause atomics, gdbstub CR8 | **FIXED in golden** | the shas in §5 |

### 8.3 Capabilities the design must account for

| Capability | What it is, and why it exists | Receipt |
| --- | --- | --- |
| Zero-time wrong path, any depth | The §3.8 / D4 contract | `cpu-exec.c:2466`, `:2685` |
| CP instrument cost excluded from guest time | #80 | `cpu-exec.c:2885`, `:2907` |
| One time base (TSC locked to VIRTUAL; RTC on VIRTUAL; riscv mcycle on VM ticks) | Oscillator defects | `cpu-timers.c:373`, `rtc.c:141`, `git:d969a14bec` |
| Processing stall, spec-scoped | P4 | `qemu-timer.c:261`; `cpu-timers.c:288`, `:304` |
| icount checkpoint | P8 under `-icount` | `icount-common.c:528`, `:545` |
| Kick deferral with edge re-arm | P7, P9 | `cpu-exec.c:978`, `:2832` |
| vclock agency (non-icount system mode), with the halt rule | #106 | `cpu-exec.c:3426`, `cpu-timers.c:580`, qm:1162-1230 |
| Async-interrupt exclusion (`interrupts=1` opt-in) | §3.6 | memory `project_async_interrupt_exclusion.md` |
| User-mode deterministic tick on four ISAs | §3.9 | `git:e693a93374..b869a0d882` |
| Upstream device fixes and backstop, with their tests (GIC/R4K clamp, re-arm bound, itrigger, Count base, Cause atomics) | P11 | `tests/unit/test-timer-rearm-bound.c`, `tests/tcg/riscv64/itrigger-priv.S` |
| Lock-order seam (shutdown dispatch drops the BQL) | P12 | `git:13c24d8c4e` |
| Diagnostic instruments (`CST_CLKEQ`, `CST_CLKAUDIT`, statediff, kickcatch, …) | Hunts. "instrumentation does not ship" (`git:c1657092ce`) | 02a §2.4 REMOVE list |

### 8.4 Unnecessary complexity: do NOT carry

Each item exists only to compensate for another mechanism or for a gap in the instrument:

1. **`spec_clock_resync` and all per-target resync bodies** (`arm_cpu_plugin_resync_timers`,
   `riscv_cpu_plugin_resync_timers` + `riscv_plugin_reconcile_timers` + `riscv_aclint_mtimer_plugin_resync`
   + `riscv_pmu_plugin_resync`, `mips_cpu_plugin_resync_timers`, `x86_spec_clock_resync`'s per-thaw
   call). These compensate for rolling back timer state. They harm MIPS and RISC-V (H19).
   - The x86 one only arms the TSC lock once. Arm the lock at install instead (an observation: "Nothing
     is armed unless a plugin freeze runs").
   - `riscv_pmu_plugin_resync` pays back a callback that bailed. Under the stall, that callback cannot
     run in the bracket.
2. **Interrupt replay and carries**: the riscv `plugin_spec_mip_set/clear`, `plugin_mip_guest_write`,
   the device-owned mask, the MIPS `plugin_ext_ip_set/clear`, the Arm `irq_line_state` carry, and the
   BQL brackets inside the restore. These compensate for device state inside the snapshot.
3. **Line reconciles at exit.** They compensate for gating device line drives on the target's flag.
4. **Spec gates inside shared device funnels** (`riscv_cpu_interrupt`, `cpu_mips_irq_request`, the
   timer callbacks' `vtime_paused` widenings). They compensate for the missing origin fact and the
   fault-skip gap.
5. **The fault-skip gap itself**, and the "defer resync to resume, not intermediate restore" ordering
   rule. These compensate for toggling spec mode mid-bracket.
6. **The x86 BQL hold.** Its reasons are paid off (`git:620cc7a01c`). It is kept by ruling until after
   the rebuild. If it stays, it must be stated as a ruling and not as a correctness requirement. Note
   its BH-suppression cost.
7. **The `ARM_CP_IO`-wide read suppression** returning 0. This compensates for the missing per-register
   purity fact. It fabricates values.
8. **The 119 `getenv("CST_*")` levers** (counted in occurrences, ledger 76), including `CST_NOFREEZE`,
   `CST_RUNTIMERS`, `CST_NO_BQLHOLD` and `CST_TIMER_DIAG`. These are hunt instruments (02a §2.4).

---

## 9. Doc inconsistencies found (to reconcile, not propagate)

1. `qemu_modifications.rst`, "Suppressing device and global side effects" says "A gated timer expiry
   ... additionally records that its delivery was deferred, so the excursion-exit resync ... knows to
   re-deliver it". This is stale. The same file, at qm:876-884, says "No flag now records that a
   reconcile is owed", and `git:b8bdfbe9e3` deleted the MIPS record.
2. `cpu-exec.c`'s kick re-arm comment block says the kick "is reconstructed from the request flags".
   The very next block (edge semantics) says "The request flags are NOT consulted"
   (`cpu-exec.c:2808-2831`).
3. The x86 BQL-hold comment's opening paragraph still gives the #80-era justification (the tsc=reliable
   watchdog story). Later paragraphs in the same block say both reasons are paid off.
4. The `gt_virt_cnt_read` user-mode comment says the tick also covers "one speculated on the wrong
   path" (`helper.c:3540-3547`). On aarch64 that read never reaches the function (§3.1).
5. The `cpu_mips_irq_request` comment says IP1..IP0 "arrive here from the guest's own (speculative,
   therefore discardable) Cause writes". That is false for peer `mttc0` writes under MT (§3.4).
6. 01 §3.8's "resynchronised to the frozen time on exit" names a mechanism. The maintainer clarified
   its meaning (2026-11-02). 02_shape open item 1 already flags it.
