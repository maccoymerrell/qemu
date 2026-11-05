# ChampSim Tracer — Lessons: the golden's defects, with receipts, and what the last attempts hit

*Companion to Layers 1–4 (01 §5). §1 enumerates every golden-tracer defect the design of record
names, each with its git or document receipt and its status in the golden tree. §2 lists the
instrument defects (upstream QEMU) the golden branch fixed, which the rebuild re-fixes from their
descriptions. §3 records the process failures of the earlier attempts. Receipts are commit shas on
`champsim-trace` or anchors in the golden's docs; "status" is what those receipts say — the
golden's code is closed to the author of this document (01 §4.8), so a status read from a commit
message alone is marked as such.*

*Why this exists: the acceptance comparison (validation.md §1) treats the golden as a flawed
reference. Without this list, every known golden defect would reappear as a "difference to fix";
with it, each is recognised and adjudicated on correctness.*

---

## 1. Golden defects

| # | Defect in the golden | What reality requires (design of record) | Receipt | Status in golden |
| --- | --- | --- | --- | --- |
| G1 | `REP` and MOPS were not rendered one entry per iteration with each iteration's own accesses and register writes; the fan-out shape depended on how QEMU translated the loop | 01 §3.3, 02 §1.4: one body entry per iteration on both paths; a MOPS copy iteration is one load and one store | `ffc26a76b8` (2026-07-29, REP fan-out counts the program), `ad10a42c44` (2026-07-28), `7594901a7e` (2026-07-30, MOPS), `e1c3e4a238`, `30e2246c0e` (2026-10-28, per-iteration register writes, one access per MOPS iteration) | the 2026-10-28 messages state both paths iterate; 01 §3.3 rules the golden's shape is never the reference. Unverified against code |
| G2 | Wrong-path loops de-duplicated: a wrong path that loops did not record every iteration it fetched (the stuck-PC / no-forward-progress guard ends it) | 02 §6.3: every iteration until the stop; 02 §6.4: only budget or fetch fault stops | ruling 2026-11-02; `50c7a6f78b` (2026-05-03, forward-progress guard); `architecture.rst` *wp-termination* ("stuck bail"); `limitations.rst` "Stuck-PC speculative-loop guard" | present |
| G3 | Host reasons stop a wrong path: stuck-PC guard, store soft budget, nop-slide cap, halt ends the session, MOPS clamp (256 bytes), code-buffer exhaustion cuts the chain | 02 §6.4: exactly budget or fetch fault; 02a §5: no host stop | `architecture.rst` *wp-termination*; `qemu_modifications.rst` "Aborting unsandboxable instructions", `MOPS_SPEC_MAX_BYTES`, `qemu_plugin_spec_store_overflowed`, `qemu_plugin_spec_reserve_exhausted` | present (the reserve-exhaustion cut is counted as "must be 0"; the others are design) |
| G4 | A wrong-path syscall-type instruction is made to raise, the block carries `SYNTHETIC_FAULT` with `BB_FAULT_INSN` at it, and the chain continues at the fall-through | 02 §6.3: the instruction is fetched, recorded with its kind, and takes its evaluated path; a target at another privilege is a fetch fault; no fabricated fault marking | `reference.rst` "`BRANCH_SYSCALL_TYPE`"; `qemu_modifications.rst` "Wrong-path syscalls: fetched, never performed" | present |
| G5 | A conditional trap (MIPS `teq` family, x86 `into`/`bound`) classified as a compare that may except, not ending its block | 02 §2: syscall kind with the conditional flag; ends the block like a conditional branch (ruling 2026-11-03) | `5bf597d751` (2026-07-26), `b90bcf8255` (validator pin), `1ae1d1973b` (2026-09-16) | present |
| G6 | MIPS `jr $ra` not classified a return; x86 `iret`, MIPS `eret`/`deret`, RISC-V `dret` classified `BRANCH_RETURN` | 02 §2: return by the architected hint (`JR $31`); exception return is its own kind, distinct from a return | `reference.rst` "`GEN_OP_RET`" | present |
| G7 | Branch type is a single enum (jump/call/return/cond flavours); no call+return combination, so RISC-V's pop-then-push `jalr` cannot be stated | 02 §2: kind + flags {conditional, call, return} (ruling 2026-11-04); `format.rst` planned change (g) | `reference.rst` "Branch types"; `extending.rst` "Adding a branch type" | present |
| G8 | Thread identity from the per-thread pointer register with Linux-specific fallbacks (`current_task` through the kernel GS base at `curtask_off`, `SP_EL0`/`$28` as `current`, the RISC-V `tp`/`sscratch` pairing) | 02 §5.2: threads named by the user stack pointer at the true kernel endpoints; the thread-pointer write only locates a switch; no tie to any OS (ruling 2026-11-02; 01 §4a) | `a632827d20` (2026-07-25), `qemu_modifications.rst` "`qemu_plugin_get_thread_ptr`", "`qemu_plugin_set_current_task_offset`"; `reference.rst` "`curtask_off`" | present |
| G9 | Address space carried as a "label" (CR3/TTBR0/SATP, and on MIPS the 8-bit `EntryHi.ASID` on every model) with a compact index that may be reused | 02 §5.4: the page-table root; MIPS cores without a hardware walker refused at install (ruling 2026-11-04); `format.rst` planned change (k) | `format.rst` §4.1a; `qemu_modifications.rst` "`get_plugin_state`"; `f2b6e2f4e7` (2026-08-06, MIPS root where the walker runs) | present (partial MIPS move toward the root per `f2b6e2f4e7`) |
| G10 | Destination values and the branch outcome captured at the next instruction, next block or next dispatch (the pending-seal slot, the deferred previous TB), so a block is held open past its last instruction | 02a §2: every fact at the instruction's completion; 03 §0 rule 1 | `architecture.rst` "pending-seal slot", *regdata-semantics*; `81144d7401` (2026-08-09) | present (structural) |
| G11 | A cap on self-modifying-code revisions (`smc_revisions=1024`) that stops minting and keeps referencing the last revision | 02 §1.7: no cap; a record names the bytes that executed | `7503d62587`, `ea7a3b3f5e` (2026-07-23/24); `reference.rst` "`smc_revisions`" | present |
| G12 | Device-I/O owner attributed by stream position when no doorbell was observed (`attr = 0` "positional") | 02 §5.5: an absent owner, never guessed; `format.rst` planned change (i) | `format.rst` §4.1b; `88d9b7e526` (2026-07-16, exact owner), `c317861716` (2026-07-23) | present |
| G13 | The user-mode deterministic time base is one counter per vCPU | 02 §7.4: one per process, shared by its threads | `qemu_modifications.rst` "`CPUState::plugin_det_ticks`" | present |
| G14 | Capstone in the tracer as an operand/classification decoder | 01 §3.1: zero Capstone in the tracer; the referee only | `b04bf6a6ff` (2026-09-17, "THE DELETION"), `69bc085293`, `3b21305afe` | fixed in golden; `limitations.rst` still carries two stale paragraphs (01 §5) |
| G15 | `CF_PCREL` under plugins mints per-instruction records at another mapping's virtual addresses | a block's identity carries its virtual PC (04 §2.7) | `968348d80a` (2026-09-23) | fixed in golden; re-implemented by the rebuild |
| G16 | A global `exec_lock` serialises every vCPU's execution callback across whole excursions | 03 §4: per-vCPU structures, one short data lock | `architecture.rst` "Synchronization summary" | present (design) |
| G17 | Fragment splitter and chain assembler reconstruct true blocks from QEMU translation blocks after the fact | 03 T2: the template builder completes a static block across translation boundaries at translation time | `architecture.rst` *cp-flow*; `311f1107be` | present (design) |
| G18 | Wrong-path memory faults poisoned/killed dependents, later replaced by synthetic-fault marking that stops at the first | 02 §6.3: a back-end fault is never taken; every raising instruction is marked; the walk continues; `format.rst` planned change (j) | `a1a0291db4`, `18bbec8956`, `8d2212437b` (2026-07-12) | present (marking stops the block; the rebuild marks and continues) |

Kept deviations (not defects): the MIPS Compare-behind-Count rescue (02 §7.1, until measured);
`wpprune`, `icount`/`symbol` windows, `histogram`, `iframe_rate`, the stats log, the SimPoint file
naming, `cst_attach` (02 §10, the 2026-11-03 "keep" ruling).

## 2. Instrument defects the golden branch fixed upstream QEMU for

The rebuild's base is upstream `fcaf5a461c` (v10.0.8, `stable-10.0`). These defects are upstream QEMU's; the
golden branch fixed them, and the rebuild re-fixes each from its description in
`qemu_modifications.rst` (readable) rather than from the golden's code (closed). Each is a cell in
the validator before it is fixed.

| # | Defect | Where | Receipt |
| --- | --- | --- | --- |
| I1 | MIPS MT: `DVPE` disables the issuing VPE too; `-smp 4` boots stall | `target/mips` `mips_vpe_active` | `qemu_modifications.rst` "MIPS MT: a disabled processor still has one VPE running" |
| I2 | user-mode `probe_access` returns a host pointer under `TLB_MMIO` so bulk helpers' accesses go unreported | `accel/tcg/user-exec.c` | `qemu_modifications.rst` "`probe_access`" |
| I3 | a timer callback re-arming at the current time loops `timerlist_run_timers` under the BQL; MIPS GIC timer wedge | `util/qemu-timer.c`, `hw/timer/mips_gictimer.c` | `4f01146454`, `78cec2d8b6`, `df63f5ddde`, `5a5d5d8ef4` (2026-08-10/11) |
| I4 | RISC-V instruction-count trigger arms a past deadline and miscounts privilege | `target/riscv/debug.c` | `qemu_modifications.rst` "The RISC-V instruction-count trigger" |
| I5 | AArch64 PAN applies to a debug read | `target/arm/ptw.c` `get_S1prot` | `1ea6a3af21` (2026-09-16) |
| I6 | a host `SIGBUS` on a guest code fetch (`cm.jalt`) is treated as a QEMU bug | `linux-user/signal.c` | `qemu_modifications.rst` "`host_sigbus_handler`" |
| I7 | a single-iteration `REP` translation takes a trailing pass that exposes `EIP` on the REP | `target/i386/tcg/translate.c` | `5a6cb09d0a` (2026-10-28) |
| I8 | x86 lazy flags are stale in a mid-block register read | `target/i386` | `qemu_modifications.rst` "x86 lazy-flags resolution" |
| I9 | `do_fork` fails every guest thread when static TLS approaches the fixed stack size | `linux-user/syscall.c` | `qemu_modifications.rst` "Guest threads in user mode" |
| I10 | `getrandom` bypasses `-seed`; pids leak host identity; 64-bit guest `mmap` placement depends on host threads | `linux-user/{syscall,main,mmap}.c` | `qemu_modifications.rst` "Deterministic guest input" |
| I11 | MIPS debug reads resolve through the TLB, not the hardware walker | `target/mips/system/physaddr.c` | `51ecd23f90`, `3282e2983c` |

## 3. What the earlier attempts hit

From 01 and CLAUDE.md, so that none recurs:

1. **Mechanism in hand, intent out of view** — code and docs written from the golden's mechanism
   without the purpose statement in view (01, preamble). Remedy: 01 rides in every agent's context;
   Layers 2–4 are the sole source; the golden's code is closed.
2. **Patch-to-perfect loops** produced the golden's shape (01 §4.8). Remedy: each fix is a
   tear-out-and-rebuild of the affected region from the intent (01 §4.5).
3. **Work spread over ~130 checkouts and a dozen branches**, fixes "done" in three places and
   landed in none (CLAUDE.md). Remedy: one branch, land it or lose it, base sha stated.
4. **Checks without subjects**: gates matching nothing, exit codes of a `tail`, `timeout` exit 124
   read as a verdict (CLAUDE.md). Remedy: every check in 04 §7 must fail before it passes.
5. **Fabricated events** (synthesised interrupts, timer kicks) and detect-and-handle layers in
   place of fixing a hang at its source (CLAUDE.md). Remedy: 02 §4, §7; 02a §10.
6. **Identity by root, ASID or pid**, tried repeatedly and failed (01 §3.6). Remedy: content at
   vaddr; threads by the user stack pointer.
7. **Redundant and invented state** in the design documents themselves (this rebuild's own layer
   work, 2026-11-04): fields derivable from others, wire vocabulary pulled into capture structures,
   inherited mechanisms presented as design. Remedy: one home per fact; facts in the structures,
   encoding in one table; the reading boundary of 04 §0.1.
