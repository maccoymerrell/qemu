# R5 — WHERE AND WHOSE: system mode, threads, address spaces, privilege, faults, interrupts, multiple vCPUs

Layer 2 research dossier. Reality first, then intent, correctness, the instrument, and only then the evidence.

**Tree check.** `/mnt/md0/QEMU/qemu`, branch `tracer-rebuild` (HEAD 9cd28c88b2), verified at start. Golden =
`champsim-trace` @ 47e954b18e; the plugin and QEMU sources in the working tree equal the golden tip
(`git diff --stat champsim-trace HEAD` over plugin/accel/target/plugins: empty). QEMU base is 10.0.8
(VERSION). Every file:line below was opened in that tree, by me or by a research agent whose report I
spot-checked against the source. Where an agent's claim was checked, the check is noted.

**Receipt legend.** `[A:]` architecture.rst, `[L:]` limitations.rst, `[F:]` format.rst, `[R:]`
reference.rst, `[I:]` rebuild/docs/01_intent.md, `[M:]` memory_archive/memory/<file>, `[LG #n]` the
archived ledger `rebuild/docs/_ledger_archive_2026-11-01.md`, `[V:]` maintainer_directions_verbatim.md,
`[sha]` a commit on `champsim-trace`. **[arch]** marks a statement of architectural or Linux fact that
rests on the ISA definition or the Linux kernel, not on a file in this tree. The QEMU target code is
cited as the model wherever it carries the fact.

---

## 1. REALITY — what physically happens

### 1.1 A whole guest OS on several CPUs

A system-mode guest is a kernel plus many processes. Each process has one address space and one or more
threads. N physical CPUs (QEMU vCPUs, one `CPUState` each) each execute exactly one hardware context at a
time. The kernel's scheduler multiplexes software threads onto CPUs. The facts below hold on every one of
the four ISAs. Per-ISA differences follow.

- **A CPU always executes for some address space and at some privilege.** At every instruction boundary
  the CPU has one current translation regime (page-table root and ASID), one privilege level, and one
  register file that belongs to the software thread the kernel last switched in.
- **"Which thread" is a software fact, not a hardware one.** No ISA has a hardware thread ID. The kernel
  decides which task is current and records it in its own data structures (Linux `current`). It
  publishes that choice through architectural registers that it reloads at every context switch. Which
  register depends on the ISA (§1.3).
- **A thread migrates.** The scheduler may resume a thread on a different CPU after any preemption or
  block. Its user register file, its thread pointer, its kernel stack, and its address space go with it.
  Nothing else does: the CPU's TLB, its pending interrupts, and its per-CPU kernel data stay behind.
- **Program order is per thread.** It is not per CPU. When a thread is preempted inside the kernel, its
  next instruction in program order may run on another CPU, possibly much later.

### 1.2 Address spaces: creation, destruction, reuse

| Event | What physically happens (all ISAs unless noted) |
|---|---|
| **fork** | A new address space is created whose page tables map the parent's pages copy-on-write. Its root is a new physical page. Identical virtual addresses now hold identical bytes in two address spaces, until one side writes. The first write to a shared page takes a write-protection fault (§1.5), and the handler copies the page. |
| **exec** | The address space is replaced wholesale: the old root is freed and a new one is installed. The same pid continues, now with different code at possibly the same virtual addresses. **A marker that ran before exec belongs to the old image.** [A:1649ff], `[M:project_sysmode_wp_marker.md]`: "the wrapper-then-execve model is DEAD". |
| **exit** | The address space is destroyed. Its root page returns to the allocator, and its ASID or PCID returns to the pool. |
| **Root reuse** | Linux hands a freed root page to the next fork. A later, unrelated process may run under the **same root value**. Receipt: `[b19a3cf44c]` "Linux hands the freed root page to the next fork". |
| **ASID reuse** | ASIDs are a small hardware tag space: MIPS 8 bits in EntryHi, ARM 8 or 16 bits, RISC-V up to 16 bits, x86 PCID 12 bits. The kernel recycles them by generation rollover, and the same value then names a different process. Receipt: `[c2404ac827]` "MIPS 8-bit ASID gets recycled at rollover". |
| **KPTI** | With kernel page-table isolation on, every kernel entry switches to a kernel root (x86 `SWITCH_TO_KERNEL_CR3`) and every exit switches back. One process then has two roots that alternate at every syscall. On arm64, KPTI swaps TTBR1 and leaves TTBR0 alone `[M:project_kernel_asid_semantics.md]`. |
| **Shared kernel half** | The kernel's mappings are the same physical memory in every address space (global pages or a shared upper half). Kernel VAs are unambiguous across processes; user VAs are not. `[M:feedback_kpti_off_canonical.md]`: "kernel data pages and user pages are never shared (disjoint VA ranges)". |
| **Shared user pages** | Shared libraries and `MAP_SHARED` map one physical code page at different VAs, or at the same VA, in several processes. The bytes are identical and the PCs differ. Receipt: `[968348d80a]` (two processes map one shared-library page). |

**Per ISA: where the address space lives** (QEMU target code as the model):

| ISA | Root | ASID | Written by | Kernel/user split |
|---|---|---|---|---|
| x86-64 | CR3 page base | PCID = CR3[11:0], only with CR4.PCIDE. TCG never advertises PCID (`target/i386/tcg/tcg-cpu.c:128-143`). | `mov cr3`, task switch, RSM, VMRUN, all funnelled through `cpu_x86_update_cr3` (`target/i386/helper.c:173`) | Canonical high half |
| aarch64 | TTBR0_EL1 (user), TTBR1_EL1 (kernel) | In TTBR0 or TTBR1, as selected by TCR_EL1.A1. **[arch, Linux]** Linux arm64 sets A1=1, so the ASID lives in TTBR1. | `vmsa_ttbr_write` (`target/arm/helper.c:4494`) | VA bit 55 |
| riscv64 | satp.PPN | satp.ASID | `write_satp` (`target/riscv/csr.c:4362`) | Sign bit for the satp mode |
| mipsel | No architectural root: the TLB is **software-managed**. The kernel's page-table format is the OS's own. PWBase exists only with the Config3.PW hardware walker. | EntryHi.ASID (8 bits), or MMID (Release 6 / MMID-capable) | `mtc0 EntryHi` (`target/mips/tcg/system/cp0_helper.c:1316`), and also `tlbr` (`tlb_helper.c:260`) | kseg0/1 unmapped, useg mapped |

**MIPS reality is different in kind.** The CPU knows only the TLB, a cache of up to a few dozen entries.
The "address space" is whatever the kernel's refill handler loads into it, tagged with the EntryHi ASID.
Several things follow:

- Kernel TLB-maintenance code rewrites EntryHi transiently. It saves EntryHi, probes or writes with a
  different value, then restores it. So an EntryHi write is **not** always a context switch. Receipt:
  `[M:project_kernel_asid_semantics.md]` "TLB-management handlers rewrite EntryHi mid-excursion (the
  historical drift)".
- "What does vaddr V map to in this context?" has no CPU-side answer once the TLB entry is evicted,
  unless the core has the hardware walker (Config3.PW).

### 1.3 Threads and the current task, per ISA

Linux reloads one per-thread register from the incoming task in `switch_to()`. The register differs by
ISA:

| ISA | User TLS register | What the kernel holds in-kernel | Consequence |
|---|---|---|---|
| x86-64 | FS.base | Nothing per task in a register. `current` is the per-CPU variable `current_task` behind the swapped-in kernel GS base at a link-time offset. | A kernel-privilege FS.base read names the current task only if that task has TLS. For TLS-less tasks (kthreads, idle) the identity is reachable only by reading memory at a build-specific offset [L:587-617]. |
| aarch64 | TPIDR_EL0 | SP_EL0 = `current` | Two registers, joined at the exception edge [L:597-603]. |
| riscv64 | tp (user TLS) | tp = `current` in S-mode. Trap entry **swaps tp with sscratch**. | The task pointer moves between the two registers four times per trap. The *pair* is exact: take whichever register holds a kernel VA [L:623-641]. |
| mipsel | CP0 UserLocal (only with Config3.ULRI) | `$28` (gp) = `current_thread_info` | No ULRI means no user thread identity at all [A:273-276]. |

What a context switch is, physically: the kernel stores the outgoing register state, loads the incoming
task's kernel stack pointer, thread register, and (if the process differs) root/ASID, then returns along
the incoming task's path. The thread-register write lands **a few instructions before** the stack switch
[L:658-664]. Real instructions between those two points belong architecturally to the outgoing task and
nominally to the incoming one. The window is bounded and lies wholly inside scheduler code.

### 1.4 Privilege: the kernel runs on behalf of someone, or of no one

Kernel execution comes in three kinds. They have different owners.

1. **On behalf of the current thread, synchronously.** The thread caused the entry: a syscall, a page
   fault, a TLB refill, a lazy-FPU trap, an alignment emulation. The work is part of the thread's program
   order, at nesting depth ≥ 1, in the thread's address space (under KPTI off). It may block and switch
   away mid-handler. It then resumes later, possibly on another CPU.
2. **On behalf of no one, asynchronously.** A timer or device interrupt is delivered at an instruction
   boundary of whatever was running. Bottom halves, softirqs, and the scheduler run from it. It borrows
   the interrupted thread's kernel stack and address space, but its work is not that thread's.
3. **Kernel threads** (kworker, ksoftirqd, idle) are threads of their own. They run with no user address
   space, or on a **borrowed** `active_mm` (lazy TLB), which is the last process's address space.
   `[M:project_kernel_asid_semantics.md]` "borrowed-mm kthread after a VOLUNTARY schedule".

**Privilege per ISA** (as the tracer's instrument normalises it, `plugins/api.c:1245`):

| ISA | Privilege source in QEMU | Reported as |
|---|---|---|
| x86 | CPL from `hflags` | 3 − CPL |
| aarch64 | EL0..3 | raw EL |
| riscv | U/S/M | 0/1/3 |
| MIPS | KSU | 2 − KSU (EXL/ERL fold into kernel, `target/mips/internal.h:444-451`) |

RISC-V **M-mode firmware** (OpenSBI) runs below the OS on its own `tp`, with `satp` not governing it. On
riscv, a sync SBI ecall from S-mode is a fourth kind: firmware working for the kernel
`[M:project_kernel_asid_semantics.md]`.

### 1.5 Faults: interrupt an instruction, then re-execute or advance

A synchronous exception is raised **by one instruction, at a precise point**. The instruction's effects
are suppressed, or for interruptible instructions committed up to an iteration boundary (x86 `REP`, Arm
MOPS — per-iteration register state is real, `[M:project_rulings_2026_10_28.md]` AC-22). The CPU then
records a resume PC and enters the handler at higher privilege. Whether the faulting instruction
**re-executes** or is **advanced past** is a property of the exception kind and of the handler's choice:

| Kind | Resume | Examples |
|---|---|---|
| Re-executing fault | ERET to the faulting instruction | Page fault / demand-zero / CoW, TLB refill and invalid, lazy coprocessor enable (MIPS CpU/MSADIS/DSPDIS) |
| Advance-past exception | ERET to the next instruction, or the syscall convention adds 4 | syscall/svc/ecall, `INT n`, MIPS SYSCALL/BREAK/TRAP |
| Handler-chosen diversion | ERET to a **fixup** address | Linux exception-table fixups (`copy_user`, MIPS `handle_sys`) [A:1933-1957]; emulated instructions (UD2 WARN, misaligned access emulation, ebreak) whose handler advances EPC |
| Signal delivery | The return is rewritten to the signal handler; it may never return (`siglongjmp`) | [A:1857-1863] |

Per-ISA resume mechanics (QEMU as the model):

- **x86**: `exception_next_eip = eip + addend` (`target/i386/tcg/excp_helper.c:126`); `iret` returns to
  the saved RIP. SYSCALL does not raise an exception in system mode; it is handled inline
  (`target/i386/tcg/system/seg_helper.c:30`).
- **aarch64**: ELR = `env->pc` (`target/arm/helper.c:11054`); SVC has already advanced the PC
  (`translate-a64.c:3214`).
- **riscv**: sepc/mepc = `env->pc` (`target/riscv/cpu_helper.c:2642,2742`), the ecall's own address; the
  kernel adds 4.
- **MIPS**: EPC = `exception_resume_pc` (`target/mips/tcg/exception.c:29-42`), which **backs up to the
  branch when the fault hit a delay slot** (Cause.BD=1), so **two** instructions re-execute
  `[12ddfcb9a0]`. With EXL already set (a nested exception), **EPC is not updated**
  (`tlb_helper.c:1526`), so the nested handler's ERET goes to the *outer* EPC.

**Nesting is real and per thread.** A fault inside a handler (a refill inside a page-fault handler, a
fault inside an interrupt handler) nests one level deeper. Each task has its own kernel stack, so the
nesting stack belongs to the **task**, not the CPU. When a blocking page-fault handler sleeps, the CPU
runs other tasks at their own depths. The blocked task's depth-1 frame survives on its kernel stack until
it is rescheduled, possibly on another CPU.

**Mid-block.** A fault splits the *true basic block* the instruction sits in. The prefix `[0,K)` retired.
Instruction K did not, or only partially. After the excursion the suffix `[K,n)` runs, possibly several
times if it re-faults (a TLB refill followed by a demand fault is one faulting instruction faulting
twice), and possibly never (diversion, signal).

### 1.6 Asynchronous interrupts

A real CPU takes an interrupt at **any instruction boundary** where it is unmasked. The interrupted
instruction stream is suspended between instruction i and i+1, which may be in the middle of a basic
block. The departure PC is the address of i+1. Return is via ERET to exactly that PC, unless the
scheduler switched tasks inside the handler, in which case the interrupted thread resumes at its
departure PC later, possibly on another CPU, or never if it was killed or signalled.

The interrupt's timing is set by devices and timers. It is uncorrelated with the traced workload, and on
a simulated machine it is set by the emulator's clock, not by the modelled microarchitecture
`[M:project_async_interrupt_exclusion.md]`.

**In QEMU, interrupts land only at TB boundaries.** `cpu_handle_interrupt` runs between TBs
(`accel/tcg/cpu-exec.c:3203,3285`), and the TB-entry check forces the running TB to exit at its next
entry (`accel/tcg/translator.c:74-116`, `tcg-accel-ops.c:106`). A TB boundary is an instruction boundary,
but not necessarily a true-BB boundary: TBs split true BBs at page crossings and size caps, and under
`-icount` QEMU **regenerates a shortened TB so the budget expires mid-original-TB**
(`cpu-exec.c:3446-3449`). So in QEMU too, an async interrupt **can** land mid-true-BB. The golden's
statement "an asynchronous interrupt is taken at a basic-block boundary, so the block it follows is a
whole one and no range is split" [F:1776-1777] [A:2176-2178] is therefore a QEMU-artifact claim, and it
is false for true BBs under icount and at page-split TBs. **This is a correctness hazard for the design.**

### 1.7 Several CPUs: what interleaving is real?

Physically, N CPUs execute concurrently. There is **no single total order** of all instructions. What
exists is:

1. each thread's program order;
2. the coherence order per memory location, plus the ISA's memory model (x86 TSO; Arm, RISC-V and MIPS
   weaker);
3. synchronising events (locks, IPIs, interrupts) that create happens-before edges.

A microarchitectural simulator that models N cores consumes **per-thread (or per-core) streams** and
supplies its own timing. The cross-stream interleaving it needs is the one implied by values: a load
returns what some store wrote. A recorded global interleaving is at best one consistent witness. Under
QEMU MTTCG (the default on all four targets, `accel/tcg/tcg-all.c:74-86`, and
`configs/targets/*-softmmu.mak` `TARGET_SUPPORTS_MTTCG=y`), the plugin's serialised callback order is
**not** a happens-before witness:

- guest code runs on host threads in parallel between callbacks;
- a block is emitted at its *next* TB's callback;
- the lock perturbs scheduling [A:294-306].

Under `-icount`, MTTCG is off (`tcg-all.c:75-77`): round-robin, deterministic, and interleaved at TB and
quantum granularity.

### 1.8 MIPS specifics

- **Software TLB refill.** A TLB miss with EXL=0 vectors to offset 0x000 (0x080 for XTLB); otherwise to
  0x180 (`target/mips/tcg/system/tlb_helper.c:1402-1443`, `raise_mmu_exception :529`, NOMATCH flag
  `:550-558`). The refill handler is a few instructions in unmapped kseg0. It reads the kernel's page
  table, writes EntryLo, runs `tlbwr`, and ERETs to re-execute the fault. It is **synchronous,
  workload-induced kernel work**, the most frequent excursion a MIPS trace contains. Refill and invalid
  fault differ only in vector and Cause.
- **MIPS MT** (34Kf MT ASE): one core has several VPEs, each a CPU as seen by the OS, and several TCs
  (thread contexts). In QEMU each `-smp` CPU is one VPE and one `CPUState`. TCs are `env->tcs[16]` with
  `current_tc` only ever 0 (`target/mips/cpu.c:255`), so **only TC0 executes and there is no TC
  scheduling** (agent-verified: `hw/mips/malta.c:978-984`, `cp0_helper.c:170-193`). MT-level
  per-TC identity does not exist in the model. `mttc0` writes to a sibling TC's EntryHi
  (`cp0_helper.c:1365-1379`) produce no event.
- **P5600 cannot be multi-vCPU under QEMU.** Malta routes a CMGCR CPU's `-smp >1` through CPS: N VPs in
  one core, and Linux onlines 1. This is a QEMU modelling fact `[M:project_mipsel_smp_untestable.md]`.

### 1.9 Devices

A device is programmed by MMIO or port I/O from a CPU, the doorbell, on behalf of the thread that issued
the request. It completes asynchronously, by DMA plus an interrupt delivered to some CPU. The issuing
thread may block until completion. Physically, the doorbell store is one instruction of the issuer, and
the completion belongs to no thread.

---

## 2. INTENT — what Layer 1 requires recorded here, and for whom

- **§3.6** System mode is pervasive. One marked process inside a whole OS is the target. Identity is
  **content-at-vaddr only**: "No page-table root, ASID, or process id is ever stored or compared as an
  identity". Synchronous kernel code (syscalls, page faults, TLB refills) is first-class at its
  exception-nesting depth. A faulted block emits its prefix *at the fault*, in program order, and its
  remainder as a continuation of the same template, each piece declaring its range. Async interrupts are
  excluded by default (`interrupts=1` opts in). Every record carries `(thread_id, asid)` and a per-insn
  `SYSTEM` bit. `thread_id` is a guest thread, never a vCPU, stable across migration, read from the
  kernel's per-thread pointer. KPTI off is canonical. The wrong path crosses privilege under real MMU
  rules. Every MIPS model is valid (R6 out of scope).
- **§3.7** System mode requires a marker. A bare clock window is refused. SimPoints compose onto the
  marker. The clock is the marked process's **user** instructions. A run must be able to end (END,
  shutdown, dead-latch, stall ceiling). END kills the tracer.
- **§3.8** Time transparency. Instrumentation and the WP excursion consume zero guest time, and all
  clocks, timers and lines are resynced. That bites here because interrupt delivery timing must not move
  with tracing.
- **§3.9** Determinism. A single-vCPU user trace is bit-deterministic. A multi-vCPU interleaving is
  QEMU's, not promised.
- **§3.5** WP stops: a system-mode stop is "the page fetched into is not a code page for that address
  space (the fetch would fault)" [L2_DIRECTIONS:137-142]. The address-space and privilege facts of this
  dossier are inputs to that judgment.
- **§4.6 / §4.7** No information loss, and nothing fabricated: an unobservable fact is declared absent,
  not guessed. This is the rule that governs every hard case below.
- **Whom it serves.** The consumer simulator needs:
  - `asid` to key memory as `(asid, vaddr)` [F:697-700];
  - `thread_id` to split per-thread streams and map them onto simulated cores [F:716-733];
  - `SYSTEM` to re-impose KPTI or other isolation policies offline `[M:feedback_kpti_off_canonical.md]`;
  - `fault_depth` and ranges to rejoin interrupted blocks and model handler overhead [F:1607-1761];
  - DEVIO to model I/O blocking [F:1475-1571].

---

## 3. CORRECTNESS and ACCURACY — what makes it right or wrong

The general rule: each recorded attribution must be the fact **at the instruction**, taken when reality
produced it. It must not be the fact at the next callback, at the close, or as inherited from a
neighbour. Wrong means a wrong owner, a wrong moment (lagged by a TB or a drain), a wrong extent,
fabricated (a guessed successor or a guessed thread), stale (a carried label), or lost (a block dropped
across a span).

Hard cases, each with the right answer from reality:

1. **Task switch inside the kernel.** The strand must retag at the switch point: the thread-register
   write or the stack switch, a few instructions apart [L:658-664]. Getting this wrong braids two threads
   into one `(tid, asid)`. The golden fixed one braid in `[a632827d20]`/`[359889ad79]`: pre-fix 7/8
   braided, post-fix 0/8 (`[M:project_smp_attribution_followups.md]`). Sampling per TB is right only to
   TB granularity. A TB straddling the switch is attributed whole.
2. **Migration.** A thread's pending (not yet emitted) block sits on the CPU it left. Program order says
   that block precedes everything the thread does next, on any CPU. If the producer's pending state is
   per-vCPU, migration either loses the block or emits it out of order. The golden saw both: "parked
   block surfaces only at the segment close, thousands of entries out of its context's program order"
   [A:1996-2016], and `[cde2ceeae5]` (clock_minus_wire +6..+24).
3. **Root/ASID reuse.** Any identity built on root or ASID equality is wrong after exit plus fork, after
   ASID rollover, under KPTI, and under fork/CoW: `[73f7332537]` (2,000,008 impostor instructions),
   `[b19a3cf44c]` (35M counterfeit instructions, 158 MB). Content-at-vaddr is the reality-forced answer
   `[M:feedback_reality_is_the_ground.md]`. The **label** on the wire must still be the live value at the
   moment the block ran, not at emit time: `[1cb56e8580]` "the address space a block ran in is not the
   one live when it is written"; `[94b0f2e996]` label sampled at promote, not emit.
4. **A fault mid-block: prefix, handler, continuation.** Right: prefix `[0,K)` at the fault, the handler
   at depth d+1, then the suffix `[K,n)` at depth d, all in program order within the thread
   [F:1675-1716]. Wrong:
   - billing K twice to the clock (the aborted attempt) [A:1698-1713];
   - holding the prefix until the continuation (reordering);
   - sealing the prefix's branch against the handler entry, which gives a phantom taken edge
     `[76a027453f]`;
   - re-execution of a MIPS delay slot counted twice `[12ddfcb9a0]`;
   - a REP/MOPS self-loop losing retired iterations at the fault `[0f68b4663b]`.
5. **Nested faults** (refill inside a page fault, a fault inside an IRQ). Depth must step one level at a
   time per thread [F:1755-1761]. A per-CPU depth counter is wrong when the kernel switches tasks inside
   a blocked handler: the stack belongs to the task (§1.5). `[483e93d625]` measured about 60 leaked
   frames on the shared vCPU stack.
6. **Fault exits that are not returns.** Exception-table fixups, emulated instructions,
   siglongjmp-abandoned frames, and MIPS nested-EXL faults never ERET to the pushed resume PC. Right: the
   excursion ends when the thread is observed back in the faulted code elsewhere. Wrong: a depth stuck
   at +1 forever [A:1933-1957], `[893a92f08a]`.
7. **An async interrupt mid-block.** It is excluded by default. Right: nothing of the handler appears,
   and the interrupted block seals against its **real** successor, which is its departure PC when it
   resumes. Wrong:
   - the vector recorded as the taken target, or a spurious WP into the handler, the original async bug
     `[M:project_async_interrupt_exclusion.md]`;
   - handler memops attached to the interrupted block's insn 0 [A:2126-2134];
   - an abandoned window sealing against another thread's TB, a fabricated cross-thread edge
     `[1c70eef904]`.

   Under icount the interrupted true BB is genuinely split (§1.6). Right is a range split exactly like a
   fault. Wrong is treating it as whole.
8. **The departure PC.** It must be the architectural resume point of the interrupted flow (i+1). It
   must close only for the context that departed, keyed on (pc, thread, address space): `[ac237ac53f]`
   added tp, and `[75f8e8f987]` rejected a tp twin, since two no-TLS processes share tp. A pc-only close
   is closed by a peer running the same code.
9. **An abandoned async window** (the departure PC is never refetched). The interrupted block's
   successor is unobservable. Right: emit it at its measured extent with the branch **declared
   unresolved**, or seal against the recorded departure PC if known. Wrong:
   - sealing it against whatever runs next;
   - letting the "inside an interrupt" flag stick and black out the segment
     (`[M:project_merge_content_guard.md]` "a whole-window blackout", 1-in-20).
10. **Kernel on behalf of no one.** A borrowed-mm kthread running on the gated page tables: by ruling it
    **is traced** as its own thread `[M:project_latch_reduction.md]` ruling 3: "That models true OS
    behavior, so it is acceptable". Wrong: attributing it to the process's user thread (the old leak),
    or dropping it.
11. **Interleaving order of several vCPUs.** No real total order exists (§1.7). Right: strict program
    order **within** each `(thread_id, asid)` context [F:1709-1716], with values that make cross-thread
    communication recoverable. A global order may be any interleaving consistent with each strand's own
    order. Wrong:
    - two concurrent threads sharing a tid [F:751-752];
    - one thread's entries out of order;
    - a consumer told the global order is a happens-before witness. The golden doc's honest
      statement is that it is not [A:294-301].
12. **Shared code page under two mappings.** The recorded PC must be the executing mapping's vaddr.
    QEMU with CF_PCREL shared one TB across mappings, so per-insn records minted at translation carried
    the **other** mapping's vaddrs `[968348d80a]`. Translation-time facts that are per-mapping are wrong
    when TBs are physically keyed.
13. **Privilege at the right moment.** `SYSTEM` must be the live correct-path privilege of the
    instruction, not a WP-translation seed [A:1718-1722]. Privilege changes only at exception
    entry/return instructions, which are TB terminators, so a per-TB privilege is exact.
14. **Content-gate reads.** "Not readable" is not "not mapped". A read refused by PAN (aarch64) or by
    SUM (riscv) at kernel privilege is not evidence of a foreign context: `[1ea6a3af21]`, `[517e1cd9d3]`.
    Nor is a read refused because a MIPS TLB entry was evicted (§1.2), `[M:project_marker_detection.md]`
    (c). Recording "foreign" on an unreadable result loses the whole rest of the process (19/384 and
    19/400k user instructions).

---

## 4. THE INSTRUMENT — what QEMU knows, when, and what it exposes

Moments: **T** = translation; **I** = during an instruction (helper); **R** = at retirement; **X** = TB
exit; **O** = runtime outside TCG (cpu loop, do_interrupt, syscall emulation); **E** = event delivery to
the plugin.

| Fact | When reality produces it | Where QEMU holds it | Plugin exposure today | Gap |
|---|---|---|---|---|
| Privilege | At exception entry/return (TB terminators) | hflags/EL/priv/KSU | `qemu_plugin_get_priv_level()` (`qemu-plugin.h:2372`, `plugins/api.c:1245`). Reads `current_cpu` at the call moment: T or exec callback. | None for the CP. Not exposed: x86 SMM/VMX, riscv V-mode, aarch64 security state. |
| Address-space value | At the root/ASID write, mid-instruction | `cr[3]`, `ttbr0_el[1]`, `satp`, `EntryHi&ASIDmask` | `get_addr_space_id()` (`:2384`, `api.c:1254`); per target, x86 `tcg-cpu.c:145`, arm `cpu.c:2697-2698` (verified), riscv `tcg-cpu.c:142`, mips `cpu.c:605` | **aarch64 reports TTBR0_EL1 only** (verified `target/arm/cpu.c:2697`), so the A1/TTBR1 ASID is missed. **MIPS ignores MMID** (`cpu.h:652`). No TTBR1, VTTBR/hgatp, CONTEXTIDR. |
| ASID-write commit | I (inside the write helper) | x86 `helper.c:173` (push `:200`); arm `helper.c:4494-4526` (verified: only when TTBR0 changes); riscv `csr.c:4362`; mips `cp0_helper.c:1316/1358` (verified: only when the ASID field changes) plus PW inputs `:1223` | Synchronous `qemu_plugin_register_asid_write_cb` (`plugins/core.c:83, 370-390`, verified: fires before the queue-enabled check, spec-suppressed). Queued `CPU_EV_ASID_WRITE` (`qemu-plugin.h:1904`). | Fires **mid-instruction, before the instruction retires**: the hook runs at the I moment, so a memory read through "the live context" sees the new root while the TLB may still be mid-flush. **No event** for: MIPS `tlbr` rewriting EntryHi.ASID (`tlb_helper.c:260`), `mttc0_entryhi` (`cp0_helper.c:1365-1379`), MMID writes (`:1057`), TTBR1-only writes, CONTEXTIDR (`helper.c:392`), EL2 regimes (`:4531`). MIPS EntryHi transient rewrites **do** fire (not context switches). |
| Thread pointer / current task | At the TLS-register write in `switch_to` (I) | FS.base / TPIDR_EL0+SP_EL0 / tp+sscratch / UserLocal+$28 | `get_thread_ptr()` (`:2443`, `api.c:1272`), `thread_ptr_tracks_current()` (`:2470`), `set_current_task_offset()` (`:2504`); per-target logic x86 `tcg-cpu.c:198-288`, arm `cpu.c:2738-2768`, riscv `tcg-cpu.c:190-211`, mips `cpu.c:643-668` (agent report, file:line given) | **No event at the thread-pointer write.** It can only be polled, so attribution is quantised to the plugin's sampling point (a TB). x86 kernel threads need a build-specific offset (`curtask_off`) and a memory read at sample time. `KERNEL_GS_BASE` is unused (`cpu.h:1909`). Linux-specific heuristics live in QEMU by ruling `[M:project_rulings_2026_10_28.md]` §7: "KEEP what exists … patching AFTER the tracer rewrite". |
| vCPU identity | n/a | `cpu_index` (`hw/core/cpu-common.c:60-70,86-88`) | `qemu_plugin_current_vcpu_index()` (`qemu-plugin.h:1420`). User mode: one CPUState per guest thread (`linux-user/syscall.c:6765,6809`; `main.c:404-407`). Indices are reused after exit (max+1 rule). | None; it must simply never reach the wire. |
| Sync fault entry | O: in `do_interrupt`, after `cpu_restore_state` unwound the TB to the faulting insn (`accel/tcg/translate-all.c:237`, `cpu-exec-common.c:115-124`) | `exception_index`, cause CSRs | Fork: `cpu_plugin_fault_push` (`include/hw/core/cpu.h:1101-1112`, verified) queues `FAULT_ENTER` with resume PC, depth, priv, tp, asid (`qemu-plugin.h:1884-1932`). Push sites: x86 `seg_helper.c:1186-1207` (verified, `!is_int`), arm `helper.c:11222-11262`, riscv `cpu_helper.c:2411-2434`, mips `tlb_helper.c:1190-1207, 1262-1270` (verified allow-list) | **Seen only at drain** (the next TB's exec callback), never at delivery. **No cause, vector, fault address, or handler PC**, so the plugin cannot tell a refill from an invalid fault, nor a page fault from #UD. **Advance-past exceptions emit no event at all** (syscall, INT n, MIPS SYSCALL/BREAK/…). The stack is **per vCPU**, but reality's nesting is per task (§1.5). |
| Fault return | I: at ERET/IRET/xRET | the ERET helpers | `cpu_plugin_fault_pop` pops **only if** the target equals the top (`cpu.h:1114-1134`, verified); pop sites x86 `seg_helper.c:2218-2229` (verified), arm `helper-a64.c:811`, riscv `op_helper.c:379,473`, mips `special_helper.c:128` | Returns that match no frame emit **nothing** (fixups, emulation, signal). Missing pops: x86 `helper_iret_real` (`seg_helper.c:1967`), AArch32 `cpsr_write_eret` (`op_helper.c:554-575`), riscv `mnret` (`op_helper.c:480`), MIPS `deret` (`special_helper.c:144`). Frames that never pop: RISC-V semihosting (`cpu_helper.c:2432, 2478-2481`), UD2/ebreak/misaligned emulation, MIPS nested-EXL (pushed at `tlb_helper.c:1268`, EPC not updated `:1526`, verified). x86 push uses `get_pc` (linear) while pop compares `env->eip` (verified), equal only when CS.base = 0. |
| Async delivery | O: at a TB boundary (`cpu-exec.c:3203,3285`) | interrupt_request, cause | Fork: `cpu_plugin_async_enter` (`plugins/core.c:479-542`) sets `plugin_in_async_int` and the departure pc/tp/asid (`cpu.h:948-951`); `qemu_plugin_in_async_int()` (`api.c:1523`), `async_int_reset()` (`:2011`) | **Inert until the plugin enables the event queue** (`core.c:507`), so a window can be open with no record; the boot-time latch made the feature inert under SMP `[4d969d0922]`. x86 **MCE is delivered with is_hw=0 and counted as a sync fault** (agent; system seg_helper). No cause code exported. |
| Async return | I: at ERET to the departure PC | n/a | Generic close at the **main-loop TB lookup** when pc == departure and tp/asid match (`cpu-exec.c:3590-3643`, verified) | Not at the return instruction. `helper_lookup_tb_ptr` / goto_tb chaining have no check (`cpu-exec.c:396-440`). This works only because every ISA's ERET exits the TB (agent: mips `translate.c:9360`, riscv `trans_privileged.c.inc:102,120`, a64 DISAS_EXIT, x86 DISAS_EOB_ONLY). |
| Interrupt landing point | Any insn boundary | TB boundary (icount: any insn, `cpu-exec.c:3446-3449`) | The departure PC is a TB's first insn | Can be mid-true-BB (§1.6). |
| Reading guest memory through the live context | Whenever the gate decides | `cpu_memory_rw_debug` → `cpu_get_phys_page_attrs_debug` | `qemu_plugin_read_memory_vaddr` (`qemu-plugin.h:1528`, `api.c:1011-1033`; overlays the spec store buffer). x86 walk ignores U/S/SMAP (`target/i386/helper.c:263ff`). arm walk skips PAN when `in_debug` (`target/arm/ptw.c:1362-1376`, verified, `[1ea6a3af21]`). riscv SUM skip `[517e1cd9d3]`. MIPS: TLB, plus the HTW debug walk fallback (`target/mips/system/physaddr.c:232-256`, `[3282e2983c]`). | **MIPS software-TLB cores (24Kf/34Kf) have no walker**, so a resident page whose TLB entry was evicted reads unreadable (`champsim_tracer.cc:1986-1997`). This is ruled a non-problem under the mlock contract `[M:project_rulings_2026_10_28.md]` 3'. No side-effect-free "is V mapped executable here" probe: `qemu_plugin_translate_at` (`:2286`, `cpu-exec.c:1082,1116-1121`) translates and keeps a TB. `vaddr_is_kernel` (`:2419`) is a range test, not a walk. |
| TB identity across mappings | T | `tb_hash_func` keyed by physical address under CF_PCREL | Fixed `[968348d80a]` (virtual PC in TB identity while a plugin instruments) | Rule: any per-mapping fact minted at T is wrong if the TB is reused under another mapping. |
| MMIO | I (the access) | TLB_MMIO | `qemu_plugin_hwaddr_is_io` in a mem callback only (`plugins/api-system.c:83-86`), after the access (`tcg/tcg-op-ldst.c:261-264`) | The device side effect has already happened. `haddr` has no NULL check (`:85`). |
| Disk I/O issue/complete, doorbell | Doorbell = vCPU MMIO store (I); issue/complete = block backend (O, possibly another thread) | `virtio_queue_notify`, `blk_aio_prwv` | `qemu_plugin_register_devio_cb` with doorbell cb (`qemu-plugin.h:117-139, 1135-1165, 1231`) | Exact owner only with `ioeventfd=off` and no iothread [F:1532-1548]. |
| Syscalls (user mode) | Trap to host | `cpu_loop` trapnr (`linux-user/*/cpu_loop.c`) | upstream syscall callbacks (`include/user/syscall-trace.h:24-39`, `plugins/core.c:1069,1111`) | No event for signal delivery or sigreturn (`linux-user/signal.c:1314,1396-1404`); the plugin sees only a non-sequential next TB. |
| Upstream discontinuity API (`register_vcpu_discon_cb`, from/to PC) | n/a | n/a | **Absent in this 10.0.8 base** (agent grep found none; arrived upstream in 10.1) | A rebase would bring a standard from/to-PC channel for exception, interrupt and hostcall. |

**The structural instrument gaps, named.** Each forces machinery downstream (see §6).

- **G1. Events are seen late.** Fault entry, fault return, async enter and async return are queued at
  O/I and drained at the *next* TB's exec callback (`plugins/core.c:364-477`). The plugin learns of a
  fault after the handler's first TB is already dispatching.
- **G2. No cause, no handler PC, and no event for advance-past exceptions.** The plugin cannot classify
  what happened. It infers from the resume-PC match against its own pending block.
- **G3. Nesting is a per-vCPU stack.** Reality's nesting is per task, so a kernel task switch inside a
  handler corrupts it.
- **G4. Exception returns that match no frame are silent.** Fixups, emulation, signals and nested-EXL
  produce no event. A pushed frame can stick forever.
- **G5. No event at the thread-pointer write.** Thread identity is polled at TB granularity.
- **G6. ASID-write events are incomplete** (MIPS tlbr/mttc0/MMID, aarch64 TTBR1/A1) and **impure**
  (MIPS transient EntryHi rewrites look like switches).
- **G7. The block's retired extent at departure is not delivered.** The plugin reconstructs it from
  per-insn counters and stashes.
- **G8. The async window opens only if the queue is enabled.** It closes only at a main-loop lookup.
- **G9. Translation-time per-mapping facts under physically keyed TBs** (closed by `[968348d80a]`, but
  the rule must be a design constraint).

---

## 5. EVIDENCE

### 5.1 Lessons (hard truths, with the why)

- **L1. Identity is content-at-vaddr, and only that.** Each attempt at root, ASID or pid identity failed
  on reality's own events:
  - raw-ASID pin `[4411c5ba23]`, then ASID-rollover detection `[c2404ac827]`;
  - physical-page identity for MIPS `[740b8e446f]`;
  - root sets with anchors `[eb2dc28b6c]`, `[73f7332537]` (root reuse, 2,000,008 impostor
    instructions);
  - pid/tp re-bind `[d6c3e9fef5]`, PWBase root `[f2b6e2f4e7]` (refused 24Kf/34Kf);
  - proof of life `[b19a3cf44c]` (recycled root, 35M counterfeit instructions).

  Then the latch reduction `[b6a76f51cc]` (2026-08-21): "No page-table root, ASID, or process id is ever
  stored or compared as an identity"; about −8,800 lines `[M:project_latch_reduction.md]`. The
  maintainer, verbatim: root-equality "risks all the things we are trying to avoid". Corollary ruling
  (2026-11-01): "Do NOT call it a proxy to retire; it is the reality-forced answer"
  `[M:feedback_reality_is_the_ground.md]`.
- **L2. Scope follows the bytes.** "Every address space mapping a latched marker vaddr's bytes is a
  tracing target — concurrent instances, same-binary successors, fork children included ('either enforce
  one instance, or you are tracing all of them; whoever compiles the marker in can compile it out')"
  `[M:project_latch_reduction.md]`. This SUPERSEDES the 2026-08-17 "latches are per PROCESS"
  process-membership gating `[M:feedback_latch_process_semantics.md]`, whose rulings 1-3 survive only as
  "all threads of the process captured".
- **L3. ASID values on the wire are labels, never identities.** "ASID migration is honestly attested"
  `[M:project_latch_reduction.md]` further ruling 1. [F:754-774]. Q17 means the label is the **live**
  value, also under KPTI-on `[M:feedback_kpti_off_canonical.md]` correction.
- **L4. KPTI off is canonical; isolation is the consumer's model.** Maintainer 2026-07-14: "KPTI and
  other OS security/side-channel isolation features should be modeled externally by the consumer"
  `[M:feedback_kpti_off_canonical.md]`. The kernel-ASID "fold" was the implementation and was retired;
  "Do not re-derive the fold" (same file).
- **L5. Markers exist to replicate user mode in system mode.** Maintainer 2026-08-01: "Markers exist to
  replicate user mode in system mode" `[M:project_marker_detection.md]`. The marker answers *whose*
  instructions the clock counts. The count set is user-privilege instructions in a gated context
  `[M:project_sysmode_wp_marker.md]` CORE DESIGN. Marker-mode contract, verbatim 2026-08-01: "It is not
  acceptable to trace an unmarked process in marker mode … it is not acceptable to trace beyond a marker
  … A marker must never be missed" `[M:feedback_marker_mode_contract.md]`.
- **L6. Windowed-only system mode.** Maintainer 2026-10-16: "Without A, virtual addresses mean nothing.
  Thread ID means nothing, ASID means nothing." `[M:feedback_windowed_sysmode_and_minting.md]`.
- **L7. Marker detection is a property of the bytes, at translation, never split.** `[b6a76f51cc]`: the
  translator never splits a magic sequence, and a jump into the middle is not a marker.
  - Earlier per-vCPU run state broke under migration `[a857918646]`.
  - Single-step injection broke TB-layout detection `[7ad183666b]`.
  - Shared lui/movk words confused START and END `[4566f1c7de]`.
  - A page-straddling sequence can be reused under another mapping through physically keyed TBs
    `[M:project_marker_detection.md]`.
- **L8. Async is special; sync is not.** "trace what the workload causes (sync); exclude what the
  environment imposes (async)". The structural reason: an async interrupt makes the real target TB bail
  at its prologue, so the tracer labels the vector as the taken target
  `[M:project_async_interrupt_exclusion.md]`. Sync faults are kept because they are workload-induced and
  deterministic.
- **L9. The kernel keeps a thread's id; a kernel thread is its own thread.** Ruling 2026-07-31 (kernel
  taking over a thread keeps its tid), recorded in `[M:project_smp_attribution_followups.md]` header.
  Kernel code in a gated address space, including borrowed-mm kworkers, is traced: "That models true OS
  behavior, so it is acceptable" `[M:project_latch_reduction.md]`. The defect class is blow-up and
  pollution, not kernel presence: "having a kworker in the trace is not against anything … What we don't
  want is the trace blown up and polluted by arbitrary irrelevant kernel execution"
  `[M:feedback_latch_process_semantics.md]` ext. 1.
- **L10. Thread identity: the TP value is primary; the endpoint principle covers the degenerate case.**
  "kernel-interior SP is NEVER a signal — user SP is read only at user->kernel entry and kernel->user
  return endpoints"; "we need to look at TRUE ENDPOINTS of a kernel excursion"
  `[M:feedback_latch_process_semantics.md]` ext. 2. Implemented as the endpoint identity
  (`champsim_tracer.cc:1339-1459`). Linux-specific TP tracking in QEMU is kept until the rebuild
  succeeds `[M:project_rulings_2026_10_28.md]` §7.
- **L11. Root-equality was never what did the work.** "kernel fault event stamps are NOT ownership"
  `[M:project_fault_merge_wp_rearch.md]`. Fork/twin processes collide on (pc, tp), and only the address
  space completes the discriminator for an async close `[75f8e8f987]`.
- **L12. A per-vCPU fact is wrong for a per-thread concept.** It recurred:
  - fault frames, `[ecf6b985dd]` "a fault excursion belongs to the guest thread that entered it";
  - the async level, `[19b3addc63]` (31.5% of stamps to the wrong thread);
  - the pending seal, `[cde2ceeae5]`;
  - the marker run state, `[a857918646]`;
  - the fault depth, `[483e93d625]`.
- **L13. "Unreadable" is not "foreign."** `[6159058897]` (obs-audit branch; the counters re-landed on
  golden as part of 1-A) split the gate's no into unreadable-in-kernel, unreadable-in-user, and
  content-mismatch. Every truncating run was unreadable-in-kernel. QEMU debug walks were wrong to apply
  PAN and SUM: `[1ea6a3af21]` (golden 2026-09-16), `[517e1cd9d3]` (golden 2026-09-24). "x86's debug walk
  never consults SMAP": x86 is the reference behaviour.
- **L14. No fabricated events.** Maintainer 2026-08-19: "across ALL ISAs, no events should be
  fabricated. No fabricated interrupts, timers, etc." `[M:feedback_no_fabricated_events.md]`. This bites
  interrupt replay after WP restores (riscv `mip` replay, MIPS `CP0_Cause` replay).
- **L15. Time is never the cause** [I:§3.8]. The x86 livelock and aarch64 storm were state defects across
  WP restore, not cost: `[9abcdfa5f1]` (leaked vclock freeze), `[9cd08d33aa]` (aarch64 gt-timer park),
  `[34e55de9fc]` (iothread VIRTUAL deadlines; #106 discharged, `[LG #106]`).
- **L16. System mode is pervasive.** Maintainer 2026-11-01T23:15: "Much of the code bloat was handling
  system mode problems (find and latching to a process, identifying each thread and address space,
  etc...) which you seem to think can be saved cleanly for later, but things like faults, interrupts,
  etc... will require touching nearly every piece of code." [V:69]. This is the previous rebuild's
  correction.
- **L17. A wrong-path syscall is fall-through.** Maintainer 2026-09-25: "syscalls would be treated as
  fall-through, since taking them via the btb redirecting the frontend is likely not possible, it is
  probably done at commit" `[M:project_wp_fault_continue_policy.md]`; [L:678-690]. Exception returns fall
  under the same commit-time class (same file).
- **L18. All MIPS models are valid; software-TLB cores are no problem under the residency contract.**
  Maintainer 2026-10-28: "NO problem exists: the marker page must remain resident … never re-raise"
  `[M:project_rulings_2026_10_28.md]` 3'.

### 5.2 Failures: golden bugs and previous-rebuild corrections, with status

| # | Failure | Fix status in golden |
|---|---|---|
| F1 | Thread id re-read only at user privilege, so kernel code inherited the last user thread; braid under migration; clone child stamped as parent | **Fixed** `[a632827d20]` + `[359889ad79]` + `[c89aad8ce9]` (gate), verified ancestors of champsim-trace |
| F2 | Unpinned system mode stamped cpu_index as thread_id | **Fixed** `[359889ad79]` |
| F3 | SMP unsighted async owner (interrupt depth inert under SMP) | **Fixed** `[4d969d0922]` (verified on golden) |
| F4 | SMP duplicate-entry / wrong-pc pair (x86 -smp 4), CF_PCREL cross-mapping vaddr | **Fixed** `[968348d80a]` (2026-09-23, verified); instrument `[b144d03224]` |
| F5 | PAN debug-read truncation (aarch64 19/384, about 1 boot in 16) | **Fixed in golden** at `[1ea6a3af21]` (re-land of obs-audit `6c7e62b826`, which is NOT on champsim-trace, verified via `git branch --contains`). `[LG #400]` "re-measure … aarch64 PAN one-in-sixteen truncation" is **pending**: the fix is landed, but its post-fix rate at this tree is unmeasured. |
| F6 | riscv SUM debug-read truncation (19/400k) | **Fixed** `[517e1cd9d3]` (golden) |
| F7 | MIPS HTW debug read (P5600 32/150k) | **Fixed** `[3282e2983c]` |
| F8 | riscv64 sysmode WP livelock **#77** | Root cause recorded as a WP↔timer resync desync. "DOES NOT REPRODUCE ON HEAD" (5/5, 4/4) after the rearchitecture plus `[0d1249b1bb]`; a stuck `CPU_INTERRUPT_HARD` hardening landed; **MIPS has the same latent line-reconcile class, filed as a FOLLOW-UP** `[M:project_sysmode_riscv_wp_leak.md]`. Status: not reproducing, not closed by mechanism. The broader wedge class "stays OPEN" `[a2712d64b2]`. |
| F9 | riscv/mips interrupt-replay gap: only MTIP/STIP/VSTIP replayed; SEIP/MEIP/MSIP/SSIP/LCOFIP not | Recorded OPEN `[M:project_smp_attribution_followups.md]` item 4. Later partially addressed by `[44ade24280]` ("a device raise the excursion rewinds is a raise still owed") and `spec_clock_resync` [A:2290-2347] replaying `mip`. Bounded by the no-fabrication rule (L14). **Verify before carrying.** |
| F10 | Cross-address-space merge false-match (same low VAs) | **Fixed** by content guard `[M:project_merge_content_guard.md]`, then superseded by (thread, window, resume_pc) keys `[259be58565]` |
| F11 | Stuck async flag, whole-window blackout | **Fixed**: the user-privilege recovery `[M:project_merge_content_guard.md]` [A:2139-2147] |
| F12 | Foreign-ASID drop before async bail lost the last block | **Fixed** by reordering `[M:project_merge_content_guard.md]` (3) |
| F13 | DROPPED_FOREIGN kept the memop accumulator; 1149 memops on insn 0 | **Fixed** `fa59f81495` `[M:project_merge_content_guard.md]` |
| F14 | Nested-fault depth mis-attribution (three manifestations) | **Fixed** by the suspend-or-seal arc `[b78acef0f8]` … `[721dc926b0]` `[M:project_fault_merge_wp_rearch.md]` |
| F15 | Fault inside an async window not reported | **Fixed** `[aa318ae736]` (verified) |
| F16 | Delay-slot fault double-billing | **Fixed** `[12ddfcb9a0]` (verified) |
| F17 | Abandoned async window: cross-thread taken edge | **Fixed** `[1c70eef904]` (verified) |
| F18 | Async close by a tp twin | **Fixed** `[75f8e8f987]` (verified) |
| F19 | **#81** unresolved terminal branch publishing the previous block's direction (an omission read as a repeat) | **Fixed** in epoch 0x1E: `CST_BB_FLAG_BRANCH_UNRESOLVED`, `[fb18a05fc6]`/`[08bf21bb52]` (2026-08-12); ledger row completed `[LG #81]` |
| F20 | **#79** close-drained block publishing register values from the close state | **Fixed**: the ranged extent ("fully observed") `[08bf21bb52]` [F:1622-1633], `[c7cdf3eddf]` |
| F21 | Peer migrated, parked block surfacing at close out of order | **Fixed** by the migration arrow `[cde2ceeae5]` [A:1996-2016] |
| F22 | Kernel coverage under KPTI on: x86 PTI drops all kernel work (3747→24 templates) | Historical (pre-reduction). [L:672-676] still claims coverage "stands down to nothing" under KPTI. Memory flags this as **an unmeasured premise contradicting Q17** `[M:feedback_kpti_off_canonical.md]`. **Doc inconsistency, unverified.** |
| F23 | x86 MCE delivered with is_hw=0, counted as a sync fault | **Not fixed** (agent finding, base QEMU, `target/i386/tcg/system/seg_helper.c` `CPU_INTERRUPT_MCE`). New. |
| F24 | Exception returns without pop (x86 real-mode iret, AArch32 eret, riscv mnret, MIPS deret); frames that never pop (riscv semihosting, emulated-instruction handlers, MIPS nested-EXL) | **Not fixed** (agent findings; MIPS nested-EXL and x86 eip-vs-linear spot-verified). The plugin compensates with diversion retirement [A:1933-1957]. New. |
| F25 | aarch64 address-space label = TTBR0_EL1 only; A1/TTBR1 ASID and TTBR1 writes invisible | **Not fixed** (verified `target/arm/cpu.c:2697`, `helper.c:4520`). Harmless to the content gate (the event fires on the TTBR0 change Linux makes per mm), but the label is not the ASID. |
| F26 | Previous rebuild: whole-run (windowless) system cells admitted | Corrected by ruling 2026-10-16 `[LG #509/#510]`; the rebuild must refuse |
| F27 | Previous rebuild: system mode staged late or treated as cleanup | Corrected 2026-11-01 (L16). "The meta-lesson: before calling existing code a proxy/bloat to clean away, read why it was forced" `[M:feedback_reality_is_the_ground.md]` |
| F28 | aarch64 no-icount system stall (19%) | Recorded as a REAL BUG `[M:project_smp_attribution_followups.md]` item 3. Later storm fixes are listed as solved in MEMORY index (`project_sysmode_aarch64_storm_solved`). **Status in golden not re-verified here.** |
| F29 | WP advances guest time under -icount | Fixed by the icount checkpoint in the spec vtime pause [A:2281-2289] |

Golden-vs-rebuild-only: none of the above was patched only in the discarded rebuild. That rebuild's
system-mode work was the windowless-cell widening (F26), which was a deviation, not a fix.

### 5.3 Capabilities the design must account for (keep or drop, with reason)

| Capability | What / why | Receipt |
|---|---|---|
| Marker windows, START/END, `policy=latch\|trace-all`, translate-time detection, never-split translator | The whole system-mode capture anchor (L5) | [A:1648-1782], [R:1303-1309], `[b6a76f51cc]` |
| Content gate refreshed at every committed address-space change; translate-time admission of a context that delivered the marker bytes | Identity (L1); admission covers demand-paged marker pages and software-TLB MIPS | `champsim_tracer.cc:1973-2222` |
| mlock residency contract, residency witness counter, refresh reason counters | Contract-visible failure modes (L13) | [L:780-785], `champsim_tracer.cc:2064-2116` |
| `cst_attach` ptrace injector (x86/x86-64, AArch64, RV64, LE MIPS; `--pin-cpu`) | Unmodified binaries, post-execve | [L:741-753], `[a69e21e4d1]`, `[33e09aa69a]` |
| User-instruction clock (count set = user privilege in a gated context, executed not dispatched); SimPoint composed onto the marker | Same instructions as user mode | [A:1689-1713, 1774-1782] |
| Refusal of a bare clock window under softmmu; refusal of a configuration that cannot terminate | L6, I §3.7 | [A:1766-1772], [R:1285-1288] |
| Terminators: END, SHUTDOWN, RESET, `latch_timeout`, `latch_idle_insns`, `stall_ceiling_any` | A run must end | [R:1245-1295], [L:755-791] |
| `(thread_id, asid)` context, `BODY_TAG_THREAD_SWITCH`/`ASID_SWITCH` with first-sighting label, mandatory opening declaration | Consumer keys memory and threads | [F:697-774, 1413-1473] |
| Per-thread `BODY_TAG_REGFILE` before the thread's first entry; per-thread FieldState | Threads come online mid-segment | [A:311-325], [F:1991-2015] |
| `CST_BB_FLAG_THREAD_END` | Where a context's stream stops | [F:1782-1804], `[08bf21bb52]` |
| Per-insn `SYSTEM` bit from the live CP privilege | Consumer models isolation (L4) | [F:1151-1158], [A:1714-1722] |
| `faults=0\|1`, `interrupts=0\|1`, `fault_depth`, ranged split pieces, rep-split overlap licence | Handler tracing options | [R:1088-1118], [F:1607-1780] |
| `CST_BB_FLAG_BRANCH_UNRESOLVED` | Unobservable successor declared, never guessed | [F:1203], F19 |
| `curtask_off=` plus `derive_curtask`; kernel-entry alias; endpoint (user-SP region) identity for TLS-less processes | Kernel-strand identity | [R:1229-1244], [L:587-657], `champsim_tracer.cc:1195-1459` |
| `devio=0\|1`, DEVIO_START/STOP, exact owner through the doorbell FIFO | Disk I/O modelling | [F:1475-1571], [R:1119-1140], `[88d9b7e526]`, `[c317861716]` |
| `physaddr=1` (system mode only) | Physical pages | [R:1141-1158] |
| Migration warning (traced process seen in user mode on more than one vCPU) | Loud exposure of the RISC-V/x86-no-curtask kernel-strand limits | [A:381-388] |
| Time transparency per callback and per excursion, `spec_clock_resync` per target | §3.8 | [A:2247-2347] |
| exec_lock (recursive) serialising the CP step and WP; data_lock for caches; `async_run_on_vcpu` gate seeding to peers | Multi-vCPU serialisation and per-vCPU state access | [A:2775-2822], `champsim_tracer.cc:231-244, 2153-2184` |
| Diagnostics: CST_TIDDIAG, CST_FAULT_DIAG, CST_BLKWATCH, CST_ASYNCRET_DIAG, census counters | Evidence instruments; a feature-parity ruling covers env tunables `[M:feedback_windowed_sysmode_and_minting.md]` 3 | `champsim_tracer.cc:1229-1311`, `cpu-exec.c:3626-3640` |

---

## 6. UNNECESSARY COMPLEXITY — machinery that compensates for other machinery or for an instrument gap

Each item is something the designer should *not* carry. Each states what it compensates for. The
underlying need stays, and should be met at the instrument.

1. **Deferred-prev sealing and its whole family.** The fault cases (a)/(a2)/(b)/(c), successor
   substitution, emit-at-departure, the migration arrow, peer-slot provenance rows, the close's
   in-flight-head classification, and suspend-or-seal stacks [A:1825-2076], `[b78acef0f8]`. Its root is
   that a block is emitted only when the *next* TB's callback fires, and that fault, async and switch
   events arrive at drain time (G1, G7). Every one of these exists to answer "what was the block's extent
   and successor, and whose was it", which reality knew at the instant the block was left. Case (c)
   exists *only* because "the fault hit a block whose exec callback never ran" [A:1876-1891]. The
   migration arrow exists because the pending slot is per vCPU [A:1996-2003]. The maintainer named
   exactly this: "the plugin doesn't immediately capture important details, and instead must defer to
   the next translation block … a rework to create new QEMU interfaces that make this easier should be
   assessed" [L2_DIRECTIONS:89-92]. Constraint, not design: the instrument should deliver
   *block-left(extent, successor-or-unresolved, cause)* at the moment of departure (TB exit, exception
   entry, async entry).
2. **The plugin-side fault ledger keyed (thread, window, resume_pc), dormant/live async levels,
   leaked-deeper sweeps, diversion retirement, and the user-privilege clamp on depth**
   [A:1906-1956, 2187-2231, 2077-2087]. These compensate for G3 (a per-vCPU LIFO stack in QEMU against
   per-task nesting in reality) and G4 (silent non-matching returns). The need is per-thread nesting
   depth, which is reality's own fact. The architectural boundaries (exception entry with cause,
   exception return with target) are visible to QEMU at I/O moments.
3. **Async-window recovery at a pinned user TB, departure-PC twin discriminators (tp, then asid),
   abandoned-window seals** [A:2139-2166], `cpu-exec.c:3590-3643`. These compensate for the async close
   being a PC match at the main-loop lookup (G8), not an event at the ERET and at the context switch. The
   tp/asid twin fix is a third patch on a pc-match heuristic.
4. **Label carry and the "last gated label" with its residency-witness comparison against the live
   root** (`champsim_tracer.cc:2064-2095, 2130-2140`). This reintroduces a root comparison to decide
   *which* counter to bump. It compensates for the emit lag: the label must be carried because emission
   happens after the context may have changed (`[1cb56e8580]`, `[94b0f2e996]`). With
   capture-at-departure, the label is simply the value at the block's execution.
5. **Thread-identity pending/commit slots, alias budget, and the TB-lagged sample**
   (`champsim_tracer.cc:1180-1227`). These compensate for polling TP per TB with a deferred seal (G5 +
   item 1). "Sampling once into these slots gives the seal the incoming identity without disturbing the
   outgoing one". This is only needed because seal and identity advance are on the same lagged callback.
6. **Per-vCPU `is_active` mirrors, the budget sentinel on all vCPUs, `refresh_ctx_gates` after each
   write, and the unprimed-cursor discipline** [A:1754-1764]. These compensate for per-vCPU scoreboard
   state standing in for a per-context window predicate.
7. **The coarse fast-forward compensation `cond_cb` on `content_gate`** (`champsim_tracer.cc:1012-1072,
   11453-11457`, `[27cce05072]`). It exists so JIT-inlined counting can subtract foreign instructions.
   This is a performance mechanism tied to the gate's representation. Account for the need (an exact
   user clock at speed) and do not carry the shape blindly.
8. **Historical identity layers** (already deleted in golden, listed so they do not return): root
   anchors, proof-of-life, re-bind, ASID-rollover detection, PWBase-as-root and its 34Kf refusal,
   physical-page process identity, kexc ownership overlays, marker exec-run banks, straddle-pair
   detection `[b6a76f51cc]`, `[M:project_latch_reduction.md]` "Killed en route (do not resurrect)".
9. **The `marker_admit_translating_ctx` translate-time admission** (`champsim_tracer.cc:2186-2222`). This
   is partly real (a fresh address space's marker page is not resident until it executes) and partly
   compensation for MIPS software-TLB debug reads (G-read). Keep the need. Note that admission at T
   relies on TB-to-context binding, which G9 makes fragile.

What is **not** unnecessary, even though it looks like mess: content-at-vaddr itself (L1), time
transparency (§3.8), the kernel-strand fallbacks (Linux-specific by ruling, L10), and the never-split
translator guarantee (L7).

---

## 7. Constraints the design must satisfy (not a block structure)

1. Identity of the traced set = content-at-vaddr at each committed address-space change, plus
   translate-time proof. No root, ASID or pid is ever compared as identity.
   - "Unreadable" must be distinguished from "mismatch", and neither may be inferred from a read
     refused by an access-protection rule.
   - The marker-page residency contract stands.
2. Every emitted record's `(thread_id, asid, SYSTEM, fault_depth)` is the value **at the instructions it
   covers**, not at emission time.
3. Nesting depth is a **per-guest-thread** fact. Exception entry and return are the only boundaries. An
   excursion that ends without a matching return (fixup, emulation, signal, nested-EXL) must end
   observably.
4. A block left at a fault, an async departure, a context switch, a migration, or a close is emitted
   **at that moment**, at its fully observed extent, with its successor resolved only if observed;
   otherwise declared unresolved.
5. Async exclusion seals the interrupted flow against its architectural resume point. An async
   interrupt that lands mid-true-BB (icount, page-split TBs) is a range split like a fault.
6. Program order is strict within `(thread_id, asid)`. No promise is made about cross-context order
   beyond "each strand's order is preserved". Two concurrent threads never share a tid.
7. thread_id never derives from cpu_index in system mode. In user mode cpu_index is the thread, and
   reuse after exit is marked by THREAD_END.
8. Translation-time per-instruction facts must be bound to the executing mapping (G9).
9. System mode refuses a window without a marker anchor and refuses a configuration that cannot end.
   END kills the tracer.
10. No event is fabricated (L14). Interrupt state across a WP restore is passed through or replayed
    single-shot only.
11. Every MIPS model is admitted. MIPS MT is modelled by QEMU as one TC per VPE; per-TC identity is not
    available and must not be invented.
12. The instrument changes these needs imply: G1-G9 in §4. Most directly:
    - an event delivered at exception entry (with cause class re-execute / advance / async, and handler
      PC) and at exception return (with target), both synchronous to the vCPU;
    - an event at thread-pointer commit;
    - complete ASID-write coverage (MIPS tlbr/mttc0/MMID, aarch64 TTBR1/A1);
    - a block-departure extent;
    - a side-effect-free "would this fetch fault in this address space" probe for the WP stop rule.

    The upstream 10.1 discontinuity API (from/to PC per exception/interrupt/hostcall) is a candidate
    base for the first item.

## 8. Doc inconsistencies found (to reconcile, not propagate)

- [F:1776-1777] and [A:2176-2178] say "an asynchronous interrupt lands on a basic-block boundary". That
  is false for true BBs under `-icount` (`cpu-exec.c:3446-3449`) and at page-split TBs.
- [F:781-786] says a pinned process's "KERNEL code … carries no per-thread register". This contradicts
  [L:587-657] (kernel strands via SP_EL0/$28/tp-sscratch/curtask) and is stale.
- [L:672-676] says kernel coverage "stands down to nothing" under KPTI on. This is flagged as an
  unmeasured premise contradicting Q17 `[M:feedback_kpti_off_canonical.md]`.
- [L:68] and [R:1213] key SMC revisions by `(asid_root, start_pc)`, a root used as a key. Under content
  gating, check whether this is a label key or an identity key before carrying it.
- [L:707-721] and [F:1550-1560]: DEVIO exact owner "rests on the same per-vCPU kernel-mode ownership
  model". This is stale wording against the per-thread kernel-strand model.
