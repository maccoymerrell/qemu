# ChampSim Tracer — Layer 2: BEHAVIOUR

*Layer 2 of the design of record. Layer 1 (`01_intent.md`) says why the tracer exists and what it
must preserve. This layer says what the tracer does in each situation it meets: what happens on a
real machine, and what the trace therefore contains. It says nothing about how. Layer 3 (the shape)
must produce exactly this behaviour and nothing this layer does not require.*

*Every statement here is one of three things: what real hardware does, a standing maintainer ruling
(dated), or a fact of the golden tracer's documented behaviour kept because it matches hardware. The
golden tracer is evidence, never a template `[01 §1]`. Its bounds (01 §3.10) stand as written there
and are not restated or widened here.*

---

## 0. Terms used throughout

- A **block** is a true basic block: the instructions from a branch target up to and including the
  next instruction with a branch type (§2), plus, on MIPS, that branch's delay slot. A block is
  static: its extent follows from its bytes, it is never minted at another length, and it is keyed
  solely by its start PC `[ruling 2026-11-03]`. The one way a second block appears at a PC is
  self-modifying code changing the bytes there, which mints a new revision `[01 §3.2]`.
- A **template** is a block's static content (01 §3.2). An **entry** is one uninterrupted stretch
  of one execution of a block, declaring the range it covers `[01 §3.6]`.

**The entry rule.** Everything about cut blocks follows from one statement: *an entry is emitted
when execution leaves the block, at the range that ran, and the block itself never changes.*
- Whatever takes execution away mid-block (a fault, an interrupt, an address-space change, a close
  with no boundary coming, a wrong-path fetch fault) ends the entry there. If the block resumes at
  that PC, the rest is a **continuation entry** of the same template at the next index; a stretch
  that executed nothing is not an entry.
- An entry whose range does not reach the terminator has no direction, no target and no wrong path;
  these ride the entry that retires the terminator. Where the successor was never observed (the
  block departed into an untraced span, or the run stopped) the terminator is **unresolved**, never
  fabricated `[01 §4.7]`.
- A window opens at the block entry at which the position (§8.2) crosses its start, so a window's
  first entry is a whole block (§8.5).
- A **thread** is one guest thread. `thread_id` is a guest-thread identity, never a vCPU id
  `[01 §3.6]`.
- A **segment** is one stand-alone trace: one window, or one SimPoint region. Its header records
  the ISA, one of the four targets: x86-64, AArch64, RV64 and 32-bit little-endian MIPS.
- The **wrong path** is the stream a mispredicting frontend would have fetched from a block's
  terminator; an **excursion** is one wrong path, from the terminator to where it stops, recorded
  with why it stopped (§6.4).

**Order.** Entries are recorded in commit order within each thread, with each block's wrong path
attached to the entry that retired its terminator. The trace says what executed, never when: no
timing, no pipeline state `[01 §2]`.

**What a value can be.** A recorded value is what the tracer observed. A fact the tracer could not
see is recorded as absent or unresolved, never guessed and never a placeholder `[01 §4.7]`.

**Two counts, never mixed.** The *position* on which windows and SimPoint regions are placed counts
correct-path instructions exactly as the BBV plugin counts them, so a schedule cut from a BBV run
lands where it was cut (§8.2). The wrong-path budget `wpdepth` counts instructions the wrong path
executes; a `REP` or MOPS of M iterations counts M `[ruling 2026-11-03]`.

---

## 1. Instructions on the correct path

Every instruction QEMU can execute is classified, from QEMU's own decode and never from a second
decoder: what the emulator refuses to execute is what the tracer refuses to record `[01 §3.1]`. A
fault in a probe environment is never proof of non-reachability `[01 §0]`. Each instruction record
carries `[01 §0, §3]`: its generic opcode and
branch type; its source and destination registers as generic register IDs; each memory access with
effective address, size, direction, its value when data capture is on, and in system mode with
`physaddr=1` the physical page it touched (an access with no RAM translation, a device or an
absent page on the wrong path, carries none); with register capture
on, each destination's value after the instruction; its intra-instruction dependencies; its vector
lane masks and the lane each access fills or drains; its context (`thread_id`, address space,
`SYSTEM` bit, exception-nesting depth); and whether it is on the wrong path.

### 1.1 Registers
- **Reality.** An instruction reads its sources and writes its destinations. Every architectural
  write happens whether or not anything reads it: flags an ALU operation sets are written even when
  no later instruction consumes them.
- **Behaviour.** An instruction's sources and destinations are the **architecture's full set** for
  that instruction: every register it may read and every register it may write, whether or not
  this execution used it. A conditional move lists both sources and its destination even when the
  condition left the destination unchanged; the zero register (`x0`, `$zero`, `xzr`) is a real
  register the architecture names, so a read or write of it is recorded; a register leaves the set
  only for an architectural reason, never because the emulator's translation elided it (an
  idiomatic `xor r, r` still reads `r`; treating such cases specially is a microarchitectural
  optimisation and no business of the tracer). A system or control register is a source exactly
  when the architecture lets software write it at any time, so that a dependency on its last
  writer is real (a rounding-mode register is; a read-only identification register such as
  `vlenb` is not); how a microarchitecture would rename or special-case it is no part of the
  question `[ruling 2026-11-04]`. Every architectural write is a destination. Registers are generic IDs: two
  architectural registers share one ID exactly when a consumer ordering one against the other is
  right, and have separate IDs when it is not, since a false dependency costs a consumer as much as
  a missing one `[01 §3.4]`. A narrow write (`AL`, a `W` register, one lane) is the same register as
  the wide one, with the extent written recorded; the consumer applies its own merge. Nothing the emulator does to implement an instruction (a merge read to
  build a partial write, an internal temporary, a PC write at the end of a translated block) is an
  architectural operand and none appears. A branch's write of the PC is architectural: it is the
  branch's resolved target (§2), and a trap's redirect is the trap's.

### 1.2 Memory accesses
- **Reality.** The memory system sees an address, a size and a direction per access.
- **Behaviour.** One access per architectural access, with its true address and size; an access the
  emulator splits is one access, and an unaligned access is one access. An access that crosses a
  page boundary is split exactly where the ISA itself splits it, and not otherwise. Values are
  recorded when capture is on, up to the 64-byte bound; wider accesses keep address and size and
  carry no value `[01 §3.3, §3.10]`. An instruction with more accesses in one direction than the
  512 slots of 01 §3.10 carries the first 512, its record states the number it carries and the
  number it made, and the overflow is counted; `REP` and MOPS unrolling (§1.4) keeps every
  bulk-memory instruction inside the bound. A software prefetch, a cache operation by address and a TLB
  maintenance operation by address carry a synthesized effective address, so a prefetcher, cache or
  TLB model sees them with the demand stream `[01 §3.3]`. An operation with no address (by ASID, by
  set, whole-structure) carries none. A block zero (DC ZVA, CBO.ZERO) is one block-sized store.

### 1.3 Vectors
- **Behaviour.** The lane masks of this execution are computed from the active-lane state at this
  execution (predicate, mask, `vl`); the opcode kind only says where to read them `[01 §3.4]`.
  Each element access is recorded with the register lane it fills or drains. A vector instruction
  reads the vector configuration (`vl`/`vtype`, `ZCR`/`FFR`) that decides how many elements it
  processes, so it is ordered against the `vsetvli` that set it, as the golden records. The
  deliberate bounds of 01 §3.10 (SME accumulator, SVE predicate value, FPSR/`fflags` accumulation,
  RVV `vstart`/tail-undisturbed) stand exactly as stated there.
- **Floating-point control, settled once.** FP arithmetic that rounds by the dynamic rounding mode
  (RISC-V `rm=DYN`, every AArch64 FP form, x86 MXCSR.RC, MIPS FCSR.RM) reads the FP control
  register as a source, as the golden's reference documents and as hardware does. The cumulative
  exception-status half (FPSR, `fflags`) is 01 §3.10's bound: it is not modelled as a
  per-instruction write. Both statements stand; neither is revisited.

### 1.4 `REP` strings and AArch64 MOPS
- **Reality.** These instructions iterate and are interruptible between iterations; the registers
  show the progress so far, and the instruction resumes from them.
- **Behaviour.** One body entry per iteration, everywhere: correct path and wrong path alike
  `[01 §3.3][ruling 2026-11-02]`. The instruction ends its block with the self-loop branch type, and
  iterations 2..N are entries of its one-instruction self-loop block. Each iteration carries its own
  accesses and its own destination values: "the register file will be changing per-iteration"
  `[ruling 2026-10-28]`. An iteration is one load or one store for most of them; a MOPS copy
  iteration is one load and one store `[ruling 2026-11-02]`. A zero count is one entry with no
  access. The golden tracer did not unroll `REP` and MOPS correctly; that is a golden bug, and its
  shape is never the reference `[01 §3.3]`.

### 1.5 Atomics, exclusives, fences
- **Behaviour.** As the golden's documented classification, which matches what the instructions
  do: an atomic read-modify-write is its arithmetic operation, an exchange or compare-and-swap is an
  exchange, a load- or store-exclusive is a load or a store, each flagged atomic; a fence is the
  fence opcode with no access. A store-exclusive that fails writes its status and performs no store.

### 1.6 Illegal and undefined instructions
- **Reality.** Bytes the CPU cannot execute raise an illegal-instruction exception at execute.
- **Behaviour.** The instruction is classified as illegal, with its length, in its block's
  template. It does not retire; the exception follows (§3.1). No run is refused and no block dropped
  because an instruction is unknown `[01 §0]`.

### 1.7 Self-modifying code
- **Reality.** Code bytes at an address can change.
- **Behaviour.** Changed bytes under a block's start PC mint a new revision of that block; bytes
  that return to an earlier form are that earlier revision again; a record names the bytes that
  executed `[01 §3.2]`. There is no cap on revisions: the wrong path cannot
  wander into data pages that are being rewritten, because it never fetches non-executable memory
  (§6.4) `[ruling 2026-11-03]`.

### 1.8 Halt and wait
- **Behaviour.** `hlt`, `wfi`, `wfe`, `wait` retire and are recorded; the next record is the next
  instruction that executes. Idle time is not instructions.

---

## 2. Control flow on the correct path

Every block ending in a branch carries its resolved direction and target `[01 §3.5]`.

**Branch type.** Every instruction carries a branch **kind** and a set of branch **flags**
`[ruling 2026-11-04]`. The kinds: none, direct, indirect, syscall, exception return, and the
`REP`/MOPS self-loop (§1.4). The flags: conditional, call, return. Every kind but none ends a
block. The combinations that occur:

| Instruction | Kind | Flags |
| --- | --- | --- |
| conditional branch | direct | conditional |
| direct jump | direct | |
| direct call (conditional call) | direct | call (+ conditional) |
| indirect jump | indirect | |
| indirect call | indirect | call |
| return | indirect | return |
| RISC-V pop-then-push `jalr` | indirect | return, call |
| syscall, unconditional trap | syscall | |
| conditional trap | syscall | conditional |
| exception return | exception return | |

- **Conditional branch:** taken or not, and the landing PC. The direction is the one that executed,
  never inferred from the successor: a branch whose target is its own fall-through still has a
  direction, as the golden records it. A **conditional trap** (MIPS `teq` and
  its family) ends its block like a conditional branch: taken when it fires, not taken when it
  falls through `[ruling 2026-11-03]`. Its kind is syscall with the conditional flag, so a consumer
  tells it from an ordinary conditional branch.
- **Direct jump, direct call:** taken, and the target.
- **Indirect jump, indirect call:** taken, and the target the instruction used.
- **Return:** the return flag, never a plain indirect jump: a frontend steers it by its
  return-address stack, not by its indirect predictor `[ruling 2026-11-03]`. Which instructions are
  returns is the ISA's architected hint (`RET`, `JR $31`, x86 `RET`, RISC-V's link-register
  convention over `rd`/`rs1`). A RISC-V `jalr` whose `rd` and `rs1` are both link registers and
  differ is the spec's pop-then-push and carries both the return and the call flag
  `[ruling 2026-11-03]`; flagged as a call alone, a consumer's return-address stack would never pop
  and would mispredict every later return.
- **Syscall:** `syscall`, `sysenter`, `svc`, `ecall`, `int n`, and every **unconditional trap**
  (`int3`, `brk`, `ebreak`, MIPS `syscall`/`break`, `hvc`, `smc`, `vmcall`) `[ruling 2026-11-03]`.
  In system mode its successor is the handler it entered; in user mode the OS is outside the trace,
  so its recorded successor is the instruction after it (§3.2).
- **Exception return:** `eret`, `sret`, `mret`, `iret`, `sysret`, `sysexit`. Distinct from a
  return. Its successor is where it went.
- **MIPS delay slots.** The slot is part of the branch's block, recorded in the order [branch,
  slot] with real PCs. A not-taken branch-likely annuls its slot: the slot is never recorded. A
  fault in a slot re-executes the branch: neither retires, and the entry's range ends before the
  branch.

---

## 3. Faults, syscalls and signals

### 3.1 A fault that re-executes its instruction (page fault, TLB refill, illegal instruction)
- **Reality.** The instruction does not retire. The handler runs on behalf of the faulting thread,
  one nesting level deeper. On return the instruction executes again.
- **Behaviour.** The entry rule (§0): the stretch before the fault is emitted at the fault, the
  handler's blocks follow at depth +1 under the same thread, and the resumption is a continuation.
  An instruction is either split into its interruptible components, each an execution of its own
  (a `REP` or MOPS iteration, §1.4), or inseparable: it retired whole or it raised, and the faulting
  attempt is never a partial execution `[note 2026-11-05]`. The handler is recorded in system mode;
  in user mode the OS is outside the trace. An **instruction-fetch fault** inside a block has no instruction: the block's template,
  known only up to there, is completed under the same id when the rest is fetched. It is one block
  (§0), never two.

### 3.2 An exception taken after the instruction completes (syscall, unconditional trap, firing conditional trap)
- **Reality.** The instruction retires and the handler runs one level deeper; control returns after
  the instruction.
- **Behaviour.** The instruction retires and ends its block; its own architectural writes (x86
  `SYSCALL` writes RCX and R11) are its destinations in either mode. In system mode the handler
  follows at depth +1 and the return after the instruction is the ordinary end of that level. In
  user mode the
  OS services the call outside the trace, so with register capture on the registers it changed (the
  return value and whatever else it wrote) are recorded as the syscall's destinations; the memory the
  OS wrote is outside the trace.

### 3.3 Nesting depth
- **Behaviour.** Depth is per thread and follows the architecture's saved return contexts: a level
  is entered where one is saved and left at the return that consumes it. A handler that returns
  somewhere other than where it was entered (a fixup, a signal, another task) still ends its level;
  the trace continues at the actual target.

### 3.4 User-mode signals
- **Reality.** Delivery changes the PC, stack pointer and argument registers and starts the handler;
  `sigreturn` restores the interrupted state. Both are the OS's doing.
- **Behaviour.** Each is recorded as a register-file update of every register the OS changed, plus
  the redirect to its target. A `sigreturn` to the PC where an entry was cut continues that block.
  No register change the consumer cannot see is ever left out `[01 §4.6]`.

### 3.5 Exit
- **Behaviour.** In user mode `exit`/`exit_group` retire and the thread's end is recorded there;
  the block they end is sealed at that terminator and carries no wrong path, since the process no
  longer exists to fetch from. In system mode a thread's end is not architecturally visible (§5.3).

---

## 4. Asynchronous interrupts (system mode)

- **Reality.** An interrupt is taken at an instruction boundary; its timing comes from devices and
  timers, uncorrelated with the workload. Its handler can preempt the task; other threads run; the
  task is resumed later, possibly on another CPU.
- **Behaviour (default, `interrupts=0`).** The handler and everything it runs are excluded, from
  delivery to the return to the interrupted PC `[01 §3.6]`; the interrupted block follows the entry
  rule (§0). What runs in between belongs to whichever threads run (§5). The handler's return can go
  elsewhere (a signal, a thread change): the thread continues at the actual target, and every
  register that differs from the departure state is recorded as a register-file update.
- **`interrupts=1`.** The handler is recorded under the interrupted thread, one level deeper.
- **`faults=0`.** A synchronous handler is excluded the same way an asynchronous one is.
- No interrupt or event is ever fabricated or lost `[01 §3.8]`.

---

## 5. System mode: what is traced, and whose it is

### 5.1 Content is the identity
- **Behaviour.** The traced program is whatever maps the marker's bytes at the latched virtual
  address `[01 §3.6]`. At every committed change of the address space governing execution, the
  bytes at that address are read through the live context, as the tracer's own read and not the
  guest's (so the guest's access restrictions, PAN or SMAP, never apply to it); a context that maps
  them is traced: concurrent instances, successors, fork children, and kernel work running in that
  address space, including kernel threads that borrow it, each as its own thread
  `[ruling 2026-08-21]`. No page-table root, ASID or process id decides what is traced `[01 §3.6]`.
  An unreadable marker page gates the context off until the next address-space event; residency of
  the marker page is the user's contract `[ruling 2026-10-28]`. With KPTI on, the kernel's own
  tables still map the process's user pages, so kernel work is traced; KPTI off is the canonical
  configuration `[01 §3.6]`. The change happens inside a kernel block, so the verdict can turn
  mid-block; the block follows the entry rule (§0), its terminator unresolved when it turns off.

### 5.2 Which thread an instruction belongs to
- **Reality.** Threads are software. What every OS must go through: the user stack pointer at the
  true entry to and return from the kernel, and the per-thread pointer register an OS reloads when
  it switches threads inside the kernel. The thread-pointer register is fallible (unused by a
  TLS-less program, shared by a `clone` without a new TLS, absent on MIPS without `UserLocal`);
  each live thread's stack is its own memory, so no two live threads of one address space enter or
  leave the kernel at the same stack pointer `[ruling 2026-11-03]`.
- **Behaviour** `[01 §3.6; rulings 2026-08-06, 08-17, 08-18, 11-02]`.
  - A thread is named by its user stack pointer at the true endpoints of its kernel excursions, in
    its address space. The return to user at stack pointer S resumes the thread that most recently
    entered the kernel at S. A stack-pointer change the kernel makes (a signal frame, `sigaltstack`,
    `sigreturn`) is never a new thread: only true endpoints are read, never a trampoline
    `[ruling 2026-08-18]`.
  - User code on a CPU belongs to the thread the last return to user on that CPU resumed; an entry
    to the kernel is that thread's, at whatever stack pointer it enters. So a stack switch in user
    mode (user-level threads, fibers, `longjmp`) changes no thread, and a thread whose stack migrated
    is simply resumed at its new stack pointer on its next return `[ruling 2026-08-17]`.
  - Kernel work entered from user belongs to the entering thread; the kernel taking over a thread
    never changes its id `[ruling 2026-07-30]`. Where the kernel writes the per-thread pointer
    register to a different value, a switch happened there; the work after it belongs to the thread
    the next return to user resumes. Kernel work that reaches no return to user is a thread of its
    own. The per-thread pointer register only locates a switch; it never names a thread.
  - A thread keeps its id across CPU migration `[01 §3.6]`. Program order is strict within a
    thread; no order across threads is claimed. User threads are admitted mid-trace and may spawn
    and die after the latch `[ruling 2026-08-17]`.
  - No tie to any OS's conventions: nothing reads a task structure or a kernel offset
    `[ruling 2026-11-02]`.
- **Where the architecture cannot tell threads apart** (equal thread-pointer values switched in the
  kernel, a CPU model with no per-thread register, a reused stack), the tracer **alerts loudly** at
  the condition, continues, and counts it `[ruling 2026-08-18]`. Splitting one thread in two is the
  lesser error; two live threads under one id is never acceptable.

### 5.3 Threads that start, end and are reused
- **Behaviour.** A thread first seen at a return to user with no matching entry (exec, clone, a
  reused stack) is recorded with its full register file. Thread end is not architecturally visible in
  system mode; a later thread returning at a dead thread's stack pointer continues that id, a stated
  bound. A vfork child runs on its parent's stack while the parent is suspended, so no two threads
  are live under one id. In user mode each `clone` is its own thread and its exit is recorded; a
  `fork` child is the same program by content and is traced as its own process, in its own trace;
  under the `-pid` reproducibility pin QEMU refuses the `fork` instead, naming the option.

### 5.4 The address space
- **Reality.** An address space is a set of page tables. The ASID tags its TLB entries and equals
  the page-table root in nearly every case; an OS may reassign it (rollover) or number it per CPU.
- **Behaviour.** Every record carries its address space, as 01 §3.6 states it: the page-table root.
  A MIPS core without a hardware page walker has no root register, only an 8-bit ASID, which is not
  what a consumer expecting an address space can use; such cores are refused at install
  `[ruling 2026-11-04]`. A core that has the register while the guest left it unprogrammed (a MIPS
  kernel booted without its walker enabled) is refused at the START marker, before any window
  opens. A change is recorded where it happens, so a
  consumer re-establishes its TLB model there `[ruling 2026-08-21]`. The value keeps processes apart
  and says which address space a virtual address maps into; it never decides what is traced (§5.1).
  Kernel work a thread does under KPTI's kernel tables stays that thread's.

### 5.5 Device I/O (`devio=1`)
- **Behaviour.** Each disk request is recorded at its start (id, direction, length, block number)
  and at its completion, attributed to the thread whose store published it. A request whose
  publishing store was not observed (a device path that bypasses the vCPU) has an absent owner; an
  owner is never guessed from stream position `[01 §4.7]`. The data moved is not recorded
  `[ruling 2026-11-03]`. Without disk traffic there are no such records, and the trace is otherwise
  identical.

### 5.6 Firmware and hypervisor
- **Behaviour.** Firmware or hypervisor work entered synchronously from a traced thread (SBI calls,
  `hvc`/`smc`) is that thread's work one level deeper. Work entered asynchronously (SMM, a firmware
  interrupt) is excluded like any interrupt (§4).

---

## 6. The wrong path

### 6.1 Reality
A frontend makes one steering decision per block, at its terminator: where to fetch next. When
that decision differs from where execution went, the stream it fetched is squashed. That stream is
the wrong path. Two facts bound it:
- Fetch knows nothing about an instruction until it is decoded, except what the BTB holds. Past a
  syscall or an exception-return instruction, fetch therefore continues sequentially
  `[ruling 2026-11-04]`.
- Fetch runs at one privilege: an instruction at a different privilege level cannot be fetched
  `[ruling 2026-11-04]`.

Faults, illegal instructions, interrupts, and the return from an exception or interrupt to the
interrupted program (the event, not to be confused with the exception-return instruction) are
events, not fetch decisions: they trigger no wrong path
`[ruling 2026-11-03]`. The trace records the one stream a mispredict of the terminator would
deliver, chosen from the execution's own facts, never from a predictor or BTB model `[01 §1]`.

### 6.2 Exactly one wrong path per block, at its terminator `[ruling 2026-11-03]`

| The terminator did | A frontend fetched elsewhere because | Wrong path |
| --- | --- | --- |
| conditional, not taken | it predicted taken | the taken target |
| conditional, taken | it predicted not taken | the fall-through |
| direct jump or call, taken | a BTB miss: it did not know a branch was there, the only way a direct branch is mispredicted `[ruling 2026-11-02]` | the fall-through |
| indirect jump, indirect call or return-and-call went to *t* | it predicted another target | the most common *wrong* target: the target this branch PC has gone to most often on the correct path other than *t*; a tie goes to the earliest observed. "Choosing no wrong path is worse" `[ruling 2026-11-02]` |
| return went to *t* | its return-address stack was wrong | the most common wrong target, as for an indirect branch |
| syscall-type or exception-return instruction, either mode | fetch did not know what it was until decode, so it fetched on sequentially (and where its target is at another privilege, that target cannot be fetched in any case) | the fall-through `[rulings 2026-11-03, 11-04]` |
| conditional trap | the conditional rows above; its taken side is the handler, which cannot be fetched from user code | fired: the fall-through; not fired: the handler from kernel code, none from user code |

- An indirect branch or return with no correct-path target other than *t* so far is mispredicted
  only by a BTB miss: its wrong path is the fall-through. The history is the segment's own,
  correct-path only, per branch PC, exact: no capacity, no replacement policy `[01 §1]`.
- A `REP`/MOPS iteration has no wrong path: its loop-back is the sequencer's, not a fetch redirect.
- The wrong path is carried by the entry that retires the terminator. A block cut by a fault or
  interrupt carries no wrong path at the cut; its continuation entry carries it at the terminator.
- MIPS: a normal slot executes on both sides, so the wrong path starts after it. A taken
  branch-likely's wrong path (the not-taken side) annuls the slot and starts at branch+8.
- **`wpprune`** omits wrong paths by level, as the golden documents: 1 omits a branch never seen
  taken and an indirect branch or return with fewer than two distinct targets; 2 also omits a
  conditional seen going only one way. Pruning changes nothing on the correct path.

### 6.3 What the wrong path records
- Each wrong-path instruction is recorded with the same facts as a correct-path one (§1), marked
  wrong-path, in blocks with their own resolved directions and targets. Addresses are always
  recorded; values under `wp_memdata` and `wp_regdata`. A branch inside the wrong
  path follows its own evaluated direction; there are no nested wrong paths.
- A wrong path that loops records every iteration it fetches until it stops. The golden's
  de-duplication of wrong-path loops is a golden bug `[ruling 2026-11-02]`.
- Code first seen on the wrong path gets templates like any other code `[ruling 2026-11-01]`.
- **The squash principle.** A squashed path commits nothing. Everything below follows from it:
  "Allow it to speculate, do not allow it to write" `[ruling 2026-11-03]`.
  - A younger wrong-path instruction sees every older wrong-path write, register or memory: "its
    written data must be forwarded to any future wrong-path instruction that may read that data"
    `[ruling 2026-11-02]`. Instruction fetch never sees a wrong-path store.
  - Nothing the wrong path writes reaches memory, a device, a translation or system register, a
    TLB, an interrupt mask, a timer or the guest; a younger wrong-path read of such a register sees
    the renamed value. Privilege and translation regime stay as they were at the terminator.
  - A read that would itself change the machine (a device load, an interrupt acknowledge, an entropy
    read) is not made and its value is absent: "if reading it can change the device, then
    wrong-path doesn't read it" `[ruling 2026-11-03]`. A read of plain architectural state,
    counters included, is made and recorded; what a counter reads follows §7.
  - A load from a page that is absent or unreadable has no value.
  - After the excursion every architectural register, every byte of memory, every device, interrupt
    line, timer, TLB entry, monitor and counter is what it would be had it not run; real events
    that arrive during it are neither lost nor fabricated and take effect where they would have
    `[01 §3.8]`. Turning the wrong path on, or changing `wpdepth`, changes nothing on the correct
    path.
- **A back-end fault is never taken on a squashed path**: the squash beats it to commit. The
  instruction is marked, its result is absent, and the walk continues at the next instruction. What
  younger wrong-path instructions compute from an absent value is recorded as what the walk did and
  marked as derived from an absent value; wrong-path control flow and addresses are exact wherever
  nothing they depend on is absent, while the identity of instructions decoded down an arbitrary
  byte stream is best-effort by design `[01 §3.5]`. A wrong-path instruction that would fault or raise
  an exception is marked as such, so the consuming simulator never lets it finish execution and
  stalls every instruction dependent on its outcome from attempting to commit speculatively.
- **A wrong-path syscall or exception-return instruction** is fetched, recorded with its branch
  type, and takes its evaluated path, as every wrong-path branch does `[ruling 2026-11-03, 11-04]`.
  Where that path is at another privilege level it cannot be fetched, and the wrong path stops there
  as a fetch fault (§6.4): a user wrong path stops at a syscall, and a kernel wrong path stops at an
  exception return whose target is user. Where the evaluated path is at the same privilege (a
  kernel's own `ebreak` or `int3` trapping to the kernel, a nested exception return within the
  kernel), fetch continues there. The call itself is
  never performed and nothing it would write reaches the guest.
- **Thread identity on the wrong path** does not change (the squash principle again): the records
  carry the context of the block they follow.

### 6.4 Where the wrong path stops: exactly three reasons `[ruling 2026-11-01]`
1. **The budget** `wpdepth` is spent (instructions executed, a `REP`/MOPS of M counting M). The
   block in flight when the budget is spent runs out to its terminator, as the golden does: the
   budget never cuts a block, and a budget-ended excursion ends on a whole block with its branch
   resolved.
2. **User mode: the fetch falls outside the binary's actual code**, where a real fetch would fault.
3. **System mode: the fetch would fault under the address space's real mappings** at the
   excursion's privilege. **The wrong path fetches only from executable RAM or ROM**: a
   non-executable page stops it; a device region stops it, since reading a device can change it; an
   address with no memory behind it stops it, since that fetch faults `[ruling 2026-11-03]`. A
   wrong path needs a valid address space to judge fetches in: while address translation is off
   (the pre-paging boot path, RISC-V bare mode) there is no wrong path `[ruling 2026-11-04]`.

"Would fault" is a fact of the mappings, never of an emulator cache. "THIS SHOULD NEVER BE CONFLATED
WITH THE TLB … THE QEMU TRANSLATION BUFFER" `[ruling 2026-11-01]`. An excursion whose first fetch
would fault is empty, and that is correct output. Instructions fetched before a stop are always
recorded, and the excursion records what stopped it: the budget, or that the fetch would fault.
Reasons 2 and 3 are one fact stated per mode: in user mode the process's mappings say so directly,
in system mode it is derived from the address space's mappings at the excursion's privilege; the
record does not distinguish them `[ruling 2026-11-05]`. No host reason (contention, a
buffer, host time, a host limit) ever stops a wrong path.

### 6.5 The wrong path from a kernel block `[ruling 2026-11-03]`
Nothing above changes with privilege; stated here because it is where the rules are easiest to
misread. Every traced kernel block has its wrong path by the same table (§6.2); excluded handlers
have none. The excursion runs at kernel privilege in the same address space and its fetches are
judged there (§6.4): a user page stops it where the architecture forbids kernel execution of it
(SMEP, PXN, RISC-V S-mode) and is walked, still at kernel privilege, where it does not. So a kernel
block ending in `eret` or in `hvc`/`smc` has the fall-through as its wrong path like any block
ending in such an instruction; inside any wrong path such an instruction takes its evaluated path
and stops where that path is at another privilege (§6.3): a user wrong path never enters the
kernel, a kernel wrong path never returns to user.

---

## 7. Time

### 7.1 Timers: the hard requirement
- **Reality.** A guest's timers fire from comparators against counters, and the OS relies on every
  timer interrupt arriving, once, when its comparator is reached.
- **Behaviour.** The squash principle (§6.3) applied to timers, named separately because it is the
  hard requirement: "timers must be synced to the architectural registers" `[ruling 2026-11-02]`.
  After an excursion every counter, comparator, deadline, status bit and interrupt line agrees with
  the architectural registers; no deadline is moved relative to its counter; no timer interrupt is
  lost, duplicated, invented or re-phased because the excursion ran `[01 §3.8]`. One declared, counted
  deviation stands until a measurement shows its cause gone: the golden's MIPS rescue, which arms
  an early interrupt when the guest programs Compare at or behind Count, where real hardware waits
  for the wrap `[ruling 2026-11-02]`.

### 7.2 How time passes
- **Behaviour.** Guest time keeps progressing for every vCPU. The tracer's own cost, instrumentation
  and excursions alike, shifts guest-visible time as little as possible, and the remaining shift is
  measured and reported; how time passes during an excursion is otherwise free, judged by the size
  of the shift and by §7.1 `[ruling 2026-11-03][01 §3.8]`. QEMU's own translation time is not
  changed: "Why make modifications we don't need?" `[ruling 2026-11-02]`. Time is never offered as
  the cause of a guest that stops progressing; that is a state defect `[01 §3.8]`.

### 7.3 Both clocks
- **Behaviour.** The host-derived virtual clock and instruction-count time (`-icount`, any shift)
  are both supported `[ruling 2026-11-02]`; the trace records which ran.

### 7.4 Time the guest reads in user mode
- **Behaviour.** While the tracer is loaded a user-mode guest's time reads come from one
  deterministic time base per process, shared by its threads as a real machine's synchronized
  counter is, so the trace does not depend on the host oscillator `[01 §3.9]`.

---

## 8. Windows, segments and the run

### 8.1 Window modes
The user picks exactly one, as the golden's `quickstart` documents them, with the defaults and
refusals stated there: `icount` (start/stop), `symbol` (Nth occurrence), `simpoint` (a schedule
file), all user mode; and `marker`, in both modes, optionally with a SimPoint schedule composed onto
it. **System mode is marker plus something**: "having a marked program is a hard requirement"
`[ruling 2026-11-01]`; a bare clock window is refused at install `[01 §3.7]`. A run that cannot end
is refused at install (§8.5). Nothing is refused mid-run. With no `trace_window` a user-mode run is
traced whole, from process start to exit.

### 8.2 The position
- **Behaviour.** The position counts correct-path instructions exactly as the BBV plugin counts
  them, never wrong-path ones: "simpoint positioning must match the bbv generator"
  `[ruling 2026-07-29]`. In user mode the count is kept per thread, as the BBV plugin keeps it, and
  a window opens or closes when a thread's own count crosses the boundary. In system mode it counts
  the marked process's user instructions only:
  kernel and untraced work do not advance it, so a system-mode region covers the same user
  instructions a user-mode run of the program would `[01 §3.7]`. Under `policy=trace-all` the first
  marker process's clock positions the capture.

### 8.3 SimPoint: the defining use case
- **Behaviour.** One pass over a schedule produces one stand-alone, self-contained trace per region:
  own header, own templates, own body, carrying nothing from a prior region, no branch history, no
  dictionary state, no counts `[ruling 2026-11-01][01 §3.7]`. Regions may overlap; each still gets
  its complete trace, and a region's trace is the same whether traced alone or as one of N
  `[01 §3.7]`. The schedule file, `interval`, `warmup`, `simulation` and the sibling weights file are
  the golden's, as `quickstart` documents them. If the run ends before the last scheduled region is
  traced, the tracer alarms loudly, naming the regions not traced `[ruling 2026-11-03]`.

### 8.4 Markers
- **Behaviour.** START latches the marker's virtual address and opens the window there for the
  process that ran it; the position starts counting there. Under `policy=latch` (default) every
  START latches its marker's address, and every context mapping those bytes is traced (§5.1) until
  an END closes that window: identity is content, so an END closes the window for every context
  that maps the same bytes at that address, two instances of one image included. The segment
  closes when every latched window is closed. Under `policy=trace-all` the first START widens
  capture to every context. **END kills the tracer**, regardless of SimPoints, just as a
  program ending in user mode would `[ruling 2026-08-02]`; the block END fired in is recorded whole
  `[ruling 2026-08-15]`. END is looked for only in a latched process `[ruling 2026-11-04]`. An END that closes no window is a trace-invalidating defect `[01 §3.7]`.
  A marker is a property of the bytes, detected whole and only on the correct path; a jump into the
  middle of the sequence is not a marker, and a wrong path never fires one. In a user-mode window
  that is not a marker window, the marker bytes are ordinary instructions `[ruling 2026-08-01]`.
  `cst_attach` writes the marker into a program that has none, at its entry point once `exec` has
  mapped it, and refuses a guest it does not cover rather than mis-inject.

### 8.5 How a run ends
- **Behaviour.** A segment closes by exactly one of: its budget; END; program exit (user mode);
  guest shutdown; guest reset (the rebooted world is never recorded into the old window); the stall
  ceiling `stall_ceiling_any` (the traced program's clock has not advanced for that many guest
  instructions in any context); or a dead latch (`latch_idle_insns`, or the opt-in wall-clock
  `latch_timeout`), which closes the segment once no traced context has executed for the threshold:
  identity is content, so there is no per-process window to age separately. Each is recorded as its
  own reason. A window opens at the block entry at which the position crosses its start and closes
  on the whole block that completes its budget, so it lands exactly where a BBV-cut schedule put it
  (§8.2); END closes on the whole block it fired in. A close that stops a thread where no block
  boundary is coming (the ceiling, a shutdown or a reset with a window open) is a hard error: the
  segment is finalised by the entry rule (§0), marked incomplete, and the run exits with an error
  naming the cause. A system capture with the stall ceiling disabled and no dead latch cannot end
  and is refused at install `[01 §3.7]`. Before a window opens nothing is recorded, but the
  position and thread identity are kept exactly.

### 8.6 What the user sets
- **Behaviour.** The user-facing surface is the golden's, as `quickstart` and `reference` document
  it, options and defaults alike: capture (`memdata`, `regdata`, `faults`, `interrupts`, `devio`,
  `physaddr`), wrong path (`wp`, `wpdepth`, `wp_memdata`, `wp_regdata`, `wpprune`), windows and
  ending, `static_templates`/`static_depth`, outputs (`outfile`, `compress`, the stats log,
  `histogram`), validation records (`iframe_rate`: every Nth observation of a template is followed
  by an absolute copy of its entry, so a decoder checks its own state; default every 100,000th, 0
  disables), provenance in every header (`program`, `comment`, the QEMU command line, the ISA), and
  the offline tools `[ruling 2026-11-03: "keep"]`. A SimPoint region's file is
  `<basename>-<positionB>.cst`, the position in billions with `_` for the decimal point.
  **Output never loses a byte:** a sink that reads slowly slows the run; a write that fails (a full
  filesystem, a compressor that exits) is reported, and a trace that lost bytes never presents as
  complete.
  Two are removed: the SMC revision cap (§1.7) and `curtask_off` (a Linux tie, §5.2). The memory
  limit on wrong-path-minted templates frees their state rather than letting it grow; a block whose
  state was freed is the same template when seen again, and nothing on the correct path changes.
  No tracer or QEMU setting reaches the structure of the trace through an unnamed or implicit path
  `[ruling 2026-07-29]`.

---

## 9. The record as the consumer sees it

### 9.1 Templates and entries
- **Behaviour.** A template is a block's static content, as 01 §3.2 lists it, plus the
  run-aggregated profile block a consumer may discard `[01 §3.2]`. An entry carries what changes per
  execution: the executed range, accesses, values, directions, context. The wrong path is a layer
  over the correct path that a consumer decodes only when it wants it `[tester (c)]`. How any of
  this is encoded is the encoding layer's, separable from capture `[tester (e)]`, and is stated in
  `format.rst` (its "Planned changes": (a) hot fields low, (b) forgone, (c), (d) is §1.4), never
  here.

### 9.2 Templates for code that never executed (`static_templates=1`, off by default)
- **Intent.** A consumer that builds its own wrong paths from its own branch predictor fetches code
  the traced run never executed, and needs its templates to decode it.
- **Operation.** In both modes, at every branch the correct path or a wrong path evaluates, the
  untaken side's true block is decoded and added to the dictionary if no template covers it yet; from each block added,
  its statically known successors (the fall-through, a direct branch's target) are followed
  `static_depth` blocks deep. Only bytes a fetch could reach are decoded (§6.4); an address that
  would fault is skipped and counted. Nothing is executed: a minted template is exactly a block that
  never ran, with no entry and no flag. Its id comes from above the executed blocks', so the body is
  byte-identical with the option on or off, and one template exists per start PC.

### 9.3 Canonical flags
- **Behaviour.** Where an instruction writes condition flags, its record carries the common flags
  (zero, negative, carry, overflow, parity) in one ISA-independent form, so a consumer reads flag
  values without knowing the ISA `[ruling 2026-11-03]`. It is carried on the ISAs that have an
  integer flags register, x86 (EFLAGS) and AArch64 (NZCV); RISC-V and MIPS have none, so no byte.
  Carry is the unsigned carry or borrow; parity exists on x86 only and reads 0 on AArch64. The byte
  is derived from the captured flags value, so it is present when register values are captured.

### 9.4 Context records
- **Behaviour.** The trace records thread switches, every address-space change, each thread's full
  register file at its first appearance in a segment and wherever its registers change with no
  instruction to show it (§3.4, §4), thread end, and device-request start and completion (§5.5).

### 9.5 What never depends on what
- **Behaviour.** Where the guest's execution is a function of its inputs (a single-vCPU user-mode
  run with the pins of 01 §3.9), the trace is bit-deterministic, wrong path included; turning the
  wrong path on, `wpdepth`, host code size and host load change nothing on the correct path. The
  only channels through which the host reaches the trace are the measured time shift (§7.2), the
  interleaving of parallel vCPUs, and the opt-in wall-clock dead latch (§8.5). The body streams to
  disk as records are produced and is never buffered whole. The tracer must be fast enough to use:
  20M instructions traced in a few minutes or less, measured on every battery with run and close
  reported separately; trace size and decode cost are judged the same way `[01 §3.12]`.

### 9.6 The page mappings at the moment a segment starts `[ruling 2026-11-04]`
- **Intent.** A segment may begin part-way through a program. A consuming simulator must know which
  pages are mapped at that moment, and so which accesses would page-fault (a fault that is invisible
  in user mode). From that initial content the simulator tracks its own allocations as the trace
  runs, and in system mode the physical mappings.
- **Operation.** The page mappings in force when the segment opens are recorded as a separate
  member of the trace container, alongside the templates and the body, in a page-table-like
  encoding that says which virtual pages are allocated. In system mode, where the information is
  available, the physical frames allocated to them are included. The encoding is generic, so it can
  initialize any page table a consumer keeps. The mappings are the guest's own state, which
  persists across the whole run: nothing is reset at a segment boundary, so a segment's member holds
  every page valid at its open whether it was mapped before the first segment, during an earlier
  one or between segments, and each segment's member is complete on its own (§8.3)
  `[ruling 2026-11-04]`. The member answers one question — which pages fault and which do not,
  at the open — and carries nothing else: in system mode a page is present when the live page
  tables translate it (an absent page faults, and that fault is a real event the trace records); in
  user mode when the guest's own map holds it `[ruling 2026-11-04]`.

---

## 10. What is here for a reason other than reality

Every rule above is derived from reality, 01 or a ruling, except the items below, which exist
because of the emulator, the host, or the golden's user surface. Each is kept only for the reason
stated; Layer 3 incorporates nothing from this list beyond what that reason requires.

**Shaped by QEMU or the host, kept because the purpose needs them:**
- The position's granularity (§8.2): the BBV plugin counts at QEMU translation-block entry, so a
  window opens at a block entry and user-mode counts are per thread. Required by ruling #35, since
  SimPoint schedules are cut from that count.
- No wrong path while address translation is off (§6.4): a ruling, whose origin is that without
  translation nothing bounds a fetch.
- The 64-byte value width and the 512-slot bound (§1.2): wire bounds, chosen contracts in 01 §3.10.
- The memory limit on wrong-path-minted templates (§8.6): a host-memory backstop for executable data
  pages (MIPS kseg0, NX off); it must change nothing on the wire.
- The wall-clock dead latch `latch_timeout` (§8.5): a host-time channel, opt-in and named as such;
  the instruction-count form `latch_idle_insns` is the one that is load-invariant.
- The MIPS Compare-behind-Count rescue (§7.1): a deviation of the emulator's timer, kept by ruling
  until measured.
- The refusal of a core with an unprogrammed root (§5.4): without the value there is no address
  space to carry.

**Carried from the golden's user surface, kept by the 2026-11-03 "keep" ruling, not derived:**
- `wpprune` (§6.2), `icount` and `symbol` windows (§8.1), `histogram`, `iframe_rate` and the stats
  log (§8.6), the SimPoint file naming (§8.6), `cst_attach` (§8.4). `iframe_rate` validates the
  custom delta encoding and goes with it when tester (e) replaces the encoding.
- The opcode vocabulary, including how atomics and exclusives are classified (§1.5): a convention
  of the generic vocabulary (01 §3.1), consistent with hardware but not forced by it.

**Carried from the golden and also true of hardware (kept on the second ground):** the vector
configuration as a source (§1.3), the coincident-edge direction (§2), the whole-block window open
and END close (§8.5), first-seen templates on the wrong path (§6.3).

