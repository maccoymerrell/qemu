# ChampSim Tracer — Layer 2: BEHAVIOUR

*Layer 2 of the design of record. Layer 1 (`01_intent.md`) says why the tracer exists and what it
must preserve. This layer says **what the tracer does in every situation it can meet**: what really
happens on the machine, and what the trace must then contain. It says nothing about how. There are
no modules, no QEMU interfaces and no data structures here; those are Layer 3 (the shape), which must
produce exactly this behaviour and nothing it does not require. Each scenario here is also a
validation case.*

*Every rule below is derived from what a real machine physically does and from 01. The golden tracer
appears only where its output for a scenario is a known bug. A conflict between rulings that cannot be
derived away is listed in §10, with its interim behaviour, and nowhere decided by a mechanism.*

---

## 0. How to read this layer

**Each scenario states:**
- **Reality** — what physically happens on a real machine, including what younger instructions, other
  CPUs, devices and the OS observe.
- **Trace** — what the trace must contain: which records, in what order, with which values.
- **Never** — what the trace must not contain or cause.

**Terms.**
- An **instruction record** is one retired instruction's facts. A **block** is a run of instructions
  from a redirect target to the next run-ender (01 §3.2). A **template** is a block's static content;
  an **entry** is one dynamic execution of a block.
- A **strand** is one guest thread's program-ordered stream.
- A **segment** is one stand-alone trace (one window, or one SimPoint region).
- The **wrong path** is the stream a mispredicting frontend would fetch; an **excursion** is one wrong
  path, from its branch to its stop.

**Value states.** Every recorded fact has exactly one state, and the trace never shows one as
another:

| State | Meaning |
| --- | --- |
| `OBSERVED(v)` | the value was seen as the instruction produced or used it |
| `ABSENT` | a value exists in reality but was not observed |
| `NOT-PRODUCED` | the instruction made no such result (a skipped write, a suppressed access) |
| `UNRESOLVED` | an outcome was never observed (execution stopped before it) |
| `TAINTED(v)` | observed, but computed from an input that was `ABSENT` |

A value is never zero, never a placeholder and never a guess because it was not seen `[01 §4.7]`.

**What every instruction record carries** `[01 §0, §3]`:
- its generic opcode and branch class, classified for every instruction QEMU can execute;
- its source and destination registers, as generic register IDs (01 §3.4);
- each memory access: effective address, size, direction, ordering class (plain, acquire, release,
  atomic read-modify-write, exclusive, fence), and with data capture on its value;
- with register capture on, each destination's committed value, its width and the extent written;
- its intra-instruction dependencies: which inputs produce each destination, each store's data and
  each access's address;
- its vector lanes: the source, destination, load and store lane masks of this execution, and which
  register lane each access fills or drains;
- its context: `thread_id`, the address-space label, the `SYSTEM` bit, and its exception-nesting
  depth;
- whether it is on the wrong path.

---

## 1. Instructions on the correct path

### 1.1 A register instruction
- **Reality.** It reads its sources, writes its destinations, and retires in program order.
- **Trace.** One instruction record with every fact above. Every architectural write is a
  destination, including writes no later instruction reads: flags an ALU op sets are written whether
  or not they are consumed. "You are describing a QEMU optimization behavior, not reality"
  `[rule 2026-07-28]`. A conditional move's destination is a write whether or not its condition held.
- **Never.** An emulator artifact presented as architecture: a merge read the emulator does to
  build a partial write, an internal temporary, a program-counter write the emulator makes at the end
  of a block.

### 1.2 A partial or narrow register write
- **Reality.** Writing `AL`, a `W` register, one vector element or one flag changes only those bytes
  or bits; the rest of the register keeps its value, or becomes what the architecture defines (zeroed
  upper bits, an undefined upper half).
- **Trace.** The destination is the whole architectural register, with the **extent** written and
  the width. The consumer applies its own merge. A narrow write is the same register as the wide one
  `[rule 11]`. The old value is a source only when the instruction itself takes it as one by the
  architecture (an insert that keeps the other bits by definition).
- **Never.** A fabricated read of the old value; a narrow write named as a different register.

### 1.3 A load or a store
- **Reality.** The memory system sees an access of an address, a size and a direction, and, for a
  load, returns data; for a store, receives it.
- **Trace.** One access per architectural access, in the instruction's own record: its effective
  address, size, direction, ordering class, the physical page it touched, and its value. An access
  split by the emulator into pieces is one access if the architecture performs one. An unaligned or
  page-crossing access is one access with its true address and size.
- **Value width.** Values up to 64 bytes are recorded `[01 §3.10]`; an access wider than that has
  its address and size, and its value is `ABSENT`.
- **Never.** An access attributed to another instruction; a value of 0 standing for a value not read.

### 1.4 A vector or SIMD instruction
- **Reality.** It operates on lanes. Some lanes are active (a predicate, a mask, `vl`, `vstart`),
  some are not. Element accesses (gather, scatter, strided, segment, de-interleaving loads) each
  touch memory for one lane or element.
- **Trace.** The lane masks of this execution: which lanes were read, written, loaded and stored,
  computed from the active-lane state at that execution `[01 §3.4]`. Each element access, with the
  register lane it fills or drains. A non-elementwise operation (a reduction, a permute) is never
  shown as lane-parallel. 01 §3.10's bounds hold (the SVE predicate *value*, RVV `vstart` and tail
  policy are carried as stated bounds).
- **Never.** Lanes reported active that the execution did not touch.

### 1.5 An instruction that names memory but moves no data
- **Reality.** A software prefetch, a cache-maintenance operation, a TLB maintenance operation, or a
  block zero (DC ZVA, CBO.ZERO) addresses memory. A block zero writes a whole cache block at once.
- **Trace.** A prefetch, cache or TLB operation carries its **synthesized effective address**, so a
  prefetcher or cache model sees it `[01 §3.3]`. A block zero is **one** block-sized store with its
  block address and its zero data, not a run of small stores.
- **Never.** An emulator's piecewise or dummy accesses shown as architectural (an x86 `INS` is one
  store, not two).

### 1.6 Atomics, exclusives and fences
- **Reality.** An atomic read-modify-write is one indivisible access that reads and writes. A
  load-exclusive opens a monitor; a store-exclusive succeeds or fails and writes a status. A fence
  orders accesses and touches no data. An acquire or release orders one access.
- **Trace.** The access with its ordering class. A store-exclusive that fails writes its status and
  no memory: its store is `NOT-PRODUCED`. A successful one is a store, not a read-modify-write. A
  register-offset load does not name its destination as a source.
- **Never.** A store-exclusive shown as a load and a store; a fence with an address.

### 1.7 `REP` strings and AArch64 MOPS
- **Reality.** These instructions iterate. Each iteration accesses memory and updates the count,
  pointer and status registers, and the instruction is interruptible between iterations: an
  interrupt or fault leaves it partly done, with its registers showing the progress so far.
- **Trace.** **One record per iteration** `[01 §3.3, tester (d)]`, as a one-instruction self-loop:
  the first iteration is the instruction in its block, and iterations 2..N are entries of the
  one-instruction self-loop template. Each iteration's record carries its own accesses and its own
  register values: "the register file will be changing per-iteration" `[ruling AC-22,
  2026-10-28]`. Per iteration: `MOVS` one load and one store; `CMPS` two loads; `STOS` one store;
  `LODS` and `SCAS` one load; `INS` one store and `OUTS` one load (system mode). A MOPS `SET*`
  iteration is one store; a MOPS copy iteration is one load and one store: "AARCH64 MOPs copy will
  have both a load and store for each entry" `[ruling 2026-11-02]`. MOPS defines no architectural
  element, so an iteration is the unit the implementation moves. The prologue, main and epilogue
  instructions are each their own instruction.
- **Zero count.** One record with no accesses.
- **Interrupted part-way.** The iterations that completed are recorded; the instruction resumes
  later and continues from its registers.
- **Rulings.** "REP is always fanned out, it is not a matter of convenience … No tracer or qemu
  setting should leak to the structure of the trace through an unnamed or implicit path" `[ruling
  2026-07-29]`. Every iteration is a record and costs budget (on the wrong path too, §6.8).
- **Golden bug.** The golden tracer did not unroll `REP` and MOPS loops correctly; its shape is
  never the reference `[01 §3.3]`.
- **Never.** One record for a whole `REP`; registers shown only at the last iteration; a setting
  that changes how many records an iteration produces.

### 1.8 An instruction with more accesses than a record holds
- **Reality.** A gather or a long element fan can make more accesses than 512.
- **Trace.** The record states both the exact number of accesses the instruction made and the number
  it carries. Rows past the 512-slot bound are `ABSENT` and counted `[01 §3.10]`.
- **Never.** A count that claims more rows than the record holds; silent truncation.

### 1.9 Illegal and undefined instructions
- **Reality.** Bytes the CPU cannot execute raise an illegal-instruction exception when they reach
  execute. They have an architectural length on fixed-length ISAs, and a decode-defined one on x86.
- **Trace.** The instruction is classified as illegal/undefined, with its length, and the exception
  follows (§3). It is classified, never refused.
- **Never.** A run refused or a block dropped because an instruction is unknown.

### 1.10 Self-modifying code and code at a reused address
- **Reality.** Code bytes at one address can change (a JIT, a loader, a patched stub), and different
  address spaces map different code at one virtual address.
- **Trace.** Each distinct content at an address is its own template; content that returns to an
  earlier form reuses that form's template. A record names exactly the bytes that were fetched
  `[01 §3.2]`.
- **Never.** A template identified by its start address; a record naming bytes that were not
  executed.

### 1.11 Halt and wait instructions
- **Reality.** `hlt`, `wfi`, `wfe`, `wait`, `mwait` retire, and the CPU idles until an event.
- **Trace.** The instruction retires and is recorded; its successor is the next instruction that
  executes. Idle time is not instructions.

### 1.12 Instructions whose work the emulator does out of line
- **Reality.** An instruction's behaviour is the architecture's, however the emulator implements it.
- **Trace.** Every register, flag, system-register and memory effect of the instruction is recorded
  as for any other instruction. Where an effect cannot be determined for an execution, it is
  `UNRESOLVED`, counted, and published as a named gap until it is covered; it is never widened to
  "everything depends on everything" `[01 §4.6]`.

---

## 2. Control flow on the correct path

Every block that ends in a branch carries its **resolved direction and target** `[01 §3.5]`.

### 2.1 Conditional branch
- **Trace.** Taken or not taken, and the landing PC.

### 2.2 Branch to its own fall-through (coincident edge)
- **Reality.** A branch whose target is the next instruction still has a direction.
- **Trace.** The direction is recorded as resolved, taken or not.

### 2.3 Direct jump and direct call
- **Trace.** Taken, and the target. A call is a call; a conditional call is distinct from an
  unconditional one.

### 2.4 Indirect jump, indirect call, return
- **Trace.** The target is the value the instruction used. One encoding can carry two roles (`b` and
  `b.cond`, `jr $ra`, riscv `jal`/`jalr` hints): the class follows what the instruction did — a link
  write makes a call, a read of the return address without a link write makes a return, and a riscv
  `jalr` whose source and destination are different link registers is a return and then a call.
- **Never.** A role taken from the encoding's name when the execution says otherwise.

### 2.5 MIPS delay slots
- **Reality.** The instruction after a branch (its slot) executes before the transfer. A
  branch-likely executes its slot only if taken; if not taken, the slot is annulled. A fault in a slot
  re-executes the branch.
- **Trace.** The order is **[branch, slot]**, with real PCs. The branch's destinations are the values
  it wrote, before the slot runs. A taken branch-likely's slot is recorded; a not-taken one's slot is
  never recorded and never looks executed. A slot fault: neither the branch nor the slot retires, and
  the block's prefix ends before the branch.
- **Never.** The slot before the branch; an annulled slot with any effect.

### 2.6 Syscalls, traps and exception returns as block ends
- **Reality.** `syscall`, `svc`, `ecall`, `int n`, `break`, and every exception return (`eret`,
  `sret`, `mret`, `iret`, `sysret`, `sysexit`, `deret`, `mnret`) redirect at commit, by the exception
  mechanism.
- **Trace.** The block ends there, with the redirect's target as its successor. An exception return
  is classified as an exception return, distinct from a return.

### 2.7 Conditional traps
- **Reality.** A conditional trap (MIPS `teq` and its family, x86 `into` and `bound`) is a compare
  that raises an exception when true. It is not a branch.
- **Trace.** It is classified as a conditional trap. If it fires, the exception follows (§3).

---

## 3. Faults, exceptions and signals

### 3.1 A fault that re-executes the instruction (a page fault, a TLB refill)
- **Reality.** The instruction's attempt reaches the memory system and fails. It does not retire.
  The handler runs, on behalf of the faulting thread, one nesting level deeper. When it returns, the
  instruction executes again.
- **Trace.**
  - The block's prefix up to the faulting instruction is emitted **at the fault**, declaring the range
    it is complete for. The handler's blocks follow at depth +1, in program order, under the same
    thread. After the return, the rest of the block is a continuation of the same template, declaring
    its own range `[01 §3.6]`.
  - The faulting **attempt** is a fact of the fault: its address, size and direction, with no data.
    It is never a retired access of the instruction, which records its accesses only when it retires.
- **Never.** The handler's records under another thread; the attempt shown as a retired access.

### 3.2 A trap that advances (a syscall, a breakpoint trap)
- **Reality.** The instruction completes, and the handler runs one level deeper; the return goes to
  the next instruction.
- **Trace.** The instruction retires; the handler follows at depth +1; then the next instruction.

### 3.3 Nested exceptions
- **Reality.** A handler can fault or be trapped into; each level has its own return context, except
  where the architecture saves none (a MIPS exception taken with EXL already set).
- **Trace.** Depth follows the architecture's return contexts exactly: a level is entered where the
  architecture saves a return context, and left at the return that consumes it.

### 3.4 A return that goes elsewhere
- **Reality.** A handler can resume somewhere other than the faulting instruction: a fixup, an
  emulated instruction, a signal handler, a different task.
- **Trace.** The return still ends that level. The next record follows the actual return target.
- **Never.** An exception level left open forever because the return target did not match.

### 3.5 User-mode signals
- **Reality.** A fault or a `kill` queues a signal; delivery writes the PC, the stack pointer, the
  argument registers and the link register and enters the handler; `sigreturn` restores the
  interrupted state.
- **Trace.** A re-executing fault does not retire; an advancing trap does. Delivery and `sigreturn`
  are an entry and a return of the thread's nesting. **Every register they change is recorded**, as a
  register-file update at that point, because no instruction retires those writes and the consumer
  must see them.
- **Never.** A register change the consumer cannot see.

### 3.6 A restarted syscall (ERESTARTSYS, user mode)
- **Trace.** The syscall retires; its successor is its own PC, or the signal handler if a signal is
  delivered first.

### 3.7 Exit
- **Trace.** `exit` and `exit_group` retire at their entry; nothing of the thread follows.

---

## 4. Asynchronous interrupts

### 4.1 An interrupt lands mid-block (the default: excluded)
- **Reality.** An interrupt is taken at an instruction boundary. Its timing is set by devices and
  timers, uncorrelated with the workload. The handler runs on the interrupted task's kernel stack, but
  its work is not the task's.
- **Trace.** The interrupted block is emitted at the extent that executed, with the departure PC as
  its successor. The handler and everything it runs are not recorded `[01 §3.6]`. When the
  interrupted thread resumes at the departure PC, its trace continues there.
- **Never.** The handler recorded as the thread's work; a block claimed to have run further than it
  did.

### 4.2 The handler switches tasks
- **Reality.** The handler can preempt the task. Other threads run; the task resumes later, possibly
  on another CPU, still inside the handler, which returns it to its departure PC.
- **Trace.** The handler stays excluded until the return that ends it, whenever and wherever that
  happens. What runs in between belongs to whichever threads run (§5).
- **Never.** The tail of the handler, after the task is switched back in, recorded as the task's
  work. Where the trace cannot tell (§5.3), those instructions are counted.

### 4.3 `interrupts=1`
- **Trace.** The handler is recorded, under the interrupted thread, one level deeper, following the
  departure record.

### 4.4 Synchronous faults excluded (`faults=0`)
- **Trace.** A fault handler is excluded the same way as an async handler, from its entry to its
  return; the excluded instructions are counted, and registers it changed are recorded at the return.

---

## 5. Threads, processes and address spaces (system mode)

### 5.1 Which execution is traced
- **Reality.** Markers exist "to replicate user mode in system mode" `[ruling 2026-08-01]`. A marker
  is a byte sequence in the program.
- **Trace.**
  - Every context whose address space maps the marker's bytes at the latched address is traced:
    concurrent instances, successors, fork children, and kernel code running in such an address
    space, including kernel threads running on it, each as its own thread `[01 §3.6][ruling
    2026-08-21]`.
  - The decision is made by reading the bytes at that address in the live context, at every
    address-space change. No root, ASID or process id decides it `[01 §3.6]`.
  - Bytes that cannot be read are not bytes that differ. A marker page that is not resident gates the
    context off until the next address-space event, as the maintainer ruled `[ruling 3', 2026-10-28]`.
    The marker page's residency is the user's contract (it is locked in memory).
  - A transient address-space change that is not a switch (MIPS TLB maintenance rewriting EntryHi)
    does not change the verdict until the new address space actually governs execution.

### 5.2 Which thread an instruction belongs to
- **Reality.** Threads are software. What the architecture provides, on any OS, is: a per-thread
  pointer register that each thread's user code runs with (FS base, the user GS base of a 32-bit x86
  process, `TPIDR_EL0` / AArch32 `TPIDRURO`, riscv `tp`, MIPS `UserLocal`); the user stack pointer at
  the true entry from user and return to user; and the entries and returns themselves. No
  architectural event marks a switch inside the kernel.
- **Rulings.** "Use the ISA way of identifying each thread. Do not rely on fungible signals or
  OS-specific interpretation" `[ruling 2026-08-06]`. Any tie to Linux is prohibited `[ruling
  2026-11-02]`. "If kernel code runs on a separate thread, then it should be treated as a separate
  thread. If it runs via taking over control of a thread, the thread id should not change" `[ruling
  2026-07-30]`. "If the OS (or the binary) does not identify threads via the arch regs, and we can't
  determine any other way to isolate a thread OS-agnostically, then we must alert loudly" `[ruling
  2026-08-18]`.
- **Trace.**
  - **User code** is named by its thread-pointer value.
  - **Kernel work entered from user** belongs to the entering thread until the kernel switches away.
  - **A write of the thread pointer in the kernel** that changes its value is evidence of a switch:
    the following work belongs to the thread that value names, or, if it names none yet, to a new
    strand of its own. A write of 0 is still a switch `[DB:thread_identity_note.md]`. A write that
    leaves the value unchanged, or that only moves it between the architecture's trap scratch places
    (riscv's swap with `sscratch` at trap entry; x86's `swapgs`), is not.
  - **A kernel thread** is its own thread, never the thread it displaced.
  - **Where the thread pointer cannot name a thread** (0 for a TLS-less process; shared by two
    processes of one static image), the user stack pointer at the true endpoints names it: an entry
    from user at a stack pointer is resumed by the return to user at that stack pointer. A kernel
    stack pointer is never a signal.
  - **A thread's id never changes because the kernel ran on its behalf.**
- **Never.** Two concurrently live threads under one id: that braids two programs into one strand,
  with false dependencies and a corrupted branch history `[01 §3.6]`. Splitting one thread into two
  ids is the lesser error, and is counted.

### 5.3 When the architecture cannot tell threads apart
- **Reality.** Some switches leave no architectural trace: two threads with equal thread-pointer
  values switched in the kernel; a CPU model with no per-thread register; a vfork child running on its
  parent's stack; a reused stack and TLS block.
- **Trace.** Where the condition is visible (a gated thread whose thread pointer is degenerate at a
  user endpoint; a CPU model without a per-thread register), the tracer **alerts loudly at the
  condition**, not only when a join is later proved: one line per segment, a statistics counter and a
  flag in the segment's end record. Tracing continues. Every join that becomes provable (a return to
  user that resumes a different thread than the strand was attributed to; one strand live on two CPUs
  at once) is reported the same way. The cases with no visible condition are stated bounds, with
  their counts where they can be counted.
- **Never.** A silent stand-down; a known join left unreported.

### 5.4 Migration and multiple CPUs
- **Reality.** A thread migrates between CPUs. There is no total order across CPUs, only per-thread
  program order, coherence and synchronization.
- **Trace.** A thread keeps its id across migration; `thread_id` is never a CPU id `[01 §3.6]`.
  Program order is strict within a thread. No order across threads is claimed.

### 5.5 Exec, exit, reuse, fork and vfork
- **Trace.**
  - A new program image (exec) is a new strand from its first return to user; its registers are
    recorded in full where it first appears.
  - Thread end is not architecturally visible in system mode; a later thread that reuses the same
    thread-pointer value and address space continues the old id, a stated bound. Wherever a thread is
    named at a return to user with no matching entry, its full register file is recorded, so the
    consumer never reconstructs it from another program's registers.
  - A fork child is its own thread (its own address space).
  - A vfork child runs on its parent's stack until it execs or exits: a silent case (§5.3), owed (§10).
- **User mode.** Each `clone` is its own thread; its end is recorded when its id is reused.

### 5.6 Address-space labels
- **Trace.** Every record carries an address-space label: the real ASID where the ISA has one, and a
  stable per-address-space value where it has none. It is a label for the consumer to key memory by,
  never an identity `[01 §3.6]`. KPTI off is canonical: the kernel runs under the process's label.

### 5.7 Device I/O ownership (`devio=1`)
- **Reality.** A disk request is published by one guest store in one thread, and completed by the
  device later. The doorbell only says "look": under batching one doorbell carries several threads'
  requests, and under notification suppression there is none.
- **Trace.** A request's start and stop are recorded against the thread whose store published that
  request (the store that placed it in the queue). A request no observed store published has an
  `UNRESOLVED` owner.
- **Never.** An owner guessed by position.

### 5.8 Firmware
- **Trace.** Firmware work entered from a traced context (riscv M-mode SBI calls, AArch64 EL3, x86
  SMM) is that thread's work, one level deeper, with its privilege recorded.

---

## 6. The wrong path

### 6.1 When there is a wrong path, and where it goes
- **Reality.** A frontend fetches ahead of resolution. When it mispredicts, it fetches a stream that
  is squashed. The trace records the single stream a mispredict of that kind would deliver, chosen
  from facts of the execution, never from a predictor `[01 §1, §3.5]`.
- **Trace.** For each correct-path instruction with a wrong side, one excursion, attached to that
  instruction's record:

  | Correct path | How a frontend mispredicts it | Wrong path |
  | --- | --- | --- |
  | A conditional branch was not taken | it predicted taken | the taken target |
  | A conditional branch was taken | it predicted not taken | the fall-through |
  | A direct jump or call was taken | a BTB miss: the frontend did not know a branch was there | the fall-through: "It replicates a BTB miss which is the only way a call would be mispredicted" `[ruling 2026-11-02]` |
  | An indirect jump, call or return went to *t* | the target was predicted wrong | the target this branch has gone to most often on the correct path, other than *t*; a tie goes to the most recent. "Choosing no wrong path is worse" `[ruling 2026-11-02]` |
  | A syscall, trap or exception return (system mode) | the frontend cannot redirect at it and fetches on sequentially until commit redirects | the fall-through |

  - An indirect branch with fewer than two distinct targets so far is mispredicted only by a BTB
    miss: its wrong path is the fall-through.
  - The target history is the segment's own, from correct-path executions only, and exact: no
    capacity and no replacement policy, which would be predictor state `[01 §1]`. The same address in
    two address spaces is two branches.
  - **No excursion** for: a coincident edge; a wrong side equal to the stream actually taken (in user
    mode a syscall's successor is its fall-through, so none there); a conditional trap; a `REP` or
    MOPS iteration (iterations are issued by the back end, not fetched); a branch on the wrong path
    itself.
  - A taken MIPS branch-likely's wrong path starts after the branch and before the slot (the slot is
    annulled on the not-taken side). A not-taken branch-likely's wrong path runs the slot and then the
    taken target. A normal delay slot executes on both sides; the wrong path starts after it.
  - A syscall's or exception return's wrong path starts from the state before the redirect, which is
    never performed on the wrong path.
  - If the instruction that requested an excursion does not retire after all (its slot faults, or an
    interrupt is taken before it completes), the excursion is discarded and counted; the real squash
    discards it too.
- **Never.** A wrong path chosen by any predictor or capacity policy; a wrong path that depends on an
  earlier segment.

### 6.2 What the wrong path contains
- **Trace.** Each wrong-path instruction is recorded with the same facts as a correct-path one (§0),
  marked wrong-path, in blocks with their own resolved directions and targets. A branch inside the
  wrong path follows its own resolved direction; there are no nested wrong paths. New code first seen
  on the wrong path gets templates like any other. Values derived from anything `ABSENT` are
  `TAINTED`, and so is a direction resolved on one.

### 6.3 Registers and memory on the wrong path
- **Reality.** Speculative register writes are renamed: younger speculative instructions read them,
  and the squash discards them. Speculative stores sit in the store queue: younger loads forward from
  them, and the squash discards them. Nothing reaches memory.
- **Trace.**
  - A younger wrong-path instruction sees every older wrong-path register write.
  - A wrong-path load of bytes an older wrong-path store wrote reads that store's data: "its written
    data must be forwarded to any future wrong-path instruction that may read that data" `[ruling
    2026-11-02]`. Other bytes read memory as it is.
  - A load from a page that is absent or unreadable has no value: `ABSENT`.
  - Instruction fetch never sees a wrong-path store: a store is not visible to fetch before commit.
  - A store that would fault never executes: it writes nothing, it is marked, and younger loads of its
    bytes read memory as it is; the consumer squashes its dependents.
- **Never.** A wrong-path store reaching memory; a forwarded value lost.

### 6.4 What the wrong path reads that is not memory
- **Reality.** A real core performs no device access, no side-effecting read and no other effect
  speculatively.
- **Trace.**
  - A device load or port read: `ABSENT`. A device register is not memory.
  - Device-held state read through a CPU register (an interrupt controller's pending or priority
    state): `ABSENT`.
  - A read with a side effect (an interrupt acknowledge, a claim, a UART receive): not made, `ABSENT`.
  - An entropy read: `ABSENT`; the pool does not advance.
  - A time or counter read: the value at the instant the excursion began; reading it does not
    advance it.
  - Another CPU's state (MIPS MT move-from-thread): read as it is, like memory.
  - Comparator status: the value the architecture's status function gives at that instant.
  - A translation-regime register a younger wrong-path instruction reads after an older one wrote it:
    `ABSENT` (a real core serializes at such writes).
- **Never.** A fabricated value, such as 0 from a device read.

### 6.5 Faults and redirects on the wrong path
- **Reality.** On a squashed path nothing retires, so a back-end fault (a bad load, a divide by zero)
  is never taken: the squash beats it. Only a fetch that cannot be made stops the frontend. A
  syscall, trap, halt or exception return on the wrong path redirects only at commit, which never
  comes, so fetch continues past it `[ruling 2026-09-25][ruling 2026-07-12]`.
- **Trace.** A back-end fault marks the instruction; the walk continues, and the faulting load's
  value is `ABSENT` (younger values derived from it `TAINTED`). A syscall, trap, halt or exception
  return is fetched, recorded, never performed, and the walk continues at its fall-through. A halt
  never halts the CPU.
- **Never.** A wrong-path fault delivered to the guest; a wrong-path syscall reaching the host.

### 6.6 Where the wrong path stops
- **Reality.** A frontend stops only when it cannot fetch.
- **Trace.** Exactly one of three stop reasons, recorded on the excursion `[01 §3.5]`:
  1. the budget, `wpdepth` instructions, is spent (each `REP` iteration and MOPS unit counts one);
  2. a user-mode fetch would fault (the address is outside the process's executable mappings);
  3. a system-mode fetch would fault under the address space's real mappings.

  "Would fault" is a fact of the mappings, never of an emulator cache: "THIS SHOULD NEVER BE CONFLATED
  WITH THE TLB … THE QEMU TRANSLATION BUFFER" `[ruling 2026-11-01]`; "TLB misses in system mode
  should NOT prevent speculative ifetch" `[ruling 2026-10-15]`. On a MIPS core without a hardware
  page walker, a miss in the CP0 TLB traps to the OS's refill handler, so there the CP0 TLB is the
  criterion `[ruling 2026-11-02]`. MIPS unmapped kernel segments never fault on a kernel fetch; an
  odd PC without MIPS16/microMIPS is an address error. An empty excursion means the first fetch would
  fault. The instructions fetched before a stop are always recorded, including a branch whose slot
  cannot be fetched.
- **Never.** A stop for any host reason: contention, a full buffer, host time, a host limit.

### 6.7 The wrong path leaves no trace in the machine
- **Reality.** After a squash the machine is as if the wrong path never ran, plus whatever real
  events happened meanwhile.
- **Trace / behaviour.** After an excursion, every architectural register, every byte of memory,
  every device, every interrupt line, every timer and its deadline, every TLB and translation, every
  page-table Accessed/Dirty bit, the entropy pool, the debug and performance counters, and the guest's
  view of time are exactly what they would be had it not run. Real events that arrive during it
  (a device interrupt, a timer, another CPU's write) are neither lost nor fabricated: "across ALL
  ISAs, no events should be fabricated" `[ruling 2026-08-19]`. They take effect after the excursion,
  where they would have.
- **Never.** Any guest-visible change caused by the wrong path; any correct-path content that differs
  because the wrong path is on (§9.4).

### 6.8 `REP` and MOPS on the wrong path
- **Trace.** Per iteration, exactly as on the correct path (§1.7), each iteration charged to the
  budget. No clamp shortens them.

### 6.9 Identity on the wrong path
- **Trace.** The wrong path's thread-pointer writes, stack pointers and returns change no thread
  identity, and its records carry the correct path's context at the branch.

---

## 7. Time

### 7.1 The tracer adds no guest time
- **Reality.** The tracer is not part of the machine. A guest's timers measure guest time per guest
  instruction.
- **Behaviour.** Correct-path instrumentation and every wrong-path excursion add no guest time per
  guest instruction `[01 §3.8]`. "NO TIME SHOULD BE PROGRESSING ON WRONGPATH … we should be able to
  spend as much time in a wrong-path as we want, and it should cause NO issues" `[ruling
  2026-08-13]`. On one vCPU the guest clock stands still while the tracer instruments and while an
  excursion runs. The emulator's own work is not the tracer's and is not changed.
- **Never.** Guest time per instruction that depends on whether the tracer is on, on `wp` or on
  `wpdepth`.

### 7.2 Timers after an excursion
- **Behaviour.** "Timers must be synced to the architectural registers" `[ruling 2026-11-02]`: every
  comparator, deadline, status bit and interrupt line agrees with the architectural registers, and
  nothing the excursion did has moved them.

### 7.3 Comparator status
- **Reality.** Hardware computes comparator status continuously (counter against compare, or a
  latch on MIPS) and drives the interrupt line from it.
- **Behaviour.** A correct-path read of comparator status sees the value hardware would show at that
  instant, with the line in agreement; reading it changes no deadline.

### 7.4 Both clocks
- **Behaviour.** Both guest clocks are supported `[ruling 2026-11-02]`: the host-derived virtual
  clock, and instruction-count time (`-icount`) with a fixed shift. Under instruction-count time all
  of §7.1 holds by construction, because the tracer retires no guest instructions.

### 7.5 Time the guest reads in user mode
- **Behaviour.** A user-mode guest's cycle counter and its time syscalls read a deterministic
  per-thread tick while the tracer is loaded, so a trace does not depend on host time `[01 §3.9]`.

### 7.6 Host-timed events
- **Reality.** A disk or network completion takes host time. When the guest's clock stands still
  while the tracer works, that completion lands after fewer guest instructions.
- **Behaviour.** This is the one remaining channel from tracer cost to guest-visible timing, and it is
  measured, not hidden. It is owed (§10).

### 7.7 Several vCPUs
- **Owed (§10).** One global clock cannot stand still for the excursing vCPU and keep running for the
  others at once.

---

## 8. Windows, segments and the run

### 8.1 Window modes
- **User mode:** the whole run, an instruction range (`icount`), the Nth occurrence of a symbol
  (`symbol`), a marker, or a SimPoint schedule `[01 §3.7]`.
- **System mode:** a marker plus something (an instruction range, a composed SimPoint schedule, or
  the marked span itself): "without A, virtual addresses mean nothing" `[ruling 2026-10-16]`. A bare
  clock window is refused at install.
- **Refused at install, with a message naming the problem:** an unknown key or value, a key from
  another mode, a half composition, a system run with no window, a run with no live way to end, an
  empty schedule, a composed schedule under user mode, a marker on an ISA with no marker encoding.
  Nothing is refused mid-run.

### 8.2 The position clock
- **Reality.** A region is named by a count of retired instructions in the unit the schedule's
  basic-block-vector producer counted.
- **Behaviour.**
  - The position counts correct-path retired instructions, never wrong-path ones and never ones that
    did not retire. In system mode it counts the user-privilege instructions of every traced context,
    cumulatively; kernel and untraced work do not advance it `[ruling, decision 4, 2026-07-13]`.
  - A SimPoint schedule is single-program: a SimPoint window in which more than one marked program is
    live is marked invalid in its segment and warned.
  - A `REP` or MOPS instruction ticks the position once in the tracer's own unit. A schedule produced
    by a producer that bills differently (upstream `libbbv` bills per translation-block execution)
    positions in that producer's unit, selected and recorded, so existing schedules land where they
    were cut `[ruling 2026-07-29: simpoint positioning must match the bbv generator]`.
  - The position never depends on the wrong path `[ruling R-1016-C]`.
  - Multi-threaded programs: the position is the total across the program's threads; deterministic
    for one thread, interleaving-dependent under parallel vCPUs.

### 8.3 Opening and closing a window
- **Behaviour.** A window opens at the instruction whose retirement crosses its start, and closes at
  the instruction that completes its budget. A `REP` or MOPS instruction is never split by a close.
  Every segment states why it closed.

### 8.4 SimPoint: several regions in one pass
- **Behaviour.** One pass over a schedule produces one stand-alone trace per region `[ruling
  2026-11-01]`. Regions may overlap (one region's warm-up starting before the previous ends); every
  region still gets its complete trace. A region's trace is the same, byte for byte apart from its
  provenance fields, whether traced alone or as one of N `[01 §3.7]`: nothing from one region —
  branch history, dictionary state, counts — reaches another. Where two overlapping regions would
  choose different wrong paths at one branch (each region's own target history), each region gets the
  wrong path it would have had alone.

### 8.5 Markers
- **Behaviour.**
  - START latches the marker's address; END releases it.
  - A marker is detected whole, never in pieces, and only in correct-path code; a wrong path never
    fires a marker. A jump into the middle of the sequence is not a marker.
  - END closes at the end of the block it fired in `[ruling 2026-08-15]`, terminates the run whatever
    simpoints remain: "END kills the tracer, regardless of simpoints, just like a program ending in user
    mode would do" `[ruling 2026-08-02]`. END wins even in an untraced context. An END that closes no
    window is a hard failure.
  - In a user-mode window that is not a marker window, marker bytes are just instructions and close
    nothing `[ruling 2026-08-01]`.

### 8.6 Before the window (fast-forward)
- **Behaviour.** Before a window opens nothing is recorded, but the position clock and thread identity
  are kept exactly, so the first records of the window are right.

### 8.7 How a run ends
- **Behaviour.** A segment closes by exactly one of: its budget; END; program exit (user mode); guest
  shutdown; guest reset (the new world is never recorded); a stall ceiling; architectural idleness (no
  traced instruction for a stated count); or, opt-in, a wall-clock timeout, recorded as its own reason
  and never as an architectural one. The reason is in the trace. Shutdown and reset close the trace
  while the machine can still be read. If the user-mode windows all end before the program, the run
  ends with a documented exit status.
- **Never.** A run that cannot end accepted at install; a close mislabelled.

---

## 9. The record as the consumer sees it

### 9.1 Templates and entries
- **Behaviour.** A template holds a block's static content: each instruction's facts (§0) that do not
  change between executions, and the field slots its instructions can populate with the first value
  each slot was given, with that value's state `[tester (b)]`. A first value that is `TAINTED` is not
  an initial value. A template whose tail could not be fetched says how far its content is known and
  why it stops. Each template is written before its first use in the segment. An entry carries what
  changes per execution: the executed range, values, accesses, directions, context.

### 9.2 Context records
- **Behaviour.** The trace records thread switches, the first sighting of each address-space label,
  each thread's full register file at its first appearance in a segment and wherever its registers
  change with no instruction to show it (§3.5, §5.5), thread end, and device-request start and stop.

### 9.3 The wrong path in the record
- **Behaviour.** An excursion is attached to the correct-path record that requested it, with its stop
  reason. It is a layer over the correct path, so a consumer that does not want it never decodes it
  `[tester (c)]`. Capture settings for the wrong path (its memory and register data) are stated, and
  data not captured never decodes as a value.

### 9.4 What may never depend on what
- **Behaviour.**
  - Correct-path content never depends on the wrong-path settings, nor on any tracer or emulator
    setting, nor on host code size or host load: "No tracer or qemu setting should leak to the
    structure of the trace through an unnamed or implicit path" `[ruling 2026-07-29]`.
  - Where the guest's execution is a function of its inputs (a single-vCPU user-mode run with the
    pins; a system run replayed from one recording), the trace is bit-deterministic, wrong path
    included `[01 §3.9]`.
  - A region's trace never depends on another region (§8.4).

### 9.5 Encoding, size and cost
- **Behaviour.** The hot fields (branch direction and target) are the cheapest to encode `[tester
  (a)]`. The encoding is separable from capture and replaceable `[tester (e)]`. The body streams to
  disk as it is produced; 20M instructions trace in a few minutes or less, with run and close
  measured separately `[01 §3.12]`. Decoding streams in bounded memory.

### 9.6 Statistics
- **Behaviour.** Each segment reports its counts: what was recorded, every stated bound that was hit,
  every alert of §5.3, every counted case this layer names, and every must-be-zero condition, which
  is a defect if it is not zero.

---

## 10. Owed to the maintainer

These are choices the rulings do not settle. Each has an interim behaviour, which holds until the
maintainer decides.

1. **The clock with several vCPUs.** Ruling D4 says no time passes on the wrong path and that it must
   cause no issues. With one global clock, standing it still while one vCPU runs an excursion stops
   time for the others; letting it run means the excursing vCPU's own clock moves while it
   speculates. *Interim:* the clock advances at the rate of the vCPUs doing guest work.
2. **Other vCPUs' events during an excursion.** While one vCPU is in an excursion, other vCPUs' timer
   and device events may wait for it, so with the wrong path on they arrive later in guest time.
   *Interim:* measured and reported.
3. **Host-timed I/O** (§7.6). *Interim:* measured and reported.
4. **Instruction-count time in delivered traces.** The 2026-07-29 ruling: "icount is not canonical …
   it is fine to force icount for determinism" for comparison against golden cells; the 2026-11-02
   ruling supports both clocks. *Interim:* both are supported and the trace records which one ran.
5. **Thread separation across processes.** Two processes of one static image, or a fork child before
   it writes its thread pointer, can share a thread-pointer value and a stack address. The
   architecture separates them only by their translation root (or, on MIPS without a hardware walker,
   their ASID), which the 2026-08-21 record forbids as identity. *Interim:* the root separates threads
   of different processes and never decides what is traced.
6. **vfork** (§5.5).
7. **A wrong-path fetch from a device region or from memory with nothing behind it.** x86 with paging
   off reads open bus there and does not fault. *Interim:* no instruction; the walk stops as a fetch
   fault.
8. **The wall-clock timeout.** The fix-at-source ruling forbids a wall-clock deadline in the product;
   the 2026-10-16 ruling keeps every existing feature. *Interim:* kept, opt-in, with its own close
   reason.
9. **A fork child of the marked program and SimPoint validity** (§8.2): whether a fork child counts as
   a second marked program.
