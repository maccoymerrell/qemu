# ChampSim Tracer — Layer 2: BEHAVIOUR

*Layer 2 of the design of record. Layer 1 (`01_intent.md`) says why the tracer exists and what it
must preserve. This layer says **what the tracer does in every situation it can meet**: what really
happens on the machine, and what the trace must then contain. It says nothing about how. There are
no modules, no QEMU interfaces and no data structures here; those are Layer 3 (the shape), which must
produce exactly this behaviour and nothing it does not require. Each scenario here is also a
validation case.*

*Every rule is derived from what real hardware does and from 01. The golden tracer is evidence: where
it matches hardware the behaviour here keeps it, and where it does not, the departure is stated.*

---

## 0. How to read this layer

**Each scenario states:**
- **Reality** — what physically happens on a real machine, including what younger instructions, other
  CPUs, devices and the OS observe. Where the four ISAs differ, each is stated.
- **Trace** — what the trace must contain: which records, in what order, with which values.
- **Never** — what the trace must not contain or cause.

**Blocks are static.** A **block** is a true basic block: the instructions from its start PC up to and
including the next instruction with a branch type (§2), and, on MIPS, that branch's delay slot. Its
extent is a property of the code bytes, never of how execution reached or left it: a block is never
minted at another length, and is keyed solely by its start PC `[rule 2026-11-03]`. The one way a
second block appears at a PC is self-modifying code changing the bytes there, a new revision
(§1.10).
- **Where blocks start.** At every PC execution reaches by a redirect: a branch target, the
  fall-through of a block's terminator, an exception or interrupt vector, the target of an exception
  return or of an OS transfer (§3.5), and a program's entry. A resumption at the PC where an entry of a
  block was interrupted (a fault or interrupt returning there, `sigreturn` returning there) is not a
  new block: it continues that block, as a continuation entry with its own executed range. A window
  that opens part-way through a block begins with a continuation entry of that block. An interrupt
  or fault taken at a block's first instruction interrupts no entry: nothing of that block is
  emitted, and the resumption is an ordinary fresh entry. A continuation exists only where the
  interrupted entry executed at least one instruction; a `REP` resuming between iterations continues
  with its next iteration's entry.
- A **template** is a block's static content; an **entry** is one dynamic execution of a block, with
  the range it executed. A fault, an interrupt or a wrong-path stop changes only the range an entry
  executed, never the block.

**Other terms.**
- An **instruction record** is one instruction's facts in one execution.
- A **strand** is one guest thread's program-ordered stream, named by its `thread_id` together with
  its address space (§5.6).
- A **segment** is one stand-alone trace (one window, or one SimPoint region).
- The **wrong path** is the stream a frontend fetches when it mispredicts a block's terminator; an
  **excursion** is one wrong path, from that terminator to its stop.

**Value states.** Every recorded fact has exactly one state, and the trace never shows one as
another:

| State | Meaning |
| --- | --- |
| `OBSERVED(v)` | the value was seen as the instruction produced or used it |
| `ABSENT` | a value exists in reality but was not observed |
| `NOT-PRODUCED` | the instruction made no such result (a skipped write, a suppressed access, a failed store-exclusive) |
| `UNRESOLVED` | an outcome was never observed (execution stopped before it) |
| `TAINTED(v)` | the value the walk computed from an input that was `ABSENT`; it is what the wrong path did, never a claim about what the value would have been |

A value is never zero, never a placeholder and never a guess because it was not seen `[01 §4.7]`.

**What every instruction record carries** `[01 §0, §3]`:
- its generic opcode and branch type, classified for every instruction QEMU can execute;
- its source and destination registers, as generic register IDs (01 §3.4);
- each memory access: effective address, size, direction, its kind (plain, atomic read-modify-write,
  exclusive) and its ordering (none, acquire, release, or both), with data capture on its value; a
  fence is recorded with the access sets it orders and no address; with `physaddr=1`
  in system mode the physical page it touched (user mode has no physical addresses);
- with register capture on, each destination's committed value, its width and the extent written;
- its intra-instruction dependencies: which inputs produce each destination, each store's data and
  each access's address;
- its vector lanes: the source, destination, load and store lane masks of this execution, and which
  register lane each access fills or drains;
- its context: `thread_id`, its address space (§5.6), the `SYSTEM` bit, and its exception-nesting
  depth;
- whether it is on the wrong path.

**Two counts, never mixed.** The *position* and every window budget count correct-path
instructions exactly as the BBV plugin counts them, including where that differs from retirement
(§8.2). The wrong-path budget, `wpdepth`, counts instructions the wrong path executes, a `REP` or
MOPS of M iterations counting M (§6.6).

---

## 1. Instructions on the correct path

### 1.1 A register instruction
- **Reality.** It reads its sources, writes its destinations, and retires in program order.
- **Trace.** One instruction record with every fact above. Every architectural write is a
  destination, including writes no later instruction reads: flags an ALU op sets are written whether
  or not they are consumed. "You are describing a QEMU optimization behavior, not reality"
  `[rule 2026-07-28]`.
- **Conditional moves.** Where the architecture leaves the destination unchanged when the condition
  is false (x86 `CMOVcc`, MIPS `MOVN`/`MOVZ`/`MOVF`/`MOVT`), the old destination is a source and the
  destination is written in every execution: a renamed core implements it as a three-input
  operation. Where the architecture always writes a selected value (AArch64 `CSEL`, RISC-V `czero`),
  there is no such source.
- **Floating-point status and control.** An FP operation that accrues exception flags (`fflags`,
  FPSR, MXCSR's status bits) writes them; it does not read them, since real cores accumulate these
  flags without serializing on them. That is 01 §3.10's stated bound on flag accumulation. An FP
  operation that rounds by the dynamic rounding mode (RISC-V `rm=DYN`, MXCSR.RC, FCSR.RM,
  AArch64 FPCR.RMode) reads that control as a source, so a write of the mode (`ldmxcsr`, `fsrm`,
  `ctc1`, `msr fpcr`) orders the FP operations after it. Where one register holds both (MXCSR, FCSR,
  `fcsr`), the control field and the status field are separate for dependency purposes, so a flag
  accrual never orders against a rounding-mode read.
- **Never.** An emulator artifact presented as architecture: a merge read the emulator does to
  build a partial write, an internal temporary, a program-counter write the emulator makes at the end
  of a block.

### 1.2 A partial or narrow register write
- **Reality.** Writing `AL`, a `W` register, one vector element or one flag changes only those bytes
  or bits; the rest of the register keeps its value, or becomes what the architecture defines (zeroed
  upper bits, an undefined upper half).
- **Trace.** The destination is the whole architectural register, with the **extent** written and
  the width, and the extent distinguishes bytes kept from bytes the architecture leaves undefined.
  The consumer applies its own merge. A narrow write is the same register as the wide one `[01 §3.4]`.
  The old value is a source only when the architecture takes it as one (an insert that keeps the
  other bits by definition).
- **Never.** A fabricated read of the old value; a narrow write named as a different register.

### 1.3 A load or a store
- **Reality.** The memory system sees an access of an address, a size and a direction, and, for a
  load, returns data; for a store, receives it.
- **Trace.** One access per architectural access, in the instruction's own record. An access split by
  the emulator into pieces is one access if the architecture performs one. An unaligned or
  page-crossing access is one access with its true address and size. A register-offset load does not
  name its destination as a source.
- **Value width.** Values up to 64 bytes are recorded `[01 §3.10]`; an access wider than that has
  its address and size, and its value is `ABSENT`.
- **Never.** An access attributed to another instruction; a value of 0 standing for a value not read.

### 1.4 A vector or SIMD instruction
- **Reality.** It operates on lanes. Some lanes are active (a predicate, a mask, `vl`), some are not.
  Element accesses (gather, scatter, strided, segment, de-interleaving loads) each touch memory for one
  lane or element. Some vector accesses commit element by element and record their progress (RVV
  `vstart`, AVX2 gather masks). Fault-only-first loads (SVE `LDFF1*`, RVV `vle*ff.v`) trap on a fault
  of their first active element like any load; a fault on a later element is suppressed, and the
  load stops there and records how far it got (SVE FFR, RVV `vl`). SVE non-fault loads (`LDNF1*`)
  never trap on any element.
- **Trace.** The lane masks of this execution, computed from the active-lane state at that execution
  `[01 §3.4]`. Each element access, with the register lane it fills or drains. A non-elementwise
  operation (a reduction, a permute) is never shown as lane-parallel. A first-active-element fault of
  a fault-only-first load is a §3.1 fault. The elements a fault-only-first or non-fault load
  suppressed, and those after them, are `NOT-PRODUCED`, and the load retires. Partial progress before
  a fault is §3.1.
  - **Merging predication** (SVE `/M`, RVV masked operations with mask-undisturbed policy): an
    inactive lane keeps its old value, so it is not written, and the old destination is a source.
  - **RVV tail-undisturbed policy:** the tail lanes keep their old value, so `vd` is a source.
  - **RVV agnostic policies** (`ta`, `ma`): the architecture lets agnostic elements keep their value or
    be set to all 1s. The trace records what this execution did: elements left unchanged are not
    written and the extent says so; elements set to all 1s are written. Old `vd` is a source only
    where elements kept their old value.
  - **AVX2 gathers** (`VPGATHER*`, `VGATHER*`) merge: elements whose mask bit is clear keep their old
    value, so they are not written, and the old destination is a source.
  - **01 §3.10's bounds hold:** the SVE predicate *value* and RVV `vstart` are stated bounds. `vstart`
    is 0 except after a trap, and making it a source of every vector instruction would chain them all
    in a way no real core does.
- **Never.** Lanes reported active that the execution did not touch.

### 1.5 An instruction that names memory but moves no data
- **Reality.** A software prefetch, a cache-maintenance operation, a TLB maintenance operation, or a
  block zero (DC ZVA, CBO.ZERO) addresses memory. A block zero writes a whole cache block at once.
- **Trace.**
  - A prefetch, a cache operation by address, and a TLB maintenance operation by address (`invlpg`,
    `TLBI VAE1`, `sfence.vma` with `rs1`, MIPS `tlbp` keyed on EntryHi) carry their **synthesized
    effective address**, so a prefetcher, cache or TLB model sees it `[01 §3.3]`. A TLB or cache
    operation with no address (by ASID, by set, or over the whole structure) is recorded with its
    operands and no address.
  - A block zero is **one** block-sized store with its block address. Its data is zero by the
    architecture: that value is stated, not captured, so it holds whatever the block size (DC ZVA up
    to 2 KiB), past the 64-byte capture bound of §1.3.
- **Never.** An emulator's piecewise or dummy accesses shown as architectural (an x86 `INS` is one
  store, not two); an address invented for an operation that has none.

### 1.6 Atomics, exclusives and fences
- **Reality.** An atomic read-modify-write is one indivisible access that reads and writes. A
  load-exclusive opens a monitor; a store-exclusive succeeds or fails and writes a status. A fence
  orders accesses and touches no data. An acquire or release orders one access.
- **Trace.** The access with its kind and its ordering, both (`LDAXR`, `lr.w.aq` and `sc.w.rl` are
  exclusive and ordered; `LDADDAL`, `CASAL` and `amoadd.d.aqrl` are atomic and ordered both ways; an
  x86 `LOCK`ed instruction is atomic with full-fence ordering). A store-exclusive that fails writes its
  status and no memory: its store is `NOT-PRODUCED`. A successful one is a store, not a
  read-modify-write. A compare-and-swap that fails its comparison follows its ISA: x86 `CMPXCHG`
  writes the destination back, so its store is performed with the old value; AArch64 `CAS*` and RISC-V
  `amocas` perform no store, so it is `NOT-PRODUCED`.
- **Never.** A store-exclusive shown as a load and a store; a fence with an address.

### 1.7 `REP` strings and AArch64 MOPS
- **Reality.** These instructions iterate. Each iteration accesses memory and updates the count,
  pointer and status registers, and the instruction is interruptible between iterations: an
  interrupt or fault leaves it partly done, with its registers showing the progress so far.
- **Trace.** **One record per iteration** `[01 §3.3, tester (d)]`. The `REP`/MOPS self-loop branch
  type belongs to the string instructions `MOVS`, `CMPS`, `STOS`, `LODS`, `SCAS`, `INS` and `OUTS` with
  a `REP`, `REPE` or `REPNE` prefix, and to each MOPS prologue, main and epilogue instruction. It is
  fixed per instruction, never per execution. Every other F3/F2-prefixed instruction keeps its own
  type: `rep ret` is a return, `pause` is none, `rep bsf` is `tzcnt`, and the mandatory prefixes of
  SSE encodings are part of their opcodes. A self-loop instruction ends its block, and its iterations
  2..N are entries of its one-instruction self-loop block. Each iteration's record carries its own accesses and its own register values:
  "the register file will be changing per-iteration" `[ruling AC-22, 2026-10-28]`. Per iteration:
  `MOVS` one load and one store; `CMPS` two loads; `STOS` one store; `LODS` and `SCAS` one load;
  `INS` one store and `OUTS` one load (system mode). A MOPS `SET*` iteration is one store; a MOPS copy
  iteration is one load and one store: "AARCH64 MOPs copy will have both a load and store for each
  entry" `[ruling 2026-11-02]`.
- **MOPS unit.** MOPS defines no architectural element, so an iteration is the unit the emulator
  moves. That unit is a stated bound, recorded in the trace; a unit wider than
  64 bytes has its value `ABSENT` (§1.3). For every completed MOPS operation, the bytes its iterations
  moved are checked against its size register's decrement, and reported (§9.8).
- **Zero count.** One record with no accesses, for a `REP` with a zero count and a MOPS instruction
  that moves no bytes alike.
- **Interrupted part-way.** The iterations that completed are recorded; the instruction resumes
  later and continues from its registers.
- **Rulings.** "REP is always fanned out, it is not a matter of convenience … No tracer or qemu
  setting should leak to the structure of the trace through an unnamed or implicit path" `[ruling
  2026-07-29]`.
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
  execute. Their length is the encoding's: fixed on AArch64 and MIPS32, given by the low bits of the
  first parcel on RISC-V with C and by the first halfword on MIPS16 and microMIPS, and decode-defined
  on x86.
- **Trace.** The instruction is classified as illegal/undefined, with its length, in its block's
  template. It does not retire; the exception follows (§3.1). An illegal instruction ends no block, so
  the block runs on past it to its branch, though the correct path never gets past it. The template
  states how far its content is known, and is completed under the same id by any later decode of
  the rest (a wrong path continuing past it, §6.5, or `static_templates`, §9.2).
- **Never.** A run refused or a block dropped because an instruction is unknown.

### 1.10 Self-modifying code and code at a reused address
- **Reality.** Code bytes at one address can change (a JIT, a loader, a patched stub), and different
  address spaces map different code at one virtual address.
- **Trace.** Bytes that change under a block's key are the one case of a new block there: a new
  revision, and content that returns to an earlier form is that form's block again `[01 §3.2]`.
  Different address spaces mapping different code at one virtual address is the same case: the bytes
  differ, so each is its own revision. A
  record names exactly the bytes that were fetched. There is no cap on revisions. A wrong path cannot
  wander into data pages that are being rewritten where those pages are not executable, because it
  stops where a fetch would fault (§6.6). Where data is executable (MIPS cores without the RI/XI bits,
  MIPS kseg0, x86 with NX off, RISC-V bare M-mode, AArch64 with the MMU off), the memory limit on
  wrong-path templates (§8.8) is what bounds them.
- **Never.** One block's bytes minted at two lengths; a record naming bytes that were not executed.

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

**Branch types.** Every instruction carries one branch type: none, conditional direct, direct jump,
direct call, indirect jump, indirect call, **return**, **return-and-call**, syscall, exception
return, and the `REP`/MOPS self-loop (§1.7). Every type but none ends a block. A conditional call is
a call with the conditional flag. A return is its own type, never an indirect jump: a frontend steers
it by its return-address stack, not by its indirect predictor, and the consumer models exactly that.

### 2.1 Conditional branch
- **Trace.** Taken or not taken, and the landing PC.

### 2.2 Branch to its own fall-through (coincident edge)
- **Reality.** A conditional or direct branch whose static target is the next instruction still has
  a direction, but both sides of its decision are the same address.
- **Trace.** The direction is recorded as resolved, taken or not. An indirect branch or return whose
  target happens to be its fall-through is not a coincident edge: its decision has other targets.

### 2.3 Direct jump and direct call
- **Trace.** Taken, and the target. A call is a call; a conditional call is distinct from an
  unconditional one.

### 2.4 Indirect jump and indirect call
- **Trace.** Taken, and the target, which is the value the instruction used.

### 2.5 Return and return-and-call
- **Reality.** A return pops the frontend's return-address stack. Which instructions are calls and
  returns is the ISA's architected hint, fixed by the encoding and its register fields: AArch64
  `RET Xn` is a return for any n and `BR X30` is not; RISC-V's link-register table over `rd` and
  `rs1` in {x1, x5}; MIPS `JR $31` is a return and `JALR` a call by its `rd`; x86 `CALL` and `RET`. A
  RISC-V `jalr` whose `rd` and `rs1` are both link registers and differ is the spec's "pop, then push"
  (a coroutine swap).
- **Trace.** A return is typed return; the pop-then-push `jalr` is typed **return-and-call**. Typed as
  a call alone, a consumer's return-address stack would push without popping, sit one entry deeper
  than the hardware's from then on, and mispredict every return after the next one where the hardware
  mispredicts none. Each records taken and its target, the value the instruction used.
- **Never.** A return typed as an indirect jump; a type that contradicts the ISA's architected hint.

### 2.6 MIPS delay slots
- **Reality.** The instruction after a branch (its slot) executes before the transfer. A
  branch-likely executes its slot only if taken; if not taken, the slot is annulled. A fault in a slot
  re-executes the branch.
- **Trace.** The slot, where the branch has one, is part of the branch's block (§0); microMIPS and
  MIPS16 compact branches (`BEQZC`, `JRC`, `JALRC`) have none. The order is **[branch, slot]**, with real
  PCs. The branch's destinations are the values it wrote, before the slot runs. A taken
  branch-likely's slot is recorded; a not-taken one's slot is never recorded and never looks executed.
  A slot fault: neither the branch nor the slot retires, and the entry's executed range ends before
  the branch.
- **Never.** The slot before the branch; an annulled slot with any effect; a slot in a block of its
  own.

### 2.7 Syscalls, traps, hypervisor and monitor calls, and exception returns
- **Reality.** `syscall`, `sysenter`, `svc`, `ecall`, `int n`, the unconditional trap instructions
  (`int3`, `int1`, `brk`, `ebreak`, MIPS `syscall` and `break`), and the calls to a higher privilege
  (`hvc`, `smc`, `vmcall`, `vmmcall`) enter an exception handler at commit, at the same or a higher
  privilege: a kernel's `int3`, `brk`, `ebreak` or `break` traps to the kernel itself. Every exception
  return (`eret`, `sret`, `mret`, `iret`, `sysret`, `sysexit`, `deret`, `mnret`) leaves its handler at
  commit. Under QEMU TCG, `vmcall` raises #UD (TCG has no VMX), and `vmmcall` does unless an SVM
  hypervisor intercepts it.
- **Calls the emulator services itself.** Some calls run no guest code: on a machine with no EL2 or
  EL3 code, QEMU handles the PSCI conduit `hvc`/`smc` itself, and semihosting traps (AArch64
  `HLT #0xF000`, the RISC-V `slli`/`ebreak`/`srai` sequence, MIPS UHI `sdbbp`) are serviced by the
  emulator. Such a call is treated as a user-mode syscall (§3.2): it retires, and the registers the
  service wrote are its destinations, with their values.
- **Trace.** Each ends its block, with the redirect's target as its successor. All the entering kinds
  are typed syscall; an exception return is typed exception return, distinct from a return.

### 2.8 Conditional traps
- **Reality.** A conditional trap (MIPS `teq` and its family; x86 `into` and `bound` in legacy and
  compatibility modes, where they exist: both are #UD in 64-bit mode) enters the kernel when its
  condition holds, and falls through when it does not. `into`'s #OF is a trap, taken after the
  instruction completes; `bound`'s #BR is a fault, which re-executes `bound` after its handler.
- **Trace.** It is a conditional branch and ends its block: taken when it fires (its successor is the
  trap's handler, §3.2), not taken when it falls through. A firing `bound` does not retire and
  re-executes after its handler (§3.1); it is still a conditional branch for the wrong path.

---

## 3. Faults, exceptions and signals

### 3.1 A fault that re-executes the instruction (a page fault, a TLB refill, an illegal instruction, a debug exception taken before the instruction completes)
- **Reality.** The instruction's attempt reaches the memory system (or decode) and fails. It does not
  retire. The handler runs, on behalf of the faulting thread, one nesting level deeper. When it
  returns, the instruction executes again. Some instructions commit part of their work before the
  fault and record their progress architecturally (§1.4 vector accesses; §1.7 `REP`), so that the
  re-execution continues rather than repeats.
- **Trace.**
  - The entry's executed range up to the faulting instruction is emitted **at the fault**. The faulting
    instruction is in the template and in the fault's record, never in a retired range.
  - **An instruction-fetch fault** has no instruction: its bytes were not fetched (demand paging of
    text, or an x86 instruction straddling onto a non-present page). The fault's record carries the
    fetch address and nothing else. The template holds the instructions before it, possibly none,
    and states how far it is known; it is completed under the same id when the fetch succeeds after
    the handler returns. A block whose first fetch faults gets its template at its first successful
    fetch.
  - The faulting **attempt** is a fact of the fault: its address, size and direction, with no data.
  - Where the architecture committed part of the instruction before the fault, those elements'
    accesses and register writes are recorded at the fault as a partial execution, and the
    re-execution records only the rest.
  - The handler's blocks follow at depth +1, in program order, under the same thread. After the
    return, the rest of the block is a continuation entry of the same block, with its own range
    `[01 §3.6]`.
- **Never.** The handler's records under another thread; the attempt shown as a retired access;
  committed elements missing from the trace.

### 3.2 An exception taken after the instruction completes (a syscall, an unconditional trap, a firing conditional trap, a single-step or watchpoint trap)
- **Reality.** The instruction completes, and the handler runs one level deeper; control returns
  after the instruction. Where the saved return address points differs by ISA: x86 `syscall`,
  `int n`, `int3` and AArch64 `SVC` save the next PC; RISC-V `ecall`/`ebreak`, MIPS `syscall`/`break`
  and AArch64 `BRK` save the instruction's own PC, and the handler advances it. A debug trap taken
  after an ordinary instruction (x86 single-step, an x86 data breakpoint) can land mid-block.
- **Trace.** The instruction retires, whatever the saved PC; the handler follows at depth +1; the
  return after the instruction is the ordinary end of that level. Where the exception landed mid-block,
  the rest of the block is a continuation entry.
- **Syscall results.** In system mode the kernel's work is traced, and the syscall instruction's
  destinations are its own architectural writes (x86 `SYSCALL` writes RCX and R11). In user mode the
  OS is outside the trace, so the registers the OS writes (the return value, and whatever else the
  call changed) are the syscall's destinations, with their values. The OS's writes to memory (a
  `read(2)` buffer, a signal frame) are outside the trace: a stated bound.

### 3.3 Nested exceptions and depth
- **Reality.** A handler can fault or be trapped into; each level has its own return context, except
  where the architecture saves none (a MIPS exception taken with EXL already set). A thread switched
  out inside the kernel keeps its levels until it is switched back in.
- **Trace.** Depth is per thread, and follows the architecture's return contexts exactly: a level is
  entered where the architecture saves a return context, and left at the return that consumes it. A
  thread first seen inside the kernel has an `ABSENT` depth until its first return to user, where it
  is 0. A return with no open level is recorded as such.

### 3.4 A return that goes elsewhere
- **Reality.** A handler can resume somewhere other than where it was entered: a fixup, an emulated
  instruction, a signal handler, a different task.
- **Trace.** The return still ends that level. The next record follows the actual return target.
- **Never.** An exception level left open forever because the return target did not match.

### 3.5 User-mode signals
- **Reality.** In user mode the OS is outside the trace. A fault or a `kill` queues a signal; delivery
  writes the PC, the stack pointer, the argument registers and, where the ISA has one, the link
  register (on x86 the return address is pushed to memory), and starts the handler; `sigreturn` restores the interrupted state. A signal frame is a software convention, not
  an architectural return context, and a handler can leave by `longjmp` without `sigreturn`.
- **Trace.** A re-executing fault does not retire; an advancing trap does. Delivery and `sigreturn`
  are control transfers by the OS: each is recorded as a register-file update of **every register it
  changed**, plus a redirect to its target, at the thread's current depth. They do not change the
  nesting depth. A `sigreturn` to the PC where an entry was interrupted continues that block (§0).
- **Never.** A register change the consumer cannot see.

### 3.6 A restarted syscall (ERESTARTSYS, user mode)
- **Trace.** The syscall retires; its successor is its own PC, or the signal handler if a signal is
  delivered first.

### 3.7 Exit (user mode)
- **Trace.** `exit` and `exit_group` retire at their entry; nothing of the thread follows, and its
  end is recorded there. In system mode a thread's end is not architecturally visible (§5.5).

---

## 4. Asynchronous interrupts

### 4.1 An interrupt lands mid-block (the default: excluded)
- **Reality.** An interrupt is taken at an instruction boundary. Its timing is set by devices and
  timers, uncorrelated with the workload. Its handler's work is not the interrupted task's, whatever
  stack the OS runs it on.
- **Trace.** The interrupted entry is emitted at the range it executed, with the departure PC as its
  successor. The handler and everything it runs are not recorded `[01 §3.6]`. When the thread resumes
  at the departure PC, the rest of the block is a continuation entry (§0).
- **Never.** The handler recorded as the thread's work; an entry claimed to have run further than it
  did.

### 4.2 The handler switches tasks
- **Reality.** The handler can preempt the task. Other threads run; the task is switched back in
  later, possibly on another CPU, still inside the handler.
- **Trace.** The handler stays excluded until the return that ends it, whenever and wherever that
  happens. What runs in between belongs to whichever threads run (§5).
- **Never.** The tail of the handler, after the task is switched back in, recorded as the task's
  work. Where the trace cannot tell (§5.3), those instructions are counted.

### 4.3 How an excluded handler ends
- **Reality.** It usually returns to the departure PC. It can also deliver a signal (returning into a
  handler with the PC, stack pointer and argument registers changed), change registers on another
  thread's behalf, or end the thread.
- **Trace.** The thread's trace continues at the **actual** return target, and every register that
  differs from the departure state is recorded as a register-file update. A thread that never returns
  ends there. The same holds for every excluded handler (§4.4, §4.5).

### 4.4 `interrupts=1`
- **Trace.** The handler is recorded, under the interrupted thread, one level deeper, following the
  departure record.

### 4.5 Synchronous faults excluded (`faults=0`)
- **Trace.** A fault handler is excluded the same way as an async handler, from its entry to its
  return, and the excluded instructions are counted.

---

## 5. Threads, processes and address spaces (system mode)

### 5.1 Which execution is traced: content as identity
- **Reality.** Markers exist "to replicate user mode in system mode" `[ruling 2026-08-01]`. A marker
  is a byte sequence in the program.
- **Trace.** **Content is the identity** `[01 §3.6]`: the traced program is whatever maps the marker's
  bytes at the latched virtual address, as the golden does.
  - Every context whose address space maps the marker's bytes at the latched address is traced:
    concurrent instances, successors, fork children, and kernel code running in such an address
    space, including kernel threads running on it, each as its own thread `[01 §3.6][ruling
    2026-08-21]`. Under `policy=trace-all`, the first START traces every context (§8.5).
  - The decision is made by reading the bytes at that address in the live context, at every
    address-space change. No root, ASID or process id decides it `[01 §3.6]`.
  - An unreadable marker is not proof of a different program, but it is no proof of the marked one
    either: a marker page that is not resident gates the context off, only until the next
    address-space event `[ruling 3', 2026-10-28]`; the marker page's residency is the user's contract
    (it is locked in memory).
  - A transient address-space change that is not a switch (MIPS TLB maintenance rewriting EntryHi)
    does not change the verdict until the new address space actually governs execution.
  - With KPTI on, the kernel runs on its own page tables, which still map the process's user memory,
    so the marker bytes are readable there: kernel work is traced, under the kernel tables' root
    (§5.6). KPTI off is the canonical configuration `[01 §3.6]`.
  - **An address-space change in the middle of a block** (the CR3, `satp`, `TTBR0` or EntryHi write on
    a switch path) can change the verdict there. When it turns off, the entry is emitted at the range
    that executed under the traced verdict, and its terminator is `UNRESOLVED`: the block was cut by
    something the trace does not show. When it turns on, the trace begins with a continuation entry
    of that block, as a window opening part-way does (§0). The golden does the same
    (emit-at-departure).

### 5.2 Which thread an instruction belongs to
- **Reality.** Threads are software. What the architecture provides, on any OS:
  - per-thread pointer registers that user code runs with, which an OS reloads per thread: x86's FS and
    GS bases; AArch64's `TPIDR_EL0` and `TPIDRRO_EL0` (AArch32 `TPIDRURW` and `TPIDRURO`); MIPS
    `UserLocal`. Which of a pair an OS uses is its own choice, so both are watched. RISC-V has no
    architectural thread register: `tp` (x4) is a general register the psABI designates for user code,
    and in the kernel an OS may hold anything in it;
  - the user stack pointer at the true entry from user and at the return to user, which a kernel
    saves and restores unchanged unless it sends the thread elsewhere (a signal, `sigreturn`, exec).
    Its uniqueness per live thread is software's: each live thread's stack is its own memory. On
    RISC-V and MIPS the stack pointer is an ABI register;
  - the entries and returns themselves.

  No architectural event marks a switch inside the kernel.
- **Rulings.** "Use the ISA way of identifying each thread. Do not rely on fungible signals or
  OS-specific interpretation" `[ruling 2026-08-06]`. Any tie to Linux is prohibited `[ruling
  2026-11-02]`. "If kernel code runs on a separate thread, then it should be treated as a separate
  thread. If it runs via taking over control of a thread, the thread id should not change" `[ruling
  2026-07-30]`. "If the OS (or the binary) does not identify threads via the arch regs, and we can't
  determine any other way to isolate a thread OS-agnostically, then we must alert loudly" `[ruling
  2026-08-18]`.
- **Trace.**
  - **A thread is named by its user stack pointer at the true endpoints of its kernel excursions,
    in its address space (§5.6).** The return to user at stack pointer S in address space A resumes
    the thread that most recently entered the kernel from user at S in A. A return that resumes no
    thread names a new thread, recorded with its full register file. At every return to user, every
    register that differs from the thread's state at its entry is recorded as a register-file update.
  - **User code** belongs to the thread the last return to user on that CPU resumed. Only the kernel
    switches threads: a stack switch in user mode (user-level threads, fibers, `longjmp`) changes no
    thread.
  - **Kernel work entered from user** belongs to the entering thread until the kernel switches
    threads. The kernel taking over a thread never changes its id.
  - **A switch inside the kernel** is seen where the kernel writes a per-thread pointer register to a
    different value: x86's FS or user GS base, AArch64's `TPIDR_EL0` or `TPIDRRO_EL0`, MIPS
    `UserLocal`, RISC-V's `tp`. A write of 0 is still a switch. A move between the architecture's
    trap scratch places (RISC-V's swap with `sscratch`, x86's `swapgs`) is not. This is the only use
    of the per-thread pointer register: it never names a thread.
  - **After a seen switch**, the kernel work belongs to the thread that the next return to user
    resumes, and the trace attributes it to that thread when that return is reached; when that
    return ends an excluded handler, the work is the handler's and is excluded (§4.2). Work that
    reaches another seen switch before any return to user (a kernel thread) is a thread of its own.
  - **No kernel work is recorded under a thread while that thread runs on another CPU**; that work is
    a thread of its own.
  - **A return the kernel sends to a stack pointer the thread did not enter at** (signal delivery,
    `sigaltstack`, a context the kernel installs) names a new thread; the thread's id resumes when
    the kernel returns it to the stack pointer it entered at (`sigreturn`).
  - **Bounds**, each counted: a switch that writes no per-thread pointer register to a different
    value is not seen, and the kernel work after it stays with the entering thread; a signal handler
    runs under an id of its own; a kernel thread is a new id at each stretch it runs; a thread that
    returns at a stack pointer a dead thread last entered at continues that dead thread's id; a
    program that holds a non-stack value in its stack pointer at an entry from user is outside the
    rule. On MIPS without the hardware walker, a return resumes only a thread that entered on the
    same CPU (§5.6).
- **Decided by the accuracy review** `[maintainer 2026-11-03]`. The user stack pointer at the true
  endpoints names every thread: each live thread's stack is its own memory, so no two live threads
  in one address space enter or leave the kernel at one stack pointer. The per-thread pointer
  register is fallible (0 in a TLS-less program, shared by a `clone` without a new TLS, absent on
  MIPS without `UserLocal`), and naming by it puts two live threads under one id. It is needed for
  one case only: on x86, AArch64 and MIPS it is the user state that stays in its register through
  kernel work, so the kernel's rewrite of it is where a switch inside the kernel is seen.
- **Golden departure.** The golden named kernel threads through Linux's `current` (`SP_EL0`, `$28`,
  `curtask_off`); that is removed, and `curtask_off=` with it.
- **Never.** Two concurrently live threads under one strand: that braids two programs into one
  stream, with false dependencies and a corrupted branch history `[01 §3.6]`. Splitting one thread
  into two is the lesser error, and is counted.

### 5.3 When the architecture cannot tell threads apart
- **Reality.** Some switches leave no architectural trace: two threads with equal per-thread pointer
  values switched in the kernel; a switch to or from a kernel thread that writes no per-thread
  pointer register; every switch on a CPU model with no per-thread pointer register (MIPS without
  `UserLocal`).
- **Trace.** Where the condition is visible, the tracer **alerts loudly at the condition**: a return
  to user that resumes a different thread than the one that entered, with no switch seen; kernel work
  that would be recorded under a thread running on another CPU (§5.2); a CPU model without a
  per-thread pointer register; MIPS without the hardware walker on more than one CPU (§5.6). Each is
  one line per segment, a statistics counter and a flag in the segment's end record. Tracing
  continues. Cases with no visible condition are stated bounds, counted where they can be.
- **Never.** A silent stand-down; a known join left unreported.

### 5.4 Migration and multiple CPUs
- **Reality.** A thread migrates between CPUs. There is no total order across CPUs, only per-thread
  program order, coherence and synchronization.
- **Trace.** A thread keeps its id across migration; `thread_id` is never a CPU id `[01 §3.6]`.
  Program order is strict within a thread. No order across threads is claimed.

### 5.5 Exec, exit, reuse, fork and vfork
- **Trace.**
  - Wherever a thread is named at a return to user with no matching entry (after an exec, a clone, or
    a reused value), its full register file is recorded, so the consumer never reconstructs it from
    another program's registers.
  - Thread end is not architecturally visible in system mode; a later thread that returns at a stack
    pointer the ended thread last entered at, in the same address space, continues the old id, a
    stated bound, with every register that differs recorded.
  - A fork child is its own strand (its own address space, §5.2).
  - A vfork child runs on its parent's stack while the parent is suspended, and returns at the
    parent's entry stack pointer, so its work is recorded under the parent's id until it execs or
    exits, a stated, counted bound. The parent's return at that stack pointer resumes the same id, and
    every register that differs is recorded.
- **User mode.** Each `clone` is its own thread, and its exit is recorded at exit (§3.7). A reused id
  starts with a full register file.

### 5.6 Address spaces
- **Reality.**
  - x86: CR3 holds the page table root. With CR4.PCIDE set, its low 12 bits are the PCID; without it
    there is no ASID. A PCID tags one CPU's TLB, and an OS may give one address space a different
    PCID on each CPU.
  - AArch64: TTBR0 holds the page table root of the lower half; the ASID is in TTBR0 or TTBR1 as
    TCR.A1 selects, 8 or 16 bits as TCR.AS selects.
  - RISC-V: `satp` holds the page table root (PPN) and the ASID; the number of ASID bits may be zero.
  - MIPS32: EntryHi holds the ASID (MemoryMapID where Config5.MI is set). There is no page table root
    register unless the hardware walker is present, when PWBase holds the root it walks from. The TLB
    is per CPU, so an OS may number ASIDs per CPU.
  - On every ISA an OS may reassign a process's ASID (rollover), give it different ASIDs on different
    CPUs, or use one ASID for all. Reassigning an ASID invalidates the TLB entries tagged with it; the
    page tables are unchanged.
- **Trace.** Every record carries its address space as the page table root: CR3's root (PCID bits
  excluded), TTBR0's root for the translation regime in force (ASID bits excluded), `satp`'s PPN, and
  on MIPS PWBase while the hardware walker is enabled. MIPS without the walker carries the EntryHi
  ASID, the only value it has. A change of the value is recorded where it happens. It is the same for
  every thread of a process on every CPU and different for address spaces live at the same time, so
  the same virtual address under one value is one memory; it tells the consumer which address space
  a virtual address maps into and keeps processes apart, and it never decides what is traced, which
  is content (§5.1). An ASID reassignment that leaves the root unchanged is not an address-space
  change; the TLB maintenance the OS issues for it is traced like other kernel work.
- **A strand continues across a recorded change** of its process's value, including KPTI's switch
  between the user and kernel tables: the address space in a strand's name is the one of the
  thread's last user-mode execution, and each record carries the live value.
- **User mode** has no address-space value; it is not carried.
- **Bounds**, stated: the kernel half is one memory in every address space; with KPTI on, kernel work
  carries the kernel tables' root (§5.1); a root freed by an exited process can be given to a later
  one. On MIPS without the walker, an OS that numbers ASIDs per CPU or reuses them gives one process
  several values and two processes one value; on more than one CPU the tracer alerts (§5.3). With
  `physaddr=1` every access carries its physical page.
- **Decided by the accuracy review** `[maintainer 2026-11-03]`: "ASID == page table root, in 99% of
  cases". Where they differ (per-CPU ASIDs, rollover, no ASIDs), only the page table root stays the
  same for every thread of a process and different between processes, so the root is carried
  wherever the architecture holds one.

### 5.7 Device I/O (`devio=1`)
- **Reality.** A disk request is published by one guest store in one thread, and completed by the
  device later. The doorbell only says "look": under batching one doorbell carries several threads'
  requests, and under notification suppression there is none.
- **Trace.** Every disk request is recorded: its start, with its id, its direction (read, write,
  flush), its byte length and its disk block number, and its stop, paired with its start by id. Each
  is recorded against the thread whose store published that request (the store that placed it in the
  queue). A request no observed store published has an `UNRESOLVED` owner. The data a request reads
  or writes is not recorded: the trace says which thread waited on which request, of what size, at
  which block, and when it completed.
- **Golden departure.** The golden attributed non-virtio requests to an owner by position; that is
  dropped.
- **Never.** An owner guessed by position.

### 5.8 Firmware and hypervisor
- **Trace.** Firmware or hypervisor work entered synchronously from a traced context (RISC-V M-mode
  SBI calls, AArch64 `hvc` to EL2 and `smc` to EL3) is that thread's work, one level deeper, under
  the `SYSTEM` bit. Where no firmware or hypervisor code runs and the emulator services the call, it
  is §2.7's emulator-serviced call. Work entered asynchronously (x86 SMM by SMI, a firmware interrupt) is excluded
  like any interrupt (§4).

---

## 6. The wrong path

### 6.1 When there is a wrong path, and where it goes
- **Reality.** A frontend makes one steering decision per basic block, at the instruction that ends
  it: where to fetch next. When that decision differs from where execution really went, the stream it
  fetched is squashed. That stream is the wrong path. Fetch knows nothing about an instruction until it
  is decoded, except what the BTB holds: so past a syscall-type instruction or an exception-return
  instruction, which fetch cannot know for what they are, it fetches on sequentially. And fetch runs at
  one privilege: an instruction at a different privilege level cannot be fetched. Faults, illegal
  instructions, interrupts, and the return from an exception or interrupt to the interrupted program
  are events, not instructions the frontend steers by: the flush they cause is not a misprediction. The trace records the single stream a mispredict of
  the block's terminator would deliver, chosen from facts of the execution, never from a predictor
  `[01 §1, §3.5]`.
- **Trace.** **Exactly one wrong path per correct-path block, at its terminator**, carried by the
  entry that retires the terminator:

  | The block's terminator, on the correct path | Why the frontend fetched elsewhere | Wrong path |
  | --- | --- | --- |
  | A conditional branch was not taken | it predicted taken | the taken target |
  | A conditional branch was taken | it predicted not taken | the fall-through |
  | A direct jump or call was taken | a BTB miss: the frontend did not know a branch was there | the fall-through: "It replicates a BTB miss which is the only way a call would be mispredicted" `[ruling 2026-11-02]` |
  | An indirect jump, indirect call or return-and-call went to *t* | the target was predicted wrong | the target this branch has gone to most often on the correct path, other than *t*; a tie goes to the most recent. "Choosing no wrong path is worse" `[ruling 2026-11-02]` |
  | A return went to *t* | the return-address stack's prediction was wrong | the target this return has gone to most often on the correct path, other than *t*; a tie goes to the most recent |
  | A syscall-type instruction (§2.7), in either mode | fetch cannot know what it is until it is decoded, so it fetched on sequentially past it; where its target is at a higher privilege, that target cannot be fetched in any case | the fall-through `[ruling 2026-11-03]` |
  | An exception-return instruction (`eret`, `sret`, `mret`, `iret`, `sysret`, `sysexit`, `deret`, `mnret`) | fetch cannot know what it is until it is decoded, and where its target is at a different privilege, that target cannot be fetched; so it fetched on sequentially past it | the fall-through `[ruling 2026-11-03]` |

  - An indirect branch or return with no correct-path target other than *t* so far is mispredicted
    only by a BTB miss: its wrong path is the fall-through.
  - The target history is the segment's own, from correct-path executions only, kept per branch
    instruction (its PC, in its address space), so every block that ends at one branch
    shares it. It is exact: no capacity and no replacement policy, which would be predictor state
    `[01 §1]`.
  - **A conditional trap** is a conditional branch and ends its block. When it fires, its wrong path
    is the fall-through. When it does not, its other side is the trap's handler; from user code that
    handler is at a higher privilege, which cannot be fetched, so it has none.
  - **No wrong path** for: a coincident edge; a `REP` or MOPS iteration (its
    loop-back is the sequencer's, not a fetch redirect); a block on the wrong path itself. A fault, an
    illegal instruction, an interrupt, or the return from an exception to the interrupted program ends
    no block and triggers no wrong path.
  - **`wpprune`** (§8.8) omits wrong paths by level: 1 omits a branch never seen taken on the correct
    path, and an indirect branch or return while it has fewer than two distinct targets; 2 also omits
    a conditional branch seen going only one way. The decision uses the branch's correct-path history
    so far. A pruned terminator is marked as pruned, so a consumer can tell it from one with no wrong
    side. Pruning changes no correct-path fact.
  - **Delay slots.** A normal delay slot executes on both sides, so the wrong path starts after it. A
    taken branch-likely's wrong path is the not-taken side: its slot is annulled, so its first record
    is at branch + 8 and the slot is never recorded. A not-taken branch-likely's wrong path runs the
    slot and then the taken target.
  - **A syscall's wrong path** starts from the state the syscall left, with the privilege entry not
    performed: its own architectural writes are visible (x86 `SYSCALL` writes RCX and R11), and its
    privilege change and saved context are not. A result the OS would write is `ABSENT` there, and what
    younger wrong-path instructions compute from it is `TAINTED`.
  - **The terminator's own retirement carries its wrong path.** If the terminator does not retire on
    this execution (its delay slot faults, or an interrupt is taken before it completes), it re-executes
    later, and the execution that retires it carries the wrong path. A fault-split block's wrong path
    rides the entry that retires its terminator.
- **Never.** A wrong path chosen by any predictor or capacity policy; a wrong path that depends on an
  earlier segment; two wrong paths for one retired terminator.

### 6.2 What the wrong path contains
- **Trace.** Each wrong-path instruction is recorded with the same facts as a correct-path one (§0),
  marked wrong-path, in blocks with their own resolved directions and targets. A branch inside the
  wrong path follows its own evaluated direction; there are no nested wrong paths. A wrong path that
  loops records every iteration it fetches until it stops; the golden's de-duplication of wrong-path
  loops is a golden bug. New code first seen
  on the wrong path gets templates like any other, under the same static-block rule (§0).
- **`ABSENT` inputs.** Where a wrong-path value is `ABSENT` (§6.3, §6.4, §6.5), the walk still has to
  continue, so it computes with a stand-in: one stated value, the same for the same instruction and
  input in every run, never recorded as a value. Every value, address and direction computed from it
  is `TAINTED`, recorded as what the walk did. A PC reached through a `TAINTED` target or direction
  makes every later fetch address of that excursion `TAINTED`. Wrong-path control flow and addresses
  are exact wherever nothing they depend on is `TAINTED` `[01 §3.5]`.

### 6.3 Registers and memory on the wrong path
- **Reality.** Speculative register writes are renamed: younger speculative instructions read them,
  and the squash discards them. Speculative stores sit in the store queue: younger loads forward from
  them, and the squash discards them. Nothing reaches memory.
- **Trace.**
  - A younger wrong-path instruction sees every older wrong-path register write.
  - A wrong-path load of RAM bytes an older wrong-path store wrote reads that store's data: "its
    written data must be forwarded to any future wrong-path instruction that may read that data"
    `[ruling 2026-11-02]`. Other bytes read memory as it is.
  - A load from a page that is absent or unreadable has no value: `ABSENT`. On a MIPS core without a
    hardware page walker, a wrong-path access that misses the CP0 TLB is judged absent, as fetch is
    (§6.6) `[ruling 2026-11-02]`; every other core judges by the address space's real mappings.
  - A store to an absent or unwritable page is recorded with its address, and its data when captured,
    and marked; like
    any wrong-path store it sits in the store buffer, and younger loads of its bytes forward from it,
    as hardware does until the fault would be taken. The consumer squashes its dependents.
  - A store to a device is recorded with its address, and its data when captured, and never
    performed; a device load is
    never forwarded from it (§6.4).
  - Exclusives: a wrong-path load-exclusive and store-exclusive see the monitor as it stood at the
    terminator plus the wrong path's own exclusives; a store-exclusive's success or failure is
    recorded, its data goes to the store buffer, and the real monitor is unchanged.
  - Instruction fetch never sees a wrong-path store: a store is not visible to fetch before commit.
- **Never.** A wrong-path store reaching memory or a device; a forwarded value lost.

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
  - Comparator status: the value the architecture's status function gives at the instant the
    excursion began.
- **Never.** A fabricated value, such as 0 from a device read.

### 6.5 Privilege, regime, side effects and redirects on the wrong path
- **Reality.** Privilege changes, translation-regime changes, TLB changes and the effects of system
  registers take effect at commit, and a squashed path never commits.
- **Trace.**
  - Every excursion runs under the privilege and translation regime in force at the terminator that
    started it. Its fetches and accesses are permission-checked under that privilege and regime
    (U/S, SMEP, PXN, PAN, and RISC-V's S-mode rule against executing user pages). The wrong path
    crosses the privilege boundary under those MMU rules `[01 §3.6]`: an address on the other side is
    judged by them, never reached by changing privilege.
  - A wrong-path write to a translation or privilege register (`satp`, `TTBRn`, CR3, `EntryHi`, a
    mode bit) does not take effect for younger wrong-path instructions; a younger read of it is
    `ABSENT`.
  - A wrong-path TLB write or TLB maintenance instruction (MIPS `tlbwi`/`tlbwr`, `invlpg`, `TLBI`,
    `sfence.vma`) is recorded and not performed; the fetch criterion stays as it was at the terminator.
  - A wrong-path write to a system register with a side effect on the machine (an interrupt mask, a
    timer comparator, a device-backed register): the register's value is renamed for younger wrong-path
    instructions, and the effect is not performed.
  - A wrong-path syscall-type instruction or exception-return instruction: fetch cannot know what it is
    until it is decoded, and a target at a different privilege cannot be fetched, so it fetches on
    sequentially past it, exactly as past a correct-path one (§6.1). Each is recorded with its branch
    type, as not taken, with the fall-through as its successor, and the walk continues there
    `[ruling 2026-09-25][ruling 2026-11-03]`. A wrong-path halt does not stop fetch either: it is
    recorded, with no branch type and no direction, and the walk continues past it. A wrong-path
    conditional trap follows its evaluated direction when it does not fire, and is recorded as not
    taken when it would: from user code its handler is at a higher privilege, which cannot be
    fetched.
  - A back-end fault (a bad load, a divide by zero, an illegal instruction) is never taken on a
    squashed path: the squash beats it to commit `[ruling 2026-07-12]`. The instruction is marked, a
    faulting load's value is `ABSENT` (§6.3), an illegal instruction is classified with its decoded
    length, and the walk continues.
- **Never.** A wrong-path fault delivered to the guest; a wrong-path syscall reaching the host; a
  privilege, regime or TLB change on the wrong path.

### 6.6 Where the wrong path stops
- **Reality.** A frontend stops only when it cannot fetch.
- **Trace.** Exactly one of three stop reasons, recorded on the excursion `[01 §3.5]`:
  1. the budget, `wpdepth` instructions executed, is spent (a `REP` or MOPS of M iterations counts
     M, §0). The budget ends the excursion at the instruction that spends it, even in the middle of a
     block; the cut block's template is still its full static extent (§0), and only the entry's
     executed range is shortened. The golden finished the in-flight block past the budget: a stated
     departure;
  2. a user-mode fetch would fault (the address is outside the process's executable mappings);
  3. a system-mode fetch would fault under the address space's real mappings, at the excursion's
     privilege (§6.5).

  "Would fault" is a fact of the mappings, never of an emulator cache: "THIS SHOULD NEVER BE CONFLATED
  WITH THE TLB … THE QEMU TRANSLATION BUFFER" `[ruling 2026-11-01]`; "TLB misses in system mode
  should NOT prevent speculative ifetch" `[ruling 2026-10-15]`. On a MIPS core without a hardware
  page walker, a miss in the CP0 TLB traps to the OS's refill handler, so there the CP0 TLB is the
  criterion `[ruling 2026-11-02]`. MIPS unmapped kernel segments never fault on a kernel fetch; an
  odd PC without MIPS16/microMIPS is an address error.

  **The wrong path fetches only from executable RAM or ROM** `[ruling 2026-11-03]`. Every other fetch
  stops it, as a fetch fault:
  - non-executable memory: the page's execute permission at the excursion's privilege;
  - a device region: a device read can have side effects, so the wrong path never makes one. The
    architectures keep such fetches out by attribute: x86 uncacheable memory is never fetched
    speculatively; AArch64 permits speculative fetch from Device memory unless it is execute-never,
    which is why OSes map devices execute-never; RISC-V I/O regions carry no execute permission;
  - an address with no memory behind it: AArch64 takes an external abort there, RISC-V an access
    fault, MIPS a bus error, and on x86 such holes are uncacheable memory.

  An empty excursion means the first fetch would fault. The instructions fetched
  before a stop are always recorded, including a branch whose slot cannot be fetched.
- **Never.** A stop for any host reason: contention, a full buffer, host time, a host limit.

### 6.7 The wrong path leaves no trace in the machine
- **Reality.** The machine QEMU emulates does not speculate: the wrong path is the tracer's model of
  a frontend, not part of that machine. A real speculative core can leave footprints (filled TLBs and
  caches, page-table Accessed bits), but the guest here never ran the wrong path, so nothing of it may
  reach the guest; otherwise turning the wrong path on would change the correct path (§9.6).
- **Trace / behaviour.** After an excursion, every architectural register, every byte of memory,
  every device, every interrupt line, every timer and its deadline, every TLB and translation, every
  page-table Accessed/Dirty bit, every exclusive monitor, the entropy pool, and the debug and
  performance counters are exactly what they would be had it not run. Real events that arrive during
  it (a device interrupt, a timer, another CPU's write) are neither lost nor fabricated: "across ALL
  ISAs, no events should be fabricated" `[ruling 2026-08-19]`. They take effect where they would have.
- **Never.** Any guest-visible change caused by the wrong path.

### 6.8 `REP` and MOPS on the wrong path
- **Trace.** Per iteration, exactly as on the correct path (§1.7), each iteration counting against
  `wpdepth`. No clamp shortens them.

### 6.9 Identity on the wrong path
- **Trace.** The wrong path's thread-pointer writes, stack pointers and returns change no thread
  identity, and its records carry the context of the block whose terminator it follows.

### 6.10 The wrong path from a kernel block
The rules above do not change with privilege; they follow from it. Stated case by case, since a
kernel (system) block is where they are easiest to misread:
- **Every traced kernel block has its wrong path** by the same table (§6.1): kernel code
  (syscall handlers, fault handlers, kernel threads in a marked address space, and interrupt handlers
  under `interrupts=1`) is steered by the same frontend. Excluded handlers (§4) are not traced, so
  they have no wrong path.
- **It runs at kernel privilege, in the same address space**, the privilege and address space of its
  terminator (§6.5), and never changes either.
- **What its fetches may reach** is judged at kernel privilege (§6.6): kernel pages are executable;
  a user page is not where the architecture forbids the kernel to execute it (x86 SMEP, AArch64 PXN,
  RISC-V's S-mode rule), and the wrong path stops there; where it allows it (SMEP off, MIPS kernel
  fetching kuseg), it continues into user code still at kernel privilege, never dropping to user.
- **A kernel block ending in an exception-return instruction** (`sysret`, `eret`, `sret`, `iret`) has
  the fall-through as its wrong path, the same as a block ending in a syscall: fetch cannot know what
  the instruction is until it is decoded, so it fetches on sequentially (§6.1).
- **A kernel block ending in a syscall-type instruction** (a kernel's `hvc`, `smc`, `ecall` to
  firmware, `vmcall`) has the fall-through as its wrong path, for the same reason.
- **Inside the wrong path**, a syscall-type or exception-return instruction is fetched and recorded,
  and fetch continues sequentially at its fall-through (§6.5), whether the walk is at user or kernel
  privilege: fetch cannot know the instruction until it is decoded, and a target at another privilege
  cannot be fetched. So a user wrong path never enters the kernel, and a kernel wrong path never
  returns to user.
- **A user wrong path that reaches a kernel address** fetches it at user privilege, where kernel
  pages are not executable, so it stops there.

---

## 7. Time

### 7.1 Timers and the wrong path
- **Reality.** A guest's timers fire from comparators against counters, and the OS relies on every
  timer interrupt arriving, once, when its comparator is reached.
- **Behaviour.** The wrong path never disturbs a timer: "timers must be synced to the architectural
  registers" `[ruling 2026-11-02]`. After an excursion every counter, comparator, deadline, status
  bit and interrupt line agrees with the architectural registers and with the time that has passed;
  no deadline is moved relative to its counter; no timer interrupt is dropped, duplicated or
  invented. The guest instruction at which an interrupt lands moves with the guest time the tracer
  costs: that is the measured shift of §7.2, not a timer violation. The one ruled deviation is the
  MIPS Compare-behind-Count rescue (§7.2).
- **Never.** A deadline moved, or an interrupt dropped, duplicated or invented, by an excursion.

### 7.2 How time passes
- **Behaviour.** Guest time keeps progressing for every vCPU. The tracer's own cost (instrumentation
  and excursions) shifts guest-visible time as little as possible: the guest should see, per guest
  instruction, the time it would see without the tracer. How that is achieved, and whether time
  stands still for a vCPU while it runs an excursion, is a choice of the shape, judged by how small
  the shift is and by §7.1, never by a principle that time must stand still `[rule 2026-11-03]`.
  QEMU's own translation time is not changed: "Why make modifications we don't need?" `[ruling
  2026-11-02]`. The remaining shift is measured and reported.
- **The MIPS Compare-behind-Count rescue,** a declared, counted deviation until a measurement shows
  its cause gone `[ruling 2026-11-02]`. When the guest programs Compare at or behind Count, real
  hardware delivers nothing until Count wraps to it; here the interrupt arrives 2^24 ticks later
  instead. Its cause is the emulator's time cost, not the wrong path: it fires in untraced runs too.
  Each firing is counted (§9.8).
- **Time is never the cause** of a guest that stops progressing; such a case is a state defect
  `[01 §3.8]`.

### 7.3 Comparator status
- **Reality.** Hardware computes comparator status continuously (counter against compare, or a latch
  on MIPS) and drives the interrupt line from it.
- **Behaviour.** A correct-path read of comparator status sees the value hardware would show at that
  instant, with the line in agreement; reading it changes no deadline.

### 7.4 Both clocks
- **Behaviour.** Both guest clocks are supported `[ruling 2026-11-02]`: the host-derived virtual
  clock, and instruction-count time (`-icount`) with a fixed shift. The trace records which ran. Under
  instruction-count time the wrong path and the instrumentation advance no time, since they retire no
  guest instructions.

### 7.5 Time the guest reads in user mode
- **Reality.** A process reads one time base: every thread's cycle counter and time syscalls agree,
  and none runs backward.
- **Behaviour.** While the tracer is loaded, a user-mode guest's cycle counter and time syscalls read
  one deterministic time base for the process, shared by all its threads and advancing with retired
  instructions, so a trace does not depend on host time `[01 §3.9]`. The golden's per-vCPU tick, under
  which threads' times disagreed, is a departure from that reality and is not kept.

### 7.6 Host-timed events
- **Reality.** A disk or network completion takes host time. When the tracer's cost is kept out of
  guest time, that completion lands after fewer guest instructions than it would untraced.
- **Behaviour.** This is part of the time shift of §7.2: kept as small as the shape can, measured
  and reported.

---

## 8. Windows, segments and the run

### 8.1 Window modes (`trace_window=MODE:KEY=VALUE+…`)
- **Exactly one mode; each accepts only its own keys.** Unset traces the whole run.
  - `icount:start=<lo>+stop=<hi>` (user mode);
  - `symbol:name=<sym>+occurrence=<N>+simulation=<insns>` (user mode);
  - `simpoint:file=<path>+interval=<insns>+warmup=<insns>+simulation=<insns>` (user mode, §8.4);
  - `marker:simulation=<insns>+policy=latch|trace-all`, optionally composed with a SimPoint schedule,
    `+simpoints=<path>+interval=<insns>+warmup=<insns>` (both modes; required in system mode).
- **System mode** needs a marker plus something: "without A, virtual addresses mean nothing" `[ruling
  2026-10-16]`. A bare clock window is refused at install.
- **Defaults and special values.** `marker:` `simulation` defaults to 1,000,000 user instructions
  and must be positive when given; `policy` defaults to `latch`. `symbol:` `occurrence` defaults to 1;
  an occurrence is the Nth time the symbol's address starts a block, matched by exact name with no
  demangling; `simulation=0` traces the rest of the run. `icount:` `stop` may be omitted, tracing to
  the end of the run. In a composed `marker:…+simpoints=` window, each region's length is one
  `interval` and the marker's `simulation` is the whole capture's budget.
- **Refused at install, with a message naming the problem:** an unknown plugin option, an unknown key
  or value, a key from another mode, a half composition (`policy=trace-all` with a schedule,
  `interval` or `warmup` without `simpoints`, a composed schedule under user mode), a system run with
  no window, a run with no live way to end
  (§8.7), an empty schedule, a composed schedule under user mode, a marker on an ISA with no marker
  encoding. Nothing is refused mid-run.

### 8.2 The position clock
- **Reality.** A region is named by a count of instructions as the schedule's basic-block-vector
  producer counted them.
- **Behaviour.**
  - The position counts correct-path instructions exactly as the BBV plugin counts them, never
    wrong-path ones, including where that differs from retirement. In system mode, where the
    schedule's BBV producer is a user-mode run of the program, it counts what that producer counted
    for the same user instructions: a block cut short by a fault or interrupt that the user-mode run
    never takes is counted once.
  - In system mode it counts user-privilege instructions only; kernel and untraced work do not advance
    it. Under `policy=latch` it counts every latched process cumulatively `[decision 4, 2026-07-13]`.
    Under `policy=trace-all` it counts the first marker process only: capture widens, the clock does
    not, as the golden does.
  - The position counts instructions exactly as the BBV plugin counts them, so a schedule lands where
    it was cut: "simpoint positioning must match the bbv generator" `[ruling 2026-07-29]`.
  - A SimPoint schedule is single-program: "SimPoints are SINGLE-PROGRAM-ONLY — invalid with >1 marker
    program" `[decision 4, 2026-07-13]`. A SimPoint window in which two different marked programs are
    traced is marked invalid in its segment and warned.
  - The position never depends on the wrong path `[ruling R-1016-C]`.
  - Multi-threaded programs: the position is the total across the program's threads; deterministic
    for one thread, interleaving-dependent under parallel vCPUs.

### 8.3 Opening and closing a window
- **Behaviour.** A window opens at the instruction whose count crosses its start, and closes at the
  instruction that completes its budget, counted as the position is (§8.2). A window that opens
  part-way through a block begins with a continuation entry of that block (§0). A `REP` or MOPS
  iteration is one instruction (§1.7), so a close can fall between iterations; a later window over
  the same instruction begins with a continuation of its self-loop block. Every segment states why it
  closed.

### 8.4 SimPoint: several regions in one pass
- **Behaviour.** One pass over a schedule produces one stand-alone trace per region `[ruling
  2026-11-01]`. Regions may overlap (one region's warm-up starting before the previous ends); every
  region still gets its complete trace. Nothing from one region — branch history, dictionary state,
  counts — reaches another. Where two overlapping regions would choose different wrong paths at one
  branch (each region's own target history), each region gets the wrong path it would have had alone.
  Wherever the guest's execution is a function of its inputs (§9.6), a region's trace is the same,
  byte for byte apart from its provenance fields, whether traced alone or as one of N `[01 §3.7]`.
- **The schedule file** is SimPoint's own output: each non-empty line is `<interval_id> [<cluster_id>]`
  (the cluster id is the line's ordinal if omitted); `#` lines and blank lines are ignored; line order
  does not matter, and regions are traced in ascending position. A sibling weights file (`.simpoints`
  replaced by `.weights`, or `<file>.weights`) is loaded if present, one `<weight> <cluster_id>` per
  line; each region's weight is recorded in its trace and changes nothing traced.
- **The keys.** `interval` (default 100,000,000) is the interval length the schedule was generated
  with, and must match it; region *k* covers `[k·interval, (k+1)·interval)`. `warmup` (default 0)
  traces that many instructions before the region; a region closer to the start than `warmup` has its
  warm-up clamped to its own position, and the header records the clamped length and the warm-up
  boundary. `simulation` (default: one interval) is how much is traced from the region's start.
- **Files.** Each region is its own file, `<basename>-<positionB>.cst`, the position in billions of
  instructions with its decimal point written as `_` (`mcf-42B.cst`, `mcf-73_4B.cst`).
- **A run that ends first.** If the program ends, or END, a shutdown or a reset ends the run, before
  the last scheduled region is traced, the tracer alarms loudly, naming the regions not traced.

### 8.5 Markers
- **The marker.** START and END are distinct sequences, each three back-to-back loads of one magic
  constant into one register (START `0x43535401`, END `0x43535402`): on x86 three `mov $imm, %eax`;
  on AArch64, RISC-V and MIPS three repeats of the two-instruction immediate-load pair. Loading a
  register with the value it already holds, three times, is work no compiler emits, so the sequence
  cannot occur in real code by accident. The header that defines it is part of the user-facing
  surface (§8.8).
- **Behaviour.**
  - START latches the marker's address for the process that ran it, and the segment opens at the
    START sequence; END ends that process's window.
  - Under `policy=latch` (the default) each process that runs START joins the traced set; the
    segment closes once every joined process has run END, been closed by a dead latch (§8.7), or the
    budget is met. Under `policy=trace-all` the first START widens capture to every context until that
    first process runs END or the budget is met.
  - When the segment closes by END, the run ends, whatever simpoints remain: "END kills the tracer,
    regardless of simpoints, just like a program ending in user mode would do" `[ruling 2026-08-02]`.
    END closes at the end of the block it fired in `[ruling 2026-08-15]`: that block is recorded
    whole, with its terminator's wrong path like any other block, and nothing after it. END wins even
    in an untraced context. An END that closes no window is a hard failure.
  - A marker is detected whole, never in pieces, and only in correct-path code; a wrong path never
    fires a marker. A jump into the middle of the sequence is not a marker.
  - In a user-mode window that is not a marker window, marker bytes are just instructions and close
    nothing `[ruling 2026-08-01]`.
  - **`cst_attach`** traces a program with no compiled-in marker: it writes the marker into the target
    at its entry point and releases it, on every ISA.

### 8.6 Before the window (fast-forward)
- **Behaviour.** Before a window opens nothing is recorded, but the position clock and thread identity
  are kept exactly, so the first records of the window are right.

### 8.7 How a run ends
- **Behaviour.** A segment closes by exactly one of:
  - its budget;
  - END (§8.5);
  - program exit (user mode);
  - guest shutdown (system mode), including a SIGINT or SIGTERM to the emulator. In user mode those
    signals are the guest program's own and are handled by it;
  - guest reset, without `-no-reboot` (system mode): the new world is never recorded; a reset with no
    window open closes nothing;
  - a stall ceiling (system mode), `stall_ceiling_any=` (default 2,000,000,000 guest instructions
    retired in any context since the traced program's clock last advanced; 0 disables it), closing
    where the guest stands;
  - a dead latch, closing a latched process's window once it has been idle: `latch_idle_insns=` (guest
    instructions retired in any context since it was last scheduled in; default 0, disabled), or the
    opt-in wall-clock `latch_timeout=` (milliseconds; default 0, disabled), recorded as its own reason
    and never as an architectural one.

  A marker or SimPoint system capture with the stall ceiling disabled and no dead latch is refused at
  install: it cannot end. The reason is in the trace. Shutdown and reset close the trace while the
  machine can still be read. If the user-mode windows all end before the program, the run ends with a
  documented exit status.
- **Never.** A run that cannot end accepted at install; a close mislabelled.

### 8.8 What the user sets and gets
The user-facing surface is kept, with these defaults and meanings:
- **Capture:** `memdata` (0; values of correct-path accesses), `regdata` (0; destination values),
  `faults` (1; system mode), `interrupts` (0; system mode), `devio` (1; system mode), `physaddr` (0;
  system mode).
- **Wrong path:** `wp` (1), `wpdepth` (64, positive), `wp_memdata` and `wp_regdata` (inherit `memdata`
  and `regdata`), `wpprune` (0; levels in §6.1).
- **Windows and ending:** `trace_window` (§8.1), `stall_ceiling_any`, `latch_idle_insns`,
  `latch_timeout` (§8.7).
- **Templates:** `static_templates` (0) and `static_depth` (4) (§9.2).
- **Outputs:** `outfile` (basename, default `champsim_tracer_out`; a trailing `.cst` is stripped);
  the container; `compress=` (a per-member command);
  `<base>.stats.log`; `<base>.unknown_warnings.log`; the stderr lifecycle and close lines; `histogram=N`
  per-interval statistics (default 0); `iframe_rate=` validation records (§9.1).
- **Provenance in every header:** `program=`, `comment=`, the command line, datetime, target, the
  SimPoint weight, and the warm-up boundary.
- **Output that cannot keep up or be written.** No record is ever dropped: backpressure from the
  output slows the run. A failed write (a full disk, a compressor that exits) is a defect reported on
  stderr and in the segment's close reason, and a trace that lost bytes never presents as complete.
- **Limits:** a memory limit on templates minted on the wrong path (default 256 MiB), which frees their
  state rather than letting it grow without bound. It is a plugin option, never an environment
  variable: in user mode the emulator's environment reaches the guest and moves its stack (§9.6). A block whose state was freed keeps its template id, and is the same
  template when it is seen again; nothing on the correct path changes (§9.6).
- **Removed:** `smc_revisions` (no cap on revisions, §1.10) and `curtask_off` (§5.2).
- **Pins for determinism:** `-seed`, `-pid`, `-B`/`-R`, `env -i`, `taskset`, `setarch -R`, and the
  guest time pin (§7.5) `[01 §3.9]`.
- **Tools:** `cst_attach` (§8.5); offline, `cst_decode` (with `--verify-branch`), `cst_audit` and
  `cst_visualize` `[01 §3.11]`.

---

## 9. The record as the consumer sees it

### 9.1 Templates and entries
- **Behaviour.** A template holds a block's static content: each instruction's PC, length and raw
  bytes, its facts (§0) that do not change between executions, its immediate, whether a dependency includes the immediate, the
  template's symbol name, and the field slots its instructions can populate with the first value each
  slot was given, with that value's state `[tester (b)]`. A first value that is `TAINTED` is not an
  initial value. Each template is written before its first use in the segment.
  - **A template completed later.** Where the end of a block cannot be read when it is first seen (it
    runs onto a page that would fault), its template states how far its content is known. When the
    rest is seen, a completion record extends that template under the same id: it is the same block,
    never a second one (§0).
  - **The profile block,** a run-aggregated annotation a consumer may discard `[01 §3.2]`:
    correct-path and wrong-path execution counts, both edges of the terminator, per-target counts, the
    set of correct-path indirect targets, and each instruction's memory shape. It is written with
    the segment's close, when the counts are final.
- **An entry** carries what changes per execution: the executed range, values, accesses, directions,
  context.
- **Validation records** (`iframe_rate=`, default every 100,000th observation of a template): an
  absolute copy of an entry, so a decoder's state can be checked.

### 9.2 Templates for code that never executed (`static_templates=1`)
- **Intent.** Some consumers build their own wrong paths, from their own branch predictor, rather than
  replaying the one the trace recorded. Such a frontend fetches code the traced run never executed,
  and to decode it the consumer needs that code's templates. This option supplies them: decode
  coverage of the never-executed code reachable from the branches the workload actually evaluates.
  It is off by default.
- **Operation.**
  - **Where coverage starts.** Each time a branch is evaluated, on the correct path or on a wrong
    path, the true basic block on its untaken side is decoded and added to the dictionary if no
    template covers it yet. The untaken side is the static target of a conditional branch that fell
    through, and the fall-through of a branch that was taken.
  - **How far it goes.** From each block added this way, its statically known successors are followed
    up to `static_depth` blocks deep (default 4): the fall-through always, and a direct branch's
    target. An indirect jump, indirect call, return or return-and-call has no static target, so that
    edge ends the walk. A successor that already has a template is not walked again.
  - **What may be decoded.** Only bytes a fetch could reach (the executability test of §6.6), and only
    from RAM or ROM: decoding never reads a device. An address that would fault is skipped and
    counted. Decoding reads the guest's bytes and changes nothing in the guest.
  - **When.** Coverage accumulates over the run: a branch that is never evaluated contributes
    nothing, and a rarely taken branch's untaken side appears when it is first evaluated. The binary
    is never swept up front.
  - **Bound.** A per-segment budget limits how many blocks are added, with counters for checks,
    additions, depth additions, skipped addresses and budget hits.
- **In the record.** Each block added is an ordinary template: the same true basic block execution
  would produce (§0), with no executions and every value `ABSENT`, and no flag distinguishing it,
  because a block that never ran is exactly what it is. Its id comes from a range above the executed
  blocks', so the executed blocks are numbered exactly as with the option off and the **body is
  byte-identical** with the option on or off. Never-executed templates are written at the segment's
  close, since no body record refers to them. A block that executed before the close is carried only
  by its executed template, so the dictionary holds one template per start PC (§0).

### 9.3 Flags
- **Canonical flags.** Where an instruction writes condition flags, its record also carries the
  common flags (zero, negative, carry, overflow, parity) in one ISA-independent form, so a consumer
  can read flag values without knowing the ISA. Each flag has one meaning on every ISA: carry is the
  unsigned carry-out of an addition and the borrow of a subtraction, so AArch64's subtract carry,
  which is NOT-borrow, is translated into that form. The byte is a destination value: present when
  register values are captured, and never `OBSERVED` otherwise.

### 9.4 Context records
- **Behaviour.** The trace records thread switches, the first sighting and every change of each
  address-space value (§5.6), each fault with its attempt (§3.1), each departure at an excluded
  handler (§4.1), each thread's full register file at its first appearance in a segment and wherever its
  registers change with no instruction to show it (§3.5, §4.3, §5.5), the attribution of kernel work
  to the thread a later return to user resumes (§5.2), thread end, and device-request start and stop
  (§5.7).

### 9.5 The wrong path in the record
- **Behaviour.** An excursion is attached to the correct-path entry that retires its terminator, with
  its stop reason. It is a layer over the correct path, so a consumer that does not want it never
  decodes it `[tester (c)]`. Capture settings for the wrong path (its memory and register data) are
  stated, and data not captured never decodes as a value.

### 9.6 What may never depend on what
- **Behaviour.**
  - No tracer or emulator setting reaches the trace's structure or the correct path's content through
    an unnamed or implicit path: "No tracer or qemu setting should leak to the structure of the trace
    through an unnamed or implicit path" `[ruling 2026-07-29]`.
  - Where the guest's execution is a function of its inputs (a single-vCPU user-mode run with the
    pins; a system run replayed from one recording), the trace is bit-deterministic, wrong path
    included `[01 §3.9]`, and turning the wrong path on, changing `wpdepth`, host code size and host
    load change nothing on the correct path.
  - Elsewhere guest execution itself varies with host timing: the time shift of §7.2 and §7.6, the
    interleaving of parallel vCPUs, and the opt-in wall-clock close of §8.7 are the channels, named and
    measured; no other exists.
  - A region's trace never depends on another region (§8.4).

### 9.7 Encoding, size and cost
- **Behaviour.** The hot fields (branch direction and target) are the cheapest to encode `[tester
  (a)]`. The encoding is separable from capture and replaceable `[tester (e)]`. The body streams to
  disk as it is produced; 20M instructions trace in a few minutes or less, with run and close
  measured separately `[01 §3.12]`. Decoding streams in bounded memory.

### 9.8 Statistics
- **Behaviour.** Each segment reports its counts: what was recorded, every stated bound that was hit,
  every alert of §5.3, every counted case this layer names, the measured time shift (§7.2), and every
  must-be-zero condition, which is a defect if it is not zero. Among them: a traced context that lost
  its marker page's residency (must be zero), gate refreshes that found a context untraced, and, for
  MOPS, whether the delivered accesses sum to the size register's decrement (checked, mismatched,
  unchecked; a mismatch is a defect).
