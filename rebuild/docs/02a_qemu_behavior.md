# ChampSim Tracer — Layer 2a: BEHAVIOUR OF THE INSTRUMENT (the modified QEMU)

*Companion to Layer 2. `02_behavior.md` says what the trace contains in every situation. This
layer says what the emulator must observe, deliver, do and refrain from doing so that the plugin
can produce exactly that, with no mechanism: it is the functional contract between the plugin and
the QEMU base, derived from 02 and from reality. Layer 3 gives both sides their shape.*

*QEMU is the instrument: the authoritative witness of what executes `[01 §1]`. Everything below is
something only the emulator can know or do; nothing here is a plugin concern restated. Where the
golden base already does a thing, it is noted as an indicator of where the work lies; the
behaviour is never justified by the golden having done it.*

---

## 0. What the instrument is for

The plugin needs four things from the emulator, and nothing else:

1. **Facts about each instruction**, stated once at decode and once per execution, complete at the
   moment the instruction finishes (§1, §2).
2. **Path and context events**, in order, with the state the plugin needs stamped at the event
   (§3, §4).
3. **A wrong-path execution service** that runs the guest's own code down a stream it never
   committed, exactly as a squashed path behaves, and leaves no trace (§5, §6).
4. **Run facilities**: markers, the address-space and mapping views, device requests, closes, and
   the determinism pins (§7–§9).

Everything QEMU hands over is derived from its own decode and execution, never from a second
decoder `[01 §3.1]`, and QEMU's own translation is otherwise unchanged `[ruling 2026-11-02]`.

---

## 1. Decode facts, stated at translation

For every instruction QEMU translates, the emulator states, from its own decode rule, the facts
that do not change between executions (02 §1, §2):

- **Identity:** the PC, the bytes and their length; whether the bytes decode at all (an undefined
  encoding is stated as such, with its length, never dropped: 02 §1.6).
- **The generic word** the decode rule names, from which the plugin's vocabulary takes the opcode;
  the **branch kind and flags** (02 §2) and, for a direct branch, the **static target** resolved
  by the translator itself. An unconditional trap is syscall kind; a conditional trap is syscall
  kind with the conditional flag; a return and a return-and-call are named by the architected hint
  `[rulings 2026-11-03]`.
- **Registers:** every architectural register the instruction may read and every one it may
  write — the architecture's full set, stated by the decode rule, independent of which of them
  the emulator's implementation of the instruction happens to touch (02 §1.1: both operands of a
  conditional move, the zero register, the operands of an idiom the translator folds away) —
  with the width and extent of each write. A dependency the architecture defines between a
  destination and a source is stated with them where the implementation does not exhibit it. System and control
  registers come through the same statement with their architectural role (flags, FP control,
  vector configuration, thread pointer, other), so the plugin can map them to generic IDs by the
  rule of 01 §3.4. A read-modify-write that keeps part of a register (a merge) names the old value
  as a read; a narrow write names the whole register with its extent.
- **The dependency map:** for each destination, which sources and which loads it depends on; for
  each load, which registers its address depends on; for each store, which registers its address
  and its data depend on (01 §3.4). Static facts list what MAY occur (registers, dependencies);
  memory accesses are dynamic and are reported only as they occur (§2). The map therefore names
  load and store *positions* — their number stated by the rule as the most the instruction may
  perform — for the dependency bits to refer to, never a list of accesses the instruction will
  perform, and nothing outside the map treats those positions as accesses. Accesses
  an implementation performs behind the op stream (bulk memory, state saves, atomics under parallel
  translation) are covered by the map like any other, and an address-only operation (prefetch,
  cache or TLB maintenance by address) has an address dependency and no data `[note 2026-11-05]`.
- **Vector geometry:** the element width and lane count of each vector operand, and which
  operand each load or store position in the dependency map fills or drains, so the plugin
  computes lane masks per execution from the accesses that occur (02 §1.3); whether the operation
  is lane-parallel.
- **Iteration:** that an instruction is a `REP`-prefixed string operation or a MOPS operation, so
  it takes the self-loop kind (02 §1.4).
- **Marker membership:** none. The marker is a property of bytes the plugin tests; QEMU's only
  obligation is §7.

Golden indicator: the in-tree dataflow extractor and its per-target decode-site statements supply
nearly all of this; the branch kind-plus-flags form and the return hint are the changes.

---

## 2. Execution facts, delivered at the instruction

Per executed instruction, on both paths, the emulator delivers (02 §1, §6.3):

- **Each memory access as it happens**: address, size, direction, and the value moved, up to the
  64-byte bound; an address-only operation (prefetch, cache or TLB maintenance by address) reports
  its effective address as an access with no datum, computed by the emulator from the operand it
  stated at decode; an access the emulator performs in pieces is reported as the one access the
  architecture performs, split only where the ISA splits it (02 §1.2). The value is the datum
  transferred, read at the access. A bulk-memory instruction reports one iteration at a time
  (02 §1.4), each with its accesses; the iteration count is the count register's own decrement.
- **Each destination's value after the instruction**, available at the instruction's completion
  and not later: a reader must not have to wait for the next instruction, the next block, or the
  next dispatch. This is the one change that removes the golden's deferred-block structure.
- **The active lanes** of this execution (predicate, mask, `vl`) at the instruction.
- **The branch outcome at the branch:** direction and landing PC when a branch executes, from the
  redirect the emulator itself performs; a coincident edge reports its real direction (02 §2).
- **Retirement:** whether the instruction retired or raised. An instruction that raises reports
  the attempt it made (the faulting access) and that it did not retire (02 §3.1).
- **No partial instructions.** An instruction is either split into its interruptible components,
  each reported as one execution (a `REP` or MOPS iteration, 02 §1.4), or treated as inseparable:
  it retired whole or it raised, and a raised instruction's attempt is never reported as a partial
  execution `[note 2026-11-05]`.

Nothing an instruction's implementation does beyond the architecture is reported: no merge reads,
no temporaries, no block-epilogue PC writes (02 §1.1).

---

## 3. Control-flow and context events (both modes)

Delivered in order on the executing vCPU, each stamped with the privilege and the address space in
force at the instant, never sampled later (02 §3, §4, §5):

- **Synchronous exception entry**, with its kind (re-executing fault or advance-past trap) and the
  PC it will resume at; **exception return**, with the PC it resumes at. From these the plugin
  keeps the nesting depth per thread (02 §3.3) and applies the entry rule (02 §0).
- **Asynchronous interrupt entry**, with the departure PC, and the return to that PC in the
  departed context (02 §4). The emulator never collapses, drops or reorders these events.
- **A committed change of the address space governing execution** (the root register write that
  takes effect), with the new value (02 §5.1, §5.4). A transient write that does not change what
  governs execution is not an event.
- **A kernel write of the per-thread pointer register to a different value**, excluding the
  architecture's trap-scratch swaps (02 §5.2).
- **The user stack pointer at the true endpoints** of a kernel excursion: at each entry from user
  and each return to user (02 §5.2).
- **In user mode:** thread creation and exit (`clone`, `exit`), `exec`, and signal delivery and
  `sigreturn` with the set of registers the OS changed (02 §3.4, §3.5, §5.3). A syscall's facts are
  delivered as the instruction's own (§2): its destination values are the registers the host
  changed, delivered once the host has completed the call (02 §3.2).
- **The full register file of a thread** on request (02 §9.4).

---

## 4. Machine state the plugin reads

On request, for the executing vCPU: the privilege level; the address-space root (and that it is
programmed); whether address translation is on (02 §6.4); whether a virtual address is
**fetchable** at a given privilege in the current address space, meaning it translates with
execute permission to RAM or ROM and not to a device or a hole (02 §6.4), judged from the real
mappings and never from a cache; whether an address is kernel or user space; the physical page a
virtual address maps to, for `physaddr=1` (02 §1); the guest bytes at a virtual address read
through the live context as a debugger reads them, unaffected by the guest's own access
restrictions (02 §5.1); the decode facts of §1 for the instructions at a virtual address without
executing them, for templates of code that never ran (02 §9.2); and an enumeration of the pages
mapped in the current address space, with their physical frames where they exist (02 §9.6).

---

## 5. The wrong-path execution service

The plugin asks the emulator to run the guest's code from a PC, at the privilege and address space
in force, as a squashed path would run, and to stop where the plugin says. The service must behave
exactly as 02 §6 states a squashed path behaves:

- **Enter and leave cleanly.** A session saves the architectural state and restores it on exit;
  everything 02 §6.3's squash principle names is as it was: registers, memory, devices, interrupt
  lines, timers and deadlines, TLB contents, monitors, counters, random-number state. Real events
  that arrive during the session are neither lost nor fabricated (02 §7.1).
- **Writes are renamed, never committed.** Every store and every atomic read-modify-write lands in
  a session-private buffer; a younger load in the session reads from it before memory. No write
  reaches guest memory, a device, page-table accessed or dirty bits, a translation or system
  register's effect, a TLB, an interrupt line, a timer or the halt state. A write to such a
  register still updates the value younger session reads see.
- **Reads that would change the machine are not made.** A device load, an interrupt acknowledge,
  an entropy read: the emulator performs no access and reports the value **absent**; it supplies a
  stated stand-in so the instruction can complete, and the plugin marks everything derived from
  it (02 §6.3). A read of plain architectural state is performed. A load from an unmapped or
  unreadable page likewise reports absent.
- **A back-end fault is never taken.** An instruction that would raise (a bad load, a divide by
  zero, an undefined encoding, an alignment fault) is reported as faulting, not delivered to the
  guest, and the session continues at the next instruction (02 §6.3). No guest signal is queued; no
  handler is entered; no triple fault.
- **A syscall or exception-return instruction takes its evaluated path and is never performed.**
  The emulator reports the instruction, redirects to its evaluated target, performs none of the
  call's effects (no host syscall, no kernel entry, no privilege change), and the next fetch is
  judged by the plugin's fetch test at the session's privilege, where a target at another
  privilege fails (02 §6.3).
- **Fetch stops only where the plugin says.** The service fetches whatever the plugin has judged
  fetchable (§4); it never stops for a host reason (02 §6.4): a code-buffer flush needed mid-session
  is taken by abandoning the session, flushing, and re-running it from the saved state, so the
  result is exact; the session's host memory is bounded by the plugin's budget, not by a guard.
- **Bulk memory runs one iteration at a time**, reporting each as on the correct path; no clamp
  shortens a `REP` or MOPS (02 §1.4, §6.4).
- **Time does not move in the session** (02 §7): the guest-visible clocks and counters stand
  still, no deadline is evaluated or delivered inside it, and at exit every clock, counter,
  deadline and interrupt line agrees with the architectural registers; a deadline that came due is
  delivered then, once. This is the simplest regime that satisfies 02 §7.1 and leaves the smallest
  shift (02 §7.2).
- **Events are not produced by the session**: no path event, no address-space event, no
  thread-pointer event, no device request, no marker.
- **The session does not exist without translation**: it refuses to start while address
  translation is off (02 §6.4).

Golden indicator for leak coverage (where a squashed path would otherwise reach the machine): the
store buffer with line-granular forwarding; the atomic redirect into that buffer; the slow-path
routing of every speculative access; user-mode `tlb_vaddr_to_host`; signal suppression in user
mode; the per-target device and global gates (x86 port I/O, APIC, MSRs including MTRR and
machine-check banks; Arm `ARM_CP_IO` registers and PMSA; RISC-V interrupt line and `timecmp`; MIPS
Count/Compare, VPE control, `Random`); page-table A/D writeback on all targets; the speculative
TLB-install log; the syscall barrier; the x86 inline `SYSCALL`/`SYSENTER` escalation; the
interrupt-line replay across the restore (Arm `irq_line_state`, RISC-V `mip`, MIPS `Cause.IP`);
`end_reset_fields` placement per target; the flush reserve.

---

## 6. Time outside the session

- Instrumentation on the correct path costs the guest no time either: the virtual clock stands
  still while the plugin runs between two guest instructions (02 §7.2).
- Exactly one agent evaluates the guest's virtual-time deadlines, at instruction boundaries the
  vCPU owns; nothing evaluates them concurrently with execution or inside a session (02 §7.1).
- A timer callback never re-arms at a time that is not strictly later than when it fired.
- The MIPS Compare-behind-Count rescue stays as it is, counted, until measured (02 §7.1).
- Both the host-derived virtual clock and `-icount` are supported (02 §7.3).
- In user mode, a guest cycle or time read returns one deterministic time base per process, shared
  by its threads (02 §7.4).

---

## 7. Markers

- The translator never ends a translation block inside a registered byte sequence, so the plugin
  sees a marker whole at translation (02 §8.4).
- Marker detection, latching and the content gate are the plugin's; QEMU supplies the committed
  address-space events (§3) and the debug read (§4).

---

## 8. Run lifecycle

- **Install-time facts:** the ISA; whether the core has a programmed address-space root (02 §5.4);
  the plugin's refusals happen before the first vCPU runs.
- **Shutdown and reset** are delivered to the plugin on a vCPU with the machine still readable,
  before teardown, stating whether an instruction was in flight (02 §8.5). A reset never arrives as
  a shutdown.
- **Device requests:** a block-device request's issue (direction, length, block, id) and completion,
  and the vCPU-context doorbell store that published it, so the plugin attributes the request to the
  publishing thread (02 §5.5).
- **Paging state** and the mapping enumeration of §4 at segment open (02 §9.6).

---

## 9. Determinism pins (user mode)

`-seed` serves `getrandom` and `AT_RANDOM`; `-pid` names the thread group deterministically and
refuses a `fork`; guest `mmap` placement is a function of the guest's own map sequence; the
per-process time base of §6 (02 §9.5, 01 §3.9). Golden indicator: all present in the base.

---

## 10. What the instrument must not do

- Consult a second decoder, in any build (01 §3.1).
- Change its own translation beyond the statements of §1 and the never-split rule of §7
  `[ruling 2026-11-02]`.
- Fabricate, drop, reorder or re-phase an event, on either path (02 §4, §7.1).
- Stop a wrong-path session for any reason the plugin did not state (02 §6.4).
- Report a value it did not observe as if it had (01 §4.7): an absent value is reported absent.
- Let a plugin setting reach the guest: the environment the guest sees is the user's, not the
  harness's (02 §9.5).
