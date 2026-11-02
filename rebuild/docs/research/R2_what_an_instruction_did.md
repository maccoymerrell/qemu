# R2 — WHAT AN INSTRUCTION DID: its committed results, and the moment each becomes knowable

Research dossier for Layer 2. Tree: `/mnt/md0/QEMU/qemu`, branch `tracer-rebuild` at `9cd28c88b2`
(verified at start; it contains `champsim-trace` @ `47e954b18e` plus 7 doc-only commits, so every
`accel/`, `target/`, `plugins/`, `linux-user/` and plugin file read here is the golden's own). Every
sha cited as "ON golden" was checked with `git merge-base --is-ancestor <sha> champsim-trace`.

Scope: what an instruction physically commits (registers, memory accesses, control flow); every way
an instruction can retire or end in QEMU; when QEMU knows each fact and when it tells a plugin; the
"one dispatch late" problem; what QEMU would have to provide so that each fact is taken when it is
produced; and REP/MOPS, both reality and the golden's bugs. The existing tracer appears only as
evidence.

---

## 1. REALITY

### 1.1 What retirement is

A real out-of-order core commits instructions in program order at retirement. At that point an
instruction has:

- **Committed its register results.** Every architectural destination holds its new value: GPRs,
  flags/condition codes, vector registers, the PC, and implicit destinations such as the link
  register, x86 RCX/R11 on SYSCALL, and NZCV on an Arm MOPS prologue.
- **Performed its memory accesses.** Each access has an address, a size, a direction and data.
  A vector or gather/scatter instruction accesses per element, so each element has its own address
  and lane. A helper-performed block store (AArch64 DC ZVA, RISC-V CBO.ZERO) writes a whole block.
  A string or bulk instruction performs one element (x86 REP) or one implementation-chosen chunk
  (FEAT_MOPS) per iteration, and its registers move with each iteration.
- **Resolved its control flow.** It has a direction (taken or not taken) and a target, so the next
  fetch PC is known. An indirect or return target is a register value. A conditional branch whose
  target equals its fall-through still has a direction, even though both edges reach the same PC.
  On MIPS the branch condition is evaluated at the branch, but control transfers only **after the
  delay slot executes**. The exception is a branch-likely that is not taken, which annuls its slot.

### 1.2 Instructions that do not retire, or retire partially

- **A fault that re-executes** (page fault, TLB refill, alignment, lazy FP/coprocessor enable,
  illegal instruction) does not retire. Its accesses that completed before the fault were
  performed physically: loads were issued, and the access that faulted started a page walk. None of
  its register results commit. After the handler returns, the instruction executes again from the
  start.
- **A trap that advances** retires: SVC, ECALL, SYSCALL, `int n`, MIPS SYSCALL. Hardware differs
  in where the next PC comes from:
  - x86 SYSCALL puts the next RIP in RCX.
  - AArch64 SVC sets ELR to the next instruction.
  - RISC-V ECALL and MIPS SYSCALL save the *trapping* PC (sepc/EPC), and the kernel adds 4. On
    these two ISAs, "advance past" is a software act. Hardware alone cannot tell it apart from a
    re-executing fault: only the exception cause, or the eventual return address, can.
- **An interrupted string or bulk instruction** has committed the iterations before the interrupt
  but has not retired. On x86 the interrupt sees EIP on the REP with EFLAGS.RF set. On Arm MOPS the
  registers hold the progress state. The instruction resumes where it stopped.
- **ERESTARTSYS** (user-mode restart): the syscall instruction did trap. The kernel then rewound
  the saved PC onto it, often after a signal handler ran, so the next fetch is the same syscall
  instruction again. The trace sees two executions with the same PC.
- **Kernel emulation** (MIPS RDHWR or FPU emulation, misaligned fix-up): the hardware delivered a
  fault, but the handler *advanced* the PC, so the instruction effectively retired through
  software.
- **halt/wfi/wait/mwait/pause** retire. The next instruction (or the interrupt handler) comes later.

### 1.3 Per-ISA control-transfer facts that matter here

| ISA | Branch resolves | PC of a trap | Notable shapes |
|---|---|---|---|
| x86_64 | at the instruction | SYSCALL: next RIP→RCX, RFLAGS→R11 | REP string ops loop over one instruction; `jcc .+0` coincident edge |
| aarch64 | at the instruction | SVC: ELR = next | FEAT_MOPS P/M/E triples; `b.cond/cbz/tbz .+4` |
| riscv64 | at the instruction | ECALL: sepc = trapping PC | `beq .+insnlen` coincident edge |
| mipsel | **after the delay slot** (branch-likely not-taken: at the branch, slot annulled) | SYSCALL: EPC = trapping PC; slot fault: EPC = branch, Cause.BD | `bgtz/blez rs,.+8` coincident edge through the slot |

---

## 2. INTENT (Layer 1, `rebuild/docs/01_intent.md`)

- **§0 purpose.** Per instruction: "opcode, registers, memops, and the natural requirements of
  those (reg data, mem data, mem addresses)". This area covers the *values*: committed register
  data, memory addresses, sizes and data.
- **§3.2.** The body is "one record per dynamic invocation … carrying the runtime data".
- **§3.3.** Every load and store carries its EA, size, and (with data capture on) its value. The
  address and size are recorded even when the value cannot be. REP and FEAT_MOPS are rendered "one
  access per body entry (a synthetic 1-insn self-loop)".
- **§3.5.** "Every branch-terminated block carries its resolved direction and target directly … on
  the correct path and on every wrong-path block."
- **§3.6.** A block a fault interrupts emits its executed prefix **at the fault**, in program order,
  and its remainder as a continuation. Each piece declares the range it is complete for.
- **§3.8.** Instrumentation never bills guest time. Not in scope here, except that the moment a
  fact is read must not move guest time.
- **§3.10.** Chosen bounds: `MO_128` value read-back, 64-byte value width, 512 slots.
- **§3.12.** Cost: 20M instructions in minutes. Every per-instruction capture mechanism is paid on
  the hot path.
- **§4.6.** No information loss. **§4.7.** "The trace never fabricates a value it did not observe.
  A fact the tracer could not see is declared absent or unresolved, never guessed."
- **L2_DIRECTIONS item 3.** The deferred-branch-target/deferred-data structure "causes issues, so a
  rework to create new QEMU interfaces that make this easier should be assessed".
- **Tester change (d).** "MOPs unrolled just like REPs".
- **Item 8.** The golden's REP/MOPS unrolling findings must be "resolved and clarified".

---

## 3. CORRECTNESS and ACCURACY

### 3.1 What makes a fact right

A recorded result is right when it is **the value the instruction committed, attributed to that
instruction, at the extent that actually ran**.

### 3.2 What makes it wrong (each kind with a known instance)

1. **Wrong moment, too late.** A destination read after later state changes has overwritten it:
   - #79: values read from close-time vCPU state.
   - A tail read after user-mode signal delivery (§4.6.4).
   - A REP iteration read one iteration late, if it is unpaired.
2. **Wrong moment, too early.** A value read before the instruction's own write lands. Examples: a
   MIPS delay-slot branch's dsts read before the slot (d71bb9fcaa), and the per-iteration
   REP/MOPS registers read mid-helper before QEMU wrote them (30e2246c0e, the MOPS half).
3. **Stale.** A field the decoder replays from a previous occupant because nothing was staged. #81
   is the instance: the branch outcome was a stale repeat from an unrelated template. The
   abandoned-TB case is another: "plausible values that are wrong" (a07df2d053).
4. **Fabricated.**
   - A hard-coded `taken=true` for a coincident-edge branch (59f8101261 message: "a prior 'fix' …
     was a fabrication").
   - The raw immediate stored as a taken target (4004a2c179).
   - A fall-through stored as a syscall's taken edge (22ffe52bb5).
   - Wrong-path MOPS register results after the 256-byte clamp (§5.6, new finding).
5. **Wrong extent.**
   - A TB billed or emitted at its translated length when it was abandoned mid-TB (a07df2d053,
     32863f0430).
   - A block cut short by a fault, billed twice (5a928bb6fa).
   - A REP trailing pass counted as an iteration (ffc26a76b8, 5a6cb09d0a).
6. **Lost.**
   - A REP's first wrong-path iteration (6217ac7b98).
   - REP iterations retired before a fault (0f68b4663b).
   - Every register write of iterations 1..N-1 (option B, 0bc131da50, retired by 30e2246c0e).
7. **Wrong attribution.** The handler entry recorded as a branch's taken target when the target
   fetch faulted. `champsim_tracer_path_builder.cc:3106-3123` exists to prevent it.

### 3.3 Hard cases (named for the designer)

- **H1.** The **last instruction of every TB**. No QEMU-emitted code runs between its writes and
  the next TB (§4.3).
- **H2.** **Coincident-edge conditionals.** The direction cannot be derived from PCs.
- **H3.** **MIPS delay slots.** The direction is known at the branch and the transfer happens after
  the slot. A slot that faults re-executes the branch. A not-taken branch-likely annuls its slot.
  QEMU emits that exit *inside the slot's translation*, after the slot's plugin callbacks have
  been injected (`target/mips/tcg/translate.c:15892-15899`), so the slot's pre-exec callbacks and
  the per-insn `insn_started` add fire for an instruction that never executes. This is an
  instrument fact. Whether the golden mis-counts it was **not measured**.
- **H4.** **Helpers that finish the instruction and then `cpu_loop_exit`.** The TCG code after the
  helper call never runs (§4.2).
- **H5.** **User-mode syscalls.** The result register is written by `cpu_loop` *after*
  `record_syscall_return`. `exit`/`exit_group` never return. ERESTARTSYS rewinds the PC.
  ESIGRETURN replaces the register file (§4.2).
- **H6.** **Re-executing fault versus advancing trap**, which is identical in hardware on
  riscv/mips (§1.2).
- **H7.** **REP and MOPS.** There are many accesses per instruction, the registers move per
  iteration, the instruction is interruptible, and on the wrong path the transfer is monolithic
  (§5).
- **H8.** **Aborted-attempt accesses** of a faulting iteration. They were delivered to the plugin
  before the fault. Should they ride the re-executing entry (the golden's rule, `format.rst`
  1732-1736 and 2733-2738), or be dropped as unretired? This is a correctness question the design
  must decide from reality.
- **H9.** **Values wider than MO_128.** These are read back from memory content, not observed
  (`limitations.rst:503-531`).
- **H10.** **regdata=0.** Register values are off, but extent, direction, target and memop
  attribution are still owed. The lateness problem does not go away with register capture off.

---

## 4. THE INSTRUMENT

### 4.1 What QEMU injects for a plugin, and where

- **The TB prologue.** `gen_tb_start` (the exit-request check) is emitted first
  (`accel/tcg/translator.c:395`), then `plugin_gen_tb_start` (`:399`). TB callbacks and inline ops
  therefore fire only when the TB actually begins executing.
- **Before each instruction.** `plugin_gen_insn_start` (`translator.c:423`) is the injection
  point for instruction exec callbacks and inline ops (`plugin-gen.c` `PLUGIN_GEN_FROM_INSN`).
- **After each memory access.** Memory callbacks fire synchronously. Helper accesses made through
  `cpu_{ld,st}*_mmuidx_ra` are reported too (`accel/tcg/ldst_common.c.inc:126-228`).
- **After an instruction: nothing.** `translator.c:457-467`:

  > "We can't instrument after instructions that change control flow although this only really
  > affects post-load operations."

  `plugin_gen_insn_end` emits a `PLUGIN_GEN_AFTER_INSN` marker (`plugin-gen.c:486-494`), and the
  only use of that marker is to disable memory helpers (`plugin-gen.c:335-340`). It sits *after*
  the instruction's `goto_tb`/`exit_tb`/`goto_ptr` ops, so on a control-transfer instruction it is
  dead code.

**Consequence.** An instruction's results are knowable at the next instruction's pre-exec
callback, and that moment is exact, because nothing has executed since. The **TB's last
instruction has no such moment inside its TB.** The next plugin-visible moment is the *next* TB's
prologue, or an event in runtime code.

### 4.2 Every way an instruction can retire or end, per target

"PC written" is where `env->pc`/`eip` receives the next PC. **Under a plugin, `CF_PCREL` is always
off.** `tcg_cflags_set_pcrel` withholds it whenever a plugin is loaded
(`accel/tcg/cpu-exec-common.c:62-84`, introduced by 968348d80a "a plugin's instruction record
needs the virtual pc in the TB identity", ON golden; call sites `target/arm/cpu.c:1998`,
`target/i386/cpu.c:8141`, `target/riscv/tcg/tcg-cpu.c:1226`). So the `!CF_PCREL` column is the
**only** live one under the tracer.

| # | Path | Where results are committed | Next PC, and when it is written (`!CF_PCREL`) | First plugin-visible moment today |
|---|---|---|---|---|
| R1 | Fall through inside a TB | TCG ops of the instruction | implicit | next insn's pre-exec cb: **exact** |
| R2 | Direct jump / conditional, chainable (`goto_tb`) | TCG ops | **after `goto_tb`** on the unlinked path only. a64 `translate-a64.c:666-669` (comment 655-662: "we can delay the update to pc to the unlinked path"); x86 `translate.c:2879-2885` (`goto_tb` then `movi cpu_eip`); riscv `translate.c:349-352`; mips `translate.c:5010-5013` (`goto_tb` then `gen_save_pc`, no PCREL arm at all). **On a chained jump `env->pc` is never written**: the destination TB knows its own PC | next TB's prologue; `env->pc` is stale (the golden's REG_PC override, `champsim_tracer.cc:7311-7320`) |
| R3 | Direct transfer, not chainable (cross-page, `CF_NO_GOTO_TB`) | TCG ops | written **before** `lookup_and_goto_ptr` / `exit_tb` (a64 `:672-679`; x86 `:2887-2895`; riscv `:354-356`; mips `:5015-5016`) | next TB prologue; `env->pc` valid |
| R4 | Indirect / return (`lookup_and_goto_ptr`) | TCG ops; target computed into the PC register | before `goto_ptr` | next TB prologue |
| R5 | TB ended with no control flow (page boundary, `DISAS_TOO_MANY`, max insns, the plugin-forced end after MOPS `gen_mops_plugin_tb_end` `translate-a64.c:5211-5217`, the end after REP) | TCG ops | as R2/R3 (`goto_tb` to fall-through) | next TB prologue |
| R6 | Helper completes, then `cpu_loop_exit`: x86 HLT (`emit.c.inc:2190-2196` `gen_update_eip_next` then `helper_hlt`, `misc_helper.c:693-713`), MWAIT, PAUSE; a64 WFI (`translate-a64.c:11506-11520`: PC+4, `helper_wfi`, `exit_tb`), WFE/YIELD; riscv WFI (`trans_privileged.c.inc:142-165`: `gen_update_pc` +len, `helper_wfi` `op_helper.c:582-594`); mips WAIT (`translate.c:9378-9388`) | Before the helper. **The TCG code after the helper never runs** | before the helper call | next TB prologue, which may be much later (halted) or an interrupt handler |
| R7 | User-mode syscall (trap leaves TCG) | x86: `helper_syscall` user (`tcg/user/seg_helper.c:29-95`) writes RCX/R11 and `exception_next_eip`; `do_interrupt_user` sets `eip = next` (`:129-133`). a64: `gen_exception_insn(s, 4, EXCP_SWI)` (`translate-a64.c:3213-3214`), PC already +4. riscv: ECALL raised at its own PC (`trans_privileged.c.inc:27-32`); `cpu_loop` does `pc += 4` (`linux-user/riscv/cpu_loop.c:49`). mips: `generate_exception_end` (`translate.c:14082-14084`); `cpu_loop` `PC += 4` (`linux-user/mips/cpu_loop.c:80`). **The result register is written by `cpu_loop` after `do_syscall` returns**: x86 `linux-user/i386/cpu_loop.c:265-269`, a64 `aarch64/cpu_loop.c:56-60`, riscv `:66-70`, mips `:139-155` (v0 and the a3 error flag) | as left by the trap path and `cpu_loop` | `syscall_cb` at `record_syscall_start` (`syscall.c:14339`) and `syscall_ret_cb` at `record_syscall_return` (`syscall.c:14354`). **`syscall_ret_cb` fires before the `cpu_loop` writes the result register.** Then `process_pending_signals` (`i386/cpu_loop.c:334`) may rewrite registers (x86_64 rt frame: RSP, RIP=handler, RAX=0, RDI=sig, RSI, RDX, RCX: `i386/signal.c:489-498, 577-586`) **before** the next TB prologue |
| R8 | `exit` / `exit_group` | — | none | `exit_group` → `preexit_cleanup` → `qemu_plugin_user_exit` (`linux-user/exit.c:30-38`, `syscall.c:11575-11577`). Multi-thread `exit` → `object_unparent` → vCPU exit hook (`hw/core/cpu-common.c:233`) → `pthread_exit` (`syscall.c:9604-9632`). **`record_syscall_return` never runs** and no TB ever follows |
| R9 | ERESTARTSYS / ESIGRETURN | ERESTARTSYS: PC rewound by the instruction length (x86 `eip -= 2`, `:265-266`; a64/riscv/mips `pc -= 4`). ESIGRETURN: the registers are replaced from the frame | the rewound PC / the restored PC | next TB (the same syscall PC, or a handler) |
| R10 | System-mode advancing trap (svc/ecall/syscall/`int n`/mips syscall) | a64 PC+4 before the exception; riscv and mips at the trapping PC, with the handler's eventual `sret`/`eret` to +4 doing the advance. **x86 system SYSCALL raises no exception**: `helper_syscall` (`tcg/system/seg_helper.c:30`ff) switches CS/SS and sets EIP=LSTAR inline; the TB ends `DISAS_EOB_RECHECK_TF` (`emit.c.inc:4372-4382`) | per target | next TB = the handler. QEMU does *not* push a fault frame for these (the per-target predicates exclude SWI/HVC/SMC, ECALL, `int n`/SYSCALL: `arm/helper.c:11245-11260`, `riscv/cpu_helper.c:2414-2433`, `i386/seg_helper.c:1190-1207`) |
| R11 | System-mode re-executing fault | not committed. `cpu_restore_state` rolls PC back to the faulting instruction | handler entry, then a resume at the faulting PC | `FAULT_ENTER` event, queued at `do_interrupt` (`cpu_plugin_fault_push`, `include/hw/core/cpu.h:960-975`, 1101-1110) and **drained at the next TB prologue**; `FAULT_RETURN` pops "IFF the return target equals it", which is how a kernel-advanced fault is told apart, at exception return |
| R12 | User-mode signal-raising fault (SIGSEGV/SIGILL) | not committed | handler or death | next TB = the guest signal handler. No fault event in user mode (`qemu_plugin_fault_depth` "Reads zero in `*-linux-user`", `qemu-plugin.h` around 2020-2033) |
| R13 | Async interrupt (system mode) | the TB completed, or did not start (the exit-request check precedes the plugin prologue) | handler entry | `ASYNC_ENTER` event, drained at the next TB |
| R14 | **TB abandoned mid-TB with no exception**: `cpu_loop_exit_noexc` from `cpu_io_recompile` (`translate-all.c:698-741`, MMIO in a non-last instruction), SMC on the current TB (`tb-maint.c:1235`), watchpoint (`watchpoint.c:138`), user `page_unprotect` (`user-exec.c:252`), `cpu_loop_exit_atomic` serial re-run (`cpu-exec-common.c:132`), MOPS/REP chunk re-entry | prefix committed, the rest re-runs in a new TB | — | **no event at all**. Only the per-insn `insn_started` counter reveals the extent (a07df2d053 message: "It is cpu_loop_exit_NOEXC: no exception is raised, so no plugin fault or async event exists") |
| R15 | REP iteration (looping translation) | per iteration inside one TB execution; `RCX` written each iteration (`translate.c` do_gen_rep, `tcg_gen_mov_tl(cpu_regs[R_ECX], cx_next)`) | REP pc, or past it at `@done` | memory callbacks per access; the `qemu_plugin_rep_*` facts after the execution (`qemu-plugin.h:2035-2163`) |
| R16 | REP single-iteration translation (`CF_USE_ICOUNT`/`CF_SINGLE_STEP`/TF/interrupt shadow, and **every wrong-path REP**) | one iteration per execution; re-enters itself with RF set; since 5a6cb09d0a it leaves past itself on the final iteration | written each execution | next TB prologue (CP), or the `exec_tb` return (WP) |
| R17 | MOPS step | the whole step inside one helper, step-chunked by page; `cpu_loop_exit_restore` at a page step when an exit is requested (`helper-a64.c:1993-1997`) | — | `arm_plugin_bulk_mem_cb` per piece (`:1256-1306`), with `mops_plugin_progress` rewriting Xd/Xs/Xn before each piece (`:1362-1397`); `rep_*` facts after |
| R18 | Wrong path: `cpu_plugin_exec_tb` | as on the CP, but with `CF_NO_GOTO_TB|CF_NO_GOTO_PTR|CF_SINGLE_STEP` (`cpu-exec.c:880-886`), so **every exit syncs the PC** | before `exit_tb` | **synchronously, at the `exec_tb` return**: `qemu_plugin_get_pc()` is the successor (`qemu-plugin.h:1729-1747`) |

### 4.3 How results reach a plugin today, and WHEN

- **Register reads.** `qemu_plugin_read_register` is a gdbstub read of `env`
  (`plugins/api.c:1068-1073`). It is valid only in callbacks registered `QEMU_PLUGIN_CB_R_REGS`
  (`qemu-plugin.h:466-480`), which sync TCG globals.
  - The PC is `env->pc` raw (`api.c:1222-1227`), so mid-TB and after a chained `goto_tb` it is
    stale.
  - x86 lazy flags required a fork change: `cc_op` is flushed at every insn start under a plugin
    (`i386/tcg/translate.c:5326-5331`, 6866ffae5d).
  - Timing: insn *i*'s dsts can be read exactly at insn *i+1*'s pre-exec callback. The TB's last
    instruction can be read only at the next TB's prologue (golden `snap_prev_tail_dsts`,
    `champsim_tracer.cc:7269-7334`) or in runtime code.
- **Memory callbacks and the value API.** These fire after each access, synchronously and on time.
  The value is latched in CPUState up to 128 bits. A wider value is `QEMU_PLUGIN_MEM_VALUE_INVALID`
  (`qemu-plugin.h:487-519, 834-843`), and the tracer reads such values back from memory
  (`limitations.rst:503-531`).
  - The **capture is on time; the attribution is late.** Memops are buffered and attributed to
    block positions at the next dispatch's seal walk.
  - Helpers that write through a host pointer report nothing unless forced onto the slow path. The
    fork forces it: the user-mode `probe_access` returns NULL under memory callbacks (c9d01eb874,
    `qemu_modifications.rst:1315-1340`), and `tlb_vaddr_to_host` returns NULL in user spec mode
    (`include/exec/cpu_ldst.h:328-350`).
- **Bulk memory reporting.** For MOPS and DC ZVA, `arm_plugin_bulk_mem_cb` and
  `arm_plugin_emit_pieces` normalise the transfer to naturally aligned pieces of at most 16 bytes
  (`format.rst` around 2653-2668, `helper-a64.c:1256-1306, 1440-1526`). For RISC-V CBO.ZERO, under
  memory callbacks the probe answers NULL, so it falls to the byte loop: 64 one-byte stores
  (`format.rst:2424-2428`).
- **REP/MOPS accounting** (`qemu-plugin.h:2035-2163`): `rep_iterations`, `rep_complete`, `rep_pc`,
  `rep_reenter`, `rep_bytes`, `rep_chunk_boundary`. Each is "valid for the instruction most
  recently executed on this vCPU, so read it before running any further guest code". Each is
  latched per vCPU and **read late by the CP** (at the next dispatch), hence `rep_pc` exists "to
  compare … and fall back".
- **The conditional-direction stamp** (59f8101261): a constant 1/0 plus the branch PC, stored on
  each arm *before* that arm's `goto_tb` (`translator.c:38-60`; sites x86 `translate.c:2499/2503`,
  a64 `translate-a64.c:1901-1951`, riscv `trans_rvi.c.inc:371/377`, mips `translate.c:11706/11710`).
  This is the **only exit-arm instrumentation in the tree**: it proves a store can be placed on the
  arm, before the jump, at the moment the branch resolves. It is consumed late, with a PC-compare
  fallback (`qemu-plugin.h:2182-2192`).
- **The static branch target.** `qemu_plugin_insn_branch_target_pc` (9feaade8ec, ON) records the
  translator's own resolved target at translation (`qemu-plugin.h:769-788`; 28
  `plugin_gen_record_branch_target` call sites under `target/`). Translation-time knowledge, always
  on time.
- **The per-TB `current_pc` store.** The tracer registers an inline `STORE_U64` of the TB's start
  PC at TB entry (`champsim_tracer.cc:11396-11400`), plus per-fragment first-insn stores of
  `prev_start_pc`/`prev_fall_through` (`:11362-11373`) and a per-insn `insn_started` +1
  (`:11421-11428`).
  - The successor of TB *N* is learned only when TB *N+1* stores its own start.
  - The WP must save and restore these slots around every excursion (`champsim_tracer_wp.cc:200-206,
    280-286`; `qemu-plugin.h:1734-1740` makes the plugin responsible).
- **CPU events.** FAULT_ENTER/RETURN, ASYNC_ENTER/RETURN and ASID_WRITE are produced *at the
  chokepoint, in order* but **consumed at the next TB prologue** (`qemu-plugin.h:1884-1990`; the
  pending slot makes "a drain point at EVERY translation-block entry").
- **Syscall callbacks.** Entry fires before; return fires before the register writeback (R7).

### 4.4 The "one dispatch late" problem, precisely

The golden states it as a design fact, `architecture.rst:884-891`:

> "One deferral is inherent to this shape: TB *N*'s branch outcome and its tail instruction's
> post-execution register values are only knowable at TB *N+1* (the successor's inline
> `current_pc` store resolves the branch, and between the two TBs the register file still holds
> the tail's post-write state)."

**Which facts are late.** Each is learned at TB *N+1*'s prologue, or later:

- (a) TB *N*'s **successor PC**, and therefore its branch direction for every branch except a
  stamped conditional, its taken target for indirect transfers, and which fragment of a multi-BB
  TB was last.
- (b) The tail instruction's **destination values**.
- (c) The **extent**: how many instructions of TB *N* retired (R11/R14).
- (d) **Attribution** of TB *N*'s buffered memops and register snaps to block positions.
- (e) The REP/MOPS **accounting** facts.
- (f) The direction **stamp**.
- (g) **Fault and async events** produced during or after TB *N*.
- (h) The **user-instruction clock** bill: "The bill is lagged by one dispatch"
  (`architecture.rst:1704-1706`; 5a928bb6fa).
- (i) The guest **identity label** at emit. "Every entry leaves the tracer at least one dispatch
  after its block ran" (`architecture.rst:734-745`), so the label is sampled at promote and
  carried.

**Why.** Two instrument facts:

1. There is no post-instruction injection point on a control-transfer instruction
   (`translator.c:457`).
2. Under `!CF_PCREL`, a chained `goto_tb` never writes the PC (R2), so even the guest state does
   not hold the successor until the next TB runs.

Everything that ends a TB outside TCG (R6–R13) has *no* TCG moment at all. Its first plugin moment
is whatever runs next, and that may be a handler, a signal frame, or nothing (R8).

**What the lateness cost** (each item with its status in golden):

- **#79** (`_ledger_archive_2026-11-01.md:98`). "A close-drained block publishes register values
  from the vCPU's state at close, not the instruction's results." This is the tail read with no
  N+1 dispatch.
  - **Fixed in golden at 08bf21bb52** (ON, "a block is emitted when execution leaves it, at the
    extent that ran"). The close now excludes the unobserved tail: "bb_stop is the last
    instruction whose observations are complete … so a close-drained entry can no longer publish
    register values read from close-time vCPU state".
  - The cost of the fix is that the unobservable last instruction is **dropped**.
  - c6ca18a0d8 (ON) then had to recover it for a block whose terminator ran (the exit syscall, the
    END marker block): "cut every user-mode run's last block one instruction short of the syscall
    that ended the program" (`champsim_tracer.cc:7336-7367`).
- **#81** (ledger row 100). "An unresolved terminal branch publishes the previous block's
  direction and target." The delta-persist cells replay "an unrelated template's branch at the
  same index". Measured: a `je` rendered taken against its own STORE_DATA0 that forbids it
  (6494135e39 message, ON).
  - 6494135e39 only counted it.
  - **Fixed in golden at 08bf21bb52** by the explicit marker `CST_BB_FLAG_BRANCH_UNRESOLVED`
    (`format.rst:1203-1206`). The cells "hold a stale repeat"; the flag declares that they do
    (fix path (b) of the ledger row). The branch outcome itself remains **lost** at every route
    that emits without a successor.
- **The clock billing lag.** The window clock was fed by the per-TB entry add: "A block the guest
  enters and does not finish is billed in full … A block cut short by a fault is billed twice"
  (measured 16·forks+2, 42504 billed against 40581 executed; 5a928bb6fa, ON).
  - **Fixed in golden at 5a928bb6fa** (count `insn_started`, fold lagged one dispatch). Billing
    moved to emit at 08bf21bb52.
  - The **structural lag remains**. It forces the deferred window closes: "The icount and simpoint
    closes defer once further, by a whole step" because "the crossing … is observed with the
    dispatching TB's instructions already counted — while that TB has not run"
    (`architecture.rst:830-850`). It also forces the END-marker arm (c6ca18a0d8).
- **Abandoned-TB full-length emission** (a07df2d053, ON). R14 has no event, so a TB dispatched is
  not proof that it ran. It duplicated instructions on the wire, and the positional reg-snap
  backstop then "discarded the entry's WHOLE slice … a consumer sees plausible values that are
  wrong". **Fixed** (truncation at both walks).
- **Fault-target misattribution** (`champsim_tracer_path_builder.cc:3106-3123`). If prev's
  successor fetch faults, `current_pc` is the handler, and "a fall-through fetch-miss flips the
  recorded direction to 'taken'". The golden compensates by overriding with the FAULT_ENTER resume
  PC.
- **SMP program-order inversion.** "The pending-seal deferral is keyed per-vCPU while the successor
  that seals is a property of the THREAD": a 17,425-entry inversion (memory archive
  `project_blockfid_epoch.md:23`). This was the root cause behind round-6, and it dissolved into
  08bf21bb52.
- **Previous rebuild (void, evidence only).** It re-introduced a deferral on the WP, the "deferred
  next-access overlay", and every riscv WP terminator "published the state at its successor's
  successor … the skew threaded down the whole chain" (0e69c21df7, not on golden). **Lesson:** a
  deferral the instrument does not force still produces a skew. The WP has no lateness, because
  the plugin regains control at every `exec_tb` return (R18).

**What the existing tracer built to cope** (inventoried in §7 as complexity):

- the PathBuilder pending-seal slot, which seals prev at the next step;
- `snap_prev_tail_dsts`, with the REG_PC override from `current_pc` and the delay-slot deferred
  branch snap (`champsim_tracer.cc:7238-7334`);
- `close_seal_at_terminator` (`:7369-7392`);
- `note_prev_extent` and `retired_is_in_flight`;
- `seal_pc_override_` from the async departure PC (`path_builder.cc:2563-2574`) and from the fault
  resume PC (`:3106-3125`);
- the stamp's PC-compare fallback, and the `rep_pc` compare fallback;
- per-fragment scoreboard stores, with WP save/restore;
- the deferred-close double step and the END arm;
- billing lagged one dispatch;
- the label sampled at promote and carried;
- "CP segment-open memops dropped" (`architecture.rst:799-805`).

### 4.5 What QEMU would have to provide so every fact is taken when it is produced

These are facts and constraints, not a proposed block structure.

- **C1 — An exit-arm retirement point.** Every TB exit is one of three TCG ops: `goto_tb`+`exit_tb`,
  `exit_tb`, or `lookup_and_goto_ptr`. A store or callback placed on the arm *before* the op, after
  the last instruction's writes, is the moment the tail retires and the branch resolves. 59f8101261
  already does exactly this for direction, on four targets. To also carry the successor PC on the
  chained arm, the PC must be materialised before `goto_tb`. That is the `CF_PCREL` ordering the
  targets already implement (a64 `:663-665`, riscv `:346-348`, x86 `:2864-2865`); mips has only the
  after-ordering (`:5010-5013`). The alternative is for each target to pass the constant
  destination explicitly.
  - Hard part: register values at that point need an `R_REGS`-class callback on the exit arm, and
    each such call costs per TB (§3.12).
- **C2 — Runtime retirement points** for R6–R10, R12 and R13, where no TCG code runs after the
  instruction:
  - in the helper before `cpu_loop_exit` (halt/wfi/wait/mwait/pause);
  - for user syscalls, **after** `cpu_loop`'s result writeback and **before**
    `process_pending_signals`. Today's `syscall_ret_cb` fires before the writeback, and the next
    TB fires after any signal frame;
  - for `exit`/`exit_group`, at the syscall entry, since nothing follows;
  - at exception delivery (R10/R11), already a chokepoint, but delivered late.
- **C3 — An extent fact at the moment of a mid-TB end** (R11, R14), meaning the number of the TB's
  instructions retired. QEMU computes it in `cpu_restore_state` from `insn_start` data. Today only
  the plugin's own per-insn inline counter reconstructs it, and R14 emits no event.
- **C4 — Synchronous, not queued, delivery** of fault and async edges if they are to seal a block
  at the moment it is left. The queue's ordering is right; its consumer point (the next TB) is the
  lateness.
- **C5 — A per-iteration boundary for REP/MOPS** at which registers are coherent. Today it is
  approximated by the "first access of the next iteration" callback (30e2246c0e). For MOPS, QEMU
  writes registers only at step boundaries, which is why the fork had to rewrite them per piece.
- **C6 — The wrong path** already has the moment for successor and tail (R18). The one hole is the
  MIPS delay-slot branch's own REG_PC, which "no register holds" at the slot's pre-exec
  (d71bb9fcaa).
- **C7 — regdata=0** still needs C1 (direction and target), C3 (extent) and C2 (syscall and exit
  retirement). Only the register-value part of C1 and C2 is optional.
- **Hard cases:**
  - **user signal delivery between a TB-ending instruction and the next TB.** The one-late tail
    read publishes the signal frame's RAX=0/RDI=sig/RSP instead of the instruction's results (code
    fact, `i386/signal.c:584-586` + `cpu_loop.c:334`; not measured in golden);
  - **the riscv/mips "did the trap retire"** question, decidable at delivery only by cause and
    otherwise only at exception return;
  - **branch-likely annulment** (H3);
  - **MOPS monolithic helpers on the WP** (§5.6);
  - **x86 system SYSCALL**, which raises no exception (R10).

---

## 5. REP / MOPS: reality and the correct recorded shape

### 5.1 Reality

- **x86 REP.** An architectural loop over one instruction, interruptible after any iteration but
  the last, with EFLAGS.RF set while interrupted. RCX (or ECX/CX by address size) decrements per
  element. RSI/RDI move by ±size according to DF. REPZ/REPNZ CMPS/SCAS also stop on ZF; the
  terminating iteration performed its accesses and wrote its flags. A zero count retires with zero
  accesses. "Fast strings" (ERMSB) is a microarchitectural fusion of this architectural sequence,
  and belongs to the consumer.
- **FEAT_MOPS.** Three instructions (P/M/E) per operation, each interruptible at an
  implementation-chosen point with Xd/Xs/Xn holding progress. The prologue sets NZCV to name the
  algorithm option (QEMU always uses option A, NZCV=0000: `helper-a64.c:1916-1922, 2472-2475`).
  There is **no architectural iteration**: chunking is the implementation's choice.

### 5.2 The recorded shape (the golden's current contract, kept here as evidence)

The maintainer's design invariant (memory archive `project_rulings_2026_10_28.md`, "Design
invariant"):

> "REP and Arm MOPS 'unrolling' is done by treating the instruction as ITS OWN BASIC BLOCK …
> every iteration/chunk is one ENTRY of that single-instruction block, carrying that iteration's
> register writes and memops. NEVER the same PC more than once inside a block, NEVER a block whose
> length varies with the iteration count."

- **Record count.** An N-iteration instruction yields N records: iteration 1 on the **entering
  block**, which terminates at the instruction (BRANCH_REP, a self-loop with target = own PC), and
  iterations 2..N as entries of the 1-insn self-loop sub-template (`format.rst:2525-2537`). A zero
  count yields one record with zero memops (`format.rst:2700-2703, 2729-2731`).
- **Accesses per record.**
  - x86, per element (`format.rst:2602-2609`): MOVS 1L+1S; CMPS 2L; STOS 1S; LODS 1L; SCAS 1L;
    INS 1S (port→memory); OUTS 1L. INS/OUTS fault in user mode (IOPL), so they are system-only.
  - MOPS: one access per record (a naturally aligned piece of at most 16 bytes). SET* is a store
    per record; CPY*/CPYF* alternate load-runs and store-runs per page chunk
    (`format.rst:2611-2633, 2653-2668`). The 16-byte unit is the MO_128 value bound and the
    template's 255-count limit ("a page is 256 sixteen-byte pieces", `format.rst:2642-2645`).
  - Tester (d) and the ruling ("REPs are treated as branches, and MOPS SHOULD BE TOO",
    `project_rulings_2026_10_28.md` item 16) are therefore **already met in shape by golden
    e1c3e4a238**. The unit differs from REP's by necessity, because MOPS has no architectural
    iteration.
- **Registers per record.** Every iteration publishes its own writes. Maintainer, 2026-10-28:

  > "Each iteration should be recorded. A real processor treats REP (and MOPS from Arm) as
  > interruptible, and thus the register file will be changing per-iteration."

  The value is the state after that iteration. Between iterations that is REG_PC on the REP with RF
  set; after the last, REG_PC is past and RF is clear (`format.rst:2538-2590`).
  - MOVS: RCX, RSI, RDI.
  - STOS: RCX, RDI.
  - LODS: RCX, RSI, RAX.
  - CMPS: RCX, RSI, RDI, FLAGS.
  - SCAS: RCX, RDI, FLAGS.
  - INS: RCX, RDI.
  - OUTS: RCX, RSI.
  - MOPS: Xd, Xn (and Xs for CPY), plus NZCV on the P forms.
- **Fault mid-instruction.** The retired iterations stay on the piece that observed them, with the
  licensed overlap `[0,K+1)` / `[K,n)` (`format.rst:1693-1708`).
- **Window close.** The close is atomic with respect to a fan-out instruction. The window clock
  stays BBV-aligned, ticking once per instruction plus once per REP_MAX (65535,
  `translate.c:1540`) chunk boundary (`format.rst:2740-2770`).

### 5.3 Golden bugs and fix status (all verified ON `champsim-trace` unless stated)

| Defect | Status in golden |
|---|---|
| Iteration count inferred from delivered callbacks, varying with translation (trailing pass counted; WP 6 blocks against CP 5) | **Fixed** ffc26a76b8 (architectural `rep_*` facts) |
| Option B: only iteration N carries registers (0bc131da50, #174, AC-22) | **Fixed** 30e2246c0e (per-iteration capture; x86 EIP/RF sync in `do_gen_rep`; MOPS `mops_plugin_progress`) |
| WP REP sharing its TB loses iteration 1 (ruling 16, WP-AC-2) | **Fixed** 6217ac7b98 |
| MOPS template declares 0 accesses (impossible-slot memops 1548); WP MOPS not iterated | **Fixed** e1c3e4a238 (`a64_note_mops_accesses`, `wp_fan_self_loop`) |
| Single-iteration REP trailing pass (EIP on the REP, RF set after completion; −icount +1) | **Fixed at the source** 5a6cb09d0a (`do_gen_rep` `@done`). The tracer's suppression stays, "defensive … no longer fire (both read 0)" |
| Fault mid-REP discards retired iterations (severed facts arm) | **Fixed** 0f68b4663b |
| **WP collapse/dedup + budget refund** (previous rebuild's GAP 2) | **NOT fixed in golden**; also **not documented** in the golden docs (no "dedup" in `format/architecture/limitations.rst` for the WP). Code: `champsim_tracer_wp.cc:298-345` (tail dedup), `1893-1903` ("Charge AT LEAST 1 per exec_tb even when every appended insn dedup'd"), `510-560` (forward-progress guard, 512-iteration nudge). **Ruling 2026-11-01** (memory archive `project_rebuild_writing_program.md:90`): "the REP/MOPS terminate+refund is VESTIGIAL under the current BB-unrolling … it must NOT be applied to loops generally … golden's collapse+refund (incl. mis-scoped to general loops) is an ACCEPTED documented divergence." This is the maintainer's "wp loop dedup" golden bug |
| **MOPS monolithic WP hang hazard** | Guarded in golden by `mops_spec_clamp` 256 B (`helper-a64.c:1835-1856`). Same ruling: "QEMU emulating a REP/MOPS MONOLITHICALLY (uninterruptable) on the wrong path → infinite hang on an uninitialized count; x86 REP empirically safe (CF_SINGLE_STEP …); ARM MOPS is the forward-risk to guard" |
| **NEW: the clamp fabricates WP results** | Not filed. `do_setp` clamps `setsize` (`:1892`) and then writes back `Xd = toaddr+setsize`, `Xn = -setsize` from the *clamped* size (`:1914-1915`), and SETM's main loop does `setsize & TARGET_PAGE_MASK` = 0 bytes under a 256 B clamp (`:1963, 1987`). Wrong-path MOPS register results and the dependents' addresses are not what the machine computes (§4.7). The bound is the clamp, not `wpdepth` (16 pieces of 16 B < 64). Status: **open, not fixed** |

### 5.4 Doc inconsistencies found (do not propagate)

- `format.rst:2620-2621` and `limitations.rst:583` say a "megabyte CPYM is roughly 65,000 entries".
  A copy emits one entry per access, alternating load and store, so it is about 131,072. Only a SET
  is about 65,536.
- `format.rst:2512` says the REP family is "identified from the Capstone prefix detail". That is
  stale: no Capstone runs in the tracer.

### 5.5 Constraint facts

- On the WP, the x86 REP is bounded per iteration by `CF_SINGLE_STEP` (`cpu-exec.c:882`).
- A MOPS helper is bounded only by its own loop. A yield point already exists:
  `cpu_loop_exit_requested` → `cpu_loop_exit_restore` at page steps (`helper-a64.c:1993-1997`).
  It is not taken in spec mode.

---

## 6. EVIDENCE

### 6.1 Lessons (each with its WHY)

1. **Count what the program did, never what QEMU delivered.** Translation regime, chunking and the
   WP single-step all change delivery (ffc26a76b8).
2. **A dispatched TB is not proof that it ran.** R14 has no event (a07df2d053).
3. **Bill what executed, once.** The TB-entry add bills phantoms (5a928bb6fa).
4. **Omission in a delta encoding is a repeat, not an absence.** An unresolved fact must be
   declared (#81, 6494135e39, 08bf21bb52).
5. **Values must be read where they exist.** REG_PC is stale after a chained `goto_tb` and before
   a delay slot (d71bb9fcaa: "No zero is patched: the captures happen where the values exist").
6. **Direction is QEMU's, not inferred.** Ruling 17 and 543a (59f8101261: "There is no honest
   direction derivable from the PC").
7. **A fix at the source beats a tracer suppression.** The REP trailing pass was "not
   architecture" and was fixed in `do_gen_rep` (5a6cb09d0a).
8. **A severed arm makes a whole channel read zero.** Every mechanism needs a must-fire tripwire
   (0f68b4663b).
9. **Deferral not forced by the instrument still skews** (the void rebuild's 0e69c21df7).
10. **Byte identity on a loop-heavy corpus masked the self-loop-exit case**, which reopened a
    milestone (memory archive `feedback_corpus_breadth_byte_identity.md`).

### 6.2 Failures (golden status)

See the tables in §4.4 and §5.3. In summary:

- **Fixed in golden:** #79 at 08bf21bb52 (and c6ca18a0d8); #81 at 08bf21bb52, by marker only; the
  clock bill at 5a928bb6fa; R14 at a07df2d053; 543a at 59f8101261+572102ab1b; ruling 17 at
  4004a2c179+22ffe52bb5; the REP/MOPS rows.
- **Not fixed in golden:** the WP dedup/refund; the WP MOPS clamp fabrication.
- **Hazards, unmeasured:** signal-frame tail reads; the branch-likely annulled-slot callback.
- **Previous-rebuild corrections relevant here** (void tree, rulings stand): GAP 2, the GAP-2 hang
  hazard, and the WP-terminator skew (0e69c21df7). Its DC ZVA WP escape (40434a894c) was
  rebuild-only: golden already carries the ISA-generic guard (`cpu_ldst.h:328-350`).

### 6.3 Capabilities the design must account for (what, why, receipt)

- **Per-iteration REP/MOPS rendering** with per-iteration registers (§5.2; 30e2246c0e,
  e1c3e4a238).
- **Architectural REP/MOPS facts API**, with chunk-boundary BBV alignment (`qemu-plugin.h:2035-2163`;
  `format.rst:2740-2770`).
- **MOPS byte-sum verification** (`rep_bytes` against delivered sizes: "MOPS bytes mismatch must
  read 0", `format.rst` around 2772-2780).
- **Stable MOPS/DC ZVA decomposition** into at most 16-byte aligned pieces, with MMIO per-byte
  (`format.rst` around 2653-2668).
- **Helper-access visibility** (the probe fix, CBO.ZERO byte path, FXSAVE family; c9d01eb874).
- **The direction stamp** and the **static target API** (59f8101261, 9feaade8ec).
- **Split emission at faults** with declared ranges and the rep-split overlap (08bf21bb52,
  `format.rst:1693-1708`).
- **`BRANCH_UNRESOLVED`** honesty marker (`format.rst:1203-1206`).
- **The architectural instruction clock** `insn_started` (5a928bb6fa).
- **Abandoned-TB truncation** (a07df2d053).
- **Fault-resume and async-departure successor substitution.** The fact is needed; the
  substitution mechanism is not.
- **Window close atomic over REP** (`format.rst:2756-2770`).
- **Synthetic EA for no-memop instructions** (`architecture.rst:2694-2710`). Adjacent area, but it
  is the same moment question: computed at the exec callback from operand registers.

---

## 7. UNNECESSARY COMPLEXITY (exists only to compensate; do not carry)

Each item lists what it compensates for.

1. **The pending-seal slot and seal-at-next-dispatch**, with its close-route family. Compensates
   for gap §4.4(a,b,c). Receipts: `architecture.rst:884-897`; `close_seal_at_terminator`
   (`champsim_tracer.cc:7336-7392`, c6ca18a0d8); deferred icount/simpoint closes "defer once
   further, by a whole step" (`architecture.rst:830-850`); the END arm (c6ca18a0d8).
2. **The tail-dst snap at the next TB**, with the REG_PC override and the deferred delay-slot
   branch snap (`champsim_tracer.cc:7238-7334`). Compensates for R2 (no post-tail moment; PC stale
   after `goto_tb`).
3. **Successor substitutions** `seal_pc_override_` (async departure, `path_builder.cc:2563-2574`)
   and `fault_resume_pc` (`:3106-3125`). These exist only because the successor is inferred from
   the next TB's start.
4. **PC-compare fallbacks** for the stamp and for `rep_pc` (`qemu-plugin.h:2182-2192, 2091-2101`).
   They exist only because the per-vCPU latch is read after other code may have overwritten it.
5. **Per-fragment scoreboard stores and the WP scoreboard save/restore**
   (`champsim_tracer.cc:11362-11400`; `champsim_tracer_wp.cc:200-206, 280-286`).
6. **Clock lag machinery**: billing lagged one dispatch; the phantom-bill instrument
   `user_clock_billed_insns`; settle and open-boundary credits (`architecture.rst:1696-1712`;
   `format.rst:2770-2795`).
7. **Label sampled at promote and carried** (`architecture.rst:734-745`).
8. **REP trailing-pass suppression and exit-edge recovery.** Dead since 5a6cb09d0a ("they no
   longer fire (both read 0)").
9. **WP tail dedup, "charge at least 1", forward-progress guard and 512-iteration nudge**
   (`champsim_tracer_wp.cc:298-345, 510-560, 1893-1903`). Ruled vestigial (GAP 2). The genuine need
   behind them, termination on an uninitialised count, belongs to the instrument: `CF_SINGLE_STEP`
   for REP, and an interruptible MOPS under spec in place of `mops_spec_clamp`.
10. **The REP per-iteration register FIFO keyed by access** (RepIterRegFifo, 30e2246c0e). It pairs
    iteration k with a capture taken at iteration k+1's first access, because no per-iteration
    boundary exists (C5).
11. **MOPS register rewriting per piece** (`mops_plugin_progress`/`MopsRegProgress`). This is
    needed while QEMU writes registers only per step. It is QEMU-side and reshapes with C5.

Not complexity, and to keep: the architectural facts themselves (`rep_*`, the stamp, the static
target, `insn_started`, fault/async events). The defect is in **when they are consumed**, not in
their existence.
