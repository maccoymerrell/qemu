/*
 * TCG CPU-specific operations
 *
 * Copyright 2021 SUSE LLC
 *
 * This work is licensed under the terms of the GNU GPL, version 2 or later.
 * See the COPYING file in the top-level directory.
 */

#ifndef TCG_CPU_OPS_H
#define TCG_CPU_OPS_H

#include "exec/breakpoint.h"
#include "exec/hwaddr.h"
#include "exec/memattrs.h"
#include "exec/memop.h"
#include "exec/mmu-access-type.h"
#include "exec/vaddr.h"

struct TCGCPUOps {
    /**
     * @initialize: Initialize TCG state
     *
     * Called when the first CPU is realized.
     */
    void (*initialize)(void);
    /**
     * @translate_code: Translate guest instructions to TCGOps
     * @cpu: cpu context
     * @tb: translation block
     * @max_insns: max number of instructions to translate
     * @pc: guest virtual program counter address
     * @host_pc: host physical program counter address
     *
     * This function must be provided by the target, which should create
     * the target-specific DisasContext, and then invoke translator_loop.
     */
    void (*translate_code)(CPUState *cpu, TranslationBlock *tb,
                           int *max_insns, vaddr pc, void *host_pc);
    /**
     * @synchronize_from_tb: Synchronize state from a TCG #TranslationBlock
     *
     * This is called when we abandon execution of a TB before starting it,
     * and must set all parts of the CPU state which the previous TB in the
     * chain may not have updated.
     * By default, when this is NULL, a call is made to @set_pc(tb->pc).
     *
     * If more state needs to be restored, the target must implement a
     * function to restore all the state, and register it here.
     */
    void (*synchronize_from_tb)(CPUState *cpu, const TranslationBlock *tb);
    /**
     * @restore_state_to_opc: Synchronize state from INDEX_op_start_insn
     *
     * This is called when we unwind state in the middle of a TB,
     * usually before raising an exception.  Set all part of the CPU
     * state which are tracked insn-by-insn in the target-specific
     * arguments to start_insn, passed as @data.
     */
    void (*restore_state_to_opc)(CPUState *cpu, const TranslationBlock *tb,
                                 const uint64_t *data);

    /** @cpu_exec_enter: Callback for cpu_exec preparation */
    void (*cpu_exec_enter)(CPUState *cpu);
    /** @cpu_exec_exit: Callback for cpu_exec cleanup */
    void (*cpu_exec_exit)(CPUState *cpu);
    /** @debug_excp_handler: Callback for handling debug exceptions */
    void (*debug_excp_handler)(CPUState *cpu);

#ifdef CONFIG_USER_ONLY
    /**
     * @fake_user_interrupt: Callback for 'fake exception' handling.
     *
     * Simulate 'fake exception' which will be handled outside the
     * cpu execution loop (hack for x86 user mode).
     */
    void (*fake_user_interrupt)(CPUState *cpu);

    /**
     * record_sigsegv:
     * @cpu: cpu context
     * @addr: faulting guest address
     * @access_type: access was read/write/execute
     * @maperr: true for invalid page, false for permission fault
     * @ra: host pc for unwinding
     *
     * We are about to raise SIGSEGV with si_code set for @maperr,
     * and si_addr set for @addr.  Record anything further needed
     * for the signal ucontext_t.
     *
     * If the emulated kernel does not provide anything to the signal
     * handler with anything besides the user context registers, and
     * the siginfo_t, then this hook need do nothing and may be omitted.
     * Otherwise, record the data and return; the caller will raise
     * the signal, unwind the cpu state, and return to the main loop.
     *
     * If it is simpler to re-use the sysemu tlb_fill code, @ra is provided
     * so that a "normal" cpu exception can be raised.  In this case,
     * the signal must be raised by the architecture cpu_loop.
     */
    void (*record_sigsegv)(CPUState *cpu, vaddr addr,
                           MMUAccessType access_type,
                           bool maperr, uintptr_t ra);
    /**
     * record_sigbus:
     * @cpu: cpu context
     * @addr: misaligned guest address
     * @access_type: access was read/write/execute
     * @ra: host pc for unwinding
     *
     * We are about to raise SIGBUS with si_code BUS_ADRALN,
     * and si_addr set for @addr.  Record anything further needed
     * for the signal ucontext_t.
     *
     * If the emulated kernel does not provide the signal handler with
     * anything besides the user context registers, and the siginfo_t,
     * then this hook need do nothing and may be omitted.
     * Otherwise, record the data and return; the caller will raise
     * the signal, unwind the cpu state, and return to the main loop.
     *
     * If it is simpler to re-use the sysemu do_unaligned_access code,
     * @ra is provided so that a "normal" cpu exception can be raised.
     * In this case, the signal must be raised by the architecture cpu_loop.
     */
    void (*record_sigbus)(CPUState *cpu, vaddr addr,
                          MMUAccessType access_type, uintptr_t ra);
#else
    /** @do_interrupt: Callback for interrupt handling.  */
    void (*do_interrupt)(CPUState *cpu);
    /** @cpu_exec_interrupt: Callback for processing interrupts in cpu_exec */
    bool (*cpu_exec_interrupt)(CPUState *cpu, int interrupt_request);
    /**
     * @cpu_exec_halt: Callback for handling halt in cpu_exec.
     *
     * The target CPU should do any special processing here that it needs
     * to do when the CPU is in the halted state.
     *
     * Return true to indicate that the CPU should now leave halt, false
     * if it should remain in the halted state. (This should generally
     * be the same value that cpu_has_work() would return.)
     *
     * This method must be provided. If the target does not need to
     * do anything special for halt, the same function used for its
     * SysemuCPUOps::has_work method can be used here, as they have the
     * same function signature.
     */
    bool (*cpu_exec_halt)(CPUState *cpu);
    /**
     * @tlb_fill_align: Handle a softmmu tlb miss
     * @cpu: cpu context
     * @out: output page properties
     * @addr: virtual address
     * @access_type: read, write or execute
     * @mmu_idx: mmu context
     * @memop: memory operation for the access
     * @size: memory access size, or 0 for whole page
     * @probe: test only, no fault
     * @ra: host return address for exception unwind
     *
     * If the access is valid, fill in @out and return true.
     * Otherwise if probe is true, return false.
     * Otherwise raise an exception and do not return.
     *
     * The alignment check for the access is deferred to this hook,
     * so that the target can determine the priority of any alignment
     * fault with respect to other potential faults from paging.
     * Zero may be passed for @memop to skip any alignment check
     * for non-memory-access operations such as probing.
     */
    bool (*tlb_fill_align)(CPUState *cpu, CPUTLBEntryFull *out, vaddr addr,
                           MMUAccessType access_type, int mmu_idx,
                           MemOp memop, int size, bool probe, uintptr_t ra);
    /**
     * @tlb_fill: Handle a softmmu tlb miss
     *
     * If the access is valid, call tlb_set_page and return true;
     * if the access is invalid and probe is true, return false;
     * otherwise raise an exception and do not return.
     */
    bool (*tlb_fill)(CPUState *cpu, vaddr address, int size,
                     MMUAccessType access_type, int mmu_idx,
                     bool probe, uintptr_t retaddr);
    /**
     * @do_transaction_failed: Callback for handling failed memory transactions
     * (ie bus faults or external aborts; not MMU faults)
     */
    void (*do_transaction_failed)(CPUState *cpu, hwaddr physaddr, vaddr addr,
                                  unsigned size, MMUAccessType access_type,
                                  int mmu_idx, MemTxAttrs attrs,
                                  MemTxResult response, uintptr_t retaddr);
    /**
     * @do_unaligned_access: Callback for unaligned access handling
     * The callback must exit via raising an exception.
     */
    G_NORETURN void (*do_unaligned_access)(CPUState *cpu, vaddr addr,
                                           MMUAccessType access_type,
                                           int mmu_idx, uintptr_t retaddr);

    /**
     * @adjust_watchpoint_address: hack for cpu_check_watchpoint used by ARM
     */
    vaddr (*adjust_watchpoint_address)(CPUState *cpu, vaddr addr, int len);

    /**
     * @debug_check_watchpoint: return true if the architectural
     * watchpoint whose address has matched should really fire, used by ARM
     * and RISC-V
     */
    bool (*debug_check_watchpoint)(CPUState *cpu, CPUWatchpoint *wp);

    /**
     * @debug_check_breakpoint: return true if the architectural
     * breakpoint whose PC has matched should really fire.
     */
    bool (*debug_check_breakpoint)(CPUState *cpu);

    /**
     * @io_recompile_replay_branch: Callback for cpu_io_recompile.
     *
     * The cpu has been stopped, and cpu_restore_state_from_tb has been
     * called.  If the faulting instruction is in a delay slot, and the
     * target architecture requires re-execution of the branch, then
     * adjust the cpu state as required and return true.
     */
    bool (*io_recompile_replay_branch)(CPUState *cpu,
                                       const TranslationBlock *tb);
    /**
     * @need_replay_interrupt: Return %true if @interrupt_request
     * needs to be recorded for replay purposes.
     */
    bool (*need_replay_interrupt)(int interrupt_request);
    /**
     * @plugin_state: What a plugin's state view reads of @cpu: its privilege
     * as a PRIV (0 the least privileged), the root of the address space in
     * force, whether that root is programmed, and whether address
     * translation is on.  Returns NULL, or the static reason the core has no
     * root register at all.
     * PLAN 04 §2.4: "`plugin_state(cpu, &priv, &root, &programmed, &paging)`:
     * x86 `CPL`, `CR3` (PCID bits kept, bit 63"
     * PLAN 04 §2.4: "with `programmed = false` and a static reason), which T7
     * refuses (02 §5.4)."
     */
    const char *(*plugin_state)(CPUState *cpu, unsigned int *priv,
                                uint64_t *root, bool *programmed,
                                bool *paging);
    /**
     * @plugin_context: The context @cpu runs in: the PC it resumes at if it
     * departs now (a MIPS fault in a delay slot resumes at the branch), its
     * per-thread pointer register and its stack pointer; with the root,
     * which context runs.
     * PLAN 04 §2.3: "when the PC about to run equals the recorded departure
     * PC and the root and thread pointer equal the recorded ones"
     */
    void (*plugin_context)(CPUState *cpu, uint64_t *pc, uint64_t *tp,
                           uint64_t *sp);
    /**
     * @vaddr_is_kernel: Whether @addr is the kernel's part of the virtual
     * address space in force.
     * PLAN 04 §2.4: "`vaddr_is_kernel(cpu, vaddr)`: the target's own
     * kernel/user split of the virtual address space"
     */
    bool (*vaddr_is_kernel)(CPUState *cpu, vaddr addr);
    /**
     * @probe_translate: Translate @addr as an @access (a fetch, or a data
     * load) at privilege @priv would, from the page tables in force and
     * leaving nothing behind: no accessed or dirty bit, no TLB entry, no
     * exception, and no read of a device for a table.  False where that
     * access would fault.  @attrs are the attributes the access reaches
     * memory with: they say which of the CPU's address spaces @paddr is an
     * address of.
     * PLAN 04 §2.4: "`probe_translate(cpu, vaddr, access ∈ {FETCH, DATA},
     * priv, &paddr, &prot)`: one side-effect-free"
     */
    bool (*probe_translate)(CPUState *cpu, vaddr addr, MMUAccessType access,
                            unsigned int priv, hwaddr *paddr, int *prot,
                            MemTxAttrs *attrs);
    /**
     * @probe_translate_idx: The same walk for an access the CPU has made,
     * at the MMU index @mmu_idx it was made at: an access can be made under
     * another translation than the privilege executing it has (an
     * unprivileged load from a privileged level, a guest's from its
     * hypervisor), and its page is the one that translation gives.
     * PLAN 02 §1: "in system mode with
     * `physaddr=1` the physical page it touched"
     */
    bool (*probe_translate_idx)(CPUState *cpu, vaddr addr,
                                MMUAccessType access, int mmu_idx,
                                hwaddr *paddr, int *prot, MemTxAttrs *attrs);
    /**
     * @debug_translate: The page a debugger's look at @addr finds when it
     * is made as from privilege @priv: the walk @probe_translate makes
     * there, which none of the guest's restrictions of its own accesses
     * stops (a permission, a privilege, an accessed flag).  False where
     * the tables map nothing.  A target fills it where a privilege can
     * translate an address to another page than the level in force does,
     * whose regime the CPU's debug look sees: a level with tables of its
     * own (Arm's EL2 and EL3, RISC-V's M and its hypervisor), MIPS's
     * segments.  x86's privilege levels share one translation.
     * PLAN 02a §4: "through the live context as a debugger reads them,
     * unaffected by the guest's own access"
     */
    bool (*debug_translate)(CPUState *cpu, vaddr addr, unsigned int priv,
                            hwaddr *paddr, MemTxAttrs *attrs);
    /**
     * @walk_page_tables: Call @leaf for every leaf of the tables at @root,
     * in address order, with its QEMU_PLUGIN_PERM_* permissions and, where
     * it is known, the physical address it maps to.
     * PLAN 04 §2.4: "`walk_page_tables(cpu, root, cb)`: per target, a leaf
     * walk of the tables at `root` (x86 4/5"
     */
    void (*walk_page_tables)(CPUState *cpu, uint64_t root,
                             void (*leaf)(uint64_t vaddr, uint64_t size,
                                          unsigned int perms, bool has_ppage,
                                          uint64_t ppage, void *opaque),
                             void *opaque);
    /**
     * @syscall_vector: Where the instruction @insn names goes: the handler
     * the trap of a system call or a trap instruction enters from the state
     * @cpu is in, or the PC an exception return restores.  @insn is the
     * target's own number for the instruction, as its helper knows it: the
     * exception a trap raises, or the target's name for a return.  Nothing
     * of @cpu is changed.
     * PLAN 04 §2.5: "performs nothing and sets the PC to
     * `TCGCPUOps::syscall_vector(cpu, insn)` — the one hook that"
     */
    uint64_t (*syscall_vector)(CPUState *cpu, int insn);
#endif /* !CONFIG_USER_ONLY */
    /**
     * @exception_class: How the instruction in flight left by the exit
     * @cpu holds in exception_index.  A RaiseKind when it did not retire:
     * RAISE_REEXEC also where no exception is taken and the emulator makes
     * the attempt again (an atomic step, a recompile), so that what the
     * abandoned attempt reported is not taken for the execution's.  A
     * negative value when it completed and left by one of the emulator's
     * own exits (a halt), or by an exception that reports what completed (a
     * debug trap).
     * Asked again once the exception's entry is made, where no instruction
     * waits for it: any value but RAISE_REEXEC says that execution resumes
     * past what the exception reports.
     * PLAN 04 §2.2: "`exception_class` is per target: a page fault / TLB
     * refill /"
     * PLAN 04 §2.3: "`kind` by `exception_class`; `user_sp` = the user stack
     * pointer register"
     */
    int (*exception_class)(CPUState *cpu);
    /**
     * @spec_slot_branch: The instruction in a delay slot did not retire in
     * @cpu's wrong-path session, and its branch goes all the same: the PC
     * it goes to, which is @next, the instruction after the slot, where it
     * is not taken, with its direction in @taken.  No branch is left
     * pending.  A target with delay slots has the hook.
     * PLAN 02 §6.2: "MIPS: a normal slot executes on both sides, so the
     * wrong path starts after it."
     */
    uint64_t (*spec_slot_branch)(CPUState *cpu, uint64_t next, bool *taken);
    /**
     * @active_lanes: The lanes of each vector operand that take part in the
     * execution @cpu is about to make, from the state it reads.  @rule is
     * what the target's translator stated for each of the @n operands
     * (plugin_gen_lanes()), and @lanes[i] arrives holding the lanes the
     * encoding fixes for operand i: the hook leaves it where @rule[i] is 0
     * and writes the active lanes where it is not.  It is called for an
     * instruction with a rule only.  Bit j of @lanes[i] is lane j.
     * PLAN 04 §2.2: "`TCGCPUOps::active_lanes`: SVE predicate bits, AVX-512
     * mask, RVV `vl`"
     */
    void (*active_lanes)(CPUState *cpu, const uint16_t *rule, unsigned int n,
                         uint64_t *lanes);
#ifndef CONFIG_USER_ONLY
    /**
     * @spec_clock_resync: What a target owes its guest's clocks where the
     * virtual clock goes on after standing still.  It is called on the
     * vCPU's thread each time, and a call that finds nothing to do does
     * nothing; a target with nothing owed has none.
     * PLAN 04 §2.6: "`TCGCPUOps::spec_clock_resync(cpu)`, run at every thaw
     * of either freeze, idempotent"
     */
    void (*spec_clock_resync)(CPUState *cpu);
#endif
};

#if defined(CONFIG_USER_ONLY)

static inline void cpu_check_watchpoint(CPUState *cpu, vaddr addr, vaddr len,
                                        MemTxAttrs atr, int fl, uintptr_t ra)
{
}

static inline int cpu_watchpoint_address_matches(CPUState *cpu,
                                                 vaddr addr, vaddr len)
{
    return 0;
}

#else

/**
 * cpu_check_watchpoint:
 * @cpu: cpu context
 * @addr: guest virtual address
 * @len: access length
 * @attrs: memory access attributes
 * @flags: watchpoint access type
 * @ra: unwind return address
 *
 * Check for a watchpoint hit in [addr, addr+len) of the type
 * specified by @flags.  Exit via exception with a hit.
 */
void cpu_check_watchpoint(CPUState *cpu, vaddr addr, vaddr len,
                          MemTxAttrs attrs, int flags, uintptr_t ra);

/**
 * cpu_watchpoint_address_matches:
 * @cpu: cpu context
 * @addr: guest virtual address
 * @len: access length
 *
 * Return the watchpoint flags that apply to [addr, addr+len).
 * If no watchpoint is registered for the range, the result is 0.
 */
int cpu_watchpoint_address_matches(CPUState *cpu, vaddr addr, vaddr len);

#endif

#endif /* TCG_CPU_OPS_H */
