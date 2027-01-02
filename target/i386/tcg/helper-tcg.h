/*
 * TCG specific prototypes for helpers
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#ifndef I386_HELPER_TCG_H
#define I386_HELPER_TCG_H

#include "exec/exec-all.h"
#include "qemu/host-utils.h"

/* Maximum instruction code size */
#define TARGET_MAX_INSN_SIZE 16

#if defined(TARGET_X86_64)
# define TCG_PHYS_ADDR_BITS 40
#else
# define TCG_PHYS_ADDR_BITS 36
#endif

QEMU_BUILD_BUG_ON(TCG_PHYS_ADDR_BITS > TARGET_PHYS_ADDR_SPACE_BITS);

/**
 * x86_cpu_do_interrupt:
 * @cpu: vCPU the interrupt is to be handled by.
 */
void x86_cpu_do_interrupt(CPUState *cpu);
#ifndef CONFIG_USER_ONLY
bool x86_cpu_exec_halt(CPUState *cpu);
bool x86_need_replay_interrupt(int interrupt_request);
bool x86_cpu_exec_interrupt(CPUState *cpu, int int_req);
#endif

void breakpoint_handler(CPUState *cs);

/* n must be a constant to be efficient */
static inline target_long lshift(target_long x, int n)
{
    if (n >= 0) {
        return x << n;
    } else {
        return x >> (-n);
    }
}

/* translate.c */
void tcg_x86_init(void);
void x86_translate_code(CPUState *cs, TranslationBlock *tb,
                        int *max_insns, vaddr pc, void *host_pc);

/* excp_helper.c */
G_NORETURN void raise_exception(CPUX86State *env, int exception_index);
G_NORETURN void raise_exception_ra(CPUX86State *env, int exception_index,
                                   uintptr_t retaddr);
G_NORETURN void raise_exception_err(CPUX86State *env, int exception_index,
                                    int error_code);
G_NORETURN void raise_exception_err_ra(CPUX86State *env, int exception_index,
                                       int error_code, uintptr_t retaddr);
/*
 * A debug exception, of the class its condition has.
 * PLAN 02a §3: "**Synchronous exception entry**, with its kind (re-executing
 * fault or advance-past trap) and the PC it will resume at"
 */
G_NORETURN void raise_debug_exception_ra(CPUX86State *env, bool is_trap,
                                         uintptr_t retaddr);
G_NORETURN void raise_interrupt(CPUX86State *nenv, int intno, int next_eip_addend);
G_NORETURN void handle_unaligned_access(CPUX86State *env, vaddr vaddr,
                                        MMUAccessType access_type,
                                        uintptr_t retaddr);
#ifdef CONFIG_USER_ONLY
void x86_cpu_record_sigsegv(CPUState *cs, vaddr addr,
                            MMUAccessType access_type,
                            bool maperr, uintptr_t ra);
void x86_cpu_record_sigbus(CPUState *cs, vaddr addr,
                           MMUAccessType access_type, uintptr_t ra);
#else
bool x86_cpu_tlb_fill(CPUState *cs, vaddr address, int size,
                      MMUAccessType access_type, int mmu_idx,
                      bool probe, uintptr_t retaddr);
G_NORETURN void x86_cpu_do_unaligned_access(CPUState *cs, vaddr vaddr,
                                            MMUAccessType access_type,
                                            int mmu_idx, uintptr_t retaddr);
/*
 * PLAN 04 §2.4: "walk of the real page tables at the `mmu_idx` of `priv` —
 * each target's own translate function"
 * PLAN 04 §2.4: "`walk_page_tables(cpu, root, cb)`: per target, a leaf walk
 * of the tables at `root` (x86 4/5"
 */
bool x86_probe_translate(CPUState *cs, vaddr addr, MMUAccessType access,
                         unsigned int priv, hwaddr *paddr, int *prot,
                         MemTxAttrs *attrs);
bool x86_probe_translate_idx(CPUState *cs, vaddr addr, MMUAccessType access,
                             int mmu_idx, hwaddr *paddr, int *prot,
                             MemTxAttrs *attrs);
hwaddr x86_tcg_get_phys_page_debug(CPUState *cs, vaddr addr);
void x86_walk_page_tables(CPUState *cs, uint64_t root,
                          void (*leaf)(uint64_t vaddr, uint64_t size,
                                       unsigned int perms, bool has_ppage,
                                       uint64_t ppage, void *opaque),
                          void *opaque);
#endif

/* cc_helper.c */
static inline unsigned int compute_pf(uint8_t x)
{
    return !parity8(x) * CC_P;
}

/* misc_helper.c */
void cpu_load_eflags(CPUX86State *env, int eflags, int update_mask);

/* sysemu/svm_helper.c */
#ifndef CONFIG_USER_ONLY
G_NORETURN void cpu_vmexit(CPUX86State *nenv, uint64_t exit_code,
                           uint64_t exit_info_1, uintptr_t retaddr);
void do_vmexit(CPUX86State *env);
#endif

/* seg_helper.c */
void do_interrupt_x86_hardirq(CPUX86State *env, int intno, int is_hw);
void do_interrupt_all(X86CPU *cpu, int intno, int is_int,
                      int error_code, target_ulong next_eip, int is_hw);
void handle_even_inj(CPUX86State *env, int intno, int is_int,
                     int error_code, int is_hw, int rm);
int exception_has_error_code(int intno);

/*
 * PLAN 04 §2.5: "**Syscall and exception-return instructions**: each
 * target's helper, under `plugin_spec_mode`, performs nothing and sets the
 * PC to `TCGCPUOps::syscall_vector(cpu, insn)`"
 * The instructions the hook is asked about, as their helpers name them: an
 * exception by its vector, as the trap of the instruction that raised it
 * (INT1, UD2); a software interrupt (INT n, INT3, INTO) by its vector with
 * X86_VECTOR_SOFT, whose gate its privilege is checked against; and each of
 * the others by one of these, a return with the operand size its helper is
 * given.
 * x86_spec_redirect(): a wrong-path session's instruction @insn performs
 * nothing and leaves the PC where it would send control; in user mode a
 * call of the system's is sent nowhere a session can follow, and the PC
 * stays.  Where the instruction would fault instead, that fault is raised.
 * x86_spec_refused(): a wrong-path session's instruction that would switch
 * the machine to another world (VMRUN, RSM) performs nothing and is told to
 * have raised.
 */
enum {
    X86_VECTOR_SOFT = 0x100,
    X86_VECTOR_SYSCALL = 0x200,
    X86_VECTOR_SYSENTER,
    X86_VECTOR_VMMCALL,
    X86_VECTOR_SYSRET = 0x210,      /* + its dflag */
    X86_VECTOR_SYSEXIT = 0x220,     /* + its dflag */
    X86_VECTOR_IRET = 0x230,        /* + its shift */
    X86_VECTOR_IRET_REAL = 0x240,   /* + its shift */
};

void x86_spec_redirect(CPUX86State *env, int insn, uintptr_t retaddr);
G_NORETURN void x86_spec_refused(CPUX86State *env, uintptr_t retaddr);
#ifndef CONFIG_USER_ONLY
uint64_t x86_syscall_vector(CPUState *cs, int insn);
#endif

/* smm_helper.c */
void do_smm_enter(X86CPU *cpu);

/* sysemu/bpt_helper.c */
bool check_hw_breakpoints(CPUX86State *env, bool force_dr6_update);

/*
 * Do the tasks usually performed by gen_eob().  Callers of this function
 * should also handle TF as appropriate.
 */
static inline void do_end_instruction(CPUX86State *env)
{
    /* needed if sti is just before */
    env->hflags &= ~HF_INHIBIT_IRQ_MASK;
    env->eflags &= ~HF_RF_MASK;
}

/*
 * Where the lanes of a vector operand that take part in an execution are
 * read.  The encoding fixes most of them, and the translator states those
 * itself (plugin_gen_lanes()).  What an execution adds is a mask register's
 * value, which x86_active_lanes() reads by this rule: of the lanes the
 * translator stated, those whose element of vector register @reg, 1 << @log
 * bytes wide, has its top bit set; or those the mask spares, which are what
 * a gather leaves of its destination.
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 */
#define X86_LANES_MASKED(reg, log)      (0x8000 | (reg) << 2 | (log))
#define X86_LANES_BY_MMX                0x2000  /* @reg is an MMX register */
#define X86_LANES_SPARED                0x1000  /* those with the bit clear */

/*
 * The same of an x87 register, @reg, which has one lane: it takes part where
 * it is one of those the instruction names, bit i of @set the register i
 * below the stack top the instruction finds.  FPTAN, FSIN, FCOS and FSINCOS
 * write none where the value at the top is out of their range.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
#define X86_LANES_STACK(reg, set)       (0x4000 | (reg) << 8 | (set))
#define X86_LANES_RANGED                0x0800  /* where ST0 is in range */

/* fpu_helper.c */
bool x87_angle_in_range(CPUX86State *env);
#endif /* I386_HELPER_TCG_H */
