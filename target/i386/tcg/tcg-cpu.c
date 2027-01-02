/*
 * i386 TCG cpu class initialization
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

#include "qemu/osdep.h"
#include "cpu.h"
#include "helper-tcg.h"
#include "qemu/accel.h"
#include "accel/accel-cpu-target.h"
#include "exec/translation-block.h"

#include "tcg-cpu.h"

/* Frob eflags into and out of the CPU temporary format.  */

static void x86_cpu_exec_enter(CPUState *cs)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;

    CC_SRC = env->eflags & (CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C);
    env->df = 1 - (2 * ((env->eflags >> 10) & 1));
    CC_OP = CC_OP_EFLAGS;
    env->eflags &= ~(DF_MASK | CC_O | CC_S | CC_Z | CC_A | CC_P | CC_C);
}

static void x86_cpu_exec_exit(CPUState *cs)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;

    env->eflags = cpu_compute_eflags(env);
}

static void x86_cpu_synchronize_from_tb(CPUState *cs,
                                        const TranslationBlock *tb)
{
    /* The instruction pointer is always up to date with CF_PCREL. */
    if (!(tb_cflags(tb) & CF_PCREL)) {
        CPUX86State *env = cpu_env(cs);

        if (tb->flags & HF_CS64_MASK) {
            env->eip = tb->pc;
        } else {
            env->eip = (uint32_t)(tb->pc - tb->cs_base);
        }
    }
}

static void x86_restore_state_to_opc(CPUState *cs,
                                     const TranslationBlock *tb,
                                     const uint64_t *data)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    int cc_op = data[1];
    uint64_t new_pc;

    if (tb_cflags(tb) & CF_PCREL) {
        /*
         * data[0] in PC-relative TBs is also a linear address, i.e. an address with
         * the CS base added, because it is not guaranteed that EIP bits 12 and higher
         * stay the same across the translation block.  Add the CS base back before
         * replacing the low bits, and subtract it below just like for !CF_PCREL.
         */
        uint64_t pc = env->eip + tb->cs_base;
        new_pc = (pc & TARGET_PAGE_MASK) | data[0];
    } else {
        new_pc = data[0];
    }
    if (tb->flags & HF_CS64_MASK) {
        env->eip = new_pc;
    } else {
        env->eip = (uint32_t)(new_pc - tb->cs_base);
    }

    if (cc_op != CC_OP_DYNAMIC) {
        env->cc_op = cc_op;
    }
}

#ifndef CONFIG_USER_ONLY
static bool x86_debug_check_breakpoint(CPUState *cs)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;

    /* RF disables all architectural breakpoints. */
    return !(env->eflags & RF_MASK);
}
#endif

#include "accel/tcg/cpu-ops.h"
/*
 * PLAN 04 §2.2: "a syscall-type or firing trap is `TRAP`; a fault whose
 * address is the instruction fetch is `IFETCH`."
 */
#include "qemu/plugin.h"
#ifndef CONFIG_USER_ONLY
/*
 * PLAN 04 §2.6: "x86 locks the TSC to the virtual clock once (two oscillators
 * cannot be frozen together; the ratio is measured at start)"
 * The tick counter the time-stamp counter is, and the clock it follows.
 */
#include "system/cpu-timers.h"
#endif

/*
 * PLAN 04 §2.2: "a page fault / TLB refill / alignment / illegal instruction
 * on the current PC is `REEXEC`; a syscall-type or firing trap is `TRAP`"
 * The system call, a software interrupt (INT n, INT3, INTO), the breakpoint
 * INT1 raises, the undefined opcode UD2 raises and the #VMEXIT VMMCALL makes
 * are their instruction's own trap; an undefined opcode of any other
 * instruction is a fault, and so is any other #VMEXIT.  A debug exception is
 * of the class its condition has, and one that is a trap finds its
 * instruction completed: an IN or OUT an I/O breakpoint matches is still in
 * flight there.  PAUSE and HLT have completed when they leave the loop.
 * Every other exit, the emulator's own that repeat the attempt among them,
 * leaves the instruction to execute again: one of those raised nothing (its
 * index is below 0), and whether the last exception raised was a software
 * interrupt's says nothing of it.
 */
static int x86_exception_class(CPUState *cs)
{
    CPUX86State *env = cpu_env(cs);

    switch (cs->exception_index) {
    case EXCP_SYSCALL:
        return RAISE_TRAP;
    case EXCP01_DB:
        if (!env->exception_is_trap) {
            return RAISE_REEXEC;
        }
        return plugin_trap_owed(cs) ? RAISE_TRAP : -1;
    case EXCP06_ILLOP:
        return plugin_trap_owed(cs) ? RAISE_TRAP : RAISE_REEXEC;
    case EXCP_VMEXIT:
        return env->exception_is_trap ? RAISE_TRAP : RAISE_REEXEC;
    case EXCP_HLT:
    case EXCP_INTERRUPT:
        return -1;
    default:
        return cs->exception_index >= 0 && cs->exception_index < 0x100 &&
               env->exception_is_int ? RAISE_TRAP : RAISE_REEXEC;
    }
}

/*
 * PLAN 04 §2.2: "`TCGCPUOps::active_lanes`: SVE predicate bits, AVX-512
 * mask, RVV `vl`"
 * Of the lanes the encoding gives an operand, those the mask register its
 * rule names selects as the instruction begins; and of an x87 register its
 * one, where the stack top then makes it one the instruction names
 * (helper-tcg.h).
 */
static void x86_active_lanes(CPUState *cs, const uint16_t *rule,
                             unsigned int n, uint64_t *lanes)
{
    CPUX86State *env = cpu_env(cs);

    for (unsigned int i = 0; i < n; i++) {
        unsigned int reg = (rule[i] >> 2) & 0xf, log = rule[i] & 3;
        bool mmx = rule[i] & X86_LANES_BY_MMX;
        bool spared = rule[i] & X86_LANES_SPARED;
        uint64_t selected = 0;

        if (rule[i] & X86_LANES_STACK(0, 0)) {
            unsigned int below = ((rule[i] >> 8) - env->fpstt) & 7;

            lanes[i] = (rule[i] & 0xff) >> below & 1;
            if ((rule[i] & X86_LANES_RANGED) && !x87_angle_in_range(env)) {
                lanes[i] = 0;
            }
            continue;
        }
        for (uint64_t left = rule[i] ? lanes[i] : 0; left; left &= left - 1) {
            unsigned int lane = ctz64(left), top = ((lane + 1) << log) - 1;
            bool set = (mmx ? env->fpregs[reg & 7].mmx.MMX_B(top) :
                        env->xmm_regs[reg].ZMM_B(top)) & 0x80;

            if (set != spared) {
                selected |= 1ull << lane;
            }
        }
        lanes[i] = rule[i] ? selected : lanes[i];
    }
}

#ifndef CONFIG_USER_ONLY
/*
 * PLAN 04 §2.4: "`plugin_state(cpu, &priv, &root, &programmed, &paging)`:"
 * PLAN 02 §5.4: "An address space is a set of page tables. The ASID tags its
 * TLB entries"
 * A PRIV counts up from user and the privilege level down to it.  Every
 * processor has the register.  The root is the base of the tables
 * (x86_cr3_root()): the PCID is the number that tags their TLB entries,
 * which an OS numbers per CPU and reassigns, and is no part of the root.
 */
static const char *x86_plugin_state(CPUState *cs, unsigned int *priv,
                                    uint64_t *root, bool *programmed,
                                    bool *paging)
{
    CPUX86State *env = cpu_env(cs);

    *priv = 3 - (env->hflags & HF_CPL_MASK);
    *root = x86_cr3_root(env);
    *programmed = true;
    *paging = env->cr[0] & CR0_PG_MASK;
    return NULL;
}

/*
 * PLAN 04 §2.3: "at kernel privilege: x86 `FS_BASE` write (`wrmsr`,
 * `wrfsbase`);"
 * The thread pointer is FS's base and the stack pointer RSP.
 */
static void x86_plugin_context(CPUState *cs, uint64_t *pc, uint64_t *tp,
                               uint64_t *sp)
{
    CPUX86State *env = cpu_env(cs);

    *pc = env->eip + env->segs[R_CS].base;
    *tp = env->segs[R_FS].base;
    *sp = env->regs[R_ESP];
}

/*
 * PLAN 04 §2.4: "`vaddr_is_kernel(cpu, vaddr)`: the target's own kernel/user
 * split of the virtual address space"
 * In long mode the split is the canonical halves.  Outside it the
 * architecture splits nothing, and an address is the kernel's when the code
 * that runs is not user code.
 */
static bool x86_vaddr_is_kernel(CPUState *cs, vaddr addr)
{
    CPUX86State *env = cpu_env(cs);

    if (env->hflags & HF_LMA_MASK) {
        return addr >> 63;
    }
    return (env->hflags & HF_CPL_MASK) != 3;
}

/*
 * PLAN 04 §2.6: "x86 locks the TSC to the virtual clock once (two oscillators
 * cannot be frozen together; the ratio is measured at start)"
 * The time-stamp counter is the emulator's tick counter, which keeps the
 * host's cycle counter where the timers a guest checks it against keep the
 * virtual clock.  From the first time the clock goes on after standing
 * still, which is before the guest has run an instruction, the tick counter
 * is a function of the clock.
 */
static void x86_spec_clock_resync(CPUState *cs)
{
    cpu_ticks_follow_clock();
}
#endif

static const TCGCPUOps x86_tcg_ops = {
    .initialize = tcg_x86_init,
    .translate_code = x86_translate_code,
    .synchronize_from_tb = x86_cpu_synchronize_from_tb,
    .restore_state_to_opc = x86_restore_state_to_opc,
    .exception_class = x86_exception_class,
    .active_lanes = x86_active_lanes,
    .cpu_exec_enter = x86_cpu_exec_enter,
    .cpu_exec_exit = x86_cpu_exec_exit,
#ifdef CONFIG_USER_ONLY
    .fake_user_interrupt = x86_cpu_do_interrupt,
    .record_sigsegv = x86_cpu_record_sigsegv,
    .record_sigbus = x86_cpu_record_sigbus,
#else
    .tlb_fill = x86_cpu_tlb_fill,
    .do_interrupt = x86_cpu_do_interrupt,
    .cpu_exec_halt = x86_cpu_exec_halt,
    .cpu_exec_interrupt = x86_cpu_exec_interrupt,
    .do_unaligned_access = x86_cpu_do_unaligned_access,
    .debug_excp_handler = breakpoint_handler,
    .debug_check_breakpoint = x86_debug_check_breakpoint,
    .need_replay_interrupt = x86_need_replay_interrupt,
    /*
     * PLAN 04 §2.4: "One `TCGCPUOps` hook per fact; `plugins/api.c` wraps
     * each into the `qemu_plugin_*` function of 03"
     */
    .plugin_state = x86_plugin_state,
    .vaddr_is_kernel = x86_vaddr_is_kernel,
    .plugin_context = x86_plugin_context,
    .probe_translate = x86_probe_translate,
    .probe_translate_idx = x86_probe_translate_idx,
    .walk_page_tables = x86_walk_page_tables,
    /*
     * PLAN 04 §2.6: "`TCGCPUOps::spec_clock_resync(cpu)`, run at every thaw
     * of either freeze, idempotent"
     */
    .spec_clock_resync = x86_spec_clock_resync,
    /*
     * PLAN 04 §2.5: "x86 the IDT gate / `LSTAR` / `SYSENTER_EIP`, Arm
     * `VBAR_ELx` + the synchronous offset"
     */
    .syscall_vector = x86_syscall_vector,
#endif /* !CONFIG_USER_ONLY */
};

static void x86_tcg_cpu_init_ops(AccelCPUClass *accel_cpu, CPUClass *cc)
{
    /* for x86, all cpus use the same set of operations */
    cc->tcg_ops = &x86_tcg_ops;
}

static void x86_tcg_cpu_class_init(CPUClass *cc)
{
    cc->init_accel_cpu = x86_tcg_cpu_init_ops;
}

static void x86_tcg_cpu_xsave_init(void)
{
#define XO(bit, field) \
    x86_ext_save_areas[bit].offset = offsetof(X86XSaveArea, field);

    XO(XSTATE_FP_BIT, legacy);
    XO(XSTATE_SSE_BIT, legacy);
    XO(XSTATE_YMM_BIT, avx_state);
    XO(XSTATE_BNDREGS_BIT, bndreg_state);
    XO(XSTATE_BNDCSR_BIT, bndcsr_state);
    XO(XSTATE_OPMASK_BIT, opmask_state);
    XO(XSTATE_ZMM_Hi256_BIT, zmm_hi256_state);
    XO(XSTATE_Hi16_ZMM_BIT, hi16_zmm_state);
    XO(XSTATE_PKRU_BIT, pkru_state);

#undef XO
}

/*
 * TCG-specific defaults that override cpudef models when using TCG.
 * Only for builtin_x86_defs models initialized with x86_register_cpudef_types.
 */
static PropValue x86_tcg_default_props[] = {
    { "vme", "off" },
    { NULL, NULL },
};

static void x86_tcg_cpu_instance_init(CPUState *cs)
{
    X86CPU *cpu = X86_CPU(cs);
    X86CPUClass *xcc = X86_CPU_GET_CLASS(cpu);

    if (xcc->model) {
        /* Special cases not set in the X86CPUDefinition structs: */
        x86_cpu_apply_props(cpu, x86_tcg_default_props);
    }

    x86_tcg_cpu_xsave_init();
}

static void x86_tcg_cpu_accel_class_init(ObjectClass *oc, void *data)
{
    AccelCPUClass *acc = ACCEL_CPU_CLASS(oc);

#ifndef CONFIG_USER_ONLY
    acc->cpu_target_realize = tcg_cpu_realizefn;
#endif /* CONFIG_USER_ONLY */

    acc->cpu_class_init = x86_tcg_cpu_class_init;
    acc->cpu_instance_init = x86_tcg_cpu_instance_init;
}
static const TypeInfo x86_tcg_cpu_accel_type_info = {
    .name = ACCEL_CPU_NAME("tcg"),

    .parent = TYPE_ACCEL_CPU,
    .class_init = x86_tcg_cpu_accel_class_init,
    .abstract = true,
};
static void x86_tcg_cpu_accel_register_types(void)
{
    type_register_static(&x86_tcg_cpu_accel_type_info);
}
type_init(x86_tcg_cpu_accel_register_types);
