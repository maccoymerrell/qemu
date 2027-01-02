/*
 *  x86 segmentation related helpers: (system-only code)
 *  TSS, interrupts, system calls, jumps and call/task gates, descriptors
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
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
#include "qemu/log.h"
#include "qemu/main-loop.h"
#include "cpu.h"
#include "exec/helper-proto.h"
#include "exec/cpu_ldst.h"
#include "tcg/helper-tcg.h"
#include "../seg_helper.h"
/*
 * PLAN 04 §2.3: "each target's synchronous exception delivery (x86
 * `do_interrupt_all` for faults/traps,"
 */
#include "qemu/plugin.h"

void helper_syscall(CPUX86State *env, int next_eip_addend)
{
    int selector;

    if (!(env->efer & MSR_EFER_SCE)) {
        raise_exception_err_ra(env, EXCP06_ILLOP, 0, GETPC());
    }
    /*
     * PLAN 04 §2.5: "**Syscall and exception-return instructions**: each
     * target's helper, under `plugin_spec_mode`, performs nothing and sets
     * the PC to `TCGCPUOps::syscall_vector(cpu, insn)`"
     * A SYSCALL of a wrong-path session writes no register and enters no
     * kernel: its block ends where the entry would have gone.
     * PLAN 02a §5: "The emulator reports the instruction, redirects to its
     * evaluated target, performs none of the call's effects (no host
     * syscall, no kernel entry, no privilege change)"
     */
    if (x86_spec_mode(env)) {
        x86_spec_redirect(env, X86_VECTOR_SYSCALL, GETPC());
        return;
    }
    /*
     * PLAN 04 §2.3: "each target's synchronous exception delivery (x86
     * `do_interrupt_all` for faults/traps,"
     * SYSCALL enters the kernel itself, with no exception: its entry is
     * made here, and the instruction retires into it.
     */
    plugin_exc_departs(env_cpu(env));
    selector = (env->star >> 32) & 0xffff;
#ifdef TARGET_X86_64
    if (env->hflags & HF_LMA_MASK) {
        int code64;

        env->regs[R_ECX] = env->eip + next_eip_addend;
        env->regs[11] = cpu_compute_eflags(env) & ~RF_MASK;

        code64 = env->hflags & HF_CS64_MASK;

        env->eflags &= ~(env->fmask | RF_MASK);
        cpu_load_eflags(env, env->eflags, 0);
        cpu_x86_load_seg_cache(env, R_CS, selector & 0xfffc,
                           0, 0xffffffff,
                               DESC_G_MASK | DESC_P_MASK |
                               DESC_S_MASK |
                               DESC_CS_MASK | DESC_R_MASK | DESC_A_MASK |
                               DESC_L_MASK);
        cpu_x86_load_seg_cache(env, R_SS, (selector + 8) & 0xfffc,
                               0, 0xffffffff,
                               DESC_G_MASK | DESC_B_MASK | DESC_P_MASK |
                               DESC_S_MASK |
                               DESC_W_MASK | DESC_A_MASK);
        if (code64) {
            env->eip = env->lstar;
        } else {
            env->eip = env->cstar;
        }
    } else
#endif
    {
        env->regs[R_ECX] = (uint32_t)(env->eip + next_eip_addend);

        env->eflags &= ~(IF_MASK | RF_MASK | VM_MASK);
        cpu_x86_load_seg_cache(env, R_CS, selector & 0xfffc,
                           0, 0xffffffff,
                               DESC_G_MASK | DESC_B_MASK | DESC_P_MASK |
                               DESC_S_MASK |
                               DESC_CS_MASK | DESC_R_MASK | DESC_A_MASK);
        cpu_x86_load_seg_cache(env, R_SS, (selector + 8) & 0xfffc,
                               0, 0xffffffff,
                               DESC_G_MASK | DESC_B_MASK | DESC_P_MASK |
                               DESC_S_MASK |
                               DESC_W_MASK | DESC_A_MASK);
        env->eip = (uint32_t)env->star;
    }
    plugin_exc_entered(env_cpu(env), false);
}

void handle_even_inj(CPUX86State *env, int intno, int is_int,
                     int error_code, int is_hw, int rm)
{
    CPUState *cs = env_cpu(env);
    uint32_t event_inj = x86_ldl_phys(cs, env->vm_vmcb + offsetof(struct vmcb,
                                                          control.event_inj));

    if (!(event_inj & SVM_EVTINJ_VALID)) {
        int type;

        if (is_int) {
            type = SVM_EVTINJ_TYPE_SOFT;
        } else {
            type = SVM_EVTINJ_TYPE_EXEPT;
        }
        event_inj = intno | type | SVM_EVTINJ_VALID;
        if (!rm && exception_has_error_code(intno)) {
            event_inj |= SVM_EVTINJ_VALID_ERR;
            x86_stl_phys(cs, env->vm_vmcb + offsetof(struct vmcb,
                                             control.event_inj_err),
                     error_code);
        }
        x86_stl_phys(cs,
                 env->vm_vmcb + offsetof(struct vmcb, control.event_inj),
                 event_inj);
    }
}

/*
 * The single-step trap of an instruction that ends outside a translated
 * block: a HLT that was woken, and a VMRUN whose guest has left.
 * PLAN 04 §2.3: "each target's synchronous exception delivery (x86
 * `do_interrupt_all` for faults/traps,"
 * It is a delivery of its own, whatever state the end put in place before.
 */
static void deliver_step_trap(X86CPU *cpu)
{
    CPUState *cs = CPU(cpu);
    CPUX86State *env = &cpu->env;
    int pending = cs->exception_index;

    env->dr[6] |= DR6_BS;
    cs->exception_index = EXCP01_DB;
    env->exception_is_trap = true;
    plugin_exc_departs(cs);
    do_interrupt_all(cpu, EXCP01_DB, 0, 0, env->eip, 0);
    plugin_exc_entered(cs, false);
    cs->exception_index = pending;
}

void x86_cpu_do_interrupt(CPUState *cs)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;

    if (cs->exception_index == EXCP_VMEXIT) {
        /*
         * A #VMEXIT delivers what the guest's control block intercepts to
         * the host, whose state it puts in place: asynchronously where that
         * is an interrupt (the exit codes INTR, NMI, SMI, INIT and VINTR).
         * PLAN 04 §2.3: "the same delivery functions for asynchronous
         * classes; the vCPU records `{departure_pc, root, thread pointer}`"
         */
        uint64_t code = x86_ldq_phys(cs, env->vm_vmcb +
                                     offsetof(struct vmcb,
                                              control.exit_code));

        assert(env->old_exception == -1);
        plugin_exc_departs(cs);
        do_vmexit(env);
        plugin_exc_entered(cs, code >= SVM_EXIT_INTR &&
                               code <= SVM_EXIT_VINTR);
        /*
         * EFLAGS.TF causes a #DB trap after the VMRUN completes on the host
         * side (i.e., after the #VMEXIT from the guest).
         * PLAN 02 §3.3: "a level is entered where one is saved and left at
         * the return that consumes it."
         * A VMMCALL that left the guest went to the host, and is delivered
         * before the trap enters its handler; the delivery may run guest
         * code, which takes the lock itself.
         */
        if (env->eflags & TF_MASK) {
            bql_unlock();
            plugin_trap_entered(cs);
            bql_lock();
            deliver_step_trap(cpu);
        }
    } else {
        void *mem = env->exception_mem;

        /*
         * PLAN 04 §2.3: "each target's synchronous exception delivery (x86
         * `do_interrupt_all` for faults/traps,"
         * PLAN 02a §2: "**Each memory access as it happens**: address, size,
         * direction, and the value moved"
         */
        plugin_exc_departs(cs);
        env->exception_mem = NULL;
        qemu_plugin_mem_release(cs, mem);
        do_interrupt_all(cpu, cs->exception_index,
                         env->exception_is_int,
                         env->error_code,
                         env->exception_next_eip, 0);
        qemu_plugin_disable_mem_helpers(cs);
        plugin_exc_entered(cs, false);
        /* successfully delivered */
        env->old_exception = -1;
    }
}

bool x86_cpu_exec_halt(CPUState *cpu)
{
    X86CPU *x86_cpu = X86_CPU(cpu);
    CPUX86State *env = &x86_cpu->env;

    if (cpu->interrupt_request & CPU_INTERRUPT_POLL) {
        bql_lock();
        apic_poll_irq(x86_cpu->apic_state);
        cpu_reset_interrupt(cpu, CPU_INTERRUPT_POLL);
        bql_unlock();
    }

    if (!cpu_has_work(cpu)) {
        return false;
    }

    /* Complete HLT instruction.  */
    if (env->eflags & TF_MASK) {
        deliver_step_trap(x86_cpu);
    }
    return true;
}

bool x86_need_replay_interrupt(int interrupt_request)
{
    /*
     * CPU_INTERRUPT_POLL is a virtual event which gets converted into a
     * "real" interrupt event later. It does not need to be recorded for
     * replay purposes.
     */
    return !(interrupt_request & CPU_INTERRUPT_POLL);
}

bool x86_cpu_exec_interrupt(CPUState *cs, int interrupt_request)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    int intno;
    bool async;

    interrupt_request = x86_cpu_pending_interrupt(cs, interrupt_request);
    if (!interrupt_request) {
        return false;
    }

    /*
     * PLAN 04 §2.3: "the same delivery functions for asynchronous classes;
     * the vCPU records `{departure_pc, root, thread pointer}`"
     * The asynchronous deliveries are the external and virtual interrupts,
     * NMI, machine check and SMI (SMM is firmware entered asynchronously).
     */
    async = interrupt_request & (CPU_INTERRUPT_HARD | CPU_INTERRUPT_VIRQ |
                                 CPU_INTERRUPT_NMI | CPU_INTERRUPT_MCE |
                                 CPU_INTERRUPT_SMI);
    if (async) {
        plugin_exc_departs(cs);
    }

    /* Don't process multiple interrupt requests in a single call.
     * This is required to make icount-driven execution deterministic.
     */
    switch (interrupt_request) {
    case CPU_INTERRUPT_POLL:
        cs->interrupt_request &= ~CPU_INTERRUPT_POLL;
        apic_poll_irq(cpu->apic_state);
        break;
    case CPU_INTERRUPT_SIPI:
        cpu_reset_interrupt(cs, CPU_INTERRUPT_SIPI);
        do_cpu_sipi(cpu);
        break;
    case CPU_INTERRUPT_SMI:
        cpu_svm_check_intercept_param(env, SVM_EXIT_SMI, 0, 0);
        cs->interrupt_request &= ~CPU_INTERRUPT_SMI;
        do_smm_enter(cpu);
        break;
    case CPU_INTERRUPT_NMI:
        cpu_svm_check_intercept_param(env, SVM_EXIT_NMI, 0, 0);
        cs->interrupt_request &= ~CPU_INTERRUPT_NMI;
        env->hflags2 |= HF2_NMI_MASK;
        do_interrupt_x86_hardirq(env, EXCP02_NMI, 1);
        break;
    case CPU_INTERRUPT_MCE:
        cs->interrupt_request &= ~CPU_INTERRUPT_MCE;
        do_interrupt_x86_hardirq(env, EXCP12_MCHK, 0);
        break;
    case CPU_INTERRUPT_HARD:
        cpu_svm_check_intercept_param(env, SVM_EXIT_INTR, 0, 0);
        cs->interrupt_request &= ~(CPU_INTERRUPT_HARD |
                                   CPU_INTERRUPT_VIRQ);
        intno = cpu_get_pic_interrupt(env);
        qemu_log_mask(CPU_LOG_INT,
                      "Servicing hardware INT=0x%02x\n", intno);
        do_interrupt_x86_hardirq(env, intno, 1);
        break;
    case CPU_INTERRUPT_VIRQ:
        cpu_svm_check_intercept_param(env, SVM_EXIT_VINTR, 0, 0);
        intno = x86_ldl_phys(cs, env->vm_vmcb
                             + offsetof(struct vmcb, control.int_vector));
        qemu_log_mask(CPU_LOG_INT,
                      "Servicing virtual hardware INT=0x%02x\n", intno);
        do_interrupt_x86_hardirq(env, intno, 1);
        cs->interrupt_request &= ~CPU_INTERRUPT_VIRQ;
        env->int_ctl &= ~V_IRQ_MASK;
        break;
    }
    if (async) {
        plugin_exc_entered(cs, true);
    }

    /* Ensure that no TB jump will be modified as the program flow was changed.  */
    return true;
}

/* check if Port I/O is allowed in TSS */
void helper_check_io(CPUX86State *env, uint32_t addr, uint32_t size)
{
    uintptr_t retaddr = GETPC();
    uint32_t io_offset, val, mask;

    /* TSS must be a valid 32 bit one */
    if (!(env->tr.flags & DESC_P_MASK) ||
        ((env->tr.flags >> DESC_TYPE_SHIFT) & 0xf) != 9 ||
        env->tr.limit < 103) {
        goto fail;
    }
    io_offset = cpu_lduw_kernel_ra(env, env->tr.base + 0x66, retaddr);
    io_offset += (addr >> 3);
    /* Note: the check needs two bytes */
    if ((io_offset + 1) > env->tr.limit) {
        goto fail;
    }
    val = cpu_lduw_kernel_ra(env, env->tr.base + io_offset, retaddr);
    val >>= (addr & 7);
    mask = (1 << size) - 1;
    /* all bits must be zero to allow the I/O */
    if ((val & mask) != 0) {
    fail:
        raise_exception_err_ra(env, EXCP0D_GPF, 0, retaddr);
    }
}
