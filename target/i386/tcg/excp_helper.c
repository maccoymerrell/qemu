/*
 *  x86 exception helpers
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
#include "cpu.h"
#include "exec/exec-all.h"
#include "qemu/log.h"
#include "system/runstate.h"
#include "exec/helper-proto.h"
#include "helper-tcg.h"
/*
 * PLAN 02a §2: "**Each memory access as it happens**: address, size,
 * direction, and the value moved"
 */
#include "qemu/plugin.h"
/*
 * PLAN 04 §2.5: "**Raises**: `plugin_deliver_raise` under `plugin_spec_mode`
 * delivers the `after` with `raise` and then **continues at `pc + len`**"
 * How the exit a raise leaves by is classed is the hook's to say.
 */
#include "accel/tcg/cpu-ops.h"

G_NORETURN void helper_raise_interrupt(CPUX86State *env, int intno,
                                          int next_eip_addend)
{
    raise_interrupt(env, intno, next_eip_addend);
}

G_NORETURN void helper_raise_exception(CPUX86State *env, int exception_index)
{
    raise_exception(env, exception_index);
}

/*
 * Check nested exceptions and change to double or triple fault if
 * needed. It should only be called, if this is not an interrupt.
 * Returns the new exception number.
 */
static int check_exception(CPUX86State *env, int intno, int *error_code,
                           uintptr_t retaddr)
{
    int first_contributory = env->old_exception == 0 ||
                              (env->old_exception >= 10 &&
                               env->old_exception <= 13);
    int second_contributory = intno == 0 ||
                               (intno >= 10 && intno <= 13);

    qemu_log_mask(CPU_LOG_INT, "check_exception old: 0x%x new 0x%x\n",
                env->old_exception, intno);

#if !defined(CONFIG_USER_ONLY)
    if (env->old_exception == EXCP08_DBLE) {
        if (env->hflags & HF_GUEST_MASK) {
            cpu_vmexit(env, SVM_EXIT_SHUTDOWN, 0, retaddr); /* does not return */
        }

        qemu_log_mask(CPU_LOG_RESET, "Triple fault\n");

        qemu_system_reset_request(SHUTDOWN_CAUSE_GUEST_RESET);
        return EXCP_HLT;
    }
#endif

    if ((first_contributory && second_contributory)
        || (env->old_exception == EXCP0E_PAGE &&
            (second_contributory || (intno == EXCP0E_PAGE)))) {
        intno = EXCP08_DBLE;
        *error_code = 0;
    }

    if (second_contributory || (intno == EXCP0E_PAGE) ||
        (intno == EXCP08_DBLE)) {
        env->old_exception = intno;
    }

    return intno;
}

/*
 * PLAN 04 §2.5: "**Raises**: `plugin_deliver_raise` under `plugin_spec_mode`
 * delivers the `after` with `raise` and then **continues at `pc + len`**"
 * A raise of a wrong-path session is told and not taken.  No intercept
 * sends it to a host, no exception raised before it makes it a double fault
 * and no third one resets the machine: each is the fault it is.
 * PLAN 04 §2.5: "no signal is queued (`cpu_loop_exit_sigsegv/sigbus` and
 * `host_sigbus_handler` leave by the session's landing pad), no handler is
 * entered, no triple fault."
 * An instruction's own trap (INT n, INT3, INTO, UD2) performs nothing of
 * its delivery and leaves the PC where the trap would have gone
 * (x86_spec_redirect()); a gate that refuses it makes it the fault the gate
 * raises.  The delivery of a software interrupt is its instruction's own
 * work, and what it reads of the gate is told as on the correct path; any
 * other delivery is told nothing of.
 * PLAN 04 §5: "port I/O, `cr8`, APIC MSRs, MTRR/MCE, `SYSCALL/SYSENTER`
 * redirect, `raise_interrupt2` report"
 */
static G_NORETURN void spec_raise(CPUX86State *env, int intno, int is_int,
                                  int error_code, int next_eip_addend,
                                  uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);

    cpu_restore_state(cs, retaddr);
    cs->exception_index = intno;
    env->error_code = error_code;
    env->exception_is_int = is_int;
    env->exception_next_eip = env->eip + next_eip_addend;
    env->exception_mem = NULL;
    if (plugin_trap_owed(cs) &&
        cs->cc->tcg_ops->exception_class(cs) == RAISE_TRAP) {
        if (!is_int) {
            qemu_plugin_mem_hold(cs);
        }
        x86_spec_redirect(env, is_int ? X86_VECTOR_SOFT | intno : intno, 0);
    }
    cpu_loop_exit(cs);
}

/*
 * Signal an interruption. It is executed in the main CPU loop.
 * is_int is TRUE if coming from the int instruction. next_eip is the
 * env->eip value AFTER the interrupt instruction. It is only relevant if
 * is_int is TRUE.
 */
static G_NORETURN
void raise_interrupt2(CPUX86State *env, int intno,
                      int is_int, int error_code,
                      int next_eip_addend,
                      uintptr_t retaddr)
{
    CPUState *cs = env_cpu(env);

    if (x86_spec_mode(env)) {
        spec_raise(env, intno, is_int, error_code, next_eip_addend, retaddr);
    }
    if (!is_int) {
        cpu_svm_check_intercept_param(env, SVM_EXIT_EXCP_BASE + intno,
                                      error_code, retaddr);
        intno = check_exception(env, intno, &error_code, retaddr);
    } else {
        cpu_svm_check_intercept_param(env, SVM_EXIT_SWINT, 0, retaddr);
    }

    cs->exception_index = intno;
    env->error_code = error_code;
    env->exception_is_int = is_int;
    env->exception_next_eip = env->eip + next_eip_addend;
    /*
     * INT n's delivery is the instruction's own work, as a far call's is;
     * a fault's is not the faulting instruction's.
     * PLAN 02a §2: "**Each memory access as it happens**: address, size,
     * direction, and the value moved"
     */
    env->exception_mem = is_int ? qemu_plugin_mem_hold(cs) : NULL;
    cpu_loop_exit_restore(cs, retaddr);
}

/* shortcuts to generate exceptions */

G_NORETURN void raise_interrupt(CPUX86State *env, int intno, int next_eip_addend)
{
    raise_interrupt2(env, intno, 1, 0, next_eip_addend, 0);
}

G_NORETURN void raise_exception_err(CPUX86State *env, int exception_index,
                                    int error_code)
{
    raise_interrupt2(env, exception_index, 0, error_code, 0, 0);
}

G_NORETURN void raise_exception_err_ra(CPUX86State *env, int exception_index,
                                       int error_code, uintptr_t retaddr)
{
    raise_interrupt2(env, exception_index, 0, error_code, 0, retaddr);
}

G_NORETURN void raise_exception(CPUX86State *env, int exception_index)
{
    raise_interrupt2(env, exception_index, 0, 0, 0, 0);
}

G_NORETURN void raise_exception_ra(CPUX86State *env, int exception_index,
                                   uintptr_t retaddr)
{
    raise_interrupt2(env, exception_index, 0, 0, 0, retaddr);
}

/*
 * PLAN 02a §3: "**Synchronous exception entry**, with its kind (re-executing
 * fault or advance-past trap) and the PC it will resume at"
 */
G_NORETURN void raise_debug_exception_ra(CPUX86State *env, bool is_trap,
                                         uintptr_t retaddr)
{
    env->exception_is_trap = is_trap;
    raise_exception_ra(env, EXCP01_DB, retaddr);
}

G_NORETURN void helper_icebp(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);

    do_end_instruction(env);

    /*
     * INT1 aka ICEBP generates a trap-like #DB, but it is pretty special.
     *
     * "Although the ICEBP instruction dispatches through IDT vector 1,
     * that event is not interceptable by means of the #DB exception
     * intercept".  Instead there is a separate fault-like ICEBP intercept.
     */
    cs->exception_index = EXCP01_DB;
    env->exception_is_trap = true;
    env->error_code = 0;
    env->exception_is_int = 0;
    env->exception_next_eip = env->eip;
    /*
     * PLAN 04 §2.5: "**Syscall and exception-return instructions**: each
     * target's helper, under `plugin_spec_mode`, performs nothing and sets
     * the PC to `TCGCPUOps::syscall_vector(cpu, insn)`"
     * The INT1 of a wrong-path session enters no handler.
     */
    if (x86_spec_mode(env)) {
        x86_spec_redirect(env, EXCP01_DB, 0);
        cpu_loop_exit(cs);
    }
    /*
     * Its delivery is the instruction's, as INT n's is (raise_interrupt2()).
     * PLAN 02a §2: "**Each memory access as it happens**: address, size,
     * direction, and the value moved"
     */
    env->exception_mem = qemu_plugin_mem_hold(cs);
    cpu_loop_exit(cs);
}

G_NORETURN void handle_unaligned_access(CPUX86State *env, vaddr vaddr,
                                        MMUAccessType access_type,
                                        uintptr_t retaddr)
{
    /*
     * Unaligned accesses are currently only triggered by SSE/AVX
     * instructions that impose alignment requirements on memory
     * operands. These instructions raise #GP(0) upon accessing an
     * unaligned address.
     */
    raise_exception_ra(env, EXCP0D_GPF, retaddr);
}
