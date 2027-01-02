/*
 *  emulator main execution loop
 *
 *  Copyright (c) 2003-2005 Fabrice Bellard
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
#include "exec/log.h"
#include "system/tcg.h"
#include "qemu/plugin.h"
#include "internal-common.h"

bool tcg_allowed;

bool tcg_cflags_has(CPUState *cpu, uint32_t flags)
{
    return cpu->tcg_cflags & flags;
}

void tcg_cflags_set(CPUState *cpu, uint32_t flags)
{
    cpu->tcg_cflags |= flags;
}

/*
 * PLAN 04 §2.7: "`tcg_cflags_set_pcrel` withholds `CF_PCREL` while a plugin
 * is loaded so a block's identity carries its virtual PC"
 */
void tcg_cflags_set_pcrel(CPUState *cpu)
{
    if (!qemu_plugin_loaded()) {
        tcg_cflags_set(cpu, CF_PCREL);
    }
}

#ifdef CONFIG_PLUGIN
/*
 * PLAN 04 §2.6: "one counter per process (shared by its threads under
 * `clone_lock`), strictly increasing, advancing on every read"
 * The counter is the emulator process's one object: a thread shares it
 * from its creation, and a read moves it on by one stride and returns it.
 * PLAN 02a §5: "the guest-visible clocks and counters stand
 * still, no deadline is evaluated or delivered inside it"
 * A session's read returns the counter where it stands, so that the
 * excursion leaves it as it found it.
 */
#define PLUGIN_USER_TICK_STRIDE 1000

uint64_t cpu_plugin_user_det_ticks(CPUState *cpu)
{
    static uint64_t ticks;

    if (cpu->plugin_spec_mode) {
        return qatomic_read(&ticks);
    }
    return qatomic_add_fetch(&ticks, PLUGIN_USER_TICK_STRIDE);
}
#endif

uint32_t curr_cflags(CPUState *cpu)
{
    uint32_t cflags = cpu->tcg_cflags;

    /*
     * Record gdb single-step.  We should be exiting the TB by raising
     * EXCP_DEBUG, but to simplify other tests, disable chaining too.
     *
     * For singlestep and -d nochain, suppress goto_tb so that
     * we can log -d cpu,exec after every TB.
     */
    if (unlikely(cpu->singlestep_enabled)) {
        cflags |= CF_NO_GOTO_TB | CF_NO_GOTO_PTR | CF_SINGLE_STEP | 1;
    } else if (qatomic_read(&one_insn_per_tb)) {
        cflags |= CF_NO_GOTO_TB | 1;
    } else if (qemu_loglevel_mask(CPU_LOG_TB_NOCHAIN)) {
        cflags |= CF_NO_GOTO_TB;
    }

#ifdef CONFIG_PLUGIN
    /*
     * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
     * return."
     * A quiet vCPU runs the quiet form of a block.  The form is read off
     * the vCPU where a block is looked up, so nothing is kept in step with
     * it.  Under `-icount` a block is made again for its I/O by a count of
     * its own (cpu_io_recompile()), and there is the one form.
     */
    if (cpu->plugin_after_quiet && !(cflags & CF_USE_ICOUNT)) {
        cflags |= CF_PLUGIN_QUIET;
    }
#endif

    return cflags;
}

/* exit the current TB, but without causing any exception to be raised */
void cpu_loop_exit_noexc(CPUState *cpu)
{
    cpu->exception_index = -1;
    cpu_loop_exit(cpu);
}

void cpu_loop_exit(CPUState *cpu)
{
    /* Undo the setting in cpu_tb_exec.  */
    cpu->neg.can_do_io = true;
    /* Undo any setting in generated code.  */
    qemu_plugin_disable_mem_helpers(cpu);
    siglongjmp(cpu->jmp_env, 1);
}

void cpu_loop_exit_restore(CPUState *cpu, uintptr_t pc)
{
    if (pc) {
        cpu_restore_state(cpu, pc);
    }
    cpu_loop_exit(cpu);
}

void cpu_loop_exit_atomic(CPUState *cpu, uintptr_t pc)
{
    /* Prevent looping if already executing in a serial context. */
    g_assert(!cpu_in_serial_context(cpu));
    cpu->exception_index = EXCP_ATOMIC;
    cpu_loop_exit_restore(cpu, pc);
}
