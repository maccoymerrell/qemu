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
#include "qemu/qemu-print.h"
#include "qapi/error.h"
#include "qapi/type-helpers.h"
#include "hw/core/cpu.h"
#include "accel/tcg/cpu-ops.h"
#include "trace.h"
#include "disas/disas.h"
#include "exec/cpu-common.h"
#include "exec/page-protection.h"
#include "exec/translation-block.h"
#include "tcg/tcg.h"
#include "qemu/atomic.h"
#include "qemu/rcu.h"
#include "exec/log.h"
#include "qemu/main-loop.h"
#include "exec/cpu-all.h"
#include "system/cpu-timers.h"
#include "exec/replay-core.h"
#include "system/tcg.h"
#include "exec/helper-proto-common.h"
/*
 * PLAN 04 §2.2: "every declared register whose value differs from a
 * snapshot taken before `do_syscall`"
 * The declared register file, for the walk of it.
 */
#include "exec/insn-facts.h"
#include "tb-jmp-cache.h"
#include "tb-hash.h"
#include "tb-context.h"
#include "tb-internal.h"
#include "internal-common.h"
#include "internal-target.h"

/* -icount align implementation. */

typedef struct SyncClocks {
    int64_t diff_clk;
    int64_t last_cpu_icount;
    int64_t realtime_clock;
} SyncClocks;

#if !defined(CONFIG_USER_ONLY)
/* Allow the guest to have a max 3ms advance.
 * The difference between the 2 clocks could therefore
 * oscillate around 0.
 */
#define VM_CLOCK_ADVANCE 3000000
#define THRESHOLD_REDUCE 1.5
#define MAX_DELAY_PRINT_RATE 2000000000LL
#define MAX_NB_PRINTS 100

int64_t max_delay;
int64_t max_advance;

static void align_clocks(SyncClocks *sc, CPUState *cpu)
{
    int64_t cpu_icount;

    if (!icount_align_option) {
        return;
    }

    cpu_icount = cpu->icount_extra + cpu->neg.icount_decr.u16.low;
    sc->diff_clk += icount_to_ns(sc->last_cpu_icount - cpu_icount);
    sc->last_cpu_icount = cpu_icount;

    if (sc->diff_clk > VM_CLOCK_ADVANCE) {
#ifndef _WIN32
        struct timespec sleep_delay, rem_delay;
        sleep_delay.tv_sec = sc->diff_clk / 1000000000LL;
        sleep_delay.tv_nsec = sc->diff_clk % 1000000000LL;
        if (nanosleep(&sleep_delay, &rem_delay) < 0) {
            sc->diff_clk = rem_delay.tv_sec * 1000000000LL + rem_delay.tv_nsec;
        } else {
            sc->diff_clk = 0;
        }
#else
        Sleep(sc->diff_clk / SCALE_MS);
        sc->diff_clk = 0;
#endif
    }
}

static void print_delay(const SyncClocks *sc)
{
    static float threshold_delay;
    static int64_t last_realtime_clock;
    static int nb_prints;

    if (icount_align_option &&
        sc->realtime_clock - last_realtime_clock >= MAX_DELAY_PRINT_RATE &&
        nb_prints < MAX_NB_PRINTS) {
        if ((-sc->diff_clk / (float)1000000000LL > threshold_delay) ||
            (-sc->diff_clk / (float)1000000000LL <
             (threshold_delay - THRESHOLD_REDUCE))) {
            threshold_delay = (-sc->diff_clk / 1000000000LL) + 1;
            qemu_printf("Warning: The guest is now late by %.1f to %.1f seconds\n",
                        threshold_delay - 1,
                        threshold_delay);
            nb_prints++;
            last_realtime_clock = sc->realtime_clock;
        }
    }
}

static void init_delay_params(SyncClocks *sc, CPUState *cpu)
{
    if (!icount_align_option) {
        return;
    }
    sc->realtime_clock = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL_RT);
    sc->diff_clk = qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) - sc->realtime_clock;
    sc->last_cpu_icount
        = cpu->icount_extra + cpu->neg.icount_decr.u16.low;
    if (sc->diff_clk < max_delay) {
        max_delay = sc->diff_clk;
    }
    if (sc->diff_clk > max_advance) {
        max_advance = sc->diff_clk;
    }

    /* Print every 2s max if the guest is late. We limit the number
       of printed messages to NB_PRINT_MAX(currently 100) */
    print_delay(sc);
}
#else
static void align_clocks(SyncClocks *sc, const CPUState *cpu)
{
}

static void init_delay_params(SyncClocks *sc, const CPUState *cpu)
{
}
#endif /* CONFIG USER ONLY */

struct tb_desc {
    vaddr pc;
    uint64_t cs_base;
    CPUArchState *env;
    tb_page_addr_t page_addr0;
    uint32_t flags;
    uint32_t cflags;
};

static bool tb_lookup_cmp(const void *p, const void *d)
{
    const TranslationBlock *tb = p;
    const struct tb_desc *desc = d;

    if ((tb_cflags(tb) & CF_PCREL || tb->pc == desc->pc) &&
        tb_page_addr0(tb) == desc->page_addr0 &&
        tb->cs_base == desc->cs_base &&
        tb->flags == desc->flags &&
        tb_cflags(tb) == desc->cflags) {
        /* check next page if needed */
        tb_page_addr_t tb_phys_page1 = tb_page_addr1(tb);
        if (tb_phys_page1 == -1) {
            return true;
        } else {
            tb_page_addr_t phys_page1;
            vaddr virt_page1;

            /*
             * We know that the first page matched, and an otherwise valid TB
             * encountered an incomplete instruction at the end of that page,
             * therefore we know that generating a new TB from the current PC
             * must also require reading from the next page -- even if the
             * second pages do not match, and therefore the resulting insn
             * is different for the new TB.  Therefore any exception raised
             * here by the faulting lookup is not premature.
             */
            virt_page1 = TARGET_PAGE_ALIGN(desc->pc);
            phys_page1 = get_page_addr_code(desc->env, virt_page1);
            if (tb_phys_page1 == phys_page1) {
                return true;
            }
        }
    }
    return false;
}

static TranslationBlock *tb_htable_lookup(CPUState *cpu, vaddr pc,
                                          uint64_t cs_base, uint32_t flags,
                                          uint32_t cflags)
{
    tb_page_addr_t phys_pc;
    struct tb_desc desc;
    uint32_t h;

    desc.env = cpu_env(cpu);
    desc.cs_base = cs_base;
    desc.flags = flags;
    desc.cflags = cflags;
    desc.pc = pc;
    phys_pc = get_page_addr_code(desc.env, pc);
    if (phys_pc == -1) {
        return NULL;
    }
    desc.page_addr0 = phys_pc;
    h = tb_hash_func(phys_pc, (cflags & CF_PCREL ? 0 : pc),
                     flags, cs_base, cflags);
    return qht_lookup_custom(&tb_ctx.htable, &desc, h, tb_lookup_cmp);
}

/**
 * tb_lookup:
 * @cpu: CPU that will execute the returned translation block
 * @pc: guest PC
 * @cs_base: arch-specific value associated with translation block
 * @flags: arch-specific translation block flags
 * @cflags: CF_* flags
 *
 * Look up a translation block inside the QHT using @pc, @cs_base, @flags and
 * @cflags. Uses @cpu's tb_jmp_cache. Might cause an exception, so have a
 * longjmp destination ready.
 *
 * Returns: an existing translation block or NULL.
 */
static inline TranslationBlock *tb_lookup(CPUState *cpu, vaddr pc,
                                          uint64_t cs_base, uint32_t flags,
                                          uint32_t cflags)
{
    TranslationBlock *tb;
    CPUJumpCache *jc;
    uint32_t hash;

    /* we should never be trying to look up an INVALID tb */
    tcg_debug_assert(!(cflags & CF_INVALID));

    hash = tb_jmp_cache_hash_func(pc);
    jc = cpu->tb_jmp_cache;

    tb = qatomic_read(&jc->array[hash].tb);
    if (likely(tb &&
               jc->array[hash].pc == pc &&
               tb->cs_base == cs_base &&
               tb->flags == flags &&
               tb_cflags(tb) == cflags)) {
        goto hit;
    }

    tb = tb_htable_lookup(cpu, pc, cs_base, flags, cflags);
    if (tb == NULL) {
        return NULL;
    }

    jc->array[hash].pc = pc;
    qatomic_set(&jc->array[hash].tb, tb);

hit:
    /*
     * As long as tb is not NULL, the contents are consistent.  Therefore,
     * the virtual PC has to match for non-CF_PCREL translations.
     */
    assert((tb_cflags(tb) & CF_PCREL) || tb->pc == pc);
    return tb;
}

static void log_cpu_exec(vaddr pc, CPUState *cpu,
                         const TranslationBlock *tb)
{
    if (qemu_log_in_addr_range(pc)) {
        qemu_log_mask(CPU_LOG_EXEC,
                      "Trace %d: %p [%08" PRIx64
                      "/%016" VADDR_PRIx "/%08x/%08x] %s\n",
                      cpu->cpu_index, tb->tc.ptr, tb->cs_base, pc,
                      tb->flags, tb->cflags, lookup_symbol(pc));

        if (qemu_loglevel_mask(CPU_LOG_TB_CPU)) {
            FILE *logfile = qemu_log_trylock();
            if (logfile) {
                int flags = 0;

                if (qemu_loglevel_mask(CPU_LOG_TB_FPU)) {
                    flags |= CPU_DUMP_FPU;
                }
#if defined(TARGET_I386)
                flags |= CPU_DUMP_CCOP;
#endif
                if (qemu_loglevel_mask(CPU_LOG_TB_VPU)) {
                    flags |= CPU_DUMP_VPU;
                }
                cpu_dump_state(cpu, logfile, flags);
                qemu_log_unlock(logfile);
            }
        }
    }
}

/*
 * Whether a block that begins at @pc may reach a breakpoint at @bp.  One on
 * @pc's page it may.  Where sequences are registered a block goes on through
 * one that lies across its page's end, to the page behind and no further, so
 * there one on that page counts as well: the breakpoint is the guest's event
 * and is taken where the machine takes it.
 * PLAN 03 §P7: "a translation block never ends inside a registered byte
 * pattern"
 */
static bool breakpoint_in_reach(vaddr pc, vaddr bp)
{
    vaddr page = pc & TARGET_PAGE_MASK;

    bp &= TARGET_PAGE_MASK;
#ifdef CONFIG_PLUGIN
    if (bp == page + TARGET_PAGE_SIZE && plugin_nosplit_sequences(NULL, NULL)) {
        return true;
    }
#endif
    return bp == page;
}

static bool check_for_breakpoints_slow(CPUState *cpu, vaddr pc,
                                       uint32_t *cflags)
{
    CPUBreakpoint *bp;
    bool match_page = false;

    /*
     * Singlestep overrides breakpoints.
     * This requirement is visible in the record-replay tests, where
     * we would fail to make forward progress in reverse-continue.
     *
     * TODO: gdb singlestep should only override gdb breakpoints,
     * so that one could (gdb) singlestep into the guest kernel's
     * architectural breakpoint handler.
     */
    if (cpu->singlestep_enabled) {
        return false;
    }

    QTAILQ_FOREACH(bp, &cpu->breakpoints, entry) {
        /*
         * If we have an exact pc match, trigger the breakpoint.
         * Otherwise, note matches within the page.
         */
        if (pc == bp->pc) {
            bool match_bp = false;

            if (bp->flags & BP_GDB) {
                match_bp = true;
            } else if (bp->flags & BP_CPU) {
#ifdef CONFIG_USER_ONLY
                g_assert_not_reached();
#else
                const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
                assert(tcg_ops->debug_check_breakpoint);
                match_bp = tcg_ops->debug_check_breakpoint(cpu);
#endif
            }

            if (match_bp) {
                cpu->exception_index = EXCP_DEBUG;
                return true;
            }
        } else if (breakpoint_in_reach(pc, bp->pc)) {
            /*
             * PLAN 02a §10: "Fabricate, drop, reorder or re-phase an event,
             * on either path (02 §4, §7.1)."
             */
            match_page = true;
        }
    }

    /*
     * Within the same page as a breakpoint, single-step,
     * returning to helper_lookup_tb_ptr after each insn looking
     * for the actual breakpoint.
     *
     * TODO: Perhaps better to record all of the TBs associated
     * with a given virtual page that contains a breakpoint, and
     * then invalidate them when a new overlapping breakpoint is
     * set on the page.  Non-overlapping TBs would not be
     * invalidated, nor would any TB need to be invalidated as
     * breakpoints are removed.
     */
    if (match_page) {
        *cflags = (*cflags & ~CF_COUNT_MASK) | CF_NO_GOTO_TB | CF_BP_PAGE | 1;
    }
    return false;
}

static inline bool check_for_breakpoints(CPUState *cpu, vaddr pc,
                                         uint32_t *cflags)
{
    return unlikely(!QTAILQ_EMPTY(&cpu->breakpoints)) &&
        check_for_breakpoints_slow(cpu, pc, cflags);
}

/**
 * helper_lookup_tb_ptr: quick check for next tb
 * @env: current cpu state
 *
 * Look for an existing TB matching the current cpu state.
 * If found, return the code pointer.  If not found, return
 * the tcg epilogue so that we return into cpu_tb_exec.
 */
const void *HELPER(lookup_tb_ptr)(CPUArchState *env)
{
    CPUState *cpu = env_cpu(env);
    TranslationBlock *tb;
    vaddr pc;
    uint64_t cs_base;
    uint32_t flags, cflags;

    /*
     * By definition we've just finished a TB, so I/O is OK.
     * Avoid the possibility of calling cpu_io_recompile() if
     * a page table walk triggered by tb_lookup() calling
     * probe_access_internal() happens to touch an MMIO device.
     * The next TB, if we chain to it, will clear the flag again.
     */
    cpu->neg.can_do_io = true;
    cpu_get_tb_cpu_state(env, &pc, &cs_base, &flags);

    cflags = curr_cflags(cpu);
    if (check_for_breakpoints(cpu, pc, &cflags)) {
        cpu_loop_exit(cpu);
    }

    tb = tb_lookup(cpu, pc, cs_base, flags, cflags);
    if (tb == NULL) {
        return tcg_code_gen_epilogue;
    }

    if (qemu_loglevel_mask(CPU_LOG_TB_CPU | CPU_LOG_EXEC)) {
        log_cpu_exec(pc, cpu, tb);
    }

    return tb->tc.ptr;
}

/* Return the current PC from CPU, which may be cached in TB. */
static vaddr log_pc(CPUState *cpu, const TranslationBlock *tb)
{
    if (tb_cflags(tb) & CF_PCREL) {
        return cpu->cc->get_pc(cpu);
    } else {
        return tb->pc;
    }
}

/* Execute a TB, and fix up the CPU state afterwards if necessary */
/*
 * Disable CFI checks.
 * TCG creates binary blobs at runtime, with the transformed code.
 * A TB is a blob of binary code, created at runtime and called with an
 * indirect function call. Since such function did not exist at compile time,
 * the CFI runtime has no way to verify its signature and would fail.
 * TCG is not considered a security-sensitive part of QEMU so this does not
 * affect the impact of CFI in environment with high security requirements
 */
static inline TranslationBlock * QEMU_DISABLE_CFI
cpu_tb_exec(CPUState *cpu, TranslationBlock *itb, int *tb_exit)
{
    uintptr_t ret;
    TranslationBlock *last_tb;
    const void *tb_ptr = itb->tc.ptr;

    if (qemu_loglevel_mask(CPU_LOG_TB_CPU | CPU_LOG_EXEC)) {
        log_cpu_exec(log_pc(cpu, itb), cpu, itb);
    }

    qemu_thread_jit_execute();
    ret = tcg_qemu_tb_exec(cpu_env(cpu), tb_ptr);
    /* PLAN 02 §7.2: "Guest time keeps progressing for every vCPU." */
    cpu_plugin_vclock_block_leave(cpu);
    cpu->neg.can_do_io = true;
    qemu_plugin_disable_mem_helpers(cpu);
    /*
     * TODO: Delay swapping back to the read-write region of the TB
     * until we actually need to modify the TB.  The read-only copy,
     * coming from the rx region, shares the same host TLB entry as
     * the code that executed the exit_tb opcode that arrived here.
     * If we insist on touching both the RX and the RW pages, we
     * double the host TLB pressure.
     */
    last_tb = tcg_splitwx_to_rw((void *)(ret & ~TB_EXIT_MASK));
    *tb_exit = ret & TB_EXIT_MASK;

    trace_exec_tb_exit(last_tb, *tb_exit);

    if (*tb_exit > TB_EXIT_IDX1) {
        /* We didn't start executing this TB (eg because the instruction
         * counter hit zero); we must restore the guest PC to the address
         * of the start of the TB.
         */
        CPUClass *cc = cpu->cc;
        const TCGCPUOps *tcg_ops = cc->tcg_ops;

        if (tcg_ops->synchronize_from_tb) {
            tcg_ops->synchronize_from_tb(cpu, last_tb);
        } else {
            tcg_debug_assert(!(tb_cflags(last_tb) & CF_PCREL));
            assert(cc->set_pc);
            cc->set_pc(cpu, last_tb->pc);
        }
        if (qemu_loglevel_mask(CPU_LOG_EXEC)) {
            vaddr pc = log_pc(cpu, last_tb);
            if (qemu_log_in_addr_range(pc)) {
                qemu_log("Stopped execution of TB chain before %p [%016"
                         VADDR_PRIx "] %s\n",
                         last_tb->tc.ptr, pc, lookup_symbol(pc));
            }
        }
    }

    /*
     * If gdb single-step, and we haven't raised another exception,
     * raise a debug exception.  Single-step with another exception
     * is handled in cpu_handle_exception.
     */
    if (unlikely(cpu->singlestep_enabled) && cpu->exception_index == -1) {
        cpu->exception_index = EXCP_DEBUG;
        cpu_loop_exit(cpu);
    }

    return last_tb;
}


static void cpu_exec_enter(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

    if (tcg_ops->cpu_exec_enter) {
        tcg_ops->cpu_exec_enter(cpu);
    }
}

static void cpu_exec_exit(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

    if (tcg_ops->cpu_exec_exit) {
        tcg_ops->cpu_exec_exit(cpu);
    }
}

static void cpu_exec_longjmp_cleanup(CPUState *cpu)
{
    /* Non-buggy compilers preserve this; assert the correct value. */
    g_assert(cpu == current_cpu);

#ifdef CONFIG_USER_ONLY
    clear_helper_retaddr();
    if (have_mmap_lock()) {
        mmap_unlock();
    }
#else
    /*
     * For softmmu, a tlb_fill fault during translation will land here,
     * and we need to release any page locks held.  In system mode we
     * have one tcg_ctx per thread, so we know it was this cpu doing
     * the translation.
     *
     * Alternative 1: Install a cleanup to be called via an exception
     * handling safe longjmp.  It seems plausible that all our hosts
     * support such a thing.  We'd have to properly register unwind info
     * for the JIT for EH, rather that just for GDB.
     *
     * Alternative 2: Set and restore cpu->jmp_env in tb_gen_code to
     * capture the cpu_loop_exit longjmp, perform the cleanup, and
     * jump again to arrive here.
     */
    if (tcg_ctx->gen_tb) {
        tb_unlock_pages(tcg_ctx->gen_tb);
        tcg_ctx->gen_tb = NULL;
    }
#endif
    if (bql_locked()) {
        bql_unlock();
    }
    assert_no_pages_locked();
    /* PLAN 04 §1.2: "raise delivery into the pending `after`;" */
    plugin_deliver_raise(cpu);
    /* PLAN 02 §7.2: "Guest time keeps progressing for every vCPU." */
    cpu_plugin_vclock_block_leave(cpu);
}

#ifdef CONFIG_PLUGIN
/*
 * PLAN 02a §6: "the virtual clock stands still while the plugin runs
 * between two guest instructions"
 * A dispatch made inside another holds the clock no longer than the outer
 * one does, so the depth is the vCPU's and the clock is asked by the
 * outermost dispatch alone.  The hold of the vCPU's delivered code, the level
 * under it where there is one (helper_plugin_turn()), is no dispatch's:
 * another vCPU's turn lifts it, and no turn may run the clock under a
 * dispatch or the session inside one.  There is nothing to hold where time
 * is the count of instructions retired.
 * PLAN 04 §2.6: "under `-icount` guest time is a function of retired
 * instructions"
 */
void cpu_plugin_vclock_pause(CPUState *cpu)
{
#ifndef CONFIG_USER_ONLY
    if (cpu->plugin_vclock_depth++ == cpu->plugin_vclock_block &&
        !icount_enabled()) {
        cpu_ticks_plugin_freeze();
    }
#endif
}

/*
 * PLAN 04 §2.6: "`TCGCPUOps::spec_clock_resync(cpu)`, run at every thaw of
 * either freeze, idempotent"
 * A dispatch that ends inside delivered code leaves the clock to that code's
 * hold (helper_plugin_turn()) and reconciles as any other does.
 */
void cpu_plugin_vclock_resume(CPUState *cpu)
{
#ifndef CONFIG_USER_ONLY
    const TCGCPUOps *ops = cpu->cc->tcg_ops;

    g_assert(cpu->plugin_vclock_depth > cpu->plugin_vclock_block);
    if (--cpu->plugin_vclock_depth > cpu->plugin_vclock_block ||
        icount_enabled()) {
        return;
    }
    cpu_ticks_plugin_thaw();
    if (ops->spec_clock_resync) {
        ops->spec_clock_resync(cpu);
    }
#endif
}

/*
 * PLAN 02 §7.2: "Guest time keeps progressing for every vCPU."
 * The hold of a vCPU's delivered code ends where the vCPU leaves translated
 * code, by a block's return or at a raise's landing: what the loop does
 * between blocks is timed as it is with no plugin, and no vCPU waits, halts
 * or idles holding the clock.  Inside a dispatch the code left is a
 * session's, within the block whose hold it is.
 */
void cpu_plugin_vclock_block_leave(CPUState *cpu)
{
#ifndef CONFIG_USER_ONLY
    const TCGCPUOps *ops = cpu->cc->tcg_ops;

    if (!cpu->plugin_vclock_block || cpu->plugin_vclock_depth != 1) {
        return;
    }
    cpu->plugin_vclock_block = false;
    cpu->plugin_vclock_depth = 0;
    cpu_ticks_plugin_block(false);
    if (ops->spec_clock_resync) {
        ops->spec_clock_resync(cpu);
    }
#endif
}

/*
 * PLAN 04 §2.6: "the instrumentation's wall time never reaches the guest
 * clock"
 * The entry of a block whose instructions are delivered, on a vCPU that has
 * every instruction delivered or holds the clock yet from such a block
 * (gen_clock_turn()).  The first such block takes the hold; each later one
 * lets the clock run for the length of the turn, which is what the guest's
 * clock is charged for the block; one entered at any other level lets the
 * hold go.  A session's blocks are inside a dispatch, whose hold stands.
 * PLAN 04 §2.6: "under `-icount` guest time is a function of retired
 * instructions"
 */
void HELPER(plugin_turn)(CPUArchState *env)
{
#ifndef CONFIG_USER_ONLY
    CPUState *cpu = env_cpu(env);
    const TCGCPUOps *ops = cpu->cc->tcg_ops;

    if (cpu->plugin_vclock_depth != cpu->plugin_vclock_block ||
        icount_enabled()) {
        return;
    }
    if (cpu->plugin_after_level != QEMU_PLUGIN_AFTER_ALL) {
        cpu_plugin_vclock_block_leave(cpu);
    } else if (!cpu->plugin_vclock_block) {
        cpu->plugin_vclock_block = true;
        cpu->plugin_vclock_depth = 1;
        cpu_ticks_plugin_block(true);
    } else {
        cpu_ticks_plugin_turn();
        if (ops->spec_clock_resync) {
            ops->spec_clock_resync(cpu);
        }
    }
#endif
}

/*
 * PLAN 04 §2.2: "instrumented emulator sees the same shape, which is what
 * 02 §8.2 requires"
 * A vCPU found loud ahead of a run of instructions that a block's quiet form
 * leaves untested (gen_leave_if_loud()) leaves the block there, with nothing
 * of the run done.  Its state is put at the run's first instruction, as at
 * an instruction that faults, and the loop is asked for the loud form of the
 * @left instructions the block has yet to run; a whole block of
 * TCG_MAX_INSNS is asked for as a count of none is.  That form is entered
 * already (CF_PLUGIN_ENTERED): the block was counted, and the callbacks of
 * its entry made, where the vCPU entered it, and a slice took the block's
 * whole count there (a block that makes no check counts nothing,
 * tb_counts_slice()).  The loop takes no interrupt ahead of a block asked
 * for with CF_NOIRQ, so the two parts are the one block the entry counted;
 * and the form chains to no block, so the loop has its end
 * (plugin_entered_rest()).  The call returns and the translated code leaves
 * by an exit of its own: nothing is raised.
 */
void HELPER(plugin_loud)(CPUArchState *env, uint32_t left)
{
    CPUState *cpu = env_cpu(env);

    cpu_restore_state(cpu, GETPC());
    cpu->cflags_next_tb = (curr_cflags(cpu) & ~CF_COUNT_MASK) |
                          CF_PLUGIN_ENTERED | CF_NOIRQ | CF_NO_GOTO_TB |
                          CF_NO_GOTO_PTR | (left & CF_COUNT_MASK);
}

/*
 * Of @n changed registers, those @rec does not state as destinations, moved
 * to the front of the two arrays: how many.  A register is its place in env
 * and, where it has a reader, the reader and the number the reader knows it
 * by (one env keeps at no one place has no place of its own).  A destination
 * whose value cannot be read (no bytes delivered) is no register of the file.
 * PLAN 04 §2.2: "every declared register whose value differs from a snapshot
 * taken before `do_syscall`"
 */
static unsigned int plugin_unstated(const struct qemu_plugin_after *rec,
                                    CPUArchState *env, RegRef *regs,
                                    uint8_t (*values)[QEMU_PLUGIN_VALUE_MAX],
                                    unsigned int n)
{
    unsigned int kept = 0;

    for (unsigned int i = 0; i < n; i++) {
        InsnFactsRegBytes *bytes;
        InsnFactsRegRead *read;
        bool stated = false;
        intptr_t offset;
        uint16_t width;

        insn_facts_reg_place(&regs[i], env, &offset, &width, &read, &bytes);
        for (unsigned int d = 0; d < rec->n_dst; d++) {
            const struct qemu_plugin_after_dst *dst = &rec->dst[d];

            stated |= dst->len && dst->offset == offset && dst->read == read &&
                      (!read || dst->arch_id == regs[i].arch_id);
        }
        if (!stated) {
            regs[kept] = regs[i];
            memmove(values[kept], values[i], sizeof(values[0]));
            kept++;
        }
    }
    return kept;
}

/*
 * PLAN 04 §2.2: "every declared register whose value differs from a snapshot
 * taken before `do_syscall` (taken only when a plugin `after` is armed)"
 * A call that began (plugin_syscall_begins()) is complete where its
 * instruction is delivered, whichever way that comes about: the host's
 * service of a system call ends in plugin_syscall_completed(), and a call
 * the emulator serves itself (semihosting, PSCI) in the delivery that
 * follows it.  The registers the call changed that @rec does not state go
 * into @exec, in two arrays that are the caller's to free; the snapshot is
 * taken back whether or not the instruction retired.
 */
static void plugin_call_changed(CPUState *cpu,
                                const struct qemu_plugin_after *rec,
                                InsnExec *exec, RegRef **changed,
                                uint8_t (**values)[QEMU_PLUGIN_VALUE_MAX])
{
    unsigned int n;

    *changed = NULL;
    *values = NULL;
    if (!cpu->plugin_syscall_before) {
        return;
    }
    n = plugin_regfile_diff(cpu, cpu->plugin_syscall_before, changed, values);
    cpu->plugin_syscall_before = NULL;
    if (!exec->raised) {
        exec->n_changed = plugin_unstated(rec, cpu_env(cpu), *changed,
                                          *values, n);
        exec->changed = *changed;
        exec->changed_values = *values;
    }
}

/*
 * PLAN 03 §P2: "fired after every instruction including a block's last"
 * Whether the delivery in flight is owed at any level: what the vCPU owes
 * (@plugin_after_owed: the instruction before did not retire, or something
 * that precedes this one waits to be told); it did not retire itself; it is
 * a system call whose registers are held; or the plugin marked it.
 */
static bool plugin_after_owed(CPUState *cpu, const InsnExec *exec)
{
    return cpu->plugin_after_owed || exec->raised ||
           cpu->plugin_after->mark == QEMU_PLUGIN_AFTER_ALWAYS ||
           cpu->plugin_syscall_before;
}

/*
 * Whether the plugin watches the instruction: it is marked, or it is the
 * delay slot of a branch that is, which carries where the branch went.
 * PLAN 04 §2.2: "the slot on MIPS, and a not-taken branch-likely whose
 * annulled slot is skipped"
 */
static bool plugin_after_watched(CPUState *cpu,
                                 const struct qemu_plugin_after *rec)
{
    bool marked = rec->mark == QEMU_PLUGIN_AFTER_WATCH;
    bool watched = rec->slot ? cpu->plugin_after_slot_watched : marked;

    cpu->plugin_after_slot_watched = rec->slot_follows && marked;
    return watched && cpu->plugin_after_level == QEMU_PLUGIN_AFTER_WATCHED;
}

/*
 * An instruction ends the block it is in where it is the block's terminator
 * with no delay slot to come, or the slot, or its delivery carries where the
 * block went.
 * PLAN 03 §1: "A block runs from its start to and including the first
 * instruction with `kind != NONE` (its **terminator**) and, on MIPS, that
 * terminator's delay slot."
 */
static bool plugin_after_ends_block(const struct qemu_plugin_after *rec,
                                    const InsnExec *exec)
{
    return rec->slot || exec->has_outcome ||
           (rec->kind != KIND_NONE && !rec->slot_follows);
}

/*
 * PLAN 03 §P2: "fired after every instruction including a block's last"
 */
void plugin_after_requiet(CPUState *cpu)
{
    bool owed = cpu->plugin_after_owed || cpu->plugin_syscall_before;
    bool quiet = !owed && cpu->plugin_after_level != QEMU_PLUGIN_AFTER_ALL;

    /*
     * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
     * return."
     * A quiet vCPU runs the blocks' quiet forms (curr_cflags()), and a
     * chain of blocks is of one form (cpu_exec_loop()).  A vCPU that turns
     * quiet asks the chain it is in to end, as a request from outside the
     * vCPU does, and the loop looks the quiet forms up from there.  One
     * that turns loud asks nothing: a quiet form tests ahead of what it
     * leaves untested.
     */
    if (quiet && !cpu->plugin_after_quiet) {
        qatomic_set(&cpu->neg.icount_decr.u16.high, -1);
    }
    cpu->plugin_after_quiet = quiet;
    cpu->plugin_after_quiet_watch =
        !owed && cpu->plugin_after_level == QEMU_PLUGIN_AFTER_EVENTS;
}

/*
 * The vCPU's place after an instruction that retired: the block after one
 * that ended its block begins where it went, with nothing retired in it.
 * PLAN 03 §1: "A **block start** is a PC that execution reaches by a
 * redirect: a branch target, a terminator's fall-through"
 */
static bool plugin_after_placed(CPUState *cpu,
                                const struct qemu_plugin_after *rec,
                                const InsnExec *exec)
{
    if (!plugin_after_ends_block(rec, exec)) {
        return false;
    }
    cpu->plugin_skipped.entered = true;
    cpu->plugin_skipped.block_pc = exec->has_target ? exec->target
                                                    : rec->next_pc;
    cpu->plugin_skipped.n = 0;
    cpu->plugin_skipped.branch = NULL;
    return true;
}

/*
 * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
 * return."
 * The instruction retired with nothing for the plugin to do, and no callback
 * is made.  What is kept is the vCPU's place in its block, which the plugin
 * takes with the next delivery; the translated code keeps it the same way
 * for an instruction it does not call for (plugin_after_inline()).
 * PLAN 02 §0: "its extent follows from its bytes, it is never minted at
 * another length, and it is keyed solely by its start PC"
 */
static void plugin_after_skip(CPUState *cpu,
                              const struct qemu_plugin_after *rec,
                              const InsnExec *exec)
{
    cpu->plugin_after = NULL;
    cpu->plugin_loop_next = rec->next_pc;
    cpu->plugin_iteration = exec->has_iteration && exec->taken ?
                            exec->iteration : 0;
    if (!plugin_after_placed(cpu, rec, exec)) {
        cpu->plugin_skipped.n++;
        cpu->plugin_skipped.branch = rec->slot_follows ? rec->udata : NULL;
    }
}

/*
 * The plugin has the instruction, and with it the vCPU's place up to it:
 * what is skipped from here is counted from it.  One that did not retire
 * moved nothing, and the attempt made again is the plugin's to place.
 */
static void plugin_after_delivered(CPUState *cpu,
                                   const struct qemu_plugin_after *rec,
                                   const InsnExec *exec)
{
    cpu->plugin_after_owed = exec->raised;
    if (!exec->raised && !plugin_after_placed(cpu, rec, exec)) {
        cpu->plugin_skipped.entered = false;
        cpu->plugin_skipped.n = 0;
        cpu->plugin_skipped.branch = NULL;
    }
    plugin_after_requiet(cpu);
}

static void plugin_after_make(CPUState *cpu, InsnExec *exec);

/*
 * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
 * return."
 * The pending `after` is delivered where it is owed, where the vCPU's level
 * has every instruction delivered, and where the plugin watches this one;
 * any other instruction retires with its place kept and no callback.
 */
static void plugin_after_deliver(CPUState *cpu, InsnExec *exec)
{
    const struct qemu_plugin_after *rec = cpu->plugin_after;
    bool watched = plugin_after_watched(cpu, rec);

    if (watched || plugin_after_owed(cpu, exec) ||
        cpu->plugin_after_level == QEMU_PLUGIN_AFTER_ALL) {
        plugin_after_make(cpu, exec);
    } else {
        plugin_after_skip(cpu, rec, exec);
    }
}

/*
 * The delivery of the pending `after`: the destinations' values as the
 * emulator's state holds them now, then the plugin's callback.  The
 * record is cleared first, so nothing delivers the instruction twice.
 * PLAN 04 §2.2: "the current value of `facts->dst[i]` read from `env` at its
 * declared offset,"
 * An instruction that did not retire delivers no value and no lanes.
 * The destinations the instruction states have their values read once a
 * call of its own has written them, as any instruction's; every other
 * declared register the call changed goes beside them.
 * PLAN 02a §6: "the virtual clock stands still while the plugin runs between
 * two guest instructions"
 * The delivery is the instrument's work from its first read to the release
 * of the events the callback drained, and the clock stands still through
 * it, whatever the delivery is made for: a look the plugin takes at a
 * marked instruction costs the guest no more time than a record of one.
 */
static void plugin_after_make(CPUState *cpu, InsnExec *exec)
{
    const struct qemu_plugin_after *rec = cpu->plugin_after;
    const uint8_t *env = (const uint8_t *)cpu_env(cpu);
    uint8_t few[4][QEMU_PLUGIN_VALUE_MAX], few_len[4];
    uint8_t (*values)[QEMU_PLUGIN_VALUE_MAX] = few;
    uint8_t (*call_values)[QEMU_PLUGIN_VALUE_MAX];
    RegRef *call_changed;
    uint8_t *lens = few_len;

    cpu_plugin_vclock_pause(cpu);
    if (rec->n_dst > ARRAY_SIZE(few)) {
        values = g_malloc(rec->n_dst * sizeof(*values));
        lens = g_malloc(rec->n_dst);
    }
    for (unsigned int i = 0; i < rec->n_dst; i++) {
        lens[i] = exec->raised ? 0 : rec->dst[i].len;
        /*
         * A register is delivered as wide as the CPU has it now, which the
         * instruction itself may have changed (a vector length, a mode).
         * PLAN 04 §2.2: "the current value of `facts->dst[i]` read from
         * `env` at its declared offset,"
         */
        if (lens[i] && rec->dst[i].bytes) {
            lens[i] = MIN(lens[i], rec->dst[i].bytes(cpu_env(cpu),
                                                     rec->dst[i].arch_id));
        }
        /*
         * PLAN 04 §2.2: "the read goes through `cpu_compute_eflags`"
         * A register env keeps at no one place is read by its target.
         */
        if (!rec->dst[i].read) {
            memcpy(values[i], env + rec->dst[i].offset, lens[i]);
        } else if (lens[i]) {
            rec->dst[i].read(cpu_env(cpu), rec->dst[i].arch_id, values[i]);
        }
    }
    /*
     * PLAN 03 §P2: "SELFLOOP: which iteration this is (outcome.taken says
     * whether another follows)"
     * A self-loop counts on from its own taken delivery and no other.
     */
    cpu->plugin_loop_next = rec->next_pc;
    cpu->plugin_iteration = exec->has_iteration && exec->taken ?
                            exec->iteration : 0;
    exec->dst_values = values;
    exec->dst_value_len = lens;
    if (rec->n_lane && !exec->raised) {
        exec->lanes = rec->rule ? (const uint64_t *)cpu->plugin_lanes->data
                                : rec->lane;
    }
    plugin_call_changed(cpu, rec, exec, &call_changed, &call_values);
    cpu->plugin_after = NULL;
    rec->cb(cpu->cpu_index, exec, rec->udata);
    plugin_after_delivered(cpu, rec, exec);
    /*
     * PLAN 03 §P3: "drains at the start of every `after` callback, so each
     * event is applied before the facts of the"
     */
    plugin_events_release(cpu);
    if (values != few) {
        g_free(values);
        g_free(lens);
    }
    g_free(call_changed);
    g_free(call_values);
    cpu_plugin_vclock_resume(cpu);
}

/*
 * PLAN 04 §2.2: "`plugin_gen_insn_end`, after the instruction's own ops"
 * An instruction that goes one of two ways and ends here went on to the
 * next instruction, not taken: a conditional trap that did not fire, a MIPS
 * compact branch that fell through.  A branch whose delay slot follows has
 * not gone yet: where it goes is told at the exit after the slot.
 * PLAN 02 §2: "taken when it fires, not taken when it falls through"
 * PLAN 04 §2.2: "branch whose slot follows (its translation emits no exit;
 * the exit comes after the slot)"
 */
void HELPER(plugin_after)(CPUArchState *env)
{
    CPUState *cpu = env_cpu(env);
    const struct qemu_plugin_after *rec = cpu->plugin_after;
    InsnExec exec = {};

    if (!rec) {
        return;
    }
    if (rec->kind != KIND_NONE && rec->chooses && !rec->slot_follows) {
        exec.has_outcome = exec.has_target = true;
        exec.target = rec->next_pc;
    }
    plugin_after_deliver(cpu, &exec);
}

/*
 * PLAN 02a §2: "Each memory access as it happens**: address, size,
 * direction, and the value moved"
 * An access is a fact of its instruction and goes to the plugin where the
 * instruction does: at the level that has every instruction delivered.  The
 * test is made here, in a call, and not in the translated code: a branch
 * between an instruction's own memory operations would end the extended
 * block their temporaries live in.
 * PLAN 04 §2.6: "the virtual clock's *value* stands still around every plugin
 * callback dispatch (translation, `after`, memory, event drain)"
 * What the plugin does with an access (it may walk the page tables for the
 * page the access touched) is none of the instruction's own time.
 */
static void plugin_mem_deliver(CPUArchState *env, void *cb, void *udata,
                               uint32_t meminfo, uint64_t addr)
{
    CPUState *cpu = env_cpu(env);

    if (cpu->plugin_after_level == QEMU_PLUGIN_AFTER_ALL) {
        cpu_plugin_vclock_pause(cpu);
        ((qemu_plugin_vcpu_mem_cb_t)cb)(cpu->cpu_index, meminfo, addr, udata);
        cpu_plugin_vclock_resume(cpu);
    }
}

void HELPER(plugin_mem)(CPUArchState *env, void *cb, void *udata,
                        uint32_t meminfo, uint64_t addr)
{
    plugin_mem_deliver(env, cb, udata, meminfo, addr);
}

void HELPER(plugin_mem_regs)(CPUArchState *env, void *cb, void *udata,
                             uint32_t meminfo, uint64_t addr)
{
    plugin_mem_deliver(env, cb, udata, meminfo, addr);
}

/*
 * PLAN 02a §6: "the virtual clock stands still while the plugin runs between
 * two guest instructions"
 * A callback a plugin registered at a block's entry or at an instruction is
 * the plugin's work between two of the guest's instructions, whatever it
 * does there, and the clock stands still through it as it does through a
 * delivery.
 */
static void plugin_exec_deliver(CPUArchState *env, void *cb, void *udata)
{
    CPUState *cpu = env_cpu(env);

    cpu_plugin_vclock_pause(cpu);
    ((qemu_plugin_vcpu_udata_cb_t)cb)(cpu->cpu_index, udata);
    cpu_plugin_vclock_resume(cpu);
}

void HELPER(plugin_exec)(CPUArchState *env, void *cb, void *udata)
{
    plugin_exec_deliver(env, cb, udata);
}

void HELPER(plugin_exec_regs)(CPUArchState *env, void *cb, void *udata)
{
    plugin_exec_deliver(env, cb, udata);
}

/*
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 * The state is read as the instruction begins: one that writes the mask it
 * runs under leaves nothing to read it from afterwards.  The target's hook
 * starts from the lanes the encoding fixes.
 */
void HELPER(plugin_arm_lanes)(CPUArchState *env, void *ptr)
{
    CPUState *cpu = env_cpu(env);
    const struct qemu_plugin_after *rec = ptr;
    uint64_t *lanes;

    if (!cpu->plugin_lanes) {
        cpu->plugin_lanes = g_array_new(false, true, sizeof(uint64_t));
    }
    g_array_set_size(cpu->plugin_lanes, rec->n_lane);
    lanes = (uint64_t *)cpu->plugin_lanes->data;
    memcpy(lanes, rec->lane, rec->n_lane * sizeof(uint64_t));
    cpu->cc->tcg_ops->active_lanes(cpu, rec->rule, rec->n_lane, lanes);
    cpu->plugin_after = rec;
}

/*
 * The exit an instruction takes is where control goes after it.  Only an
 * instruction that goes one of two ways has a direction to find: where the
 * translator stated the exit on the taken side of its branch it is taken
 * whatever its target, and otherwise leaving for anywhere but the next
 * instruction is.  Every other instruction that ends a block goes where it
 * goes and is taken, though that be the next instruction.
 * PLAN 04 §2.2: "reached after the target wrote the PC), `taken = (target !=
 * the block's fall-through PC)`;"
 * PLAN 02 §2: "The direction is the one that executed, never inferred from
 * the successor"
 * PLAN 02 §2: "**Direct jump, direct call:** taken, and the target."
 */
static void plugin_after_at_exit(CPUState *cpu, uint64_t target,
                                 bool taken_side)
{
    const struct qemu_plugin_after *rec = cpu->plugin_after;
    InsnExec exec = {};

    if (!rec) {
        return;
    }
    if (rec->slot) {
        /*
         * The exit after a delay slot is where its branch went: the
         * block's outcome, taken where the translator emitted the exit on
         * the taken side.
         * PLAN 04 §2.2: "the slot on MIPS, and a not-taken branch-likely whose
         * annulled slot is skipped"
         */
        exec.has_outcome = exec.has_target = true;
        exec.target = target;
        exec.taken = taken_side;
    } else if (rec->slot_follows) {
        /*
         * A branch that leaves for its slot has not gone yet; one that
         * leaves for anywhere else annulled the slot, and was not taken.
         * PLAN 02 §2: "A not-taken branch-likely annuls its slot: the slot is
         * never recorded."
         */
        if (target != rec->next_pc) {
            exec.has_outcome = exec.has_target = true;
            exec.target = target;
        }
    } else if (rec->kind != KIND_NONE) {
        exec.has_outcome = exec.has_target = true;
        exec.target = target;
        exec.taken = !rec->chooses || taken_side || target != rec->next_pc;
    }
    /*
     * PLAN 04 §2.2: "`iteration` for `SELFLOOP` = the count register's own
     * decrement"
     * One iteration is one execution, so the count is of deliveries: it
     * goes on from this instruction's taken delivery when that was the
     * vCPU's last, and begins at 1.  The instruction is told by where it
     * ends, not by its record: a target may run a later iteration from
     * another translation of it (x86 does, under the resume flag).
     */
    if (rec->kind == KIND_SELFLOOP) {
        exec.has_iteration = true;
        exec.iteration = 1;
        if (cpu->plugin_loop_next == rec->next_pc) {
            exec.iteration += cpu->plugin_iteration;
        }
    }
    plugin_after_deliver(cpu, &exec);
}

void HELPER(plugin_after_exit)(CPUArchState *env, uint32_t taken_side)
{
    CPUState *cpu = env_cpu(env);

    if (cpu->plugin_after) {
        plugin_after_at_exit(cpu, cpu->cc->get_pc(cpu), taken_side);
    }
}

void HELPER(plugin_after_jump)(CPUArchState *env, uint64_t target,
                               uint32_t taken_side)
{
    plugin_after_at_exit(env_cpu(env), target, taken_side);
}

/*
 * PLAN 04 §2.2: "else a read-back of the bytes just transferred"
 * The access stated whole that @cpu's callback is being told of is where
 * and as long as the statement left with the vCPU.  It is read where it
 * is plain memory the vCPU has just reached: asking raises nothing and
 * reads no device.
 * PLAN 02 §1.2: "wider accesses keep address and size and carry no value"
 */
unsigned int plugin_mem_read_back(CPUState *cpu, bool store, uint8_t *buf)
{
    MMUAccessType type = store ? MMU_DATA_STORE : MMU_DATA_LOAD;
    uint64_t addr = cpu->neg.plugin_mem_value_low;
    uint64_t size = cpu->neg.plugin_mem_value_high;
    int mmu_idx = cpu_mmu_index(cpu, false);

    if (size > QEMU_PLUGIN_VALUE_MAX) {
        return 0;
    }
    for (uint64_t done = 0, n; done < size; done += n) {
        vaddr at = addr + done;
        void *host;

        n = MIN(size - done, -(at | TARGET_PAGE_MASK));
        if (probe_access_flags(cpu_env(cpu), at, n, type, mmu_idx, true,
                               &host, 0) || !host) {
            return 0;
        }
        memcpy(buf + done, host, n);
    }
    return size;
}

void plugin_attempt(CPUState *cpu, uint64_t addr, bool store)
{
    cpu->plugin_attempt.valid = true;
    cpu->plugin_attempt.store = store;
    cpu->plugin_attempt.addr = addr;
}

/*
 * Every exit by longjmp lands here.  The instruction in flight left in one
 * of three ways, and its `after` says which:
 *  - it did not retire: it raised, or the emulator gave the attempt up to
 *    make it again (an atomic step, a recompile), which is delivered as
 *    the same thing, so that what the attempt reported does not stand.  A
 *    faulting access is recorded where the fault is raised; with an
 *    instruction in flight it is that instruction's own, whatever
 *    permission it went by.
 *  - it retired into its trap: only an instruction of syscall kind does
 *    (02 §3.2), and from any other the same exception is a fault.  The
 *    delivery waits for the trap to be taken: in user mode the host
 *    services the call, and in system mode the exception's entry puts the
 *    handler in place (plugin_trap_entered()).  So does one that has
 *    completed and is taking an event itself (x86 VMRUN, one it injects),
 *    whose delivery raised: what raised is the delivery.
 *  - it completed and left by the emulator's own exit (a halt).
 * A target whose part is not there delivers nothing.
 * PLAN 04 §2.2: "lands in `cpu_exec`'s `sigsetjmp` frame. There,
 * `plugin_deliver_raise(cpu)`: if"
 * PLAN 03 §P2: "In user mode a `SYSCALL`'s `after` fires once the"
 */
void plugin_deliver_raise(CPUState *cpu)
{
    const struct qemu_plugin_after *rec = cpu->plugin_after;
    const TCGCPUOps *ops = cpu->cc->tcg_ops;
    bool takes_event = cpu->plugin_takes_event;
    bool attempted = cpu->plugin_attempt.valid && !takes_event;
    InsnExec exec = {};
    int kind = RAISE_REEXEC;

    cpu->plugin_takes_event = false;
    cpu->plugin_attempt.valid = false;
    /*
     * PLAN 03 §P3: "The queue never drops. The plugin drains at the start of
     * every `after` callback"
     * With no instruction in flight it is the fetch of the next one that
     * raised, and where a delivery is the last thing queued, the fetch was
     * of that delivery's handler: no `after` came between and none is
     * coming, so the plugin is told that events wait, the clock still as
     * through any dispatch.
     */
    if (!rec) {
        if (plugin_events_end_entered(cpu)) {
            cpu_plugin_vclock_pause(cpu);
            qemu_plugin_vcpu_events_waiting_cb(cpu);
            cpu_plugin_vclock_resume(cpu);
        }
        return;
    }
    if (attempted) {
        exec.has_attempt = true;
        exec.attempt.dir = cpu->plugin_attempt.store ? ACCESS_STORE
                                                     : ACCESS_LOAD;
        exec.attempt.addr = cpu->plugin_attempt.addr;
    } else if (ops->exception_class) {
        kind = ops->exception_class(cpu);
    } else {
        cpu->plugin_after = NULL;
        plugin_events_release(cpu);
        return;
    }
    if (takes_event && kind >= 0) {
        kind = RAISE_TRAP;
    } else if (kind == RAISE_TRAP && rec->kind != KIND_SYSCALL) {
        kind = RAISE_REEXEC;
    }
    /*
     * PLAN 02 §3.2: "The instruction retires and ends its block; its own
     * architectural writes"
     */
    if (kind == RAISE_TRAP) {
        return;
    }
    if (kind >= 0) {
        exec.raised = true;
        exec.raise_kind = kind;
    }
    plugin_after_deliver(cpu, &exec);
}

/*
 * PLAN 04 §2.2: "every declared register whose value differs from a snapshot
 * taken before `do_syscall` (taken only when a plugin `after` is armed)"
 * The snapshot is of the registers as the instruction left them.  A target
 * whose own entry to the call changes a register calls this before it does,
 * and the call made where every target's system call starts then finds the
 * snapshot held and keeps it.  The delivery of the call's instruction takes
 * the snapshot back, and a call that ends with no instruction left to deliver
 * lets it go (plugin_syscall_completed(), an exit among them), so a snapshot
 * held here is this call's.
 */
void plugin_syscall_begins(CPUState *cpu)
{
    if (cpu->plugin_after && !cpu->plugin_syscall_before) {
        cpu->plugin_syscall_before = plugin_regfile_snapshot(cpu);
        plugin_after_requiet(cpu);
    }
}

/*
 * PLAN 02 §4: "every register that differs from the departure state is
 * recorded as a register-file update"
 * The raise of a fault may write a register ahead of the fault's delivery
 * (x86: the faulting address, in CR2), and the write is the delivery's, not
 * the instruction's.  The raise names the bytes of the state it is about to
 * write, and they are held as they then were: a snapshot is taken with them
 * back in place, and the difference a delivery takes lets them go.  Bytes
 * held already, by the raise of a delivery that itself faulted, stay as
 * first held.
 */
struct PluginRaiseHeld {
    uint8_t *place;
    size_t size;
    uint8_t bytes[16];
};

void plugin_raise_writes(CPUState *cpu, void *place, size_t size)
{
    struct PluginRaiseHeld held = { .place = place, .size = size };
    GArray *all = cpu->plugin_raise_held;

    if (!cpu->plugin_events_on) {
        return;
    }
    for (guint i = 0; all && i < all->len; i++) {
        if (g_array_index(all, struct PluginRaiseHeld, i).place == place) {
            return;
        }
    }
    if (!all) {
        all = cpu->plugin_raise_held = g_array_new(false, false, sizeof(held));
    }
    g_assert(size <= sizeof(held.bytes));
    memcpy(held.bytes, place, size);
    g_array_append_val(all, held);
}

/* The bytes held and the bytes in place change places. */
static void plugin_raise_swap(CPUState *cpu)
{
    GArray *all = cpu->plugin_raise_held;

    for (guint i = 0; all && i < all->len; i++) {
        struct PluginRaiseHeld *held =
            &g_array_index(all, struct PluginRaiseHeld, i);
        uint8_t now[sizeof(held->bytes)];

        memcpy(now, held->place, held->size);
        memcpy(held->place, held->bytes, held->size);
        memcpy(held->bytes, now, held->size);
    }
}

/*
 * The snapshot is every declared register, in the order declared: how many
 * of its bytes the CPU has at this instant (two bytes; 0: it has no such
 * register), then its bytes as it is declared.
 * PLAN 04 §2.2: "the read goes through `cpu_compute_eflags`"
 * A register env keeps at no one place is read by its target.
 */
GByteArray *plugin_regfile_snapshot(CPUState *cpu)
{
    GByteArray *held = g_byte_array_new();
    RegRef reg;

    /*
     * PLAN 02 §4: "every register that differs from the departure state is
     * recorded as a register-file update"
     * The walk reads the bytes a raise holds as they were before it.
     */
    plugin_raise_swap(cpu);
    for (unsigned int i = 0; insn_facts_regfile_at(i, &reg); i++) {
        uint16_t has = insn_facts_regfile_in_force(i, cpu_env(cpu));

        g_byte_array_append(held, (const uint8_t *)&has, sizeof(has));
        g_byte_array_set_size(held, held->len + reg.width);
        insn_facts_regfile_bytes(i, cpu_env(cpu),
                                 held->data + held->len - reg.width);
    }
    plugin_raise_swap(cpu);
    return held;
}

/*
 * PLAN 04 §2.2: "The same `regfile_diff` serves the `SIGNAL`/`SIGRETURN`
 * events (P3)."
 */
unsigned int plugin_regfile_diff(CPUState *cpu, GByteArray *before,
                                 RegRef **changed,
                                 uint8_t (**values)[QEMU_PLUGIN_VALUE_MAX])
{
    const uint8_t *was = before->data;
    GArray *regs = g_array_new(false, false, sizeof(RegRef));
    GByteArray *bytes = g_byte_array_new();
    GByteArray *now = g_byte_array_new();
    uint8_t value[QEMU_PLUGIN_VALUE_MAX];
    unsigned int n;
    RegRef reg;

    /*
     * Each register as its reader gives it, where it has one, and as wide
     * as the CPU has it now: it changed where those bytes did or their
     * number did, and one the CPU has not is no register that changed.
     * PLAN 01 §3.10: "64-byte (512-bit) value/register-snapshot width"
     */
    for (unsigned int i = 0; insn_facts_regfile_at(i, &reg); i++) {
        uint16_t declared = reg.width, had;

        memcpy(&had, was, sizeof(had));
        was += sizeof(had);
        g_byte_array_set_size(now, declared);
        insn_facts_regfile_bytes(i, cpu_env(cpu), now->data);
        reg.width = reg.extent = insn_facts_regfile_in_force(i, cpu_env(cpu));
        if (reg.width &&
            (reg.width != had || memcmp(was, now->data, reg.width))) {
            memset(value, 0, sizeof(value));
            memcpy(value, now->data, MIN(reg.width, sizeof(value)));
            g_array_append_val(regs, reg);
            g_byte_array_append(bytes, value, sizeof(value));
        }
        was += declared;
    }
    g_byte_array_free(now, true);
    g_byte_array_free(before, true);
    if (cpu->plugin_raise_held) {
        g_array_set_size(cpu->plugin_raise_held, 0);
    }
    n = regs->len;
    *changed = (RegRef *)g_array_free(regs, n == 0);
    *values = (void *)g_byte_array_free(bytes, n == 0);
    return n;
}

/*
 * PLAN 02 §5.3: "A thread first seen at a return to user with no matching
 * entry (exec, clone, a reused stack) is recorded with its full register
 * file."
 * Each register as its reader gives it, where it has one, as
 * plugin_regfile_diff() gives the registers that changed; the PC, which
 * the target keeps in 4 or 8 bytes, is @pc.  A register the CPU did not
 * have at the snapshot's instant is no row, and one it had narrower than it
 * is declared is as wide as the CPU had it: the file is the one the plugin
 * enumerates (qemu_plugin_get_registers()).
 */
unsigned int plugin_regfile_rows(CPUState *cpu, GByteArray *snapshot,
                                 uint64_t pc, RegRef **regs,
                                 uint8_t (**values)[QEMU_PLUGIN_VALUE_MAX])
{
    const uint8_t *at = snapshot->data;
    GArray *rows = g_array_new(false, false, sizeof(RegRef));
    GByteArray *bytes = g_byte_array_new();
    uint8_t value[QEMU_PLUGIN_VALUE_MAX];
    uint16_t declared, had;
    unsigned int n;
    RegRef reg;

    for (unsigned int i = 0; insn_facts_regfile_at(i, &reg);
         i++, at += declared) {
        declared = reg.width;
        memcpy(&had, at, sizeof(had));
        at += sizeof(had);
        reg.width = reg.extent = had;
        if (!had) {
            continue;
        }
        memset(value, 0, sizeof(value));
        memcpy(value, at, MIN(reg.width, sizeof(value)));
        if (reg.role == REG_ROLE_PC && reg.width == sizeof(uint32_t)) {
            stl_he_p(value, pc);
        } else if (reg.role == REG_ROLE_PC) {
            stq_he_p(value, pc);
        }
        g_array_append_val(rows, reg);
        g_byte_array_append(bytes, value, sizeof(value));
    }
    g_byte_array_free(snapshot, true);
    n = rows->len;
    *regs = (RegRef *)g_array_free(rows, n == 0);
    *values = (void *)g_byte_array_free(bytes, n == 0);
    return n;
}

/*
 * PLAN 03 §P2: "In user mode a `SYSCALL`'s `after` fires once the host has
 * completed the call"
 * The call is served outside the loop, where nothing keeps a flush of the
 * translations away, and the instruction's record is kept with them.  So a
 * vCPU that leaves the loop with a record still owed keeps the record's array
 * itself, taken while the loop still holds every flush off, and lets it go
 * where the record is owed no more: behind the call's delivery, or the next
 * time it leaves the loop.
 */
static void plugin_after_keep(CPUState *cpu)
{
    GArray *keep = cpu->plugin_after ? cpu->plugin_after->keep : NULL;

    if (keep != cpu->plugin_after_kept) {
        if (keep) {
            g_array_ref(keep);
        }
        if (cpu->plugin_after_kept) {
            g_array_unref(cpu->plugin_after_kept);
        }
        cpu->plugin_after_kept = keep;
    }
}

/*
 * PLAN 04 §2.2: "it fires the pending `after` of the syscall instruction with
 * `dst_values` = `regfile_diff(cpu,"
 * The delivery takes the call's snapshot back (plugin_after_deliver()); one
 * held with no instruction left to deliver is let go.
 * PLAN 03 §P2: "in user mode a SYSCALL's target is NONE: the OS is outside"
 */
void plugin_syscall_completed(CPUState *cpu)
{
    const struct qemu_plugin_after *rec = cpu->plugin_after;
    InsnExec exec = { .has_outcome = true };

    if (rec) {
        /*
         * A conditional trap the host answered fired.
         * PLAN 02 §2: "taken when it fires, not taken when it falls
         * through"
         */
        exec.taken = rec->chooses;
        plugin_after_deliver(cpu, &exec);
    } else if (cpu->plugin_syscall_before) {
        g_byte_array_free(cpu->plugin_syscall_before, true);
        cpu->plugin_syscall_before = NULL;
    }
    /* Behind the delivery the record is owed no more. */
    plugin_after_keep(cpu);
}

#ifndef CONFIG_USER_ONLY
/*
 * PLAN 03 §P2: "kind != NONE: where control went (SYSCALL/ERET: the
 * handler/return target;"
 * In system mode an instruction that retired into its trap is delivered
 * once the exception's entry is made: control went to the handler, and the
 * registers it states hold what it and the entry left.  A trap the
 * emulator serves itself (semihosting) enters no handler, and control goes
 * on after the instruction, which is not taken.
 */
void plugin_trap_entered(CPUState *cpu)
{
    const struct qemu_plugin_after *rec = cpu->plugin_after;
    InsnExec exec = { .has_outcome = true, .has_target = true };

    if (rec) {
        exec.target = cpu->cc->get_pc(cpu);
        exec.taken = rec->chooses || exec.target != rec->next_pc;
        plugin_after_deliver(cpu, &exec);
    }
}
#endif
#endif /* CONFIG_PLUGIN */

void cpu_exec_step_atomic(CPUState *cpu)
{
    CPUArchState *env = cpu_env(cpu);
    TranslationBlock *tb;
    vaddr pc;
    uint64_t cs_base;
    uint32_t flags, cflags;
    int tb_exit;

    if (sigsetjmp(cpu->jmp_env, 0) == 0) {
        start_exclusive();
        g_assert(cpu == current_cpu);
        g_assert(!cpu->running);
        cpu->running = true;

        cpu_get_tb_cpu_state(env, &pc, &cs_base, &flags);

        cflags = curr_cflags(cpu);
        /* Execute in a serial context. */
        cflags &= ~CF_PARALLEL;
        /* After 1 insn, return and release the exclusive lock. */
        cflags |= CF_NO_GOTO_TB | CF_NO_GOTO_PTR | 1;
        /*
         * No need to check_for_breakpoints here.
         * We only arrive in cpu_exec_step_atomic after beginning execution
         * of an insn that includes an atomic operation we can't handle.
         * Any breakpoint for this insn will have been recognized earlier.
         */

        tb = tb_lookup(cpu, pc, cs_base, flags, cflags);
        if (tb == NULL) {
            mmap_lock();
            tb = tb_gen_code(cpu, pc, cs_base, flags, cflags);
            mmap_unlock();
        }

        cpu_exec_enter(cpu);
        /* execute the generated code */
        trace_exec_tb(tb, pc);
        cpu_tb_exec(cpu, tb, &tb_exit);
        cpu_exec_exit(cpu);
    } else {
        cpu_exec_longjmp_cleanup(cpu);
    }

    /*
     * As we start the exclusive region before codegen we must still
     * be in the region if we longjump out of either the codegen or
     * the execution.
     */
    g_assert(cpu_in_exclusive_context(cpu));
    cpu->running = false;
    end_exclusive();
}

void tb_set_jmp_target(TranslationBlock *tb, int n, uintptr_t addr)
{
    /*
     * Get the rx view of the structure, from which we find the
     * executable code address, and tb_target_set_jmp_target can
     * produce a pc-relative displacement to jmp_target_addr[n].
     */
    const TranslationBlock *c_tb = tcg_splitwx_to_rx(tb);
    uintptr_t offset = tb->jmp_insn_offset[n];
    uintptr_t jmp_rx = (uintptr_t)tb->tc.ptr + offset;
    uintptr_t jmp_rw = jmp_rx - tcg_splitwx_diff;

    tb->jmp_target_addr[n] = addr;
    tb_target_set_jmp_target(c_tb, n, jmp_rx, jmp_rw);
}

static inline void tb_add_jump(TranslationBlock *tb, int n,
                               TranslationBlock *tb_next)
{
    uintptr_t old;

    qemu_thread_jit_write();
    assert(n < ARRAY_SIZE(tb->jmp_list_next));
    qemu_spin_lock(&tb_next->jmp_lock);

    /* make sure the destination TB is valid */
    if (tb_next->cflags & CF_INVALID) {
        goto out_unlock_next;
    }
    /* Atomically claim the jump destination slot only if it was NULL */
    old = qatomic_cmpxchg(&tb->jmp_dest[n], (uintptr_t)NULL,
                          (uintptr_t)tb_next);
    if (old) {
        goto out_unlock_next;
    }

    /* patch the native jump address */
    tb_set_jmp_target(tb, n, (uintptr_t)tb_next->tc.ptr);

    /* add in TB jmp list */
    tb->jmp_list_next[n] = tb_next->jmp_list_head;
    tb_next->jmp_list_head = (uintptr_t)tb | n;

    qemu_spin_unlock(&tb_next->jmp_lock);

    qemu_log_mask(CPU_LOG_EXEC, "Linking TBs %p index %d -> %p\n",
                  tb->tc.ptr, n, tb_next->tc.ptr);
    return;

 out_unlock_next:
    qemu_spin_unlock(&tb_next->jmp_lock);
    return;
}

static inline bool cpu_handle_halt(CPUState *cpu)
{
#ifndef CONFIG_USER_ONLY
    if (cpu->halted) {
        const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
        bool leave_halt = tcg_ops->cpu_exec_halt(cpu);

        if (!leave_halt) {
            return true;
        }

        cpu->halted = 0;
    }
#endif /* !CONFIG_USER_ONLY */

    return false;
}

static inline void cpu_handle_debug_exception(CPUState *cpu)
{
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
    CPUWatchpoint *wp;

    if (!cpu->watchpoint_hit) {
        QTAILQ_FOREACH(wp, &cpu->watchpoints, entry) {
            wp->flags &= ~BP_WATCHPOINT_HIT;
        }
    }

    if (tcg_ops->debug_excp_handler) {
        tcg_ops->debug_excp_handler(cpu);
    }
}

#ifndef CONFIG_USER_ONLY
/*
 * PLAN 04 §2.6: "while a plugin is loaded the vCPU evaluates virtual-clock
 * deadlines at its own instruction-slice boundaries and the iothread does
 * not"
 * A slice is the most the count holds, and it is counted in the guest's own
 * steps, an instruction or an exception's delivery: the bound on how late a
 * due timer runs, and so on how many timer interrupts a stretch of the
 * guest's steps takes, whatever its instructions cost on the host.  A slice
 * that ended where the clock reached a deadline would have the guest take
 * every tick of a clock the tracer's work has run ahead of its
 * instructions, and a handler that is traced then meets the next tick as
 * it returns.  None cuts a block: every block takes its instructions off
 * the count as it is entered (gen_tb_start()), and one the count was too
 * short for left before it ran (cpu_loop_exec_tb()); the one instruction
 * the vCPU runs alone where a block asks for it (cpu_exec_step_atomic())
 * takes its count as any other block does.
 * PLAN 02 §7.2: "shifts guest-visible time as little as possible, and the
 * remaining shift is measured and reported"
 */
#define VCLOCK_SLICE_INSNS 0xffff

/*
 * A slice ends with the vCPU's loop having it and no block looked up.  It
 * reads the deadline afresh and runs the timers that are due in its own
 * thread, under the BQL, as it does under `-icount`; a timer list another
 * context keeps is woken to run its own.  An interrupt a timer raises is
 * taken by the loop's pass over its interrupts, ahead of the next block.
 * The deadline is never looked at between a block's lookup and its entry.
 * PLAN 02a §6: "Exactly one agent evaluates the guest's virtual-time
 * deadlines, at instruction boundaries the vCPU owns"
 */
static void vclock_agency_slice(CPUState *cpu)
{
    if (!qemu_clock_deadline_ns_all(QEMU_CLOCK_VIRTUAL, QEMU_TIMER_ATTR_ALL)) {
        bql_lock();
        qemu_clock_notify(QEMU_CLOCK_VIRTUAL);
        qemu_clock_run_timers(QEMU_CLOCK_VIRTUAL);
        bql_unlock();
    }
    cpu->neg.icount_decr.u16.low = VCLOCK_SLICE_INSNS;
}

/*
 * An exception's delivery is a step of the slice, since no instruction need
 * run between two: a handler whose first instruction cannot be fetched is
 * entered again and again with no block entered, and its deliveries end the
 * slice whose timer ends the faults.
 * PLAN 02 §7.2: "Guest time keeps progressing for every vCPU. The tracer's
 * own cost, instrumentation"
 */
static void vclock_agency_delivered(CPUState *cpu)
{
    if (!qemu_clock_vcpus_took_virtual()) {
        return;
    }
    if (cpu->neg.icount_decr.u16.low) {
        cpu->neg.icount_decr.u16.low--;
    } else {
        vclock_agency_slice(cpu);
    }
}
#endif

static inline bool cpu_handle_exception(CPUState *cpu, int *ret)
{
    if (cpu->exception_index < 0) {
#ifndef CONFIG_USER_ONLY
        if (replay_has_exception()
            && cpu->neg.icount_decr.u16.low + cpu->icount_extra == 0) {
            /* Execute just one insn to trigger exception pending in the log */
            cpu->cflags_next_tb = (curr_cflags(cpu) & ~CF_USE_ICOUNT)
                | CF_NOIRQ | 1;
        }
#endif
        return false;
    }

    if (cpu->exception_index >= EXCP_INTERRUPT) {
        /* exit request from the cpu execution loop */
        *ret = cpu->exception_index;
        if (*ret == EXCP_DEBUG) {
            cpu_handle_debug_exception(cpu);
        }
        cpu->exception_index = -1;
        return true;
    }

#if defined(CONFIG_USER_ONLY)
    /*
     * If user mode only, we simulate a fake exception which will be
     * handled outside the cpu execution loop.
     */
#if defined(TARGET_I386)
    const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
    tcg_ops->fake_user_interrupt(cpu);
#endif /* TARGET_I386 */
    *ret = cpu->exception_index;
    cpu->exception_index = -1;
    return true;
#else
    if (replay_exception()) {
        const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

        bql_lock();
        tcg_ops->do_interrupt(cpu);
        bql_unlock();
        /* PLAN 04 §1.2: "raise delivery into the pending `after`;" */
        plugin_trap_entered(cpu);
        cpu->exception_index = -1;
        /*
         * PLAN 02a §6: "Exactly one agent evaluates the guest's virtual-time
         * deadlines, at instruction boundaries the vCPU owns"
         */
        vclock_agency_delivered(cpu);

        if (unlikely(cpu->singlestep_enabled)) {
            /*
             * After processing the exception, ensure an EXCP_DEBUG is
             * raised when single-stepping so that GDB doesn't miss the
             * next instruction.
             */
            *ret = EXCP_DEBUG;
            cpu_handle_debug_exception(cpu);
            return true;
        }
    } else if (!replay_has_interrupt()) {
        /* give a chance to iothread in replay mode */
        *ret = EXCP_INTERRUPT;
        return true;
    }
#endif

    return false;
}

static inline bool icount_exit_request(CPUState *cpu)
{
    if (!icount_enabled()) {
        return false;
    }
    if (cpu->cflags_next_tb != -1 && !(cpu->cflags_next_tb & CF_USE_ICOUNT)) {
        return false;
    }
    return cpu->neg.icount_decr.u16.low + cpu->icount_extra == 0;
}

static inline bool cpu_handle_interrupt(CPUState *cpu,
                                        TranslationBlock **last_tb)
{
    /*
     * If we have requested custom cflags with CF_NOIRQ we should
     * skip checking here. Any pending interrupts will get picked up
     * by the next TB we execute under normal cflags.
     */
    if (cpu->cflags_next_tb != -1 && cpu->cflags_next_tb & CF_NOIRQ) {
        return false;
    }

    /* Clear the interrupt flag now since we're processing
     * cpu->interrupt_request and cpu->exit_request.
     * Ensure zeroing happens before reading cpu->exit_request or
     * cpu->interrupt_request (see also smp_wmb in cpu_exit())
     */
    qatomic_set_mb(&cpu->neg.icount_decr.u16.high, 0);

    if (unlikely(qatomic_read(&cpu->interrupt_request))) {
        int interrupt_request;
        bql_lock();
        interrupt_request = cpu->interrupt_request;
        if (unlikely(cpu->singlestep_enabled & SSTEP_NOIRQ)) {
            /* Mask out external interrupts for this step. */
            interrupt_request &= ~CPU_INTERRUPT_SSTEP_MASK;
        }
        if (interrupt_request & CPU_INTERRUPT_DEBUG) {
            cpu->interrupt_request &= ~CPU_INTERRUPT_DEBUG;
            cpu->exception_index = EXCP_DEBUG;
            bql_unlock();
            return true;
        }
#if !defined(CONFIG_USER_ONLY)
        if (replay_mode == REPLAY_MODE_PLAY && !replay_has_interrupt()) {
            /* Do nothing */
        } else if (interrupt_request & CPU_INTERRUPT_HALT) {
            replay_interrupt();
            cpu->interrupt_request &= ~CPU_INTERRUPT_HALT;
            cpu->halted = 1;
            cpu->exception_index = EXCP_HLT;
            bql_unlock();
            return true;
        }
#if defined(TARGET_I386)
        else if (interrupt_request & CPU_INTERRUPT_INIT) {
            X86CPU *x86_cpu = X86_CPU(cpu);
            CPUArchState *env = &x86_cpu->env;
            replay_interrupt();
            cpu_svm_check_intercept_param(env, SVM_EXIT_INIT, 0, 0);
            do_cpu_init(x86_cpu);
            cpu->exception_index = EXCP_HALTED;
            bql_unlock();
            return true;
        }
#else
        else if (interrupt_request & CPU_INTERRUPT_RESET) {
            replay_interrupt();
            cpu_reset(cpu);
            bql_unlock();
            return true;
        }
#endif /* !TARGET_I386 */
        /* The target hook has 3 exit conditions:
           False when the interrupt isn't processed,
           True when it is, and we should restart on a new TB,
           and via longjmp via cpu_loop_exit.  */
        else {
            const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;

            if (tcg_ops->cpu_exec_interrupt(cpu, interrupt_request)) {
                if (!tcg_ops->need_replay_interrupt ||
                    tcg_ops->need_replay_interrupt(interrupt_request)) {
                    replay_interrupt();
                }
                /*
                 * After processing the interrupt, ensure an EXCP_DEBUG is
                 * raised when single-stepping so that GDB doesn't miss the
                 * next instruction.
                 */
                if (unlikely(cpu->singlestep_enabled)) {
                    cpu->exception_index = EXCP_DEBUG;
                    bql_unlock();
                    return true;
                }
                cpu->exception_index = -1;
                *last_tb = NULL;
            }
            /* The target hook may have updated the 'cpu->interrupt_request';
             * reload the 'interrupt_request' value */
            interrupt_request = cpu->interrupt_request;
        }
#endif /* !CONFIG_USER_ONLY */
        if (interrupt_request & CPU_INTERRUPT_EXITTB) {
            cpu->interrupt_request &= ~CPU_INTERRUPT_EXITTB;
            /* ensure that no TB jump will be modified as
               the program flow was changed */
            *last_tb = NULL;
        }

        /* If we exit via cpu_loop_exit/longjmp it is reset in cpu_exec */
        bql_unlock();
    }

    /* Finally, check if we need to exit to the main loop.  */
    if (unlikely(qatomic_read(&cpu->exit_request)) || icount_exit_request(cpu)) {
        qatomic_set(&cpu->exit_request, 0);
        if (cpu->exception_index == -1) {
            cpu->exception_index = EXCP_INTERRUPT;
        }
        return true;
    }

    return false;
}

static inline void cpu_loop_exec_tb(CPUState *cpu, TranslationBlock *tb,
                                    vaddr pc, TranslationBlock **last_tb,
                                    int *tb_exit)
{
    trace_exec_tb(tb, pc);
    tb = cpu_tb_exec(cpu, tb, tb_exit);
    if (*tb_exit != TB_EXIT_REQUESTED) {
        *last_tb = tb;
        return;
    }

    *last_tb = NULL;
    if (cpu_loop_exit_requested(cpu)) {
        /* Something asked us to stop executing chained TBs; just
         * continue round the main loop. Whatever requested the exit
         * will also have set something else (eg exit_request or
         * interrupt_request) which will be handled by
         * cpu_handle_interrupt.  cpu_handle_interrupt will also
         * clear cpu->icount_decr.u16.high.
         */
        return;
    }

    /* Instruction counter expired.  */
#ifndef CONFIG_USER_ONLY
    /*
     * PLAN 04 §2.6: "while a plugin is loaded the vCPU evaluates
     * virtual-clock deadlines at its own instruction-slice boundaries and
     * the iothread does not"
     * Where the vCPUs have the clock the count is a slice's, which ends
     * here: the loop has the vCPU again with the block it left not run,
     * the timers that came due are run, and the block is looked up again
     * behind the pass over the interrupts and entered on a whole count.
     * It is `-icount`'s budget otherwise, as upstream asserts.
     */
    if (qemu_clock_vcpus_took_virtual()) {
        g_assert(tb->icount < VCLOCK_SLICE_INSNS);
        vclock_agency_slice(cpu);
        return;
    }
#endif
    assert(icount_enabled());
#ifndef CONFIG_USER_ONLY
    /* Ensure global icount has gone forward */
    icount_update(cpu);
    /* Refill decrementer and continue execution.  */
    int32_t insns_left = MIN(0xffff, cpu->icount_budget);
    cpu->neg.icount_decr.u16.low = insns_left;
    cpu->icount_extra = cpu->icount_budget - insns_left;

    /*
     * If the next tb has more instructions than we have left to
     * execute we need to ensure we find/generate a TB with exactly
     * insns_left instructions in it.
     */
    if (insns_left > 0 && insns_left < tb->icount)  {
        assert(insns_left <= CF_COUNT_MASK);
        assert(cpu->icount_extra == 0);
        cpu->cflags_next_tb = (tb->cflags & ~CF_COUNT_MASK) | insns_left;
        /*
         * PLAN 04 §2.7: "checks whether the block's final bytes are a proper
         * prefix of a pattern and continues through it, extending
         * `max_insns`": a block made for the instructions left and longer
         * than them holds a never-split sequence whole, and asking for it
         * again finds it again.  It is lent the difference, counted as any
         * instruction is: the deadline passes by less than a sequence.
         */
        if ((tb->cflags & CF_COUNT_MASK) == insns_left) {
            cpu->icount_budget += tb->icount - insns_left;
            cpu->neg.icount_decr.u16.low = tb->icount;
        }
    }
#endif
}

/*
 * PLAN 02 §8.2: "The position counts correct-path instructions exactly as
 * the BBV plugin counts"
 * A form made for the rest of a block (helper_plugin_loud()) may come out
 * shorter than the count it was asked for: host code too large for one
 * block is made again for half the instructions.  The rest is then asked
 * for in the same way, so the instructions the block's entry counted are
 * the instructions that run with no entry counted again.
 */
static void plugin_entered_rest(CPUState *cpu, const TranslationBlock *tb)
{
    uint32_t cflags = tb_cflags(tb);
    uint32_t asked = (cflags & CF_COUNT_MASK) ? : TCG_MAX_INSNS;

    if ((cflags & CF_PLUGIN_ENTERED) && tb->icount < asked) {
        cpu->cflags_next_tb = (cflags & ~CF_COUNT_MASK) |
                              (asked - tb->icount);
    }
}

/* main execution loop */

static int __attribute__((noinline))
cpu_exec_loop(CPUState *cpu, SyncClocks *sc)
{
    int ret;

    /* if an exception is pending, we execute it here */
    while (!cpu_handle_exception(cpu, &ret)) {
        TranslationBlock *last_tb = NULL;
        int tb_exit = 0;

        while (!cpu_handle_interrupt(cpu, &last_tb)) {
            TranslationBlock *tb;
            vaddr pc;
            uint64_t cs_base;
            uint32_t flags, cflags;

            cpu_get_tb_cpu_state(cpu_env(cpu), &pc, &cs_base, &flags);

            /*
             * When requested, use an exact setting for cflags for the next
             * execution.  This is used for icount, precise smc, and stop-
             * after-access watchpoints.  Since this request should never
             * have CF_INVALID set, -1 is a convenient invalid value that
             * does not require tcg headers for cpu_common_reset.
             */
            cflags = cpu->cflags_next_tb;
            if (cflags == -1) {
                cflags = curr_cflags(cpu);
            } else {
                cpu->cflags_next_tb = -1;
            }

            if (check_for_breakpoints(cpu, pc, &cflags)) {
                break;
            }

            tb = tb_lookup(cpu, pc, cs_base, flags, cflags);
            if (tb == NULL) {
                CPUJumpCache *jc;
                uint32_t h;

                mmap_lock();
                tb = tb_gen_code(cpu, pc, cs_base, flags, cflags);
                mmap_unlock();

                /*
                 * We add the TB in the virtual pc hash table
                 * for the fast lookup
                 */
                h = tb_jmp_cache_hash_func(pc);
                jc = cpu->tb_jmp_cache;
                jc->array[h].pc = pc;
                qatomic_set(&jc->array[h].tb, tb);
            }

#ifndef CONFIG_USER_ONLY
            /*
             * We don't take care of direct jumps when address mapping
             * changes in system emulation.  So it's not safe to make a
             * direct jump to a TB spanning two pages because the mapping
             * for the second page can change.
             */
            if (tb_page_addr1(tb) != -1) {
                last_tb = NULL;
            }
#endif
            /*
             * PLAN 03 §T4: "an ungated context's `after` callbacks apply
             * events and return."
             * A chain of blocks is of one form.  A quiet form reached by a
             * jump from a loud one would be left at once by every loud
             * vCPU the jump brought, and a loud one reached from a quiet
             * one tests what a quiet vCPU need not.
             */
            if (last_tb &&
                ((tb_cflags(last_tb) ^ tb_cflags(tb)) & CF_PLUGIN_QUIET)) {
                last_tb = NULL;
            }
            /* See if we can patch the calling TB. */
            if (last_tb) {
                tb_add_jump(last_tb, tb_exit, tb);
            }

            cpu_loop_exec_tb(cpu, tb, pc, &last_tb, &tb_exit);
            plugin_entered_rest(cpu, tb);

            /* Try to align the host and virtual clocks
               if the guest is in advance */
            align_clocks(sc, cpu);
        }
    }
    return ret;
}

static int cpu_exec_setjmp(CPUState *cpu, SyncClocks *sc)
{
    /* Prepare setjmp context for exception handling. */
    if (unlikely(sigsetjmp(cpu->jmp_env, 0) != 0)) {
        cpu_exec_longjmp_cleanup(cpu);
    }

    return cpu_exec_loop(cpu, sc);
}

int cpu_exec(CPUState *cpu)
{
    int ret;
    SyncClocks sc = { 0 };

    /* replay_interrupt may need current_cpu */
    current_cpu = cpu;

    if (cpu_handle_halt(cpu)) {
        return EXCP_HALTED;
    }

    RCU_READ_LOCK_GUARD();
    cpu_exec_enter(cpu);

    /*
     * Calculate difference between guest clock and host clock.
     * This delay includes the delay of the last cycle, so
     * what we have to do is sleep until it is 0. As for the
     * advance/delay we gain here, we try to fix it next time.
     */
    init_delay_params(&sc, cpu);

    ret = cpu_exec_setjmp(cpu, &sc);
#ifdef CONFIG_PLUGIN
    /*
     * PLAN 03 §P2: "In user mode a `SYSCALL`'s `after` fires once the host
     * has completed the call"
     */
    plugin_after_keep(cpu);
#endif

    cpu_exec_exit(cpu);
    return ret;
}

bool tcg_exec_realizefn(CPUState *cpu, Error **errp)
{
    static bool tcg_target_initialized;

    if (!tcg_target_initialized) {
        /* Check mandatory TCGCPUOps handlers */
        const TCGCPUOps *tcg_ops = cpu->cc->tcg_ops;
#ifndef CONFIG_USER_ONLY
        assert(tcg_ops->cpu_exec_halt);
        assert(tcg_ops->cpu_exec_interrupt);
#endif /* !CONFIG_USER_ONLY */
        assert(tcg_ops->translate_code);
        tcg_ops->initialize();
        tcg_target_initialized = true;
    }

    cpu->tb_jmp_cache = g_new0(CPUJumpCache, 1);
    tlb_init(cpu);
#ifndef CONFIG_USER_ONLY
    tcg_iommu_init_notifier_list(cpu);
#endif /* !CONFIG_USER_ONLY */
    /* qemu_plugin_vcpu_init_hook delayed until cpu_index assigned. */

    return true;
}

/* undo the initializations in reverse order */
void tcg_exec_unrealizefn(CPUState *cpu)
{
#ifndef CONFIG_USER_ONLY
    tcg_iommu_free_notifier_list(cpu);
#endif /* !CONFIG_USER_ONLY */

    tlb_destroy(cpu);
    g_free_rcu(cpu->tb_jmp_cache, rcu);
}
