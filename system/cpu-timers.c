/*
 * QEMU System Emulator
 *
 * Copyright (c) 2003-2008 Fabrice Bellard
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "qemu/osdep.h"
#include "qemu/cutils.h"
#include "migration/vmstate.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "system/cpus.h"
#include "qemu/main-loop.h"
#include "qemu/option.h"
#include "qemu/seqlock.h"
#include "system/replay.h"
#include "system/runstate.h"
#include "hw/core/cpu.h"
#include "system/cpu-timers.h"
#include "system/cpu-timers-internal.h"

/* clock and ticks */

/*
 * PLAN 04 §2.6: "Composes with `vm_stop`; never re-enables a clock the run
 * state owns."
 * The clock and the tick counter run while the run state wants them and no
 * plugin work holds them still: no callback dispatch, and no vCPU's
 * delivered code unless one such vCPU is at its turn (timers_plugin_block()).
 * Whether anything holds them changes under the write side alone; how many
 * dispatches do, under no lock.
 */
static bool timers_held(void)
{
    return qatomic_read(&timers_state.plugin_freezes) != 0 ||
           (timers_state.plugin_blocks && !timers_state.plugin_turns);
}

static bool timers_run(void)
{
    return timers_state.cpu_ticks_enabled && !timers_held();
}

/*
 * The clock and the tick counter go on (@run) or stop.  Stopped, each offset
 * is the value; running, the value less the host's source.  The two sources
 * are read in one order either way, so what a stretch stood still takes out
 * of the one it takes out of the other.  The caller holds the write side,
 * and is told the host's clock as it was read.
 * PLAN 04 §2.6: "the instrumentation's wall time never reaches the guest
 * clock"
 */
static int64_t timers_turn(bool run)
{
    int64_t ticks = cpu_get_host_ticks();
    int64_t clock = get_clock();

    timers_state.cpu_ticks_offset += run ? -ticks : ticks;
    timers_state.cpu_clock_offset += run ? -clock : clock;
    return clock;
}

/*
 * PLAN 04 §2.6: "`time_shift_ns` = the sum of every frozen interval in a run
 * (both freezes)"
 * Plugin work begins (@held) or ends holding still a clock the run state
 * wants running, at the host's clock @clock.  The sum is kept as the clock's
 * own offset is: it is the value while nothing holds the clock, and the
 * value less the host's clock while something does.  The caller holds the
 * write side.
 */
static void timers_hold(bool held, int64_t clock)
{
    timers_state.plugin_held_ns += held ? -clock : clock;
}

/*
 * What holds the clock has changed, under the write side, from a state in
 * which the clock was @held or was not: where the change began or ended the
 * holding of a clock the run state wants running, the clock turns and the
 * hold is summed from there or up to there.
 * PLAN 04 §2.6: "the instrumentation's wall time never reaches the guest
 * clock"
 */
static void timers_moved(bool held)
{
    bool holds = timers_held();

    if (holds != held && timers_state.cpu_ticks_enabled) {
        timers_hold(holds, timers_turn(!holds));
    }
}

static int64_t cpu_get_ticks_locked(void)
{
    int64_t ticks = timers_state.cpu_ticks_offset;
    uint64_t low, high;

    /*
     * PLAN 04 §2.6: "x86 locks the TSC to the virtual clock once (two
     * oscillators cannot be frozen together; the ratio is measured at start)"
     * A function of the clock goes back no more than the clock does, which
     * never does.
     */
    if (timers_state.ticks_per_ns) {
        mulu64(&low, &high,
               cpu_get_clock_locked() - timers_state.clock_locked,
               timers_state.ticks_per_ns);
        return timers_state.ticks_locked + (int64_t)(high << 32 | low >> 32);
    }
    if (timers_run()) {
        ticks += cpu_get_host_ticks();
    }

    if (timers_state.cpu_ticks_prev > ticks) {
        /* Non increasing ticks may happen if the host uses software suspend. */
        timers_state.cpu_ticks_offset += timers_state.cpu_ticks_prev - ticks;
        ticks = timers_state.cpu_ticks_prev;
    }

    timers_state.cpu_ticks_prev = ticks;
    return ticks;
}

/*
 * return the time elapsed in VM between vm_start and vm_stop.
 * cpu_get_ticks() uses units of the host CPU cycle counter.
 */
int64_t cpu_get_ticks(void)
{
    int64_t ticks;

    qemu_spin_lock(&timers_state.vm_clock_lock);
    ticks = cpu_get_ticks_locked();
    qemu_spin_unlock(&timers_state.vm_clock_lock);
    return ticks;
}

int64_t cpu_get_clock_locked(void)
{
    int64_t time;

    time = timers_state.cpu_clock_offset;
    if (timers_run()) {
        time += get_clock();
    }

    return time;
}

/*
 * Return the monotonic time elapsed in VM, i.e.,
 * the time between vm_start and vm_stop
 */
int64_t cpu_get_clock(void)
{
    int64_t ti;
    unsigned start;

    do {
        start = seqlock_read_begin(&timers_state.vm_clock_seqlock);
        ti = cpu_get_clock_locked();
    } while (seqlock_read_retry(&timers_state.vm_clock_seqlock, start));

    return ti;
}

/*
 * enable cpu_get_ticks()
 * Caller must hold BQL which serves as mutex for vm_clock_seqlock.
 */
void cpu_enable_ticks(void)
{
    seqlock_write_lock(&timers_state.vm_clock_seqlock,
                       &timers_state.vm_clock_lock);
    /*
     * PLAN 04 §2.6: "Composes with `vm_stop`; never re-enables a clock the
     * run state owns."
     * The run state's wish is kept either way; the clock goes on with it
     * only where no plugin work holds the clock still, and where some does
     * the plugin's hold is what stops the clock from here.
     */
    if (!timers_state.cpu_ticks_enabled) {
        if (!timers_held()) {
            timers_turn(true);
        } else {
            timers_hold(true, get_clock());
        }
        timers_state.cpu_ticks_enabled = 1;
    }
    seqlock_write_unlock(&timers_state.vm_clock_seqlock,
                       &timers_state.vm_clock_lock);
}

/*
 * disable cpu_get_ticks() : the clock is stopped. You must not call
 * cpu_get_ticks() after that.
 * Caller must hold BQL which serves as mutex for vm_clock_seqlock.
 */
void cpu_disable_ticks(void)
{
    seqlock_write_lock(&timers_state.vm_clock_seqlock,
                       &timers_state.vm_clock_lock);
    /*
     * PLAN 04 §2.6: "Composes with `vm_stop`; never re-enables a clock the
     * run state owns."
     * A clock plugin work already holds still is stopped already, and from
     * here it is the run state that stops it.
     */
    if (timers_state.cpu_ticks_enabled) {
        if (!timers_held()) {
            timers_turn(false);
        } else {
            timers_hold(false, get_clock());
        }
        timers_state.cpu_ticks_enabled = 0;
    }
    seqlock_write_unlock(&timers_state.vm_clock_seqlock,
                         &timers_state.vm_clock_lock);
}

/*
 * PLAN 02a §6: "the virtual clock stands still while the plugin runs
 * between two guest instructions"
 * One more dispatch holds the clock still, or one fewer.  The count is over
 * every vCPU, since the clock is the machine's.  A dispatch that finds the
 * clock held already, or leaves it held by another, moves the count alone:
 * one exchange, no lock, and the count neither leaves nought nor comes to
 * it.
 */
static bool timers_held_by_another(bool more)
{
    int32_t count = qatomic_read(&timers_state.plugin_freezes);

    while (count > (more ? 0 : 1)) {
        int32_t seen = qatomic_cmpxchg(&timers_state.plugin_freezes, count,
                                       count + (more ? 1 : -1));

        if (seen == count) {
            return true;
        }
        count = seen;
    }
    return false;
}

/*
 * PLAN 02 §7.2: "shifts guest-visible time as little as possible, and the
 * remaining shift is measured and reported"
 * The first dispatch to hold the clock and the last to let it go turn it,
 * under the write side of the clock's own lock, which orders them with the
 * run state's turns: neither needs the BQL.  The lock is asked for and never
 * waited on.  A vCPU kept from it goes round, and takes the short way as
 * soon as another holds the clock, so one that dispatches without rest keeps
 * no other waiting with the clock running; and vCPUs that dispatch at once
 * pass the lock between them only where the clock turns.
 */
static void timers_plugin_hold(bool more)
{
    while (!timers_held_by_another(more)) {
        bool held;

        if (qemu_spin_trylock(&timers_state.vm_clock_lock)) {
            cpu_relax();
            continue;
        }
        seqlock_write_begin(&timers_state.vm_clock_seqlock);
        held = timers_held();
        qatomic_add(&timers_state.plugin_freezes, more ? 1 : -1);
        timers_moved(held);
        seqlock_write_end(&timers_state.vm_clock_seqlock);
        qemu_spin_unlock(&timers_state.vm_clock_lock);
        return;
    }
}

void cpu_ticks_plugin_freeze(void)
{
    timers_plugin_hold(true);
}

void cpu_ticks_plugin_thaw(void)
{
    timers_plugin_hold(false);
}

/*
 * PLAN 04 §2.6: "the instrumentation's wall time never reaches the guest
 * clock"
 * A vCPU whose every instruction is delivered spends its time in the calls
 * its translated code makes and next to none in the guest's own operations
 * between them, so a hold for each dispatch leaves the cost of reaching and
 * leaving every one of them on the guest's clock, many times what the
 * instructions are worth.  Such a vCPU holds the clock for as long as it is
 * inside translated code (@blocks) and lets it run at each block's entry
 * (@turns), so guest time goes on by the blocks the guest executes.  One
 * vCPU at its turn runs the clock whatever blocks the others are in: a clock
 * that ran only where every such vCPU was at its turn at once would stand
 * still under two of them.  A dispatch of any vCPU holds it as ever, against
 * every turn.
 * PLAN 02 §7.2: "Guest time keeps progressing for every vCPU."
 */
static void timers_plugin_block(int blocks, int turns)
{
    bool held;

    seqlock_write_lock(&timers_state.vm_clock_seqlock,
                       &timers_state.vm_clock_lock);
    held = timers_held();
    timers_state.plugin_blocks += blocks;
    timers_state.plugin_turns += turns;
    timers_moved(held);
    seqlock_write_unlock(&timers_state.vm_clock_seqlock,
                         &timers_state.vm_clock_lock);
}

void cpu_ticks_plugin_block(bool enters)
{
    timers_plugin_block(enters ? 1 : -1, 0);
}

void cpu_ticks_plugin_turn(void)
{
    timers_plugin_block(0, 1);
    timers_plugin_block(0, -1);
}

/*
 * PLAN 02 §7.2: "shifts guest-visible time as little as possible, and the
 * remaining shift is measured and reported"
 * A hold that is on now counts up to now.
 */
int64_t cpu_ticks_plugin_held(void)
{
    int64_t held;
    unsigned start;

    do {
        start = seqlock_read_begin(&timers_state.vm_clock_seqlock);
        held = timers_state.plugin_held_ns;
        if (timers_state.cpu_ticks_enabled && timers_held()) {
            held += get_clock();
        }
    } while (seqlock_read_retry(&timers_state.vm_clock_seqlock, start));

    return held;
}

/*
 * PLAN 04 §2.6: "x86 locks the TSC to the virtual clock once (two oscillators
 * cannot be frozen together; the ratio is measured at start)"
 * From here the tick counter is a function of the clock: it goes on from the
 * value it has now, at the rate the host's counter has kept against the
 * host's clock since the emulator started, so a guest sees neither a step
 * nor, once it runs, a change of rate.  A second call changes nothing.
 */
void cpu_ticks_follow_clock(void)
{
    int64_t ticks, clock;

    if (qatomic_read(&timers_state.ticks_per_ns)) {
        return;
    }
    seqlock_write_lock(&timers_state.vm_clock_seqlock,
                       &timers_state.vm_clock_lock);
    ticks = cpu_get_host_ticks() - timers_state.host_ticks_began;
    clock = get_clock() - timers_state.host_clock_began;
    if (!timers_state.ticks_per_ns && ticks > 0 && clock > 0) {
        timers_state.ticks_locked = cpu_get_ticks_locked();
        timers_state.clock_locked = cpu_get_clock_locked();
        qatomic_set(&timers_state.ticks_per_ns,
                    (uint64_t)((double)ticks / clock * 4294967296.0));
    }
    seqlock_write_unlock(&timers_state.vm_clock_seqlock,
                         &timers_state.vm_clock_lock);
}

static bool icount_state_needed(void *opaque)
{
    return icount_enabled();
}

static bool warp_timer_state_needed(void *opaque)
{
    TimersState *s = opaque;
    return s->icount_warp_timer != NULL;
}

static bool adjust_timers_state_needed(void *opaque)
{
    TimersState *s = opaque;
    return s->icount_rt_timer != NULL;
}

static bool icount_shift_state_needed(void *opaque)
{
    return icount_enabled() == ICOUNT_ADAPTATIVE;
}

/*
 * Subsection for warp timer migration is optional, because may not be created
 */
static const VMStateDescription icount_vmstate_warp_timer = {
    .name = "timer/icount/warp_timer",
    .version_id = 1,
    .minimum_version_id = 1,
    .needed = warp_timer_state_needed,
    .fields = (const VMStateField[]) {
        VMSTATE_INT64(vm_clock_warp_start, TimersState),
        VMSTATE_TIMER_PTR(icount_warp_timer, TimersState),
        VMSTATE_END_OF_LIST()
    }
};

static const VMStateDescription icount_vmstate_adjust_timers = {
    .name = "timer/icount/timers",
    .version_id = 1,
    .minimum_version_id = 1,
    .needed = adjust_timers_state_needed,
    .fields = (const VMStateField[]) {
        VMSTATE_TIMER_PTR(icount_rt_timer, TimersState),
        VMSTATE_TIMER_PTR(icount_vm_timer, TimersState),
        VMSTATE_END_OF_LIST()
    }
};

static const VMStateDescription icount_vmstate_shift = {
    .name = "timer/icount/shift",
    .version_id = 2,
    .minimum_version_id = 2,
    .needed = icount_shift_state_needed,
    .fields = (const VMStateField[]) {
        VMSTATE_INT16(icount_time_shift, TimersState),
        VMSTATE_INT64(last_delta, TimersState),
        VMSTATE_END_OF_LIST()
    }
};

/*
 * This is a subsection for icount migration.
 */
static const VMStateDescription icount_vmstate_timers = {
    .name = "timer/icount",
    .version_id = 1,
    .minimum_version_id = 1,
    .needed = icount_state_needed,
    .fields = (const VMStateField[]) {
        VMSTATE_INT64(qemu_icount_bias, TimersState),
        VMSTATE_INT64(qemu_icount, TimersState),
        VMSTATE_END_OF_LIST()
    },
    .subsections = (const VMStateDescription * const []) {
        &icount_vmstate_warp_timer,
        &icount_vmstate_adjust_timers,
        &icount_vmstate_shift,
        NULL
    }
};

static const VMStateDescription vmstate_timers = {
    .name = "timer",
    .version_id = 2,
    .minimum_version_id = 1,
    .fields = (const VMStateField[]) {
        VMSTATE_INT64(cpu_ticks_offset, TimersState),
        VMSTATE_UNUSED(8),
        VMSTATE_INT64_V(cpu_clock_offset, TimersState, 2),
        VMSTATE_END_OF_LIST()
    },
    .subsections = (const VMStateDescription * const []) {
        &icount_vmstate_timers,
        NULL
    }
};

static void do_nothing(CPUState *cpu, run_on_cpu_data unused)
{
}

void qemu_timer_notify_cb(void *opaque, QEMUClockType type)
{
    /*
     * PLAN 04 §2.6: "while a plugin is loaded the vCPU evaluates
     * virtual-clock deadlines at its own instruction-slice boundaries and
     * the iothread does not"
     * A vCPU that runs looks at the deadline where each slice of its
     * instructions ends.  A timer armed while the vCPUs evaluate the clock
     * takes `-icount`'s path below: the vCPU that armed it leaves its
     * block, and from another thread the first vCPU is given work, which
     * wakes it where it waits; the park that leaves none running wakes the
     * main loop itself.
     */
    if (!(icount_enabled() || qemu_clock_vcpus_evaluate()) ||
        type != QEMU_CLOCK_VIRTUAL) {
        qemu_notify_event();
        return;
    }

    if (qemu_in_vcpu_thread()) {
        /*
         * A CPU is currently running; kick it back out to the
         * tcg_cpu_exec() loop so it will recalculate its
         * icount deadline immediately.
         */
        qemu_cpu_kick(current_cpu);
    } else if (first_cpu) {
        /*
         * qemu_cpu_kick is not enough to kick a halted CPU out of
         * qemu_tcg_wait_io_event.  async_run_on_cpu, instead,
         * causes cpu_thread_is_idle to return false.  This way,
         * handle_icount_deadline can run.
         * If we have no CPUs at all for some reason, we don't
         * need to do anything.
         */
        async_run_on_cpu(first_cpu, do_nothing, RUN_ON_CPU_NULL);
    }
}

TimersState timers_state;

/* initialize timers state and the cpu throttle for convenience */
void cpu_timers_init(void)
{
    seqlock_init(&timers_state.vm_clock_seqlock);
    qemu_spin_init(&timers_state.vm_clock_lock);
    /*
     * PLAN 04 §2.6: "x86 locks the TSC to the virtual clock once (two
     * oscillators cannot be frozen together; the ratio is measured at start)"
     */
    timers_state.host_ticks_began = cpu_get_host_ticks();
    timers_state.host_clock_began = get_clock();
    vmstate_register(NULL, 0, &vmstate_timers, &timers_state);
}
