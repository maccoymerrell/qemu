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

#ifndef TIMERS_STATE_H
#define TIMERS_STATE_H

/* timers state, for sharing between icount and cpu-timers */

typedef struct TimersState {
    /* Protected by BQL.  */
    int64_t cpu_ticks_prev;
    int64_t cpu_ticks_offset;

    /*
     * Protect fields that can be respectively read outside the
     * BQL, and written from multiple threads.
     */
    QemuSeqLock vm_clock_seqlock;
    QemuSpin vm_clock_lock;

    int16_t cpu_ticks_enabled;

    /*
     * PLAN 02a §6: "the virtual clock stands still while the plugin runs
     * between two guest instructions"
     * @plugin_freezes is how many dispatches hold the clock still, over
     * every vCPU.  @plugin_blocks is how many vCPUs are inside translated
     * code whose every instruction is delivered, and @plugin_turns how many
     * of those are at a block's entry, where such a vCPU lets the clock run.
     * The clock and the tick counter run while the run state wants them
     * (@cpu_ticks_enabled), no dispatch holds them, and either no vCPU is
     * inside such code or one of them is at its turn.
     * PLAN 04 §2.6: "x86 locks the TSC to the virtual clock once (two
     * oscillators cannot be frozen together; the ratio is measured at start)"
     * @host_ticks_began and @host_clock_began are the host's two sources as
     * the emulator started.  Once @ticks_per_ns is set (ticks to a
     * nanosecond, 32 fraction bits) the tick counter is @ticks_locked and as
     * many ticks as the clock has gone on since @clock_locked.
     * PLAN 04 §2.6: "`time_shift_ns` = the sum of every frozen interval in a
     * run (both freezes)"
     * @plugin_held_ns is that sum while nothing holds the clock, and the sum
     * less the host's clock while something does.
     */
    int32_t plugin_freezes;
    int32_t plugin_blocks;
    int32_t plugin_turns;
    int64_t plugin_held_ns;
    int64_t host_ticks_began;
    int64_t host_clock_began;
    uint64_t ticks_per_ns;
    int64_t ticks_locked;
    int64_t clock_locked;

    /* Conversion factor from emulated instructions to virtual clock ticks.  */
    int16_t icount_time_shift;
    /* Icount delta used for shift auto adjust. */
    int64_t last_delta;

    /* Compensate for varying guest execution speed.  */
    aligned_int64_t qemu_icount_bias;

    int64_t vm_clock_warp_start;
    int64_t cpu_clock_offset;

    /* Only written by TCG thread */
    int64_t qemu_icount;

    /* for adjusting icount */
    QEMUTimer *icount_rt_timer;
    QEMUTimer *icount_vm_timer;
    QEMUTimer *icount_warp_timer;
} TimersState;

extern TimersState timers_state;

/*
 * icount needs this internal from cpu-timers when adjusting the icount shift.
 */
int64_t cpu_get_clock_locked(void);

#endif /* TIMERS_STATE_H */
