/*
 * ChampSim Tracer validator: the marked program of the cells of a budget met with entries held
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Between START and END the first thread, kept to the first processor, runs a loop of the
 * program's own: its instructions are what the position counts, so the budgets of a schedule's
 * regions are met by its blocks.  Two more threads, kept to the second processor, give the
 * processor up to one another for as long as it loops.  They run under the first-in-first-out
 * policy at one priority, under which the thread that yields goes behind the other, so the
 * kernel switches from one to the other at every turn and that processor is, a good part of the
 * time, between a switch of threads and the return to user that says which thread it switched
 * to.  A region's budget is therefore often met in that stretch.
 *
 * The program says how many processors it has before START: a run that ends at a schedule's
 * last region ends there, with nothing behind START said.
 *
 * The build gives the two marker sequences as assembler macros (markers.inc), what they clobber
 * as MARK_CLOBBER and the turns of the first thread's loop as SPINS.
 * PLAN 03 §T4: "If a `PendingSpan` is present: stamp its entries with `t`, emit them, clear it."
 */
#include <pthread.h>
#include <sched.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>

asm(".include \"markers.inc\"");

#define APART __attribute__((noinline, noclone))

namespace {

volatile unsigned long cg_sink;
int cg_over;
long cg_cpus;

[[noreturn]] void fail(const char *what)
{
    std::printf("CLOSES_GUEST: failed %s\n", what);
    std::fflush(stdout);
    std::exit(1);
}

void kept_to(long cpu)
{
    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set)) {
        fail("affinity");
    }
}

// A thread that begins on the second processor under the first-in-first-out policy: one that
// moved there, or took the policy, once running would wait behind the thread already there.
void taking_turns(pthread_t *thread, void *(*body)(void *))
{
    pthread_attr_t attr;
    sched_param priority = {};
    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(1 % cg_cpus, &set);
    priority.sched_priority = 1;
    if (pthread_attr_init(&attr) || pthread_attr_setaffinity_np(&attr, sizeof(set), &set) ||
        pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) ||
        pthread_attr_setschedpolicy(&attr, SCHED_FIFO) ||
        pthread_attr_setschedparam(&attr, &priority) ||
        pthread_create(thread, &attr, body, nullptr)) {
        fail("create");
    }
    pthread_attr_destroy(&attr);
}

void *turns(void *)
{
    while (__atomic_load_n(&cg_over, __ATOMIC_ACQUIRE) == 0) {
        sched_yield();
    }
    return nullptr;
}

} // namespace

APART void start_marker()
{
    asm volatile("START_SEQ" ::: MARK_CLOBBER, "memory");
}

APART void end_marker()
{
    asm volatile("END_SEQ" ::: MARK_CLOBBER, "memory");
}

// A block a turn, each ending in the loop's branch.
APART void cg_spin(long spins)
{
    for (long i = 0; i < spins; i++) {
        cg_sink = cg_sink + i;
    }
}

int main()
{
    pthread_t thread[2];

    cg_cpus = sysconf(_SC_NPROCESSORS_ONLN);
    kept_to(0);
    std::printf("CLOSES_GUEST: on %ld\n", cg_cpus);
    std::fflush(stdout);
    start_marker();
    for (int k = 0; k < 2; k++) {
        taking_turns(&thread[k], turns);
    }
    cg_spin(SPINS);
    __atomic_store_n(&cg_over, 1, __ATOMIC_RELEASE);
    for (int k = 0; k < 2; k++) {
        if (pthread_join(thread[k], nullptr)) {
            fail("join");
        }
    }
    end_marker();
    return 0;
}
