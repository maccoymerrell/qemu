/*
 * ChampSim Tracer validator: the program cst_attach runs
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * PLAN 02 §8.4: "`cst_attach` writes the marker into a program that has none, at its entry point"
 * A program with no marker in it, of either kind.  It says what it was started with, the
 * processors it may run on and a sum of the PAGE bytes its entry is among, runs a loop whose
 * turns system_attach.py counts in the trace, and exits with a status of its own; or, asked to,
 * ends by a signal.
 *   system_attached word ... | system_attached die
 */
#include <csignal>
#include <cstdio>
#include <cstring>

#include <sched.h>
#include <sys/auxv.h>

/* The loop's one instruction is at at_turn, once in the program: the function has no copy. */
__attribute__((noipa)) static void turns(int count)
{
    while (count-- > 0) {
        asm volatile("at_turn: nop");
    }
}

int main(int argc, char **argv)
{
    const auto *const page =
        reinterpret_cast<const unsigned char *>(getauxval(AT_ENTRY) & -PAGE);
    unsigned int sum = 0;
    cpu_set_t set;

    if (sched_getaffinity(0, sizeof(set), &set) != 0) {
        return 2;
    }
    std::printf("ATTACHED");
    for (int k = 1; k < argc; k++) {
        std::printf(" %s", argv[k]);
    }
    std::printf(" on");
    for (int k = 0; k < CPU_SETSIZE; k++) {
        if (CPU_ISSET(k, &set)) {
            std::printf(" %d", k);
        }
    }
    for (int k = 0; k < PAGE; k++) {
        sum = sum * 31 + page[k];
    }
    std::printf(" of %08x\n", sum);
    std::fflush(stdout);
    if (argc > 1 && std::strcmp(argv[1], "die") == 0) {
        std::raise(SIGTERM);
    }
    turns(TURNS);
    return STATUS;
}
