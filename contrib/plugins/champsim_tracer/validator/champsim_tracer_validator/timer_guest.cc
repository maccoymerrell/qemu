/*
 * ChampSim Tracer validator: the marked program of the timer cells
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Between START and END the program reads its own clock and the timer interrupts the kernel
 * has counted, runs a region in which every few instructions end a block, so that a tracer
 * with wrong paths on makes an excursion at each, and reads both again.  It reads its clock
 * as well at once after START and last of all, and says what it read ahead of END: END ends
 * the run.
 *
 * Told `rate`, it first runs its clock forward a fixed span and says how many timer interrupts
 * the span held: the rate of the kernel's tick, which an emulator with no tracer gives.
 *
 * The build gives the two marker sequences as assembler macros (markers.inc), what they clobber
 * as MARK_CLOBBER, the turns of the region's loop as TURNS and the span as SPAN_NS.
 * PLAN 04 §2.6: "compares a guest's own clock reads across a dense-excursion region between
 * `wp=0` and `wp=1`"
 */
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

asm(".include \"markers.inc\"");

#define APART __attribute__((noinline, noclone))

namespace {

volatile unsigned long tg_sink;

[[noreturn]] void fail(const char *what)
{
    std::printf("TIMER_GUEST: failed %s\n", what);
    std::fflush(stdout);
    std::exit(1);
}

long long now()
{
    timespec at;

    if (clock_gettime(CLOCK_MONOTONIC, &at)) {
        fail("clock");
    }
    return at.tv_sec * 1000000000LL + at.tv_nsec;
}

// The timer interrupts counted so far: the first processor's count on every row of the
// kernel's table whose description names a timer.
long ticks()
{
    static char text[1 << 16];
    long have = 0, got, sum = 0;
    int fd = open("/proc/interrupts", O_RDONLY);

    if (fd < 0) {
        fail("interrupts");
    }
    while ((got = read(fd, text + have, sizeof(text) - 1 - have)) > 0) {
        have += got;
    }
    close(fd);
    text[have] = 0;
    for (char *line = std::strtok(text, "\n"); line; line = std::strtok(nullptr, "\n")) {
        char *colon = std::strchr(line, ':');

        if (colon && (std::strstr(colon, "timer") || std::strstr(colon, "Timer"))) {
            sum += std::strtol(colon + 1, nullptr, 10);
        }
    }
    return sum;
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

// A call, a branch that goes either way and a return: a block every few instructions.
APART unsigned long tg_step(unsigned long x)
{
    if (x & 1) {
        tg_sink = tg_sink + x;
    }
    return x ^ (x << 13) ^ (x >> 7);
}

APART void tg_region(long turns)
{
    unsigned long x = 0x2545f4914f6cdd1dUL;

    for (long i = 0; i < turns; i++) {
        x = tg_step(x) + i;
    }
}

int main(int argc, char **argv)
{
    mkdir("/proc", 0555);
    if (mount("proc", "/proc", "proc", 0, nullptr) || ticks() <= 0) {
        fail("proc");
    }
    if (argc > 1 && !std::strcmp(argv[1], "rate")) {
        long before = ticks();
        long long from = now(), to;

        while ((to = now()) - from < SPAN_NS) {
        }
        std::printf("TIMER_GUEST: rate %ld %lld\n", ticks() - before, to - from);
        std::fflush(stdout);
    }
    start_marker();
    long long opened = now();
    long before = ticks();
    long long from = now();
    tg_region(TURNS);
    long long to = now();
    long after = ticks();
    std::printf("TIMER_GUEST: region %ld %lld %lld\n", after - before, to - from, now() - opened);
    std::fflush(stdout);
    end_marker();
    return 0;
}
