/*
 * ChampSim Tracer validator: the program with no marker in it
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * PLAN 02 §5.1: "The traced program is whatever maps the marker's bytes at the latched virtual
 * address"
 * The guest's init starts this program beside the marked one, whose turns it takes: for each
 * byte asked, it answers with the byte after it.  At the address the marked program's START
 * marker is at it maps a page of its own, of other bytes, and it answers only if it did: what
 * keeps it out of the trace is what is at the address, not that nothing is.  system.py links it
 * at an address no code of the guest's own is at, so any entry there is the gate's failure.
 *   system_other ask answer marker-address(hex)
 */
#include <cstdlib>
#include <cstring>

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    char turn;

    if (argc != 4) {
        return 2;
    }
    void *const at = reinterpret_cast<void *>(std::strtoul(argv[3], nullptr, 16));
    void *const p = mmap(at, sysconf(_SC_PAGESIZE), PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

    if (p != at) {
        return 3;
    }
    std::memset(p, 0x55, 256);
    /* Either program makes the two pipes, whichever comes first, and both open them in one
     * order: each open waits for the other program's. */
    mkfifo(argv[1], 0600);
    mkfifo(argv[2], 0600);
    const int ask = open(argv[1], O_RDONLY);
    const int answer = open(argv[2], O_WRONLY);

    while (read(ask, &turn, 1) == 1) {
        turn++;
        if (write(answer, &turn, 1) != 1) {
            break;
        }
    }
    return 0;
}
