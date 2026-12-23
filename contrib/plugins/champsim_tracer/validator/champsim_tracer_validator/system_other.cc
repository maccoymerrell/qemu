/*
 * ChampSim Tracer validator: the program with no marker in it
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The guest's init starts this program beside the marked one, whose turns it takes: for each
 * byte asked, it answers with the byte after it.  Its address space does not map the marker's
 * bytes, so nothing it runs is traced; system.py links it at an address no code of the guest's
 * own is at, so any entry there is the gate's failure.
 * PLAN 02 §5.1: "The traced program is whatever maps the marker's bytes at the latched virtual
 * address"
 */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    char turn;

    if (argc != 3) {
        return 2;
    }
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
