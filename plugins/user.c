/*
 * QEMU Plugin user-mode helpers
 *
 * Helpers that are specific to user-mode.
 *
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 * Copyright (C) 2019-2025, Linaro
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/plugin.h"
#include "plugin.h"

void qemu_plugin_fillin_mode_info(qemu_info_t *info)
{
    info->system_emulation = false;
}

/*
 * PLAN 04 §2.6: "while a plugin is loaded the vCPU evaluates virtual-clock
 * deadlines at its own instruction-slice boundaries and the iothread does
 * not"
 * A user-mode process has no virtual clock and no thread but its vCPUs'.
 */
void plugin_installed(void)
{
}

/*
 * The descriptors the plugins hold.
 * PLAN 02a §10: "the environment the guest sees is the user's, not the
 * harness's"
 * A user-mode guest's descriptors are this process's own, each the lowest
 * number free, so a descriptor a plugin holds takes a number the guest is
 * given otherwise, and the guest can close it or put another in its place.
 * One a plugin hands over is moved to the highest number free, under the
 * descriptor limit and under the ceiling the kernel sets a process by
 * default (a table that reaches a higher number is the kernel's to allocate
 * whole), and the number is marked.  The system calls that close a
 * descriptor or put one at a number of the guest's choosing pass a marked
 * number by (linux-user/syscall.c): each looks and acts under the lock a
 * number is taken and given back under (core.c).
 */
#define HELD_FD_CEILING (1 << 20)

static DECLARE_BITMAP(held_fds, HELD_FD_CEILING);
/* the marks are all in [held_fds_from, held_fds_to): what a reader scans */
static unsigned int held_fds_from = HELD_FD_CEILING, held_fds_to;

int qemu_plugin_hold_fd(int fd)
{
    int limit = MIN(sysconf(_SC_OPEN_MAX), HELD_FD_CEILING);
    int held = -1, why = EMFILE;

    qemu_plugin_held_fds_lock();
    /* a number in use, the guest's or one given out here, is passed by */
    for (int n = limit - 1; held < 0 && why == EMFILE && n > fd; n--) {
        int got;

        if (test_bit(n, held_fds)) {
            continue;
        }
        got = fcntl(fd, F_DUPFD_CLOEXEC, n);
        if (got == n) {
            held = n;
        } else if (got >= 0) {
            close(got);
        } else {
            why = errno;
        }
    }
    if (held >= 0) {
        set_bit(held, held_fds);
        held_fds_from = MIN(held_fds_from, held);
        held_fds_to = MAX(held_fds_to, held + 1);
    }
    qemu_plugin_held_fds_unlock();
    close(fd);
    if (held < 0) {
        errno = why;
    }
    return held;
}

int qemu_plugin_release_fd(int fd)
{
    int ret;

    qemu_plugin_held_fds_lock();
    ret = close(fd);
    if (fd >= 0 && fd < HELD_FD_CEILING) {
        clear_bit(fd, held_fds);
    }
    qemu_plugin_held_fds_unlock();
    return ret;
}

unsigned int qemu_plugin_held_fd_from(unsigned int fd)
{
    unsigned int from = MAX(fd, held_fds_from), held = held_fds_to;

    if (from < held_fds_to) {
        held = find_next_bit(held_fds, held_fds_to, from);
    }
    return held < held_fds_to ? held : UINT_MAX;
}
