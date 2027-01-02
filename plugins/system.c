/*
 * QEMU Plugin system-emulation helpers
 *
 * Helpers that are specific to system emulation.
 *
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 * Copyright (C) 2019-2025, Linaro
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/plugin.h"
#include "hw/boards.h"
/*
 * PLAN 04 §2.6: "while a plugin is loaded the vCPU evaluates virtual-clock
 * deadlines at its own instruction-slice boundaries and the iothread does
 * not"
 * The loading is told to the vCPUs' side (vclock_agency_arm()) and to the
 * RTC's (rtc_follow_virtual_clock()).
 */
#include "system/cpus.h"
#include "system/rtc.h"

#include "plugin.h"

void qemu_plugin_fillin_mode_info(qemu_info_t *info)
{
    MachineState *ms = MACHINE(qdev_get_machine());
    info->system_emulation = true;
    info->system.smp_vcpus = ms->smp.cpus;
    info->system.max_vcpus = ms->smp.max_cpus;
}

/*
 * PLAN 04 §2.6: "while a plugin is loaded the vCPU evaluates virtual-clock
 * deadlines at its own instruction-slice boundaries and the iothread does
 * not"
 * Plugins are loaded before the machine's vCPUs are made, so before any
 * block is translated and any vCPU thread runs, and before the board makes
 * its devices: the RTC among them, which keeps the clock that stands still
 * with the rest of the guest's.
 * PLAN 04 §2.6: "the instrumentation's wall time never reaches the guest
 * clock"
 */
void plugin_installed(void)
{
    vclock_agency_arm();
    rtc_follow_virtual_clock();
}

/*
 * PLAN 02a §10: "the environment the guest sees is the user's, not the
 * harness's"
 * A system-mode guest has none of this process's descriptors: a plugin's
 * stays where it was opened.
 */
int qemu_plugin_hold_fd(int fd)
{
    return fd;
}

int qemu_plugin_release_fd(int fd)
{
    return close(fd);
}
