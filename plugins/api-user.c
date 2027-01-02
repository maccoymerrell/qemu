/*
 * QEMU Plugin API - user-mode only implementations
 *
 * This provides the APIs that have a user-mode specific
 * implementations or are only relevant to user-mode.
 *
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 * Copyright (C) 2019-2025, Linaro
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/plugin.h"
#include "exec/log.h"
/*
 * PLAN 04 §2.4: "`qemu_plugin_read_memory_vaddr` (upstream):
 * `cpu_memory_rw_debug`; on Arm, `get_S1prot` skips the"
 */
#include "exec/cpu-common.h"
/*
 * PLAN 04 §2.4: "P4, returning user-mode constants where the hook is absent
 * (`priv = PRIV_USER`, `paging = true`,"
 */
#include "plugin.h"

/*
 * Virtual Memory queries - these are all NOPs for user-mode which
 * only ever has visibility of virtual addresses.
 */

struct qemu_plugin_hwaddr *qemu_plugin_get_hwaddr(qemu_plugin_meminfo_t info,
                                                  uint64_t vaddr)
{
    return NULL;
}

bool qemu_plugin_hwaddr_is_io(const struct qemu_plugin_hwaddr *haddr)
{
    return false;
}

uint64_t qemu_plugin_hwaddr_phys_addr(const struct qemu_plugin_hwaddr *haddr)
{
    return 0;
}

const char *qemu_plugin_hwaddr_device_name(const struct qemu_plugin_hwaddr *h)
{
    return g_intern_static_string("Invalid");
}

/*
 * Time control - for user mode the only real time is wall clock time
 * so realistically all you can do in user mode is slow down execution
 * which doesn't require the ability to mess with the clock.
 */

const void *qemu_plugin_request_time_control(void)
{
    return NULL;
}

void qemu_plugin_update_ns(const void *handle, int64_t new_time)
{
    qemu_log_mask(LOG_UNIMP, "user-mode can't control time");
}

/*
 * PLAN 04 §2.6: "`time_shift_ns` = the sum of every frozen interval in a run
 * (both freezes), reported in the stats sidecar beside run and close time"
 * PLAN 02 §7.4: "a user-mode guest's time reads come from one deterministic
 * time base per process"
 * No clock of the emulator's is held for a plugin here, so nothing is frozen.
 */
uint64_t qemu_plugin_time_shift_ns(void)
{
    return 0;
}

/*
 * The state view (03 P4) in user mode.  No target fills a hook: a guest
 * thread runs at the least privilege, in the one address space there is,
 * and what it may fetch and what is mapped are the guest's own map's to
 * say.
 * PLAN 04 §2.4: "P4, returning user-mode constants where the hook is absent
 * (`priv = PRIV_USER`, `paging = true`,"
 */
unsigned int plugin_priv_level(CPUState *cpu)
{
    return PRIV_USER;
}

PRIV qemu_plugin_priv_level(unsigned int vcpu_index)
{
    return plugin_priv_level(plugin_asking_cpu(vcpu_index));
}

bool qemu_plugin_addr_space_root(unsigned int vcpu_index, uint64_t *root,
                                 const char **reason)
{
    plugin_asking_cpu(vcpu_index);
    *root = 0;
    *reason = NULL;
    return true;
}

bool qemu_plugin_paging_enabled(unsigned int vcpu_index)
{
    plugin_asking_cpu(vcpu_index);
    return true;
}

bool qemu_plugin_vaddr_is_kernel(unsigned int vcpu_index, uint64_t vaddr)
{
    plugin_asking_cpu(vcpu_index);
    return false;
}

/*
 * PLAN 04 §2.4: "`page_get_flags(vaddr) & PAGE_EXEC` for `fetchable`; no
 * `phys_page`."
 */
bool qemu_plugin_fetchable(unsigned int vcpu_index, uint64_t vaddr, PRIV priv)
{
    return plugin_fetch_page(plugin_asking_cpu(vcpu_index), vaddr, priv,
                             NULL, NULL);
}

bool qemu_plugin_phys_page(unsigned int vcpu_index, uint64_t vaddr,
                           uint64_t *ppage)
{
    plugin_asking_cpu(vcpu_index);
    return false;
}

bool qemu_plugin_mem_phys_page(unsigned int vcpu_index,
                               qemu_plugin_meminfo_t info, uint64_t vaddr,
                               uint64_t *ppage)
{
    plugin_asking_cpu(vcpu_index);
    return false;
}

/*
 * PLAN 04 §2.4: "`qemu_plugin_read_memory_vaddr` (upstream):
 * `cpu_memory_rw_debug`; on Arm, `get_S1prot` skips the"
 * A user-mode guest's memory is the process's own: no part of it is a
 * device, and the debug read is of what is mapped.
 */
bool plugin_read_guest(CPUState *cpu, vaddr addr, void *buf, size_t len)
{
    return cpu_memory_rw_debug(cpu, addr, buf, len, false) == 0;
}

/*
 * PLAN 04 §2.4: "calling `cb(vaddr, size, perms, ppage)` per leaf; user
 * mode: `walk_memory_regions` with page"
 */
void qemu_plugin_walk_mappings(unsigned int vcpu_index,
                               qemu_plugin_mapping_cb_t cb, void *userdata)
{
    plugin_asking_cpu(vcpu_index);
    plugin_walk_user_mappings(cb, userdata);
}
