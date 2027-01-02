/*
 * The block backend's plugin hooks where there is no machine
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/plugin.h"

/*
 * PLAN 04 §2.7: "`qemu_plugin_register_devio_cb` from the block backend with
 * the per-vCPU"
 * The disk tools have the block backend and load no plugin.
 */
uint64_t qemu_plugin_devio_issue(DeviceState *dev, DevioDir dir,
                                 int64_t offset, int64_t bytes)
{
    return 0;
}

void qemu_plugin_devio_complete(uint64_t id)
{
}

/* PLAN 04 §2.7: "owner absent when no doorbell was observed" */
uint64_t qemu_plugin_devio_work_for(uint64_t publisher)
{
    return 0;
}

uint64_t qemu_plugin_devio_publisher(void)
{
    return 0;
}
