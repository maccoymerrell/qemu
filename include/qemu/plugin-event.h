/*
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 *
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 */
#ifndef QEMU_PLUGIN_EVENT_H
#define QEMU_PLUGIN_EVENT_H

/*
 * Events that plugins can subscribe to.
 */
enum qemu_plugin_event {
    QEMU_PLUGIN_EV_VCPU_INIT,
    QEMU_PLUGIN_EV_VCPU_EXIT,
    QEMU_PLUGIN_EV_VCPU_TB_TRANS,
    QEMU_PLUGIN_EV_VCPU_IDLE,
    QEMU_PLUGIN_EV_VCPU_RESUME,
    QEMU_PLUGIN_EV_VCPU_SYSCALL,
    QEMU_PLUGIN_EV_VCPU_SYSCALL_RET,
    QEMU_PLUGIN_EV_FLUSH,
    QEMU_PLUGIN_EV_ATEXIT,
    /*
     * PLAN 04 §2.7: "`qemu_plugin_register_vm_shutdown_cb`/`vm_reset_cb`
     * dispatched on a vCPU thread before teardown"
     * PLAN 03 §P8: "issue_cb(req { id, dir, bytes, block, doorbell_vcpu? }),
     * complete_cb(id), doorbell_cb(vcpu)"
     */
    QEMU_PLUGIN_EV_VM_SHUTDOWN,
    QEMU_PLUGIN_EV_VM_RESET,
    QEMU_PLUGIN_EV_DEVIO_ISSUE,
    QEMU_PLUGIN_EV_DEVIO_COMPLETE,
    QEMU_PLUGIN_EV_DEVIO_DOORBELL,
    /*
     * PLAN 03 §P3: "The queue never drops. The plugin drains at the start of
     * every `after` callback"
     */
    QEMU_PLUGIN_EV_VCPU_EVENTS_WAITING,
    QEMU_PLUGIN_EV_MAX, /* total number of plugin events we support */
};

#endif /* QEMU_PLUGIN_EVENT_H */
