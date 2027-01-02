/*
 * Plugin Shared Internal Functions
 *
 * Copyright (C) 2019, Linaro
 *
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef PLUGIN_H
#define PLUGIN_H

#include <gmodule.h>
#include "qemu/queue.h"
#include "qemu/qht.h"

#define QEMU_PLUGIN_MIN_VERSION 2

/* global state */
struct qemu_plugin_state {
    QTAILQ_HEAD(, qemu_plugin_ctx) ctxs;
    QLIST_HEAD(, qemu_plugin_cb) cb_lists[QEMU_PLUGIN_EV_MAX];
    /*
     * Use the HT as a hash map by inserting k == v, which saves memory as
     * documented by GLib. The parent struct is obtained with container_of().
     */
    GHashTable *id_ht;
    /*
     * Use the HT as a hash map. Note that we could use a list here,
     * but with the HT we avoid adding a field to CPUState.
     */
    GHashTable *cpu_ht;
    QLIST_HEAD(, qemu_plugin_scoreboard) scoreboards;
    size_t scoreboard_alloc_size;
    DECLARE_BITMAP(mask, QEMU_PLUGIN_EV_MAX);
    /*
     * @lock protects the struct as well as ctx->uninstalling.
     * The lock must be acquired by all API ops.
     * The lock is recursive, which greatly simplifies things, e.g.
     * callback registration from qemu_plugin_vcpu_for_each().
     */
    QemuRecMutex lock;
    /*
     * PLAN 02a §10: "the environment the guest sees is the user's, not the
     * harness's"
     * @held_lock protects the descriptor numbers plugins hold in user mode
     * (plugins/user.c).  It is not @lock: a plugin's reset or uninstall
     * callback runs with @lock held, and may wait for a thread of the
     * plugin's that gives a descriptor back.  Where both are taken, @lock
     * is taken first.
     */
    QemuRecMutex held_lock;
    /*
     * HT of callbacks invoked from helpers. All entries are freed when
     * the code cache is flushed.
     */
    struct qht dyn_cb_arr_ht;
    /* How many vcpus were started */
    int num_vcpus;
};


struct qemu_plugin_ctx {
    GModule *handle;
    qemu_plugin_id_t id;
    struct qemu_plugin_cb *callbacks[QEMU_PLUGIN_EV_MAX];
    QTAILQ_ENTRY(qemu_plugin_ctx) entry;
    /*
     * keep a reference to @desc until uninstall, so that plugins do not have
     * to strdup plugin args.
     */
    struct qemu_plugin_desc *desc;
    bool installing;
    bool uninstalling;
    bool resetting;
};

struct qemu_plugin_ctx *plugin_id_to_ctx_locked(qemu_plugin_id_t id);

void plugin_register_inline_op_on_entry(GArray **arr,
                                        enum qemu_plugin_mem_rw rw,
                                        enum qemu_plugin_op op,
                                        qemu_plugin_u64 entry,
                                        uint64_t imm);

void plugin_reset_uninstall(qemu_plugin_id_t id,
                            qemu_plugin_simple_cb_t cb,
                            bool reset);

void plugin_register_cb(qemu_plugin_id_t id, enum qemu_plugin_event ev,
                        void *func);

void plugin_unregister_cb__locked(struct qemu_plugin_ctx *ctx,
                                  enum qemu_plugin_event ev);

void
plugin_register_cb_udata(qemu_plugin_id_t id, enum qemu_plugin_event ev,
                         void *func, void *udata);

void
plugin_register_dyn_cb__udata(GArray **arr,
                              qemu_plugin_vcpu_udata_cb_t cb,
                              enum qemu_plugin_cb_flags flags, void *udata);

void
plugin_register_dyn_cond_cb__udata(GArray **arr,
                                   qemu_plugin_vcpu_udata_cb_t cb,
                                   enum qemu_plugin_cb_flags flags,
                                   enum qemu_plugin_cond cond,
                                   qemu_plugin_u64 entry,
                                   uint64_t imm,
                                   void *udata);

void plugin_register_vcpu_mem_cb(GArray **arr,
                                 void *cb,
                                 enum qemu_plugin_cb_flags flags,
                                 enum qemu_plugin_mem_rw rw,
                                 void *udata);

void exec_inline_op(enum plugin_dyn_cb_type type,
                    struct qemu_plugin_inline_cb *cb,
                    int cpu_index);

int plugin_num_vcpus(void);

struct qemu_plugin_scoreboard *plugin_scoreboard_new(size_t element_size);

void plugin_scoreboard_free(struct qemu_plugin_scoreboard *score);

/**
 * qemu_plugin_fillin_mode_info() - populate mode specific info
 * info: pointer to qemu_info_t structure
 */
void qemu_plugin_fillin_mode_info(qemu_info_t *info);

/*
 * PLAN 04 §2.6: "while a plugin is loaded the vCPU evaluates virtual-clock
 * deadlines at its own instruction-slice boundaries and the iothread does
 * not"
 * plugin_installed(): a plugin's install has succeeded.  In user mode there
 * is no such clock, and it does nothing.
 */
void plugin_installed(void);

/*
 * The vCPU a state-view query names, which is the one asking.
 * PLAN 02a §4: "On request, for the executing vCPU: the privilege level;
 * the address-space root (and that it is"
 */
CPUState *plugin_asking_cpu(unsigned int vcpu_index);

/*
 * The tracer's own read of the @len bytes of guest memory at @addr: under
 * the mappings in force, and under none of the guest's restrictions of its
 * own accesses.  False where a byte of them is not mapped or, in system
 * mode, is not RAM or ROM.
 * PLAN 02a §4: "through the live context as a debugger reads them,
 * unaffected by the guest's own access"
 */
bool plugin_read_guest(CPUState *cpu, vaddr addr, void *buf, size_t len);

/*
 * PLAN 04 §2.3: "single producer and single consumer, both the owning
 * vCPU thread; never drops"
 * The queue of a vCPU that is going, and what it still holds, let go.
 */
void plugin_events_free(CPUState *cpu);

/*
 * PLAN 04 §1.2: "the event queue, the state view, the session entry points,
 * the lifecycle hooks"
 * The dispatches of the lifecycle hooks (core.c), each to every plugin that
 * registered; plugin_event_wanted(): whether one did.
 */
bool plugin_event_wanted(enum qemu_plugin_event ev);
void plugin_vm_event_cb(CPUState *cpu, enum qemu_plugin_event ev);
void plugin_devio_issue_cb(const DevioRequest *req);
void plugin_devio_complete_cb(uint64_t id);
void plugin_devio_doorbell_cb(CPUState *cpu, uint64_t doorbell);

#endif /* PLUGIN_H */
