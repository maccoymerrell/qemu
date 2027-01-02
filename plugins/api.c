/*
 * QEMU Plugin API
 *
 * This provides the API that is available to the plugins to interact
 * with QEMU. We have to be careful not to expose internal details of
 * how QEMU works so we abstract out things like translation and
 * instructions to anonymous data types:
 *
 *  qemu_plugin_tb
 *  qemu_plugin_insn
 *  qemu_plugin_register
 *
 * Which can then be passed back into the API to do additional things.
 * As such all the public functions in here are exported in
 * qemu-plugin.h.
 *
 * The general life-cycle of a plugin is:
 *
 *  - plugin is loaded, public qemu_plugin_install called
 *    - the install func registers callbacks for events
 *    - usually an atexit_cb is registered to dump info at the end
 *  - when a registered event occurs the plugin is called
 *     - some events pass additional info
 *     - during translation the plugin can decide to instrument any
 *       instruction
 *  - when QEMU exits all the registered atexit callbacks are called
 *
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 * Copyright (C) 2019, Linaro
 *
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 */

#include "qemu/osdep.h"
#include "qemu/main-loop.h"
#include "qemu/plugin.h"
#include "qemu/log.h"
#include "tcg/tcg.h"
/*
 * PLAN 04 §2.4: "`qemu_plugin_get_registers` / `qemu_plugin_read_register`
 * (upstream): in this build they"
 */
#include "exec/insn-facts.h"
#include "exec/target_page.h"
#include "exec/translation-block.h"
#include "exec/translator.h"
#include "disas/disas.h"
#include "plugin.h"

/* Uninstall and Reset handlers */

void qemu_plugin_uninstall(qemu_plugin_id_t id, qemu_plugin_simple_cb_t cb)
{
    plugin_reset_uninstall(id, cb, false);
}

void qemu_plugin_reset(qemu_plugin_id_t id, qemu_plugin_simple_cb_t cb)
{
    plugin_reset_uninstall(id, cb, true);
}

/*
 * Plugin Register Functions
 *
 * This allows the plugin to register callbacks for various events
 * during the translation.
 */

void qemu_plugin_register_vcpu_init_cb(qemu_plugin_id_t id,
                                       qemu_plugin_vcpu_simple_cb_t cb)
{
    plugin_register_cb(id, QEMU_PLUGIN_EV_VCPU_INIT, cb);
}

void qemu_plugin_register_vcpu_exit_cb(qemu_plugin_id_t id,
                                       qemu_plugin_vcpu_simple_cb_t cb)
{
    plugin_register_cb(id, QEMU_PLUGIN_EV_VCPU_EXIT, cb);
}

static bool tb_is_mem_only(void)
{
    return tb_cflags(tcg_ctx->gen_tb) & CF_MEMI_ONLY;
}

/*
 * PLAN 04 §2.2: "instrumented emulator sees the same shape, which is what
 * 02 §8.2 requires"
 * A block's entry takes no callback where the entry was made already: the
 * block is the rest of one its vCPU entered and left (CF_PLUGIN_ENTERED),
 * or one made again for its memory operations.
 */
static bool tb_entry_made(void)
{
    return tb_is_mem_only() ||
           (tb_cflags(tcg_ctx->gen_tb) & CF_PLUGIN_ENTERED);
}

void qemu_plugin_register_vcpu_tb_exec_cb(struct qemu_plugin_tb *tb,
                                          qemu_plugin_vcpu_udata_cb_t cb,
                                          enum qemu_plugin_cb_flags flags,
                                          void *udata)
{
    if (!tb_entry_made()) {
        plugin_register_dyn_cb__udata(&tb->cbs, cb, flags, udata);
    }
}

void qemu_plugin_register_vcpu_tb_exec_owed_cb(struct qemu_plugin_tb *tb,
                                               qemu_plugin_vcpu_udata_cb_t cb,
                                               enum qemu_plugin_cb_flags flags,
                                               void *udata)
{
    if (!tb_entry_made()) {
        plugin_register_dyn_cb__udata(&tb->cbs, cb, flags, udata);
        g_array_index(tb->cbs, struct qemu_plugin_dyn_cb,
                      tb->cbs->len - 1).type = PLUGIN_CB_REGULAR_OWED;
    }
}

/*
 * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
 * return."
 * The level is the calling vCPU's own, set from its callbacks, and holds from
 * the next delivery.
 */
void qemu_plugin_after_set_level(unsigned int vcpu_index,
                                 enum qemu_plugin_after_level level)
{
    CPUState *cpu = plugin_asking_cpu(vcpu_index);

    cpu->plugin_after_level = level;
    plugin_after_requiet(cpu);
}

/*
 * PLAN 02 §0: "its extent follows from its bytes, it is never minted at
 * another length, and it is keyed solely by its start PC"
 * What was skipped is handed over once: the count goes on from here, in the
 * block the plugin now knows of.
 */
bool qemu_plugin_after_skipped(unsigned int vcpu_index, AfterSkipped *skipped)
{
    CPUState *cpu = plugin_asking_cpu(vcpu_index);

    skipped->block_pc = cpu->plugin_skipped.block_pc;
    skipped->branch = cpu->plugin_skipped.branch;
    skipped->n = cpu->plugin_skipped.n;
    skipped->entered = cpu->plugin_skipped.entered;
    cpu->plugin_skipped.n = 0;
    cpu->plugin_skipped.entered = false;
    cpu->plugin_skipped.branch = NULL;
    return skipped->n || skipped->entered;
}

void qemu_plugin_register_vcpu_tb_exec_cond_cb(struct qemu_plugin_tb *tb,
                                               qemu_plugin_vcpu_udata_cb_t cb,
                                               enum qemu_plugin_cb_flags flags,
                                               enum qemu_plugin_cond cond,
                                               qemu_plugin_u64 entry,
                                               uint64_t imm,
                                               void *udata)
{
    /* PLAN 02 §8.5: "position and thread identity are kept exactly." */
    if (cond == QEMU_PLUGIN_COND_NEVER || tb_entry_made()) {
        return;
    }
    if (cond == QEMU_PLUGIN_COND_ALWAYS) {
        qemu_plugin_register_vcpu_tb_exec_cb(tb, cb, flags, udata);
        return;
    }
    plugin_register_dyn_cond_cb__udata(&tb->cbs, cb, flags,
                                       cond, entry, imm, udata);
}

void qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(
    struct qemu_plugin_tb *tb,
    enum qemu_plugin_op op,
    qemu_plugin_u64 entry,
    uint64_t imm)
{
    /* PLAN 02 §8.5: "position and thread identity are kept exactly." */
    if (!tb_entry_made()) {
        plugin_register_inline_op_on_entry(&tb->cbs, 0, op, entry, imm);
    }
}

void qemu_plugin_register_vcpu_insn_exec_cb(struct qemu_plugin_insn *insn,
                                            qemu_plugin_vcpu_udata_cb_t cb,
                                            enum qemu_plugin_cb_flags flags,
                                            void *udata)
{
    if (!tb_is_mem_only()) {
        plugin_register_dyn_cb__udata(&insn->insn_cbs, cb, flags, udata);
    }
}

void qemu_plugin_register_vcpu_insn_exec_cond_cb(
    struct qemu_plugin_insn *insn,
    qemu_plugin_vcpu_udata_cb_t cb,
    enum qemu_plugin_cb_flags flags,
    enum qemu_plugin_cond cond,
    qemu_plugin_u64 entry,
    uint64_t imm,
    void *udata)
{
    if (cond == QEMU_PLUGIN_COND_NEVER || tb_is_mem_only()) {
        return;
    }
    if (cond == QEMU_PLUGIN_COND_ALWAYS) {
        qemu_plugin_register_vcpu_insn_exec_cb(insn, cb, flags, udata);
        return;
    }
    plugin_register_dyn_cond_cb__udata(&insn->insn_cbs, cb, flags,
                                       cond, entry, imm, udata);
}

void qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(
    struct qemu_plugin_insn *insn,
    enum qemu_plugin_op op,
    qemu_plugin_u64 entry,
    uint64_t imm)
{
    if (!tb_is_mem_only()) {
        plugin_register_inline_op_on_entry(&insn->insn_cbs, 0, op, entry, imm);
    }
}


/*
 * We always plant memory instrumentation because they don't finalise until
 * after the operation has complete.
 */
void qemu_plugin_register_vcpu_mem_cb(struct qemu_plugin_insn *insn,
                                      qemu_plugin_vcpu_mem_cb_t cb,
                                      enum qemu_plugin_cb_flags flags,
                                      enum qemu_plugin_mem_rw rw,
                                      void *udata)
{
    plugin_register_vcpu_mem_cb(&insn->mem_cbs, cb, flags, rw, udata);
}

void qemu_plugin_register_vcpu_mem_inline_per_vcpu(
    struct qemu_plugin_insn *insn,
    enum qemu_plugin_mem_rw rw,
    enum qemu_plugin_op op,
    qemu_plugin_u64 entry,
    uint64_t imm)
{
    plugin_register_inline_op_on_entry(&insn->mem_cbs, rw, op, entry, imm);
}

void qemu_plugin_register_vcpu_tb_trans_cb(qemu_plugin_id_t id,
                                           qemu_plugin_vcpu_tb_trans_cb_t cb)
{
    plugin_register_cb(id, QEMU_PLUGIN_EV_VCPU_TB_TRANS, cb);
}

void qemu_plugin_register_vcpu_syscall_cb(qemu_plugin_id_t id,
                                          qemu_plugin_vcpu_syscall_cb_t cb)
{
    plugin_register_cb(id, QEMU_PLUGIN_EV_VCPU_SYSCALL, cb);
}

void
qemu_plugin_register_vcpu_syscall_ret_cb(qemu_plugin_id_t id,
                                         qemu_plugin_vcpu_syscall_ret_cb_t cb)
{
    plugin_register_cb(id, QEMU_PLUGIN_EV_VCPU_SYSCALL_RET, cb);
}

/*
 * Plugin Queries
 *
 * These are queries that the plugin can make to gauge information
 * from our opaque data types. We do not want to leak internal details
 * here just information useful to the plugin.
 */

/*
 * Translation block information:
 *
 * A plugin can query the virtual address of the start of the block
 * and the number of instructions in it. It can also get access to
 * each translated instruction.
 */

size_t qemu_plugin_tb_n_insns(const struct qemu_plugin_tb *tb)
{
    return tb->n;
}

/*
 * PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size and
 * host load change nothing on the correct path"
 */
size_t qemu_plugin_tb_n_insns_uncut(const struct qemu_plugin_tb *tb)
{
    return tb->n_uncut ? tb->n_uncut : tb->n;
}

uint64_t qemu_plugin_tb_vaddr(const struct qemu_plugin_tb *tb)
{
    const DisasContextBase *db = tcg_ctx->plugin_db;
    return db->pc_first;
}

struct qemu_plugin_insn *
qemu_plugin_tb_get_insn(const struct qemu_plugin_tb *tb, size_t idx)
{
    struct qemu_plugin_insn *insn;
    if (unlikely(idx >= tb->n)) {
        return NULL;
    }
    insn = g_ptr_array_index(tb->insns, idx);
    return insn;
}

/*
 * Instruction information
 *
 * These queries allow the plugin to retrieve information about each
 * instruction being translated.
 */

size_t qemu_plugin_insn_data(const struct qemu_plugin_insn *insn,
                             void *dest, size_t len)
{
    const DisasContextBase *db = tcg_ctx->plugin_db;

    len = MIN(len, insn->len);
    return translator_st(db, dest, insn->vaddr, len) ? len : 0;
}

size_t qemu_plugin_insn_size(const struct qemu_plugin_insn *insn)
{
    return insn->len;
}

uint64_t qemu_plugin_insn_vaddr(const struct qemu_plugin_insn *insn)
{
    return insn->vaddr;
}

void *qemu_plugin_insn_haddr(const struct qemu_plugin_insn *insn)
{
    const DisasContextBase *db = tcg_ctx->plugin_db;
    vaddr page0_last = db->pc_first | ~qemu_target_page_mask();

    if (db->fake_insn) {
        return NULL;
    }

    /*
     * ??? The return value is not intended for use of host memory,
     * but as a proxy for address space and physical address.
     * Thus we are only interested in the first byte and do not
     * care about spanning pages.
     */
    if (insn->vaddr <= page0_last) {
        if (db->host_addr[0] == NULL) {
            return NULL;
        }
        return db->host_addr[0] + insn->vaddr - db->pc_first;
    } else {
        if (db->host_addr[1] == NULL) {
            return NULL;
        }
        return db->host_addr[1] + insn->vaddr - (page0_last + 1);
    }
}

char *qemu_plugin_insn_disas(const struct qemu_plugin_insn *insn)
{
    return plugin_disas(tcg_ctx->cpu, tcg_ctx->plugin_db,
                        insn->vaddr, insn->len);
}

const char *qemu_plugin_insn_symbol(const struct qemu_plugin_insn *insn)
{
    const char *sym = lookup_symbol(insn->vaddr);
    return sym[0] != 0 ? sym : NULL;
}

/*
 * The memory queries allow the plugin to query information about a
 * memory access.
 */

unsigned qemu_plugin_mem_size_shift(qemu_plugin_meminfo_t info)
{
    MemOp op = get_memop(info);
    return op & MO_SIZE;
}

bool qemu_plugin_mem_is_sign_extended(qemu_plugin_meminfo_t info)
{
    MemOp op = get_memop(info);
    return op & MO_SIGN;
}

bool qemu_plugin_mem_is_big_endian(qemu_plugin_meminfo_t info)
{
    MemOp op = get_memop(info);
    return (op & MO_BSWAP) == MO_BE;
}

bool qemu_plugin_mem_is_store(qemu_plugin_meminfo_t info)
{
    return get_plugin_meminfo_rw(info) & QEMU_PLUGIN_MEM_W;
}

/*
 * PLAN 04 §2.8: "upstream, extended: the value up to 64 bytes, `size = 0`
 * for an address-only operation"
 */
bool qemu_plugin_mem_is_address_only(qemu_plugin_meminfo_t info)
{
    return info & QEMU_PLUGIN_MEMINFO_ADDRESS_ONLY;
}

/*
 * PLAN 02 §1.2: "One access per architectural access, with its true
 * address and size"
 * An access stated whole keeps its size with the vCPU.
 */
uint32_t qemu_plugin_mem_size(qemu_plugin_meminfo_t info)
{
    if (info & QEMU_PLUGIN_MEMINFO_ADDRESS_ONLY) {
        return 0;
    }
    if (info & QEMU_PLUGIN_MEMINFO_AREA) {
        return current_cpu->neg.plugin_mem_value_high;
    }
    return 1u << qemu_plugin_mem_size_shift(info);
}

/*
 * PLAN 04 §2.2: "else a read-back of the bytes just transferred"
 * An access stated whole has its bytes from memory, where memory still
 * holds them, and no value otherwise.
 */
int qemu_plugin_mem_get_bytes(qemu_plugin_meminfo_t info, uint8_t *buf)
{
    /*
     * PLAN 04 §2.5: "an unmapped page: no access, value 0, the load position
     * recorded in `cpu->plugin_spec_absent` for the instruction;"
     * A load a wrong-path session did not make has no value: the stand-in
     * the instruction went on with is none of memory's.
     * PLAN 02a §10: "Report a value it did not observe as if it had (01
     * §4.7): an absent value is reported absent."
     */
    if (!qemu_plugin_mem_is_store(info) && spec_load_absent(current_cpu)) {
        return 0;
    }
    if (!(info & QEMU_PLUGIN_MEMINFO_AREA)) {
        return -1;
    }
    if (!(info & QEMU_PLUGIN_MEMINFO_HELD)) {
        return 0;
    }
    return plugin_mem_read_back(current_cpu, qemu_plugin_mem_is_store(info),
                                buf);
}

qemu_plugin_mem_value qemu_plugin_mem_get_value(qemu_plugin_meminfo_t info)
{
    uint64_t low = current_cpu->neg.plugin_mem_value_low;
    qemu_plugin_mem_value value;

    switch (qemu_plugin_mem_size_shift(info)) {
    case 0:
        value.type = QEMU_PLUGIN_MEM_VALUE_U8;
        value.data.u8 = (uint8_t)low;
        break;
    case 1:
        value.type = QEMU_PLUGIN_MEM_VALUE_U16;
        value.data.u16 = (uint16_t)low;
        break;
    case 2:
        value.type = QEMU_PLUGIN_MEM_VALUE_U32;
        value.data.u32 = (uint32_t)low;
        break;
    case 3:
        value.type = QEMU_PLUGIN_MEM_VALUE_U64;
        value.data.u64 = low;
        break;
    case 4:
        value.type = QEMU_PLUGIN_MEM_VALUE_U128;
        value.data.u128.low = low;
        value.data.u128.high = current_cpu->neg.plugin_mem_value_high;
        break;
    default:
        g_assert_not_reached();
    }
    return value;
}

int qemu_plugin_num_vcpus(void)
{
    return plugin_num_vcpus();
}

/*
 * Plugin output
 */
void qemu_plugin_outs(const char *string)
{
    qemu_log_mask(CPU_LOG_PLUGIN, "%s", string);
}

bool qemu_plugin_bool_parse(const char *name, const char *value, bool *ret)
{
    return name && value && qapi_bool_parse(name, value, ret, NULL);
}

/*
 * The vCPU a state-view query names, which is the one asking.
 * PLAN 02a §4: "On request, for the executing vCPU: the privilege level;
 * the address-space root (and that it is"
 */
CPUState *plugin_asking_cpu(unsigned int vcpu_index)
{
    g_assert(current_cpu && current_cpu->cpu_index == vcpu_index);
    return current_cpu;
}

/*
 * PLAN 04 §2.4: "enumerate and read the declared regfile (P1's
 * `insn_facts_regfile_role` table) — one register"
 * A handle is a register's place in that file, counted from one; its name
 * is its role and its number within the role.  The registers are the
 * calling vCPU's, each as wide as its CPU has it at the call: one the CPU
 * does not have is not among them.
 * PLAN 02 §5.2: "shared by a `clone` without a new TLS, absent on MIPS
 * without `UserLocal`"
 */
GArray *qemu_plugin_get_registers(void)
{
    GArray *regs = g_array_new(true, true,
                               sizeof(qemu_plugin_reg_descriptor));
    const char *role;
    RegRef reg;

    g_assert(current_cpu);
    for (unsigned int i = 0;
         (role = insn_facts_regfile_at(i, &reg)) != NULL; i++) {
        g_autofree char *name = g_strdup_printf("%s:%u", role, reg.arch_id);
        qemu_plugin_reg_descriptor desc = {
            .handle = GUINT_TO_POINTER(i + 1),
            .name = g_intern_string(name),
            .role = reg.role,
            .arch_id = reg.arch_id,
            .width = insn_facts_regfile_in_force(i, cpu_env(current_cpu)),
        };

        if (desc.width) {
            g_array_append_val(regs, desc);
        }
    }
    return regs;
}

bool qemu_plugin_read_memory_vaddr(uint64_t addr, GByteArray *data, size_t len)
{
    g_assert(current_cpu);

    if (len == 0) {
        return false;
    }

    g_byte_array_set_size(data, len);

    /*
     * PLAN 02 §5.1: "bytes at that address are read through the live context,
     * as the tracer's own read and not the"
     */
    return plugin_read_guest(current_cpu, addr, data->data, len);
}

/*
 * PLAN 04 §2.4: "declaration serves the op-walk, the `after` values and the
 * register-file records."
 * The register's bytes as the emulator's state holds them, appended: as
 * many as the calling vCPU's CPU has of it at the call.
 */
int qemu_plugin_read_register(struct qemu_plugin_register *reg, GByteArray *buf)
{
    unsigned int i = GPOINTER_TO_UINT(reg) - 1;
    guint before = buf->len;
    RegRef ref;
    int has;

    g_assert(current_cpu);
    if (!reg || !insn_facts_regfile_at(i, &ref)) {
        return -1;
    }
    has = insn_facts_regfile_in_force(i, cpu_env(current_cpu));
    g_byte_array_set_size(buf, before + ref.width);
    insn_facts_regfile_bytes(i, cpu_env(current_cpu), buf->data + before);
    g_byte_array_set_size(buf, before + has);
    return has;
}

/*
 * P3 -- the event queue (03 P3, 04 §2.3)
 *
 * PLAN 04 §2.3: "A per-vCPU grow-only array (`cpu_plugin_event_push(cpu,
 * Event)`) carrying 03 P3's"
 * An event that carries registers owns the arrays that hold them: they are
 * let go with the events a drain handed out, at the drain after it.
 */
static void plugin_events_let_go(GArray *events)
{
    for (guint i = 0; i < events->len; i++) {
        Event *event = &g_array_index(events, Event, i);

        g_free((void *)event->changed);
        g_free((void *)event->changed_values);
        g_free((void *)event->regs);
        g_free((void *)event->reg_values);
    }
    g_array_set_size(events, 0);
}

void plugin_events_free(CPUState *cpu)
{
    if (cpu->plugin_events) {
        plugin_events_let_go(cpu->plugin_events);
        plugin_events_let_go(cpu->plugin_events_out);
        plugin_events_let_go(cpu->plugin_events_held);
        g_array_free(cpu->plugin_events, true);
        g_array_free(cpu->plugin_events_out, true);
        g_array_free(cpu->plugin_events_held, true);
        cpu->plugin_events = cpu->plugin_events_out = NULL;
        cpu->plugin_events_held = NULL;
    }
    if (cpu->plugin_departing_regs) {
        g_byte_array_free(cpu->plugin_departing_regs, true);
        cpu->plugin_departing_regs = NULL;
    }
    if (cpu->plugin_raise_held) {
        g_array_free(cpu->plugin_raise_held, true);
        cpu->plugin_raise_held = NULL;
    }
    if (cpu->plugin_decoded) {
        g_ptr_array_free(cpu->plugin_decoded, true);
        cpu->plugin_decoded = NULL;
    }
    cpu->plugin_events_on = false;
}

/*
 * PLAN 04 §2.3: "with its stamp `{ vcpu, priv, root }` read at the push
 * through `TCGCPUOps::plugin_state`"
 * The stamp is what the state view answers the vCPU at the push, which the
 * vCPU's own thread makes.
 */
static void plugin_event_queue(CPUState *cpu, Event event, GArray *queue)
{
    const char *no_root;

    /*
     * PLAN 04 §2.3: "never drops; a push inside a session (P5) is not
     * made."
     */
    if (!cpu->plugin_events_on || cpu->plugin_spec_mode) {
        g_free((void *)event.changed);
        g_free((void *)event.changed_values);
        g_free((void *)event.regs);
        g_free((void *)event.reg_values);
        return;
    }
    event.stamp.vcpu = cpu->cpu_index;
    event.stamp.priv = qemu_plugin_priv_level(cpu->cpu_index);
    qemu_plugin_addr_space_root(cpu->cpu_index, &event.stamp.root, &no_root);
    g_array_append_val(queue, event);
    /*
     * PLAN 03 §P3: "so each event is applied before the facts of the"
     * The instruction the event precedes is delivered, whatever the level.
     */
    cpu->plugin_after_owed = true;
    plugin_after_requiet(cpu);
}

void cpu_plugin_event_push(CPUState *cpu, Event event)
{
    plugin_event_queue(cpu, event, cpu->plugin_events);
}

/*
 * PLAN 02 §3.1: "An **instruction-fetch fault** inside a block has no
 * instruction"
 * A handler whose first fetch faults is entered with no instruction at all,
 * and the delivery that entered it is then the last thing on the queue.
 */
bool plugin_events_end_entered(CPUState *cpu)
{
    GArray *queue = cpu->plugin_events;
    const Event *last;

    if (!queue || !queue->len) {
        return false;
    }
    last = &g_array_index(queue, Event, queue->len - 1);
    return last->type == EVENT_EXC_ENTER || last->type == EVENT_INT_ENTER;
}

/*
 * PLAN 03 §P3: "drains at the start of every `after` callback, so each event
 * is applied before the facts of the"
 * An event the instruction in flight makes precedes the instruction after
 * it: it waits beside the queue until the `after` of the one that made it
 * has been delivered, and joins the queue then.
 */
void cpu_plugin_event_follow(CPUState *cpu, Event event)
{
    plugin_event_queue(cpu, event, cpu->plugin_after ?
                       cpu->plugin_events_held : cpu->plugin_events);
}

void plugin_events_release(CPUState *cpu)
{
    GArray *held = cpu->plugin_events_held;

    /*
     * PLAN 02a §5: "**Events are not produced by the session**: no path
     * event, no address-space event, no thread-pointer event, no device
     * request, no marker."
     * What is held is of the instruction the session runs within, whose
     * own delivery releases it once the session has ended.
     */
    if (cpu->plugin_spec_mode) {
        return;
    }
    if (held && held->len) {
        g_array_append_vals(cpu->plugin_events, held->data, held->len);
        g_array_set_size(held, 0);
        /* They precede the next instruction, which is delivered. */
        cpu->plugin_after_owed = true;
        plugin_after_requiet(cpu);
    }
}

void plugin_event_regfile(CPUState *cpu, Event *event, GByteArray *snapshot,
                          uint64_t pc)
{
    uint8_t (*values)[QEMU_PLUGIN_VALUE_MAX];
    RegRef *regs;

    event->n_regs = plugin_regfile_rows(cpu, snapshot ? snapshot :
                                        plugin_regfile_snapshot(cpu),
                                        pc, &regs, &values);
    event->regs = regs;
    event->reg_values = values;
}

/*
 * PLAN 03 §T4: "its full register file goes to T9 before its first entry"
 * PLAN 04 §2.3: "single producer and single consumer, both the owning vCPU
 * thread; never drops"
 * The thread that creates @cpu may not write to its queue: the event is
 * work @cpu does itself, behind the plugins' start of it, which turned the
 * queue on, and ahead of its first instruction and its first signal.  Its
 * register file is the one the new thread starts with.
 */
static void plugin_thread_starts(CPUState *cpu, run_on_cpu_data handle)
{
    Event event = {
        .type = EVENT_THREAD_CREATE, .value = handle.host_ulong,
        .pc = cpu->cc->get_pc(cpu)
    };

    if (cpu->plugin_events_on) {
        plugin_event_regfile(cpu, &event, NULL, event.pc);
        cpu_plugin_event_push(cpu, event);
    }
}

void plugin_thread_create(CPUState *cpu, uint64_t handle)
{
    async_run_on_cpu(cpu, plugin_thread_starts, RUN_ON_CPU_HOST_ULONG(handle));
}

void plugin_thread_exit(CPUState *cpu, uint64_t handle)
{
    cpu_plugin_event_push(cpu, (Event) { .type = EVENT_THREAD_EXIT,
                                         .value = handle });
}

void qemu_plugin_cpu_events_set(unsigned int vcpu_index, bool on)
{
    CPUState *cpu = plugin_asking_cpu(vcpu_index);

    if (!cpu->plugin_events) {
        cpu->plugin_events = g_array_new(false, true, sizeof(Event));
        cpu->plugin_events_out = g_array_new(false, true, sizeof(Event));
        cpu->plugin_events_held = g_array_new(false, true, sizeof(Event));
    }
    cpu->plugin_events_on = on;
}

/*
 * PLAN 04 §2.7: "P7: `qemu_plugin_register_nosplit_sequences` stores the
 * patterns; `translator_loop`, at a clean"
 * Stored once, at install, before a vCPU runs; translation reads them
 * without a lock because nothing writes them again.
 */
static uint8_t *nosplit_patterns;
static size_t nosplit_n, nosplit_len;

void qemu_plugin_register_nosplit_sequences(const uint8_t *patterns,
                                            size_t n, size_t len)
{
    if (nosplit_patterns || !patterns || n == 0 || len == 0 ||
        len > QEMU_PLUGIN_NOSPLIT_MAX_LEN) {
        error_report("qemu_plugin_register_nosplit_sequences: refused "
                     "(%s; n=%zu, len=%zu, at most %d bytes)",
                     nosplit_patterns ? "already registered" : "bad patterns",
                     n, len, QEMU_PLUGIN_NOSPLIT_MAX_LEN);
        exit(EXIT_FAILURE);
    }
    nosplit_patterns = g_memdup2(patterns, n * len);
    nosplit_n = n;
    nosplit_len = len;
}

const uint8_t *plugin_nosplit_sequences(size_t *n, size_t *len)
{
    if (n) {
        *n = nosplit_n;
    }
    if (len) {
        *len = nosplit_len;
    }
    return nosplit_patterns;
}

/*
 * PLAN 04 §2.7: "`qemu_plugin_register_vm_shutdown_cb`/`vm_reset_cb`
 * dispatched on a vCPU thread before teardown"
 * PLAN 04 §2.7: "`qemu_plugin_register_devio_cb` from the block backend with
 * the per-vCPU"
 * A user-mode process is no machine: it neither shuts down nor resets, and
 * has no device, so there none of these is ever called.
 */
void qemu_plugin_register_vm_shutdown_cb(qemu_plugin_id_t id,
                                         qemu_plugin_vm_event_cb_t cb)
{
    plugin_register_cb(id, QEMU_PLUGIN_EV_VM_SHUTDOWN, cb);
}

void qemu_plugin_register_vm_reset_cb(qemu_plugin_id_t id,
                                      qemu_plugin_vm_event_cb_t cb)
{
    plugin_register_cb(id, QEMU_PLUGIN_EV_VM_RESET, cb);
}

void qemu_plugin_register_devio_cb(qemu_plugin_id_t id,
                                   qemu_plugin_devio_issue_cb_t issue_cb,
                                   qemu_plugin_devio_complete_cb_t complete_cb,
                                   qemu_plugin_devio_doorbell_cb_t doorbell_cb)
{
    plugin_register_cb(id, QEMU_PLUGIN_EV_DEVIO_ISSUE, issue_cb);
    plugin_register_cb(id, QEMU_PLUGIN_EV_DEVIO_COMPLETE, complete_cb);
    plugin_register_cb(id, QEMU_PLUGIN_EV_DEVIO_DOORBELL, doorbell_cb);
}

/*
 * PLAN 04 §2.3: "a drain hands out the array and resets its length"
 * Two arrays take turns: the one handed out stays as it is until the next
 * drain, and pushes meanwhile go to the other.
 */
const Event *qemu_plugin_drain_cpu_events(unsigned int vcpu_index, size_t *n)
{
    CPUState *cpu = plugin_asking_cpu(vcpu_index);
    GArray *out = cpu->plugin_events;

    *n = 0;
    if (!out) {
        return NULL;
    }
    plugin_events_let_go(cpu->plugin_events_out);
    cpu->plugin_events = cpu->plugin_events_out;
    cpu->plugin_events_out = out;
    *n = out->len;
    /*
     * PLAN 03 §P3: "so each event is applied before the facts of the"
     * The instruction the events preceded is delivered, whatever the level:
     * a drain made in its own delivery leaves nothing owed.
     */
    cpu->plugin_after_owed = cpu->plugin_after_owed || out->len;
    plugin_after_requiet(cpu);
    return (const Event *)out->data;
}

/*
 * PLAN 04 §2.3: "`changed` = registers differing from the pre-delivery
 * snapshot"
 * PLAN 02 §3.4: "Each is recorded as a register-file update of every
 * register the OS changed, plus the redirect to its target."
 * The difference is the one a system call's completion takes, and the
 * event owns the two arrays it gives.  A transfer that changed no register
 * is none, and nothing is queued.
 */
void plugin_os_transfer(CPUState *cpu, EventType type, uint64_t target_pc,
                        GByteArray *before)
{
    Event event = { .type = type, .pc = target_pc };
    uint8_t (*values)[QEMU_PLUGIN_VALUE_MAX];
    RegRef *changed;

    event.n_changed = plugin_regfile_diff(cpu, before, &changed, &values);
    event.changed = changed;
    event.changed_values = values;
    if (event.n_changed) {
        cpu_plugin_event_push(cpu, event);
    }
}

struct qemu_plugin_scoreboard *qemu_plugin_scoreboard_new(size_t element_size)
{
    return plugin_scoreboard_new(element_size);
}

void qemu_plugin_scoreboard_free(struct qemu_plugin_scoreboard *score)
{
    plugin_scoreboard_free(score);
}

void *qemu_plugin_scoreboard_find(struct qemu_plugin_scoreboard *score,
                                  unsigned int vcpu_index)
{
    g_assert(vcpu_index < qemu_plugin_num_vcpus());
    /* we can't use g_array_index since entry size is not statically known */
    char *base_ptr = score->data->data;
    return base_ptr + vcpu_index * g_array_get_element_size(score->data);
}

static uint64_t *plugin_u64_address(qemu_plugin_u64 entry,
                                    unsigned int vcpu_index)
{
    char *ptr = qemu_plugin_scoreboard_find(entry.score, vcpu_index);
    return (uint64_t *)(ptr + entry.offset);
}

void qemu_plugin_u64_add(qemu_plugin_u64 entry, unsigned int vcpu_index,
                         uint64_t added)
{
    *plugin_u64_address(entry, vcpu_index) += added;
}

uint64_t qemu_plugin_u64_get(qemu_plugin_u64 entry,
                             unsigned int vcpu_index)
{
    return *plugin_u64_address(entry, vcpu_index);
}

void qemu_plugin_u64_set(qemu_plugin_u64 entry, unsigned int vcpu_index,
                         uint64_t val)
{
    *plugin_u64_address(entry, vcpu_index) = val;
}

uint64_t qemu_plugin_u64_sum(qemu_plugin_u64 entry)
{
    uint64_t total = 0;
    for (int i = 0, n = qemu_plugin_num_vcpus(); i < n; ++i) {
        total += qemu_plugin_u64_get(entry, i);
    }
    return total;
}

/*
 * P5 -- the session's entry points (03 P5, 04 §2.5).  The session is the
 * asking vCPU's, and each call is made by that vCPU's thread, from a
 * callback of its own.
 * PLAN 04 §2.5: "`qemu_plugin_spec_begin(vcpu)` (refuse if `!paging`; save;
 * mark the clock; set `plugin_spec_mode`)"
 * PLAN 02a §5: "it refuses to start while address translation is off (02
 * §6.4)."
 */
/*
 * PLAN 02 §6.3: "Privilege and translation regime stay as they were at the
 * terminator."
 * Where the session runs from the state its instruction began in
 * (cpu_plugin_spec_from()), translation is judged in that state: the
 * session is opened, asked, and ended where translation is off there.
 */
Session qemu_plugin_spec_begin(unsigned int vcpu_index)
{
    CPUState *cpu = plugin_asking_cpu(vcpu_index);
    bool from = cpu_plugin_spec_from(cpu);
    Session s;

    if (!from && !qemu_plugin_paging_enabled(vcpu_index)) {
        return NULL;
    }
    s = cpu_plugin_spec_begin(cpu);
    if (s && from && !qemu_plugin_paging_enabled(vcpu_index)) {
        cpu_plugin_spec_end(s);
        return NULL;
    }
    return s;
}

void qemu_plugin_spec_set_pc(Session session, uint64_t pc)
{
    cpu_plugin_spec_set_pc(session, pc);
}

/*
 * PLAN 04 §2.5: "until `TERMINATOR`, `IFETCH_FAULT` or `RERUN`;
 * `insns_executed` = delivered `after`s"
 */
Result qemu_plugin_spec_exec_block(Session session, uint64_t limit)
{
    return cpu_plugin_spec_exec_block(session, limit);
}

/*
 * PLAN 04 §2.5: "`qemu_plugin_spec_end` (restore; invalidate the logged TLB
 * entries; discard the buffer;"
 */
void qemu_plugin_spec_end(Session session)
{
    cpu_plugin_spec_end(session);
}

