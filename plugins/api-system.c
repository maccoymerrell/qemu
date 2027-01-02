/*
 * QEMU Plugin API - System specific implementations
 *
 * This provides the APIs that have a specific system implementation
 * or are only relevant to system-mode.
 *
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 * Copyright (C) 2019-2025, Linaro
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/main-loop.h"
#include "qapi/error.h"
#include "migration/blocker.h"
#include "hw/boards.h"
#include "qemu/plugin-memory.h"
#include "qemu/plugin.h"
/*
 * PLAN 04 §2.4: "One `TCGCPUOps` hook per fact; `plugins/api.c` wraps each
 * into the `qemu_plugin_*` function of 03"
 */
#include "accel/tcg/cpu-ops.h"
#include "exec/page-protection.h"
#include "exec/target_page.h"
#include "system/cpu-timers.h"
#include "plugin.h"

/*
 * In system mode we cannot trace the binary being executed so the
 * helpers all return NULL/0.
 */
const char *qemu_plugin_path_to_binary(void)
{
    return NULL;
}

uint64_t qemu_plugin_start_code(void)
{
    return 0;
}

uint64_t qemu_plugin_end_code(void)
{
    return 0;
}

uint64_t qemu_plugin_entry_code(void)
{
    return 0;
}

/*
 * Virtual Memory queries
 */

static __thread struct qemu_plugin_hwaddr hwaddr_info;

struct qemu_plugin_hwaddr *qemu_plugin_get_hwaddr(qemu_plugin_meminfo_t info,
                                                  uint64_t vaddr)
{
    CPUState *cpu = current_cpu;
    unsigned int mmu_idx = get_mmuidx(info);
    enum qemu_plugin_mem_rw rw = get_plugin_meminfo_rw(info);
    hwaddr_info.is_store = (rw & QEMU_PLUGIN_MEM_W) != 0;

    assert(mmu_idx < NB_MMU_MODES);

    if (!tlb_plugin_lookup(cpu, vaddr, mmu_idx,
                           hwaddr_info.is_store, &hwaddr_info)) {
        error_report("invalid use of qemu_plugin_get_hwaddr");
        return NULL;
    }

    return &hwaddr_info;
}

bool qemu_plugin_hwaddr_is_io(const struct qemu_plugin_hwaddr *haddr)
{
    return haddr->is_io;
}

uint64_t qemu_plugin_hwaddr_phys_addr(const struct qemu_plugin_hwaddr *haddr)
{
    if (haddr) {
        return haddr->phys_addr;
    }
    return 0;
}

const char *qemu_plugin_hwaddr_device_name(const struct qemu_plugin_hwaddr *h)
{
    if (h && h->is_io) {
        MemoryRegion *mr = h->mr;
        if (!mr->name) {
            unsigned maddr = (uintptr_t)mr;
            g_autofree char *temp = g_strdup_printf("anon%08x", maddr);
            return g_intern_string(temp);
        } else {
            return g_intern_string(mr->name);
        }
    } else {
        return g_intern_static_string("RAM");
    }
}

/*
 * Time control
 */
static bool has_control;
static Error *migration_blocker;

const void *qemu_plugin_request_time_control(void)
{
    if (!has_control) {
        has_control = true;
        error_setg(&migration_blocker,
                   "TCG plugin time control does not support migration");
        migrate_add_blocker(&migration_blocker, NULL);
        return &has_control;
    }
    return NULL;
}

static void advance_virtual_time__async(CPUState *cpu, run_on_cpu_data data)
{
    int64_t new_time = data.host_ulong;
    qemu_clock_advance_virtual_time(new_time);
}

void qemu_plugin_update_ns(const void *handle, int64_t new_time)
{
    if (handle == &has_control) {
        /* Need to execute out of cpu_exec, so bql can be locked. */
        async_run_on_cpu(current_cpu,
                         advance_virtual_time__async,
                         RUN_ON_CPU_HOST_ULONG(new_time));
    }
}

/*
 * PLAN 04 §2.6: "`time_shift_ns` = the sum of every frozen interval in a run
 * (both freezes), reported in the stats sidecar beside run and close time"
 * PLAN 04 §2.6: "under `-icount` guest time is a function of retired
 * instructions"
 * There the clock is never held, and the sum stays 0.
 */
uint64_t qemu_plugin_time_shift_ns(void)
{
    return cpu_ticks_plugin_held();
}

/*
 * The state view (03 P4) in system mode, from the hooks a target fills.
 * The wrappers are here and not in api.c because a target's hook table is
 * laid out by mode, and api.c is built once for both.
 * PLAN 04 §2.4: "One `TCGCPUOps` hook per fact; `plugins/api.c` wraps each
 * into the `qemu_plugin_*` function of 03"
 * PLAN 04 §2.4: "P4, returning user-mode constants where the hook is absent
 * (`priv = PRIV_USER`, `paging = true`,"
 */
typedef struct StateView {
    unsigned int priv;
    uint64_t root;
    bool programmed;
    bool paging;
    const char *no_root;        /* why the core has no root register */
} StateView;

static StateView state_view(CPUState *cpu)
{
    const TCGCPUOps *ops = cpu->cc->tcg_ops;
    StateView s = { .priv = PRIV_USER, .programmed = true, .paging = true };

    if (ops->plugin_state) {
        s.no_root = ops->plugin_state(cpu, &s.priv, &s.root, &s.programmed,
                                      &s.paging);
    }
    return s;
}

unsigned int plugin_priv_level(CPUState *cpu)
{
    return state_view(cpu).priv;
}

/*
 * The events a target's delivery of an exception or an interrupt, its
 * exception return and its root write make (03 P3), each from a call at
 * the site.
 * PLAN 04 §2.3: "the same delivery functions for asynchronous classes; the
 * vCPU records `{departure_pc, root, thread pointer}`"
 * The context that runs is its privilege and root, and the PC it resumes
 * at, the thread pointer and the stack pointer the target names.  It is
 * recorded for the delivery in flight alone.
 */
static void plugin_context_now(CPUState *cpu, struct PluginContext *c)
{
    const TCGCPUOps *ops = cpu->cc->tcg_ops;
    StateView s = state_view(cpu);

    *c = (struct PluginContext) {
        .pc = cpu->cc->get_pc(cpu), .priv = s.priv, .root = s.root
    };
    if (ops->plugin_context) {
        ops->plugin_context(cpu, &c->pc, &c->tp, &c->sp);
    }
}

/*
 * PLAN 04 §2.3: "each target's synchronous exception delivery (x86
 * `do_interrupt_all` for faults/traps,"
 * A delivery calls plugin_exc_departs() as it begins and
 * plugin_exc_entered() once the new state is in place.  An instruction of
 * syscall kind whose `after` is still owed retired into its trap, and the
 * level returns after it; any other exception returns to the instruction it
 * stopped.  An instruction of another kind whose `after` is owed is taking
 * an event itself (x86 VMRUN, one it injects), and the level returns to the
 * first instruction of the context it has put in place.
 */
void plugin_exc_departs(CPUState *cpu)
{
    const struct qemu_plugin_after *rec = cpu->plugin_after;

    cpu->plugin_takes_event = rec && rec->kind != KIND_SYSCALL;
    /*
     * PLAN 02 §7.2: "The tracer's own cost, instrumentation and excursions
     * alike, shifts guest-visible time as little as possible"
     * The walk of the register file is the instrument's work, made between
     * two blocks: the clock stands still through it, as through a dispatch.
     */
    if (cpu->plugin_events_on) {
        cpu_plugin_vclock_pause(cpu);
        plugin_context_now(cpu, &cpu->plugin_departing);
        cpu->plugin_departing.trap = rec && rec->kind == KIND_SYSCALL;
        if (cpu->plugin_departing_regs) {
            g_byte_array_free(cpu->plugin_departing_regs, true);
        }
        cpu->plugin_departing_regs = plugin_regfile_snapshot(cpu);
        cpu_plugin_vclock_resume(cpu);
    }
}

/*
 * PLAN 02 §4: "every register that differs from the departure state is
 * recorded as a register-file update"
 * The file departed, at the PC departed, and the registers the delivery
 * changed from it; the departure's snapshot is taken back.
 */
static void plugin_departure_regs(CPUState *cpu, Event *event)
{
    GByteArray *left = cpu->plugin_departing_regs;
    uint8_t (*values)[QEMU_PLUGIN_VALUE_MAX];
    GByteArray *copy;
    RegRef *changed;

    if (!left) {
        return;
    }
    copy = g_byte_array_sized_new(left->len);
    g_byte_array_append(copy, left->data, left->len);
    event->n_changed = plugin_regfile_diff(cpu, copy, &changed, &values);
    event->changed = changed;
    event->changed_values = values;
    plugin_event_regfile(cpu, event, left, cpu->plugin_departing.pc);
    cpu->plugin_departing_regs = NULL;
}

/*
 * PLAN 04 §2.3: "`user_sp` = the user stack pointer register when the
 * entering privilege was `PRIV_USER`"
 */
void plugin_exc_entered(CPUState *cpu, bool async)
{
    const struct PluginContext *was = &cpu->plugin_departing;
    const TCGCPUOps *ops = cpu->cc->tcg_ops;
    Event event = { .type = async ? EVENT_INT_ENTER : EVENT_EXC_ENTER,
                    .exc_kind = RAISE_REEXEC, .pc = was->pc };

    cpu->plugin_takes_event = false;
    if (!cpu->plugin_events_on) {
        return;
    }
    /*
     * PLAN 02 §7.2: "The tracer's own cost, instrumentation and excursions
     * alike, shifts guest-visible time as little as possible"
     */
    cpu_plugin_vclock_pause(cpu);
    if (was->priv == PRIV_USER) {
        event.has_user_sp = true;
        event.user_sp = was->sp;
    }
    /*
     * PLAN 02 §3.3: "a level is entered where one is saved and left at the
     * return that consumes it"
     * An interrupt resumes where it was taken, and the level it enters is
     * left as any is, at the exception return that goes back there
     * (plugin_exc_return()): nothing is kept of the departure past this.
     */
    if (!async && was->trap && cpu->plugin_after) {
        event.exc_kind = RAISE_TRAP;
        event.pc = cpu->plugin_after->next_pc;
    } else if (!async && ops->exception_class &&
               ops->exception_class(cpu) != RAISE_REEXEC) {
        /*
         * PLAN 04 §2.3: "`kind` by `exception_class`; `user_sp` = the user
         * stack pointer register"
         * A trap taken behind an instruction that has retired resumes where
         * it was taken from.
         */
        event.exc_kind = RAISE_TRAP;
    }
    plugin_departure_regs(cpu, &event);
    cpu_plugin_event_follow(cpu, event);
    /*
     * PLAN 02 §5.2: "A thread is named by its user stack pointer at the true
     * endpoints of its kernel excursions, in its address space."
     * The root the delivery put in place governs from here, behind the
     * entry: the thread was entered from in its own address space.
     */
    if (cpu->plugin_root_owed) {
        cpu->plugin_root_owed = false;
        plugin_as_change(cpu);
    }
    cpu_plugin_vclock_resume(cpu);
}

/*
 * PLAN 04 §2.3: "after the new state is in place; `user_sp` when the new
 * privilege is `PRIV_USER`"
 */
void plugin_exc_return(CPUState *cpu, uint64_t target_pc)
{
    Event event = { .type = EVENT_EXC_RETURN, .pc = target_pc };
    struct PluginContext now;

    if (!cpu->plugin_events_on) {
        return;
    }
    /*
     * PLAN 02 §7.2: "The tracer's own cost, instrumentation and excursions
     * alike, shifts guest-visible time as little as possible"
     */
    cpu_plugin_vclock_pause(cpu);
    plugin_context_now(cpu, &now);
    if (now.priv == PRIV_USER) {
        event.has_user_sp = true;
        event.user_sp = now.sp;
    }
    plugin_event_regfile(cpu, &event, NULL, target_pc);
    cpu_plugin_event_follow(cpu, event);
    cpu_plugin_vclock_resume(cpu);
}

/*
 * PLAN 04 §2.3: "the committed root write: x86 `cpu_x86_update_cr3`; Arm
 * `TTBR0_EL1` write"
 * A root a delivery in flight puts in place (the host's at a #VMEXIT, a task
 * gate's) is told once the delivery has entered (plugin_exc_entered()), with
 * the value read there, when all of the handler's state is in place.
 */
void plugin_as_change(CPUState *cpu)
{
    if (cpu->plugin_departing_regs) {
        cpu->plugin_root_owed = true;
        return;
    }
    cpu_plugin_event_follow(cpu, (Event) { .type = EVENT_AS_CHANGE,
                                           .value = state_view(cpu).root });
}

PRIV qemu_plugin_priv_level(unsigned int vcpu_index)
{
    return plugin_priv_level(plugin_asking_cpu(vcpu_index));
}

/*
 * PLAN 04 §2.4: "with `programmed = false` and a static reason), which T7
 * refuses (02 §5.4)."
 */
bool qemu_plugin_addr_space_root(unsigned int vcpu_index, uint64_t *root,
                                 const char **reason)
{
    StateView s = state_view(plugin_asking_cpu(vcpu_index));

    *root = s.root;
    *reason = s.no_root;
    return s.programmed && !s.no_root;
}

bool qemu_plugin_paging_enabled(unsigned int vcpu_index)
{
    return state_view(plugin_asking_cpu(vcpu_index)).paging;
}

bool qemu_plugin_vaddr_is_kernel(unsigned int vcpu_index, uint64_t vaddr)
{
    CPUState *cpu = plugin_asking_cpu(vcpu_index);
    const TCGCPUOps *ops = cpu->cc->tcg_ops;

    return ops->vaddr_is_kernel && ops->vaddr_is_kernel(cpu, vaddr);
}

/*
 * PLAN 04 §2.4: "gains). Two plugin functions wrap it:
 * `qemu_plugin_fetchable` = the FETCH walk succeeds,"
 * PLAN 04 §2.4: "`prot & PAGE_EXEC`, and `address_space_translate` of
 * `paddr` lands in a RAM or ROM `MemoryRegion`"
 */
bool plugin_fetch_page(CPUState *cpu, vaddr addr, unsigned int priv,
                       void **hostp, uint64_t *page)
{
    const TCGCPUOps *ops = cpu->cc->tcg_ops;
    MemTxAttrs attrs;
    hwaddr paddr;
    void *host;
    int prot;

    if (!ops->probe_translate ||
        !ops->probe_translate(cpu, addr, MMU_INST_FETCH, priv, &paddr,
                              &prot, &attrs) ||
        !(prot & PAGE_EXEC)) {
        return false;
    }
    host = cpu_ram_ptr(cpu, paddr, attrs, 1, page);
    if (host && hostp) {
        *hostp = host;
    }
    return host != NULL;
}

bool qemu_plugin_fetchable(unsigned int vcpu_index, uint64_t vaddr, PRIV priv)
{
    return plugin_fetch_page(plugin_asking_cpu(vcpu_index), vaddr, priv,
                             NULL, NULL);
}

/*
 * PLAN 04 §2.4: "current privilege succeeds and lands in RAM (false for a
 * device or no translation). User mode:"
 */
bool qemu_plugin_phys_page(unsigned int vcpu_index, uint64_t vaddr,
                           uint64_t *ppage)
{
    CPUState *cpu = plugin_asking_cpu(vcpu_index);
    const TCGCPUOps *ops = cpu->cc->tcg_ops;
    MemTxAttrs attrs;
    hwaddr paddr;
    int prot;

    if (!ops->probe_translate ||
        !ops->probe_translate(cpu, vaddr, MMU_DATA_LOAD,
                              plugin_priv_level(cpu), &paddr, &prot,
                              &attrs) ||
        !cpu_ram_ptr(cpu, paddr, attrs, 1, NULL)) {
        return false;
    }
    *ppage = paddr & qemu_target_page_mask();
    return true;
}

/*
 * PLAN 02 §1: "an access with no RAM translation, a device or an"
 * Whether a store at @paddr lands in memory.  One to a ROM reaches none, and
 * one to a flash device is a command to it, whatever a load there reads.
 */
static bool store_lands_in_ram(CPUState *cpu, hwaddr paddr, MemTxAttrs attrs)
{
    AddressSpace *as = cpu_get_address_space(cpu,
                                             cpu_asidx_from_attrs(cpu, attrs));
    hwaddr xlat, span = 1;
    MemoryRegion *mr;

    RCU_READ_LOCK_GUARD();
    mr = address_space_translate(as, paddr, &xlat, &span, true, attrs);
    return memory_region_is_ram(mr) && !memory_region_is_rom(mr) &&
           !memory_region_is_ram_device(mr);
}

/*
 * PLAN 04 §2.2: "read-back of the bytes just transferred), phys_page? }`"
 * PLAN 02 §1: "in system mode with
 * `physaddr=1` the physical page it touched"
 *
 * The page of an access is its own translation's: the walk above made at
 * the MMU index the access @info was made at, and in its direction.  The
 * translation of the privilege that executes is not that of an access made
 * as another level's or under another regime (an unprivileged load from a
 * privileged level, a hypervisor's load as its guest, a descriptor read
 * from user code).  A load lands in memory where a look reads it, RAM or
 * ROM; a store, where the machine writes memory.
 */
bool qemu_plugin_mem_phys_page(unsigned int vcpu_index,
                               qemu_plugin_meminfo_t info, uint64_t vaddr,
                               uint64_t *ppage)
{
    CPUState *cpu = plugin_asking_cpu(vcpu_index);
    const TCGCPUOps *ops = cpu->cc->tcg_ops;
    bool store = get_plugin_meminfo_rw(info) & QEMU_PLUGIN_MEM_W;
    MemTxAttrs attrs;
    hwaddr paddr;
    int prot;

    if (!ops->probe_translate_idx ||
        !ops->probe_translate_idx(cpu, vaddr,
                                  store ? MMU_DATA_STORE : MMU_DATA_LOAD,
                                  get_mmuidx(info), &paddr, &prot, &attrs) ||
        !(store ? store_lands_in_ram(cpu, paddr, attrs)
                : cpu_ram_ptr(cpu, paddr, attrs, 1, NULL) != NULL)) {
        return false;
    }
    *ppage = paddr & qemu_target_page_mask();
    return true;
}

/*
 * The page the tracer's own read of @addr goes to: the one a debugger's
 * look finds there, made as from each privilege under the current one, the
 * lowest first, and then from the current level.  A level with a regime of
 * its own (RISC-V's M, which translates nothing; a monitor's EL3; a
 * hypervisor's EL2) works for the address space under it, which it was
 * called from and returns to: the traced program's bytes are in that space
 * and not in the level's own.  The look is a debugger's at every level: a
 * page the guest has aged, or keeps a privilege from executing, is mapped
 * all the same.
 * PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a
 * traced thread (SBI calls, `hvc`/`smc`) is that thread's work one level
 * deeper."
 * PLAN 02a §4: "through the live context as a debugger reads them,
 * unaffected by the guest's own access"
 */
static hwaddr plugin_read_page(CPUState *cpu, vaddr addr, MemTxAttrs *attrs)
{
    const TCGCPUOps *ops = cpu->cc->tcg_ops;
    StateView s = state_view(cpu);
    hwaddr paddr;

    if (ops->debug_translate && s.programmed && !s.no_root) {
        for (unsigned int priv = PRIV_USER; priv < s.priv; priv++) {
            if (ops->debug_translate(cpu, addr, priv, &paddr, attrs)) {
                return paddr & qemu_target_page_mask();
            }
        }
    }
    return cpu_get_phys_page_attrs_debug(cpu, addr, attrs);
}

/*
 * PLAN 02 §5.1: "bytes at that address are read through the live context, as
 * the tracer's own read and not the"
 * Each page is found as a debugger's look at the mappings in force finds it
 * and copied where it is RAM or ROM.  A device is not read: the read would
 * be an access the machine did not make.
 * PLAN 01 §3.8: "The tracer is an instrument on the vCPU thread, **not part
 * of the machine**."
 */
bool plugin_read_guest(CPUState *cpu, vaddr addr, void *buf, size_t len)
{
    const vaddr in_page = ~(vaddr)qemu_target_page_mask();

    while (len) {
        size_t n = MIN(len, in_page - (addr & in_page) + 1);
        MemTxAttrs attrs;
        hwaddr page = plugin_read_page(cpu, addr & ~in_page, &attrs);
        const void *host;

        if (page == -1) {
            return false;
        }
        host = cpu_ram_ptr(cpu, page + (addr & in_page), attrs, n, NULL);
        if (!host) {
            return false;
        }
        memcpy(buf, host, n);
        buf = (uint8_t *)buf + n;
        addr += n;
        len -= n;
    }
    return true;
}

/*
 * PLAN 04 §2.4: "`walk_page_tables(cpu, root, cb)`: per target, a leaf walk
 * of the tables at `root` (x86 4/5"
 * Without translation there are no tables in force and nothing is mapped.
 */
void qemu_plugin_walk_mappings(unsigned int vcpu_index,
                               qemu_plugin_mapping_cb_t cb, void *userdata)
{
    CPUState *cpu = plugin_asking_cpu(vcpu_index);
    const TCGCPUOps *ops = cpu->cc->tcg_ops;
    StateView s = state_view(cpu);

    if (ops->walk_page_tables && s.programmed && s.paging && !s.no_root) {
        ops->walk_page_tables(cpu, s.root, cb, userdata);
    }
}
