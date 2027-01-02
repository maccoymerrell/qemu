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
/*
 * PLAN 04 §2.7: "from the block backend with the per-vCPU doorbell FIFO
 * matched by device token, owner absent when no doorbell was observed."
 * The device a request is for, the unit it is counted in, the vCPUs' pause
 * and the clock that stands still through a dispatch.
 */
#include "block/block-common.h"
#include "hw/qdev-core.h"
#include "system/cpu-timers.h"
#include "system/cpus.h"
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

/*
 * PLAN 04 §2.7: "`qemu_plugin_register_vm_shutdown_cb`/`vm_reset_cb`
 * dispatched on a vCPU thread before teardown"
 * The vCPU each event is told on, from where it is placed there to where the
 * machine goes; NULL while none is due.  Under the BQL.
 */
static CPUState *vm_event_vcpu[2];

static CPUState **vm_event_place(enum qemu_plugin_event ev)
{
    return &vm_event_vcpu[ev == QEMU_PLUGIN_EV_VM_RESET];
}

/*
 * PLAN 02a §8: "are delivered to the plugin on a vCPU with the machine still
 * readable,"
 * Run from the vCPU's work queue, between two blocks, or from its own call that
 * ends the machine (qemu_plugin_vm_exits()); under the BQL either way.  The
 * vCPU told is the current one, whose state the plugin reads, though one
 * thread run every vCPU.
 * PLAN 03 §T7: "if a window is open → seal every vCPU's `open` as CUT (if
 * `in_guest_insn`, the in-flight instruction is excluded from the range);"
 * What the plugin ends there is every vCPU's, so the event is told with every
 * other vCPU out of the guest's code and of the plugin's callbacks: in an
 * exclusive section, which a vCPU told inside an instruction enters as one
 * that executes nothing, and which is not entered under the BQL, since a vCPU
 * that waits for the BQL inside a block does not leave the block.
 */
static void vm_event_tell(CPUState *cpu, run_on_cpu_data ev)
{
    CPUState *current = current_cpu;
    bool inside = cpu->running;

    current_cpu = cpu;
    bql_unlock();
    if (inside) {
        cpu_exec_end(cpu);
    }
    start_exclusive();
    plugin_vm_event_cb(cpu, ev.host_int);
    end_exclusive();
    if (inside) {
        cpu_exec_start(cpu);
    }
    bql_lock();
    current_cpu = current;
}

static void vm_event_told(CPUState *cpu, run_on_cpu_data unused)
{
}

/*
 * PLAN 04 §2.7: "dispatched on a vCPU thread before teardown with
 * `in_guest_insn`;"
 * A vCPU that asks does so inside an instruction, a device's write as a rule,
 * and is told when that instruction's block is over.  One event asked for
 * twice before the machine goes is one event.
 */
void qemu_plugin_vm_event_asked(enum qemu_plugin_event ev)
{
    CPUState **place = vm_event_place(ev);

    BQL_LOCK_GUARD();
    if (current_cpu && !*place && plugin_event_wanted(ev)) {
        *place = current_cpu;
        async_run_on_cpu(current_cpu, vm_event_tell, RUN_ON_CPU_HOST_INT(ev));
    }
}

/*
 * PLAN 02a §8: "are delivered to the plugin on a vCPU with the machine still
 * readable,"
 * With every vCPU stopped, nothing asks for the event again until the machine
 * is gone.  An event a vCPU asked for is waited for behind it in that vCPU's
 * queue; one that came from outside the guest (a signal, the monitor) is told
 * on the first vCPU.
 */
void qemu_plugin_vm_event_settle(enum qemu_plugin_event ev)
{
    CPUState **place = vm_event_place(ev);

    if (first_cpu && plugin_event_wanted(ev)) {
        pause_all_vcpus();
        if (*place) {
            run_on_cpu(*place, vm_event_told, RUN_ON_CPU_NULL);
        } else {
            *place = first_cpu;
            run_on_cpu(first_cpu, vm_event_tell, RUN_ON_CPU_HOST_INT(ev));
        }
    }
    *place = NULL;
}

/*
 * PLAN 02 §8.5: "A segment closes by exactly one of: its budget; END; program
 * exit (user mode); guest shutdown;"
 * The guest ends the machine by a call or a device that ends the emulator where
 * it stands, and no main loop comes to settle it: the event is told here, on
 * the vCPU that ends it, inside the instruction that does; or on the first,
 * between two blocks, where a device's timer does off every vCPU.
 */
void qemu_plugin_vm_exits(void)
{
    enum qemu_plugin_event ev = QEMU_PLUGIN_EV_VM_SHUTDOWN;

    BQL_LOCK_GUARD();
    if (first_cpu && plugin_event_wanted(ev)) {
        run_on_cpu(current_cpu ?: first_cpu, vm_event_tell,
                   RUN_ON_CPU_HOST_INT(ev));
    }
}

/*
 * PLAN 04 §2.6: "the virtual clock's *value* stands still around every plugin
 * callback dispatch (translation, `after`, memory, event drain) and across a
 * session"
 * A request is issued or completes on a vCPU's thread or on another, which
 * has no depth of its own to count: the clock counts its dispatch itself.
 */
static void devio_clock_hold(void)
{
    if (current_cpu) {
        cpu_plugin_vclock_pause(current_cpu);
    } else if (!icount_enabled()) {
        cpu_ticks_plugin_freeze();
    }
}

static void devio_clock_release(void)
{
    if (current_cpu) {
        cpu_plugin_vclock_resume(current_cpu);
    } else if (!icount_enabled()) {
        cpu_ticks_plugin_thaw();
    }
}

/*
 * PLAN 04 §2.7: "from the block backend with the per-vCPU doorbell FIFO
 * matched by device token, owner absent when no doorbell was observed."
 * One ring: the queue rung, and the place in that queue up to which it was
 * published when it was.  The device takes what is published there on
 * whichever thread it runs, so the FIFOs of all vCPUs are under one lock.
 */
typedef struct Doorbell {
    const void *token;
    uint16_t upto;
    uint64_t order;
} Doorbell;

static QemuSpin doorbell_lock;

/*
 * PLAN 02 §5.5: "and at its completion, attributed to the thread whose store
 * published it."
 * The doorbell that published the work this thread does for a device now, as
 * the device said, by its number; 0 while none is known to have.
 */
static __thread uint64_t devio_publisher;

bool qemu_plugin_devio_watched(void)
{
    return plugin_event_wanted(QEMU_PLUGIN_EV_DEVIO_ISSUE) ||
           plugin_event_wanted(QEMU_PLUGIN_EV_DEVIO_COMPLETE) ||
           plugin_event_wanted(QEMU_PLUGIN_EV_DEVIO_DOORBELL);
}

/*
 * PLAN 02a §8: "and the vCPU-context doorbell store that published it, so the
 * plugin attributes the request to the"
 * The plugins are told of the ring, by the number the requests it published
 * will name, before a device on another thread can take what it published, so
 * that a request never comes ahead of its doorbell.  A ring that publishes
 * nothing past one of the vCPU's that still stands adds nothing, and what is
 * taken stays the earlier one's: no plugin is told of it.
 */
void qemu_plugin_doorbell_rung(const void *token, uint16_t upto)
{
    static uint64_t rings;
    Doorbell *bell;
    uint64_t order;
    GList *l;

    if (!current_cpu || !qemu_plugin_devio_watched()) {
        return;
    }
    qemu_spin_lock(&doorbell_lock);
    for (l = current_cpu->plugin_doorbells.head; l; l = l->next) {
        bell = l->data;
        if (bell->token == token && bell->upto == upto) {
            break;
        }
    }
    order = l ? 0 : ++rings;
    qemu_spin_unlock(&doorbell_lock);
    if (!order) {
        return;
    }
    devio_clock_hold();
    plugin_devio_doorbell_cb(current_cpu, order);
    devio_clock_release();
    bell = g_new(Doorbell, 1);
    *bell = (Doorbell) { .token = token, .upto = upto, .order = order };
    qemu_spin_lock(&doorbell_lock);
    g_queue_push_tail(&current_cpu->plugin_doorbells, bell);
    qemu_spin_unlock(&doorbell_lock);
}

/*
 * PLAN 02 §5.5: "publishing store was not observed (a device path that
 * bypasses the vCPU) has an absent owner; an"
 * What the device takes was published by the first ring that reached past it.
 * A ring that reaches no further than this has nothing left to answer for.
 */
uint64_t qemu_plugin_doorbell_take(const void *token, uint16_t item)
{
    uint64_t first = 0;
    CPUState *cpu;

    if (!qemu_plugin_devio_watched()) {
        return 0;
    }
    RCU_READ_LOCK_GUARD();
    qemu_spin_lock(&doorbell_lock);
    CPU_FOREACH(cpu) {
        GList *l, *next;

        for (l = cpu->plugin_doorbells.head; l; l = next) {
            Doorbell *bell = l->data;
            int16_t reach = bell->upto - item;

            next = l->next;
            if (bell->token != token) {
                continue;
            }
            if (reach > 0 && (!first || bell->order < first)) {
                first = bell->order;
            }
            if (reach <= 1) {
                g_queue_delete_link(&cpu->plugin_doorbells, l);
                g_free(bell);
            }
        }
    }
    qemu_spin_unlock(&doorbell_lock);
    return first;
}

/*
 * PLAN 04 §2.7: "from the block backend with the per-vCPU doorbell FIFO
 * matched by device token, owner absent when no doorbell was observed."
 * A queue that starts afresh holds nothing an earlier ring published.
 */
void qemu_plugin_doorbell_forget(const void *token)
{
    CPUState *cpu;

    RCU_READ_LOCK_GUARD();
    qemu_spin_lock(&doorbell_lock);
    CPU_FOREACH(cpu) {
        GList *l, *next;

        for (l = cpu->plugin_doorbells.head; l; l = next) {
            Doorbell *bell = l->data;

            next = l->next;
            if (bell->token == token) {
                g_queue_delete_link(&cpu->plugin_doorbells, l);
                g_free(bell);
            }
        }
    }
    qemu_spin_unlock(&doorbell_lock);
}

/*
 * PLAN 02 §5.5: "and at its completion, attributed to the thread whose store
 * published it."
 */
uint64_t qemu_plugin_devio_publisher(void)
{
    return devio_publisher;
}

uint64_t qemu_plugin_devio_work_for(uint64_t publisher)
{
    uint64_t before = devio_publisher;

    devio_publisher = publisher;
    return before;
}

/*
 * PLAN 02a §8: "a block-device request's issue (direction, length, block, id)
 * and completion,"
 * A device not yet realized is being made by the emulator, whose reads of its
 * medium are no request of the guest's.  A flush names no bytes and no block.
 * The callbacks are made on the thread the device works on, which is a
 * vCPU's, the main loop's or an I/O thread's.
 */
uint64_t qemu_plugin_devio_issue(DeviceState *dev, DevioDir dir,
                                 int64_t offset, int64_t bytes)
{
    static uint64_t issued;
    DevioRequest req = {
        .dir = dir, .bytes = bytes, .block = offset >> BDRV_SECTOR_BITS
    };

    if (!dev || !qdev_is_realized(dev) ||
        !(plugin_event_wanted(QEMU_PLUGIN_EV_DEVIO_ISSUE) ||
          plugin_event_wanted(QEMU_PLUGIN_EV_DEVIO_COMPLETE))) {
        return 0;
    }
    req.id = qatomic_inc_fetch(&issued);
    /* PLAN 04 §2.7: "owner absent when no doorbell was observed" */
    if (devio_publisher) {
        req.has_doorbell = true;
        req.doorbell = devio_publisher;
    }
    devio_clock_hold();
    plugin_devio_issue_cb(&req);
    devio_clock_release();
    return req.id;
}

void qemu_plugin_devio_complete(uint64_t id)
{
    if (id) {
        devio_clock_hold();
        plugin_devio_complete_cb(id);
        devio_clock_release();
    }
}
