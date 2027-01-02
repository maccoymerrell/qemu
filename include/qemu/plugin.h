/*
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 *
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 */
#ifndef QEMU_PLUGIN_H
#define QEMU_PLUGIN_H

#include "qemu/config-file.h"
#include "qemu/qemu-plugin.h"
#include "qemu/error-report.h"
#include "qemu/queue.h"
#include "qemu/option.h"
#include "qemu/plugin-event.h"
#include "qemu/bitmap.h"
#include "exec/memopidx.h"
#include "hw/core/cpu.h"

/*
 * Option parsing/processing.
 * Note that we can load an arbitrary number of plugins.
 */
struct qemu_plugin_desc;
typedef QTAILQ_HEAD(, qemu_plugin_desc) QemuPluginList;

/*
 * Construct a qemu_plugin_meminfo_t.
 */
static inline qemu_plugin_meminfo_t
make_plugin_meminfo(MemOpIdx oi, enum qemu_plugin_mem_rw rw)
{
    return oi | (rw << 16);
}

/*
 * PLAN 04 §2.8: "upstream, extended: the value up to 64 bytes, `size = 0`
 * for an address-only operation"
 * An operation by address that moves no datum says so in its meminfo,
 * above the direction; qemu_plugin_mem_is_address_only() reads it.
 */
#define QEMU_PLUGIN_MEMINFO_ADDRESS_ONLY (1u << 18)

/*
 * An access a translator stated (plugin_gen_store_unless()) says so in its
 * meminfo: for an instruction whose accesses its translator states, the
 * memory operations the emulator carries it out with are not reported.
 * PLAN 02a §2: "Nothing an instruction's implementation does beyond the
 * architecture is reported: no merge reads, no temporaries"
 */
#define QEMU_PLUGIN_MEMINFO_STATED (1u << 19)

/*
 * An access stated whole (plugin_gen_access()): its address and its size
 * are with the vCPU, where an access's value is otherwise kept, and
 * qemu_plugin_mem_size() reads the size.  HELD: memory holds its datum at
 * the callback, and qemu_plugin_mem_get_bytes() reads it back.
 * PLAN 04 §2.2: "else a read-back of the bytes just transferred"
 */
#define QEMU_PLUGIN_MEMINFO_AREA (1u << 20)
#define QEMU_PLUGIN_MEMINFO_HELD (1u << 21)

/*
 * Extract the memory operation direction from a qemu_plugin_meminfo_t.
 * Other portions may be extracted via get_memop and get_mmuidx.
 */
static inline enum qemu_plugin_mem_rw
get_plugin_meminfo_rw(qemu_plugin_meminfo_t i)
{
    return (i >> 16) & QEMU_PLUGIN_MEM_RW;
}

#ifdef CONFIG_PLUGIN
extern QemuOptsList qemu_plugin_opts;

static inline void qemu_plugin_add_opts(void)
{
    qemu_add_opts(&qemu_plugin_opts);
}

void qemu_plugin_opt_parse(const char *optstr, QemuPluginList *head);
int qemu_plugin_load_list(QemuPluginList *head, Error **errp);

union qemu_plugin_cb_sig {
    qemu_plugin_simple_cb_t          simple;
    qemu_plugin_udata_cb_t           udata;
    qemu_plugin_vcpu_simple_cb_t     vcpu_simple;
    qemu_plugin_vcpu_udata_cb_t      vcpu_udata;
    qemu_plugin_vcpu_tb_trans_cb_t   vcpu_tb_trans;
    qemu_plugin_vcpu_mem_cb_t        vcpu_mem;
    qemu_plugin_vcpu_syscall_cb_t    vcpu_syscall;
    qemu_plugin_vcpu_syscall_ret_cb_t vcpu_syscall_ret;
    /*
     * PLAN 03 §P8: "issue_cb(req { id, dir, bytes, block, doorbell_vcpu? }),
     * complete_cb(id), doorbell_cb(vcpu)"
     */
    qemu_plugin_vm_event_cb_t        vm_event;
    qemu_plugin_devio_issue_cb_t     devio_issue;
    qemu_plugin_devio_complete_cb_t  devio_complete;
    qemu_plugin_devio_doorbell_cb_t  devio_doorbell;
    void *generic;
};

enum plugin_dyn_cb_type {
    PLUGIN_CB_REGULAR,
    PLUGIN_CB_REGULAR_OWED,     /* not made on a quiet vCPU */
    PLUGIN_CB_COND,
    PLUGIN_CB_MEM_REGULAR,
    PLUGIN_CB_INLINE_ADD_U64,
    PLUGIN_CB_INLINE_STORE_U64,
};

struct qemu_plugin_regular_cb {
    union qemu_plugin_cb_sig f;
    TCGHelperInfo *info;
    void *userp;
    enum qemu_plugin_mem_rw rw;
};

struct qemu_plugin_inline_cb {
    qemu_plugin_u64 entry;
    uint64_t imm;
    enum qemu_plugin_mem_rw rw;
};

struct qemu_plugin_conditional_cb {
    union qemu_plugin_cb_sig f;
    TCGHelperInfo *info;
    void *userp;
    qemu_plugin_u64 entry;
    enum qemu_plugin_cond cond;
    uint64_t imm;
};

/*
 * A dynamic callback has an insertion point that is determined at run-time.
 * Usually the insertion point is somewhere in the code cache; think for
 * instance of a callback to be called upon the execution of a particular TB.
 */
struct qemu_plugin_dyn_cb {
    enum plugin_dyn_cb_type type;
    union {
        struct qemu_plugin_regular_cb regular;
        struct qemu_plugin_conditional_cb cond;
        struct qemu_plugin_inline_cb inline_insn;
    };
};

/* Internal context for instrumenting an instruction */
/*
 * What the delivery of one instruction's `after` needs when the instruction
 * runs.  The instruction's facts are served in the translation callback
 * only, so the record copies what it needs of them there; it lives until the
 * translations are flushed.
 * PLAN 02a §2: "available at the instruction's completion and not later"
 */
struct qemu_plugin_after_dst {
    intptr_t offset;        /* where the target's CPUArchState keeps it */
    uint8_t len;            /* bytes delivered; 0: not observable */
    /*
     * PLAN 04 §2.2: "the read goes through `cpu_compute_eflags`"
     * A register env keeps at no one place: its reader, and the number
     * the reader knows it by.
     */
    uint16_t arch_id;
    void (*read)(CPUArchState *env, uint16_t arch_id, uint8_t *buf);
    /*
     * A register not every CPU has as it is declared: how many of its
     * bytes the CPU has when the instruction ends, which is how many of
     * them are delivered.  NULL: len of them, on every CPU.
     * PLAN 02a §10: "Report a value it did not observe as if it had (01
     * §4.7): an absent value is reported absent."
     */
    uint16_t (*bytes)(CPUArchState *env, uint16_t arch_id);
};

struct qemu_plugin_after {
    qemu_plugin_after_insn_cb_t cb;
    void *udata;
    /*
     * PLAN 03 §P2: "In user mode a `SYSCALL`'s `after` fires once the host
     * has completed the call"
     * The array the record is kept in: a vCPU that leaves the loop with the
     * record still owed keeps the array itself (plugin_after_keep()).
     */
    GArray *keep;
    uint64_t next_pc;       /* the PC after the instruction */
    uint8_t mark;           /* enum qemu_plugin_after_mark */
    uint8_t kind;           /* Kind */
    bool chooses;           /* it goes one of two ways */
    /*
     * PLAN 04 §2.5: "also supplies `InsnExec.vector` for an unfired
     * conditional trap (P2)"
     */
    int trap;               /* a conditional trap's (insn_facts_trap()) */
    /*
     * PLAN 04 §2.2: "the slot on MIPS, and a not-taken branch-likely whose
     * annulled slot is skipped"
     */
    bool slot;              /* the delay slot of the branch before it */
    bool slot_follows;      /* its delay slot comes after it */
    uint16_t n_dst;
    /*
     * PLAN 02 §1.3: "computed from the active-lane state at this execution
     * (predicate, mask, `vl`); the opcode kind only says where to read them"
     * Both arrays are kept after dst[].
     */
    uint16_t n_lane;        /* operands with lanes stated; 0: none */
    const uint64_t *lane;   /* the lanes the encoding fixes for each */
    const uint16_t *rule;   /* where each one's are read; NULL: nowhere */
    /*
     * PLAN 04 §2.5: "= every `dst[d]` whose `dep.dst_dep[d]` names that
     * position."
     * The load positions each destination's value is made of: @load_limbs
     * 64-bit limbs for each of the @n_dst, bit p of them load position p of
     * the @n_loads; kept after the lane arrays.
     */
    uint16_t n_loads;
    /*
     * PLAN 02a §1: "their number stated by the rule as the most the
     * instruction may perform"
     * The store positions: with @n_loads, the directions the instruction
     * states a position in.
     */
    uint16_t n_stores;
    uint8_t load_limbs;
    const uint64_t *dst_loads;
    struct qemu_plugin_after_dst dst[];
};

/*
 * An instruction with no mark that ends no block is left undelivered, and
 * counted, by the translated code itself where the vCPU is quiet; every
 * other goes through its delivery's call, which decides there.
 * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
 * return."
 */
static inline bool plugin_after_inline(const struct qemu_plugin_after *rec)
{
    return rec->mark == QEMU_PLUGIN_AFTER_UNMARKED &&
           rec->kind == KIND_NONE && !rec->slot;
}

/*
 * At a block's exit the translated code does the same for the instruction
 * that takes it: one that ends no block, as above, or a branch or an
 * iteration of a self-loop with no delay slot, after which a block begins at
 * the translation block the exit goes to; one marked WATCH is left where the
 * level delivers no such mark.  A trap, an exception return, a delay slot
 * and an instruction marked ALWAYS are delivered by their call.
 */
static inline bool plugin_after_inline_exit(const struct qemu_plugin_after *rec)
{
    return rec->mark != QEMU_PLUGIN_AFTER_ALWAYS && !rec->slot &&
           !rec->slot_follows &&
           (rec->kind == KIND_NONE || rec->kind == KIND_DIRECT ||
            rec->kind == KIND_INDIRECT || rec->kind == KIND_SELFLOOP);
}

/*
 * PLAN 03 §P2: "fired after every instruction including a block's last"
 * @cpu is quiet while its level is not ALL and no delivery is owed: nothing
 * that precedes the next instruction waits to be told, the last instruction
 * retired, and no system call's registers are held.  Said again wherever
 * one of these changes.
 */
void plugin_after_requiet(CPUState *cpu);

/*
 * Whether the instruction in flight is one that can retire into its trap.
 * An exception number a target gives such an instruction's own trap and
 * other events too is a trap here alone.
 * PLAN 04 §2.2: "on the current PC is `REEXEC`; a syscall-type or firing trap
 * is `TRAP`"
 */
static inline bool plugin_trap_owed(const CPUState *cpu)
{
    return cpu->plugin_after && cpu->plugin_after->kind == KIND_SYSCALL;
}

struct qemu_plugin_insn {
    uint64_t vaddr;
    GArray *insn_cbs;
    GArray *mem_cbs;
    uint8_t len;
    bool calls_helpers;

    /* if set, the instruction calls helpers that might access guest memory */
    bool mem_helper;

    /* the `after` a plugin asked for on this instruction; NULL: none */
    const struct qemu_plugin_after *after;
    /*
     * plugin_gen_lanes(): the lanes the encoding fixes (uint64_t, one per
     * operand) and where the rest are read (uint16_t, one per operand, or
     * empty); NULL: none yet
     */
    GArray *lanes;
    GArray *lane_rules;
    /* plugin_gen_store_unless(): its accesses are its translator's statements */
    bool mem_stated;
};

/* A scoreboard is an array of values, indexed by vcpu_index */
struct qemu_plugin_scoreboard {
    GArray *data;
    QLIST_ENTRY(qemu_plugin_scoreboard) entry;
};

/* Internal context for this TranslationBlock */
struct qemu_plugin_tb {
    GPtrArray *insns;
    size_t n;
    /*
     * PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size
     * and host load change nothing on the correct path"
     * The instructions of the first attempt at this block, where the block
     * is translated again with fewer because that attempt's host code was
     * too long; 0 where it is not.  tb_gen_code alone writes it.
     */
    size_t n_uncut;

    /* if set, the TB calls helpers that might access guest memory */
    bool mem_helper;

    /*
     * PLAN 04 §2.6: "instrumentation's wall time never reaches the guest
     * clock"
     * The virtual clock is held for this translation: plugin_gen_tb_end()
     * takes the hold where the plugins' operations enter the block, and
     * tb_gen_code ends it once the block's host code is written.
     */
    bool held;

    GArray *cbs;
};

/**
 * struct CPUPluginState - per-CPU state for plugins
 * @event_mask: plugin event bitmap. Modified only via async work.
 */
struct CPUPluginState {
    DECLARE_BITMAP(event_mask, QEMU_PLUGIN_EV_MAX);
};

/**
 * qemu_plugin_create_vcpu_state: allocate plugin state
 *
 * The returned data must be released with g_free()
 * when no longer required.
 */
CPUPluginState *qemu_plugin_create_vcpu_state(void);

void qemu_plugin_vcpu_init_hook(CPUState *cpu);
void qemu_plugin_vcpu_exit_hook(CPUState *cpu);
void qemu_plugin_tb_trans_cb(CPUState *cpu, struct qemu_plugin_tb *tb);
void qemu_plugin_vcpu_idle_cb(CPUState *cpu);
void qemu_plugin_vcpu_resume_cb(CPUState *cpu);
void
qemu_plugin_vcpu_syscall(CPUState *cpu, int64_t num, uint64_t a1,
                         uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5,
                         uint64_t a6, uint64_t a7, uint64_t a8);
void qemu_plugin_vcpu_syscall_ret(CPUState *cpu, int64_t num, int64_t ret);

void qemu_plugin_vcpu_mem_cb(CPUState *cpu, uint64_t vaddr,
                             uint64_t value_low,
                             uint64_t value_high,
                             MemOpIdx oi, enum qemu_plugin_mem_rw rw);

void qemu_plugin_flush_cb(void);

/*
 * PLAN 04 §2.7: "`tcg_cflags_set_pcrel` withholds `CF_PCREL` while a plugin
 * is loaded so a block's identity carries its virtual PC"
 * Whether a plugin is loaded: they are loaded before the first CPU exists.
 */
bool qemu_plugin_loaded(void);

/*
 * The state view's own parts, for the code that is not a plugin.
 *
 * plugin_fetch_page(): the code page at @addr as a fetch at privilege
 * @priv reaches it under the mappings in force: its host memory and the
 * number a translation locks the page by.  False where that fetch would
 * fault or would read a device.  Asking changes nothing.
 * PLAN 03 §P4: "`fetchable` is decided from the real mappings at `PRIV`
 * (U/S permission, execute permission, the"
 *
 * plugin_walk_user_mappings(): the guest's own map, in user mode.
 * PLAN 04 §2.4: "calling `cb(vaddr, size, perms, ppage)` per leaf; user
 * mode: `walk_memory_regions` with page"
 */
unsigned int plugin_priv_level(CPUState *cpu);
bool plugin_fetch_page(CPUState *cpu, vaddr addr, unsigned int priv,
                       void **hostp, uint64_t *page);
void plugin_walk_user_mappings(qemu_plugin_mapping_cb_t leaf, void *opaque);

/*
 * PLAN 04 §2.7: "P7: `qemu_plugin_register_nosplit_sequences` stores the
 * patterns; `translator_loop`, at a clean"
 * The registered patterns, back to back, with their number in @n and their
 * length in @len where those are not NULL; NULL while none is registered.
 */
const uint8_t *plugin_nosplit_sequences(size_t *n, size_t *len);

/*
 * PLAN 04 §2.2: "lands in `cpu_exec`'s `sigsetjmp` frame. There,
 * `plugin_deliver_raise(cpu)`: if"
 * plugin_attempt() records the access a faulting instruction was making,
 * where the fault is raised; plugin_deliver_raise() is the landing's.
 * PLAN 04 §2.2: "calls `plugin_syscall_completed(cpu)` after `do_syscall`
 * returns and the result registers are written"
 * A call the guest will make again completed like any other: its
 * instruction executed, and executes again.
 */
void plugin_attempt(CPUState *cpu, uint64_t addr, bool store);
void plugin_deliver_raise(CPUState *cpu);
void plugin_syscall_completed(CPUState *cpu);
/*
 * PLAN 02 §3.2: "The instruction retires and ends its block; its own
 * architectural writes"
 * plugin_trap_entered(): in system mode, the delivery of an instruction
 * that retired into its trap, once the exception's entry is made.
 */
void plugin_trap_entered(CPUState *cpu);

/*
 * PLAN 02a §6: "the virtual clock stands still while the plugin runs
 * between two guest instructions"
 * The pair goes round a dispatch on @cpu's thread, and round one made inside
 * another.  In user mode there is no such clock, and each does nothing.
 */
void cpu_plugin_vclock_pause(CPUState *cpu);
void cpu_plugin_vclock_resume(CPUState *cpu);

/*
 * PLAN 02 §7.2: "Guest time keeps progressing for every vCPU."
 * @cpu has left translated code: a hold of the clock it took for delivered
 * code ends here, unless the code left was a session's.
 */
void cpu_plugin_vclock_block_leave(CPUState *cpu);

/*
 * PLAN 04 §2.6: "one counter per process (shared by its threads under
 * `clone_lock`), strictly increasing, advancing on every read"
 * cpu_plugin_user_det_ticks(): what a cycle or time read of a user-mode
 * guest returns while a plugin is loaded, in place of the host's
 * oscillator.  A read made inside @cpu's session returns the counter as it
 * stands and moves nothing.
 */
uint64_t cpu_plugin_user_det_ticks(CPUState *cpu);

/*
 * PLAN 04 §2.2: "every declared register whose value differs from a snapshot
 * taken before `do_syscall` (taken only when a plugin `after` is armed)"
 * plugin_syscall_begins() takes the snapshot, where the host, or the
 * emulator itself (semihosting, PSCI), is about to service the call of the
 * instruction in flight; a target whose entry to the call changes a register
 * calls it before that, and the snapshot is taken once.
 * plugin_regfile_snapshot(): every declared register of @cpu as it stands.
 * plugin_regfile_diff() takes a snapshot back and gives the registers that
 * differ from it now, each with its value (the register's low bytes, as
 * many as a value holds): how many, and the two arrays, the caller's to
 * free, NULL where there is none.
 */
void plugin_syscall_begins(CPUState *cpu);
GByteArray *plugin_regfile_snapshot(CPUState *cpu);
unsigned int plugin_regfile_diff(CPUState *cpu, GByteArray *before,
                                 RegRef **changed,
                                 uint8_t (**values)[QEMU_PLUGIN_VALUE_MAX]);
/*
 * plugin_regfile_rows() takes a snapshot of @cpu back and gives every
 * register in it that the CPU's model has as a row with its value, in the
 * order declared, the PC's being @pc: how many, and the two arrays, the
 * caller's to free.  Translated code writes the emulator's own copy of the
 * PC only where it needs it, so the caller names the PC of the instant.
 * plugin_event_regfile() gives @event those rows of @snapshot, or of @cpu's
 * registers as they stand where it is NULL.
 */
unsigned int plugin_regfile_rows(CPUState *cpu, GByteArray *snapshot,
                                 uint64_t pc, RegRef **regs,
                                 uint8_t (**values)[QEMU_PLUGIN_VALUE_MAX]);
void plugin_event_regfile(CPUState *cpu, Event *event, GByteArray *snapshot,
                          uint64_t pc);

/*
 * PLAN 04 §2.2: "else a read-back of the bytes just transferred"
 * The bytes of the access stated whole that @cpu's memory callback is
 * being told of, into @buf: how many were read, all of them or none.
 */
unsigned int plugin_mem_read_back(CPUState *cpu, bool store, uint8_t *buf);

void qemu_plugin_atexit_cb(void);

void qemu_plugin_add_dyn_cb_arr(GArray *arr);

static inline void qemu_plugin_disable_mem_helpers(CPUState *cpu)
{
    cpu->neg.plugin_mem_cbs = NULL;
}

/*
 * PLAN 02a §2: "Nothing an instruction's implementation does beyond the
 * architecture is reported: no merge reads, no temporaries"
 * What a helper accesses between qemu_plugin_mem_hold() and the
 * qemu_plugin_mem_release() that takes its result is the processor's own
 * (a table it walks) and is not reported.  An access that raises between
 * the two leaves nothing held: the landing disables the helpers.
 */
static inline void *qemu_plugin_mem_hold(CPUState *cpu)
{
    GArray *held = cpu->neg.plugin_mem_cbs;

    cpu->neg.plugin_mem_cbs = NULL;
    return held;
}

static inline void qemu_plugin_mem_release(CPUState *cpu, void *held)
{
    cpu->neg.plugin_mem_cbs = held;
}

/**
 * qemu_plugin_user_exit(): clean-up callbacks before calling exit callbacks
 *
 * This is a user-mode only helper that ensure we have fully cleared
 * callbacks from all threads before calling the exit callbacks. This
 * is so the plugins themselves don't have to jump through hoops to
 * guard against race conditions.
 */
void qemu_plugin_user_exit(void);

/**
 * qemu_plugin_user_prefork_lock(): take plugin lock before forking
 *
 * This is a user-mode only helper to take the internal plugin lock
 * before a fork event. This is ensure a consistent lock state
 */
void qemu_plugin_user_prefork_lock(void);

/**
 * qemu_plugin_user_postfork(): reset the plugin lock
 * @is_child: is this thread the child
 *
 * This user-mode only helper resets the lock state after a fork so we
 * can continue using the plugin interface.
 */
void qemu_plugin_user_postfork(bool is_child);

/*
 * PLAN 02a §10: "the environment the guest sees is the user's, not the
 * harness's"
 * The descriptor numbers the plugins hold in user mode (plugins/user.c),
 * which are none of the guest's.
 * qemu_plugin_held_fds_lock(): until the unlock no plugin takes a number or
 * gives one back, and no fork is under way.
 * qemu_plugin_held_fd_from(): the lowest held number at or above @fd,
 * UINT_MAX where there is none.
 */
void qemu_plugin_held_fds_lock(void);
void qemu_plugin_held_fds_unlock(void);
unsigned int qemu_plugin_held_fd_from(unsigned int fd);

/*
 * PLAN 04 §2.3: "A per-vCPU grow-only array (`cpu_plugin_event_push(cpu,
 * Event)`) carrying 03 P3's"
 * cpu_plugin_event_push(): @event, stamped here, onto @cpu's queue, by
 * @cpu's own thread; dropped where the queue is not on.
 * plugin_thread_create(): the THREAD_CREATE of the guest thread that @cpu,
 * made by another vCPU's thread and not running yet, is to be, under the
 * name @handle; it is the first event of @cpu's queue.
 * plugin_thread_exit(): the THREAD_EXIT of the guest thread @cpu is, under
 * the name @handle.
 * plugin_os_transfer() takes back a snapshot of @cpu's register file
 * (plugin_regfile_snapshot()), and queues the registers that differ from it
 * now as the SIGNAL or SIGRETURN that leaves @cpu at @target_pc.
 * PLAN 04 §2.3: "`changed` = registers differing from the pre-delivery
 * snapshot"
 */
void cpu_plugin_event_push(CPUState *cpu, Event event);
void plugin_thread_create(CPUState *cpu, uint64_t handle);
void plugin_thread_exit(CPUState *cpu, uint64_t handle);
/*
 * PLAN 02 §4: "every register that differs from the departure state is
 * recorded as a register-file update"
 * plugin_raise_writes(): the raise of a fault is about to write the @size
 * bytes of @cpu's state at @place, ahead of the fault's delivery.  The
 * write is the delivery's: plugin_regfile_snapshot() gives the bytes as
 * they are now until a delivery has taken its difference.
 */
void plugin_raise_writes(CPUState *cpu, void *place, size_t size);
/*
 * PLAN 03 §P3: "drains at the start of every `after` callback, so each event
 * is applied before the facts of the"
 * cpu_plugin_event_follow(): @event, made by the instruction in flight, onto
 * @cpu's queue once that instruction's `after` is delivered, at which
 * plugin_events_release() lets it join; with none in flight, at once.
 */
void cpu_plugin_event_follow(CPUState *cpu, Event event);
void plugin_events_release(CPUState *cpu);
/*
 * PLAN 03 §P3: "The queue never drops. The plugin drains at the start of
 * every `after` callback"
 * plugin_events_end_entered(): the last event on @cpu's queue is the entry
 * of an exception or an interrupt, so nothing has run since that delivery.
 * qemu_plugin_vcpu_events_waiting_cb() tells the plugins that @cpu's events
 * wait with no instruction coming to deliver them
 * (qemu_plugin_register_vcpu_events_waiting_cb()).
 */
bool plugin_events_end_entered(CPUState *cpu);
void qemu_plugin_vcpu_events_waiting_cb(CPUState *cpu);
/*
 * PLAN 04 §2.3: "each target's synchronous exception delivery (x86
 * `do_interrupt_all` for faults/traps,"
 * In system mode, from the target's sites: plugin_exc_departs() as a
 * delivery of an exception or interrupt begins and plugin_exc_entered()
 * once its new state is in place (EXC_ENTER, or with @async INT_ENTER);
 * plugin_exc_return() once an exception return has put the state it returns
 * to in place, which leaves @cpu at @target_pc; plugin_as_change() once the
 * root in force is another.
 * PLAN 02a §3: "Delivered in order on the executing vCPU, each stamped with
 * the privilege and the address space in force at the instant"
 * EXC_ENTER and INT_ENTER carry the register file departed and the
 * registers the delivery changed from it, EXC_RETURN the file returned to,
 * at the return's target.
 */
void plugin_exc_departs(CPUState *cpu);
void plugin_exc_entered(CPUState *cpu, bool async);
void plugin_exc_return(CPUState *cpu, uint64_t target_pc);
void plugin_as_change(CPUState *cpu);
void plugin_os_transfer(CPUState *cpu, EventType type, uint64_t target_pc,
                        GByteArray *before);
/*
 * PLAN 04 §2.7: "`qemu_plugin_register_vm_shutdown_cb`/`vm_reset_cb`
 * dispatched on a vCPU thread before teardown"
 * In system mode, of QEMU_PLUGIN_EV_VM_SHUTDOWN or QEMU_PLUGIN_EV_VM_RESET:
 * qemu_plugin_vm_event_asked() where the event is asked for, which tells the
 * plugins of one a vCPU asks for as soon as its block is over;
 * qemu_plugin_vm_event_settle() in the main loop before the machine goes,
 * which returns once the plugins have been told, every vCPU stopped; and
 * qemu_plugin_vm_exits() where the guest's own doing makes the emulator exit
 * without its main loop, which tells them of the shutdown that is.
 */
void qemu_plugin_vm_event_asked(enum qemu_plugin_event ev);
void qemu_plugin_vm_event_settle(enum qemu_plugin_event ev);
void qemu_plugin_vm_exits(void);
/*
 * PLAN 04 §2.7: "from the block backend with the per-vCPU doorbell FIFO
 * matched by device token, owner absent when no doorbell was observed."
 * The token is the virtqueue that a store to the transport's notify register
 * rings.  Where the emulator takes that store off the vCPU's thread before the
 * transport sees it (the transport's ioeventfd), and for a disk that is not
 * virtio's, no doorbell is observed and the request has no owner.
 * qemu_plugin_devio_watched(): whether a plugin asked to be told.
 * qemu_plugin_doorbell_rung() as a store of the vCPU that runs tells the
 * device that @token holds work up to, not including, item @upto (off a vCPU
 * it does nothing); qemu_plugin_doorbell_take() as the device takes @item from
 * @token, which returns the doorbell whose store published it, by the number
 * the plugins were told of it by, or 0; and qemu_plugin_doorbell_forget()
 * where @token starts afresh.
 * qemu_plugin_devio_work_for() says for which doorbell (0: for none known) the
 * device's work on this thread is from here, and returns what to say to put
 * back what was said before; qemu_plugin_devio_publisher() returns for which
 * doorbell it is, 0 where nothing was said.
 * qemu_plugin_devio_issue() as @dev hands the block backend a request, which
 * is that doorbell's, and qemu_plugin_devio_complete() at its end, with the id
 * the issue returned (0: a request no plugin was told of).
 */
bool qemu_plugin_devio_watched(void);
void qemu_plugin_doorbell_rung(const void *token, uint16_t upto);
uint64_t qemu_plugin_doorbell_take(const void *token, uint16_t item);
void qemu_plugin_doorbell_forget(const void *token);
uint64_t qemu_plugin_devio_work_for(uint64_t publisher);
uint64_t qemu_plugin_devio_publisher(void);
uint64_t qemu_plugin_devio_issue(DeviceState *dev, DevioDir dir,
                                 int64_t offset, int64_t bytes);
void qemu_plugin_devio_complete(uint64_t id);

/*
 * P5 -- the session (03 P5, 04 §2.5)
 *
 * PLAN 03 §P5: "While a session is open, on that vCPU: every store and
 * atomic goes to `store_buffer`; a load reads"
 * cpu_plugin_spec_mode(): @cpu's session is open.  Every gate asks this.
 */
static inline bool cpu_plugin_spec_mode(const CPUState *cpu)
{
    return cpu->plugin_spec_mode;
}

/*
 * The store buffer (accel/tcg/plugin-spec.c).  An address is the host's,
 * of the guest memory the access reaches: one line serves every guest
 * address that names the same memory.
 * PLAN 04 §2.5: "`spec_store(cpu, addr, bytes, n)` writes lines;
 * `spec_load(cpu, addr, n, out)` fills"
 * spec_atomic(): the line's own @n bytes at @addr, each filled from memory
 * unless a store of the session wrote it, for a host atomic operation to
 * work on; with no memory behind the access (@addr NULL) @n bytes of zero
 * that nothing keeps.
 * spec_loaded(): the instruction in flight has made its next load, and
 * (@absent) the session did not read it.
 * spec_load_absent(): the load it made last is one its session did not read.
 * spec_discard(): the session ends, and its lines go.
 * plugin_spec_host(): the host memory behind @addr as the session's access
 * to it just found it, NULL where there is none (accel/tcg/cputlb.c,
 * user-exec.c).
 */
void spec_store(CPUState *cpu, void *addr, const void *bytes, size_t n);
void spec_load(CPUState *cpu, void *addr, size_t n, void *out);
void *spec_atomic(CPUState *cpu, void *addr, size_t n);
void spec_loaded(CPUState *cpu, bool absent);
bool spec_load_absent(const CPUState *cpu);
void spec_discard(CPUState *cpu);
void *plugin_spec_host(CPUState *cpu, vaddr addr, int mmu_idx, bool is_store);

/*
 * PLAN 04 §2.5: "`Cause.IP7..2` during a session are logged outside the
 * snapshot and re-applied over the restore;"
 * cpu_plugin_spec_defer_line(): a change of one of @cpu's interrupt lines
 * that something other than @cpu's own execution makes, called with the
 * big lock held as the change is about to be made.  True while @cpu's
 * session is open: the change is set aside and the caller makes none of
 * it; @replay(@cpu, @a, @b) makes it when the session has ended.
 * spec_lines_replay(): makes them, in the order they came.
 */
typedef void PluginSpecLineFn(CPUState *cpu, uint64_t a, uint64_t b);
bool cpu_plugin_spec_defer_line(CPUState *cpu, PluginSpecLineFn *replay,
                                uint64_t a, uint64_t b);
void spec_lines_replay(CPUState *cpu);

/*
 * The session itself (accel/tcg/cpu-exec.c).
 * PLAN 04 §2.5: "`cpu_plugin_state_save(cpu)` / `_restore` copy
 * `CPUArchState` up to"
 * cpu_plugin_spec_begin(): NULL where a session is open already.
 * plugin_spec_overflow(): the translation of a session's block found the
 * code buffer full; leaves by the session's landing pad.
 * tlb_plugin_spec_open(): the session's own TLB tables stand in @cpu's,
 * empty (accel/tcg/cputlb.c).
 * tlb_plugin_spec_invalidate(): the TLB entries the session installed are
 * invalid again, and the correct path's tables stand in @cpu's as the
 * session found them.
 */
void cpu_plugin_state_save(CPUState *cpu);
void cpu_plugin_state_restore(CPUState *cpu);
/*
 * PLAN 02 §6.3: "Privilege and translation regime stay as they were at the
 * terminator."
 * cpu_plugin_spec_began(): the state @cpu's session began in, NULL where
 * none is open.  A target whose translated code reads the registers of its
 * translation regime in place reads the regime here while a session is
 * open.
 */
const void *cpu_plugin_spec_began(const CPUState *cpu);
Session cpu_plugin_spec_begin(CPUState *cpu);
bool cpu_plugin_spec_from(CPUState *cpu);
void cpu_plugin_spec_set_pc(Session session, uint64_t pc);
Result cpu_plugin_spec_exec_block(Session session, uint64_t limit);
void cpu_plugin_spec_end(Session session);
G_NORETURN void plugin_spec_overflow(CPUState *cpu);
void tlb_plugin_spec_open(CPUState *cpu);
void tlb_plugin_spec_invalidate(CPUState *cpu);

#else /* !CONFIG_PLUGIN */

static inline void qemu_plugin_add_opts(void)
{ }

static inline void qemu_plugin_opt_parse(const char *optstr,
                                         QemuPluginList *head)
{
    error_report("plugin interface not enabled in this build");
    exit(1);
}

static inline int qemu_plugin_load_list(QemuPluginList *head, Error **errp)
{
    return 0;
}

static inline void qemu_plugin_vcpu_init_hook(CPUState *cpu)
{ }

static inline void qemu_plugin_vcpu_exit_hook(CPUState *cpu)
{ }

static inline void qemu_plugin_tb_trans_cb(CPUState *cpu,
                                           struct qemu_plugin_tb *tb)
{ }

static inline void qemu_plugin_vcpu_idle_cb(CPUState *cpu)
{ }

static inline void qemu_plugin_vcpu_resume_cb(CPUState *cpu)
{ }

static inline void
qemu_plugin_vcpu_syscall(CPUState *cpu, int64_t num, uint64_t a1, uint64_t a2,
                         uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6,
                         uint64_t a7, uint64_t a8)
{ }

static inline
void qemu_plugin_vcpu_syscall_ret(CPUState *cpu, int64_t num, int64_t ret)
{ }

static inline void qemu_plugin_vcpu_mem_cb(CPUState *cpu, uint64_t vaddr,
                                           uint64_t value_low,
                                           uint64_t value_high,
                                           MemOpIdx oi,
                                           enum qemu_plugin_mem_rw rw)
{ }

static inline void qemu_plugin_flush_cb(void)
{ }

/*
 * PLAN 04 §2.7: "`tcg_cflags_set_pcrel` withholds `CF_PCREL` while a plugin
 * is loaded so a block's identity carries its virtual PC"
 */
static inline bool qemu_plugin_loaded(void)
{
    return false;
}

/*
 * PLAN 02 §7.4: "While the tracer is loaded a user-mode guest's time reads
 * come from one deterministic time base per process"
 * No plugin is ever loaded in this build, and no read asks.
 */
static inline uint64_t cpu_plugin_user_det_ticks(CPUState *cpu)
{
    return 0;
}

/*
 * PLAN 04 §2.1: "called by the translators; each a no-op when
 * `plugin_enabled` is off"
 * Without plugins no instruction has an `after` to deliver.
 */
static inline void plugin_attempt(CPUState *cpu, uint64_t addr, bool store)
{ }

static inline void plugin_deliver_raise(CPUState *cpu)
{ }

static inline void cpu_plugin_vclock_block_leave(CPUState *cpu)
{ }

static inline void plugin_syscall_completed(CPUState *cpu)
{ }

static inline void plugin_trap_entered(CPUState *cpu)
{ }

/*
 * PLAN 04 §2.2: "every declared register whose value differs from a snapshot
 * taken before `do_syscall` (taken only when a plugin `after` is armed)"
 */
static inline void plugin_syscall_begins(CPUState *cpu)
{ }

static inline void qemu_plugin_atexit_cb(void)
{ }

static inline
void qemu_plugin_add_dyn_cb_arr(GArray *arr)
{ }

static inline void qemu_plugin_disable_mem_helpers(CPUState *cpu)
{ }

/*
 * PLAN 04 §2.1: "called by the translators; each a no-op when
 * `plugin_enabled` is off"
 * Without plugins nothing is reported, and nothing is held.
 */
static inline void *qemu_plugin_mem_hold(CPUState *cpu)
{
    return NULL;
}

static inline void qemu_plugin_mem_release(CPUState *cpu, void *held)
{ }

static inline void qemu_plugin_user_exit(void)
{ }

static inline void qemu_plugin_user_prefork_lock(void)
{ }

static inline void qemu_plugin_user_postfork(bool is_child)
{ }

/*
 * PLAN 02a §10: "the environment the guest sees is the user's, not the
 * harness's"
 */
static inline void qemu_plugin_held_fds_lock(void)
{ }

static inline void qemu_plugin_held_fds_unlock(void)
{ }

static inline unsigned int qemu_plugin_held_fd_from(unsigned int fd)
{
    return UINT_MAX;
}

/*
 * PLAN 04 §2.3: "single producer and single consumer, both the owning
 * vCPU thread; never drops"
 * Without plugins there is no queue, and no register file to hold.
 */
static inline void plugin_thread_create(CPUState *cpu, uint64_t handle)
{ }

static inline void plugin_thread_exit(CPUState *cpu, uint64_t handle)
{ }

static inline GByteArray *plugin_regfile_snapshot(CPUState *cpu)
{
    return NULL;
}

static inline void plugin_os_transfer(CPUState *cpu, EventType type,
                                      uint64_t target_pc, GByteArray *before)
{ }

static inline void plugin_raise_writes(CPUState *cpu, void *place, size_t size)
{ }

/*
 * PLAN 04 §2.2: "on the current PC is `REEXEC`; a syscall-type or firing trap
 * is `TRAP`"
 * Without plugins no instruction is owed a report.
 */
static inline bool plugin_trap_owed(const CPUState *cpu)
{
    return false;
}

static inline void plugin_exc_departs(CPUState *cpu)
{ }

static inline void plugin_exc_entered(CPUState *cpu, bool async)
{ }

static inline void plugin_exc_return(CPUState *cpu, uint64_t target_pc)
{ }

static inline void plugin_as_change(CPUState *cpu)
{ }

/*
 * PLAN 03 §P5: "While a session is open, on that vCPU: every store and
 * atomic goes to `store_buffer`; a load reads"
 * Without plugins no session opens, and no gate closes.
 */
static inline bool cpu_plugin_spec_mode(const CPUState *cpu)
{
    return false;
}

static inline const void *cpu_plugin_spec_began(const CPUState *cpu)
{
    return NULL;
}

static inline void spec_store(CPUState *cpu, void *addr, const void *bytes,
                              size_t n)
{ }

static inline void spec_load(CPUState *cpu, void *addr, size_t n, void *out)
{ }

static inline void *spec_atomic(CPUState *cpu, void *addr, size_t n)
{
    return NULL;
}

static inline void spec_loaded(CPUState *cpu, bool absent)
{ }

static inline G_NORETURN void plugin_spec_overflow(CPUState *cpu)
{
    g_assert_not_reached();
}

typedef void PluginSpecLineFn(CPUState *cpu, uint64_t a, uint64_t b);
static inline bool cpu_plugin_spec_defer_line(CPUState *cpu,
                                              PluginSpecLineFn *replay,
                                              uint64_t a, uint64_t b)
{
    return false;
}

/*
 * PLAN 04 §2.7: "`qemu_plugin_register_vm_shutdown_cb`/`vm_reset_cb`
 * dispatched on a vCPU thread before teardown"
 * Without plugins nobody is told, and no request has an id.
 */
static inline void qemu_plugin_vm_event_asked(enum qemu_plugin_event ev)
{ }

static inline void qemu_plugin_vm_event_settle(enum qemu_plugin_event ev)
{ }

static inline void qemu_plugin_vm_exits(void)
{ }

/*
 * PLAN 04 §2.7: "from the block backend with the per-vCPU doorbell FIFO
 * matched by device token, owner absent when no doorbell was observed."
 */
static inline bool qemu_plugin_devio_watched(void)
{
    return false;
}

static inline void qemu_plugin_doorbell_rung(const void *token, uint16_t upto)
{ }

static inline uint64_t qemu_plugin_doorbell_take(const void *token,
                                                 uint16_t item)
{
    return 0;
}

static inline void qemu_plugin_doorbell_forget(const void *token)
{ }

static inline uint64_t qemu_plugin_devio_work_for(uint64_t publisher)
{
    return 0;
}

static inline uint64_t qemu_plugin_devio_publisher(void)
{
    return 0;
}

static inline uint64_t qemu_plugin_devio_issue(DeviceState *dev, DevioDir dir,
                                               int64_t offset, int64_t bytes)
{
    return 0;
}

static inline void qemu_plugin_devio_complete(uint64_t id)
{ }

#endif /* !CONFIG_PLUGIN */

#endif /* QEMU_PLUGIN_H */
