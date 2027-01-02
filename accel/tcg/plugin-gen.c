/*
 * plugin-gen.c - TCG-related bits of plugin infrastructure
 *
 * Copyright (C) 2018, Emilio G. Cota <cota@braap.org>
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 *
 * We support instrumentation at an instruction granularity. That is,
 * if a plugin wants to instrument the memory accesses performed by a
 * particular instruction, it can just do that instead of instrumenting
 * all memory accesses. Thus, in order to do this we first have to
 * translate a TB, so that plugins can decide what/where to instrument.
 *
 * Injecting the desired instrumentation could be done with a second
 * translation pass that combined the instrumentation requests, but that
 * would be ugly and inefficient since we would decode the guest code twice.
 * Instead, during TB translation we add "plugin_cb" marker opcodes
 * for all possible instrumentation events, and then once we collect the
 * instrumentation requests from plugins, we generate code for those markers
 * or remove them if they have no requests.
 */
#include "qemu/osdep.h"
#include "qemu/plugin.h"
#include "qemu/log.h"
#include "cpu.h"
#include "tcg/tcg.h"
#include "tcg/tcg-temp-internal.h"
#include "tcg/tcg-op.h"
#include "exec/exec-all.h"
#include "exec/plugin-gen.h"
#include "exec/translator.h"
/*
 * PLAN 04 §2.1: "the statement fields a decode site wrote (`word`, `kind`,
 * `flags`, `static_target`, `delay_slot`, the helper-access positions, the
 * vector geometry)"
 */
#include "exec/insn-facts.h"
#include "exec/helper-gen-common.h"
#ifndef CONFIG_USER_ONLY
#include "hw/boards.h"
#endif

enum plugin_gen_from {
    PLUGIN_GEN_FROM_TB,
    PLUGIN_GEN_FROM_INSN,
    PLUGIN_GEN_AFTER_INSN,
    PLUGIN_GEN_AFTER_TB,
    PLUGIN_GEN_BEFORE_EXIT,
    PLUGIN_GEN_TAKEN_SIDE,
};

/*
 * PLAN 04 §2.2: "called by the three block-exit emitters in
 * `tcg/tcg-op.c`"
 * Whether the instruction has an `after` is known only once the plugin has
 * made its requests, so the emitters leave a placeholder immediately before
 * the exit's own op.
 */
void plugin_gen_before_exit(void)
{
    if (tcg_ctx->plugin_insn) {
        tcg_gen_plugin_cb(PLUGIN_GEN_BEFORE_EXIT);
    }
}

/*
 * PLAN 02 §2: "a branch whose target is its own fall-through still has a
 * direction"
 * Both exits of such a branch go to one PC, and only the translator knows
 * which is the taken one.  The mark it leaves is read where the exits
 * after it are given their delivery.
 */
void plugin_gen_taken_side(void)
{
    if (tcg_ctx->plugin_insn) {
        tcg_gen_plugin_cb(PLUGIN_GEN_TAKEN_SIDE);
    }
}

/*
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 * Where to read them is the target's to say, in a code its own hook reads;
 * the lanes an encoding fixes are read nowhere, and an instruction with no
 * others keeps no rule.
 */
void plugin_gen_lanes(const uint64_t fixed[], const uint16_t rule[],
                      unsigned int n)
{
    struct qemu_plugin_insn *insn = tcg_ctx->plugin_insn;
    bool read = false;

    if (!insn) {
        return;
    }
    if (!insn->lanes) {
        insn->lanes = g_array_new(false, false, sizeof(uint64_t));
        insn->lane_rules = g_array_new(false, false, sizeof(uint16_t));
    }
    g_array_set_size(insn->lanes, 0);
    g_array_set_size(insn->lane_rules, 0);
    g_array_append_vals(insn->lanes, fixed, n);
    for (unsigned int i = 0; rule && i < n; i++) {
        read |= rule[i] != 0;
    }
    if (read) {
        g_array_append_vals(insn->lane_rules, rule, n);
    }
}

/*
 * PLAN 04 §2.2: "Address-only operations fire one callback with `size = 0`
 * at the synthesized address"
 * The callback is upstream's memory callback, through its own placeholder,
 * and the MMU index rides where upstream's own accesses carry theirs.
 */
void plugin_gen_address_only(TCGv_i64 addr, int mmu_idx, bool store)
{
    enum qemu_plugin_mem_rw rw = store ? QEMU_PLUGIN_MEM_W : QEMU_PLUGIN_MEM_R;
    MemOpIdx oi = make_memop_idx(0, mmu_idx);

    if (tcg_ctx->plugin_insn) {
        tcg_gen_plugin_mem_cb(addr, make_plugin_meminfo(oi, rw) |
                                    QEMU_PLUGIN_MEMINFO_ADDRESS_ONLY);
    }
}

/*
 * The store of an instruction the emulator carries out by memory operations
 * of its own (a store-conditional, by a compare-and-swap): its translator
 * states it, of @val at @addr as @oi says, made unless @failed is non-zero,
 * and nothing the instruction's translation does to memory is reported for
 * it besides.  The callback is upstream's, through its own placeholder.
 * PLAN 02 §1.5: "A store-exclusive that fails writes its status and performs
 * no store."
 */
void plugin_gen_store_unless(TCGv_i64 failed, TCGv_i64 addr, TCGv_i64 val,
                             MemOpIdx oi)
{
    struct qemu_plugin_insn *insn = tcg_ctx->plugin_insn;
    TCGLabel *skip;

    if (!insn) {
        return;
    }
    insn->mem_stated = true;
    skip = gen_new_label();
    tcg_gen_brcondi_i64(TCG_COND_NE, failed, 0, skip);
    tcg_gen_st_i64(val, tcg_env,
                   offsetof(CPUState, neg.plugin_mem_value_low) -
                   offsetof(ArchCPU, env));
    tcg_gen_plugin_mem_cb(addr, make_plugin_meminfo(oi, QEMU_PLUGIN_MEM_W) |
                                QEMU_PLUGIN_MEMINFO_STATED);
    gen_set_label(skip);
}

/*
 * One access the translator states whole, of any size: where it is and
 * how many bytes go with the vCPU, where upstream keeps an access's
 * value, and the callback is upstream's, through its own placeholder.
 * The MMU index rides where upstream's own accesses carry theirs.
 * PLAN 02a §2: "an access the emulator performs in pieces is reported as
 * the one access the architecture performs"
 */
void plugin_gen_access(TCGv_i64 addr, TCGv_i32 bytes, int mmu_idx, bool store,
                       bool held)
{
    enum qemu_plugin_mem_rw rw = store ? QEMU_PLUGIN_MEM_W : QEMU_PLUGIN_MEM_R;
    struct qemu_plugin_insn *insn = tcg_ctx->plugin_insn;
    uint32_t mark = QEMU_PLUGIN_MEMINFO_STATED | QEMU_PLUGIN_MEMINFO_AREA |
                    (held ? QEMU_PLUGIN_MEMINFO_HELD : 0);
    MemOpIdx oi = make_memop_idx(0, mmu_idx);
    TCGv_i64 wide;

    if (!insn) {
        return;
    }
    insn->mem_stated = true;
    wide = tcg_temp_ebb_new_i64();
    tcg_gen_extu_i32_i64(wide, bytes);
    tcg_gen_st_i64(addr, tcg_env,
                   offsetof(CPUState, neg.plugin_mem_value_low) -
                   offsetof(ArchCPU, env));
    tcg_gen_st_i64(wide, tcg_env,
                   offsetof(CPUState, neg.plugin_mem_value_high) -
                   offsetof(ArchCPU, env));
    tcg_temp_free_i64(wide);
    tcg_gen_plugin_mem_cb(addr, make_plugin_meminfo(oi, rw) | mark);
}

/*
 * The load of an instruction whose accesses its translator states, as
 * plugin_gen_store_unless() has its store: of the datum @low, with @high of
 * a 16-byte access, at @addr as @oi says.  The callback is upstream's,
 * through its own placeholder.
 * PLAN 02a §2: "The value is the datum transferred, read at the access."
 */
void plugin_gen_load_of(TCGv_i64 addr, TCGv_i64 low, TCGv_i64 high,
                        MemOpIdx oi)
{
    struct qemu_plugin_insn *insn = tcg_ctx->plugin_insn;

    if (!insn) {
        return;
    }
    insn->mem_stated = true;
    tcg_gen_st_i64(low, tcg_env,
                   offsetof(CPUState, neg.plugin_mem_value_low) -
                   offsetof(ArchCPU, env));
    if (high) {
        tcg_gen_st_i64(high, tcg_env,
                       offsetof(CPUState, neg.plugin_mem_value_high) -
                       offsetof(ArchCPU, env));
    }
    tcg_gen_plugin_mem_cb(addr, make_plugin_meminfo(oi, QEMU_PLUGIN_MEM_R) |
                                QEMU_PLUGIN_MEMINFO_STATED);
}

/* called before finishing a TB with exit_tb, goto_tb or goto_ptr */
void plugin_gen_disable_mem_helpers(void)
{
    if (tcg_ctx->plugin_insn) {
        tcg_gen_plugin_cb(PLUGIN_GEN_AFTER_TB);
    }
}

static void gen_enable_mem_helper(struct qemu_plugin_tb *ptb,
                                  struct qemu_plugin_insn *insn)
{
    GArray *arr;
    size_t len;

    /*
     * Tracking memory accesses performed from helpers requires extra work.
     * If an instruction is emulated with helpers, we do two things:
     * (1) copy the CB descriptors, and keep track of it so that they can be
     * freed later on, and (2) point CPUState.neg.plugin_mem_cbs to the
     * descriptors, so that we can read them at run-time
     * (i.e. when the helper executes).
     * This run-time access is performed from qemu_plugin_vcpu_mem_cb.
     *
     * Note that plugin_gen_disable_mem_helpers undoes (2). Since it
     * is possible that the code we generate after the instruction is
     * dead, we also add checks before generating tb_exit etc.
     */
    /*
     * PLAN 02a §2: "Nothing an instruction's implementation does beyond the
     * architecture is reported: no merge reads, no temporaries"
     * Where the translator states the accesses, a helper's own are not
     * delivered.
     */
    if (!insn->calls_helpers || insn->mem_stated) {
        return;
    }

    if (!insn->mem_cbs || !insn->mem_cbs->len) {
        insn->mem_helper = false;
        return;
    }
    insn->mem_helper = true;
    ptb->mem_helper = true;

    /*
     * TODO: It seems like we should be able to use ref/unref
     * to avoid needing to actually copy this array.
     * Alternately, perhaps we could allocate new memory adjacent
     * to the TranslationBlock itself, so that we do not have to
     * actively manage the lifetime after this.
     */
    len = insn->mem_cbs->len;
    arr = g_array_sized_new(false, false,
                            sizeof(struct qemu_plugin_dyn_cb), len);
    g_array_append_vals(arr, insn->mem_cbs->data, len);
    qemu_plugin_add_dyn_cb_arr(arr);

    tcg_gen_st_ptr(tcg_constant_ptr((intptr_t)arr), tcg_env,
                   offsetof(CPUState, neg.plugin_mem_cbs) -
                   offsetof(ArchCPU, env));
}

static void gen_disable_mem_helper(void)
{
    tcg_gen_st_ptr(tcg_constant_ptr(0), tcg_env,
                   offsetof(CPUState, neg.plugin_mem_cbs) -
                   offsetof(ArchCPU, env));
}

/*
 * PLAN 04 §2.5: "= every `dst[d]` whose `dep.dst_dep[d]` names that
 * position."
 * The load positions each destination's value is made of, out of the
 * dependency map, where they follow the sources: @out is zeroed, and
 * load_limbs limbs for each destination.
 */
static void after_dst_loads(struct qemu_plugin_after *rec, const InsnFacts *f,
                            uint64_t *out)
{
    rec->n_loads = f->n_loads;
    rec->n_stores = f->n_stores;
    rec->load_limbs = DIV_ROUND_UP(f->n_loads, 64);
    rec->dst_loads = out;
    for (unsigned int d = 0; d < f->n_dst; d++) {
        const uint64_t *dep = f->dep.dst_dep + d * f->dep.limbs;

        for (unsigned int p = 0; p < f->n_loads; p++) {
            unsigned int bit = f->n_src + p;

            if (dep[bit / 64] >> (bit % 64) & 1) {
                out[d * rec->load_limbs + p / 64] |= 1ull << (p % 64);
            }
        }
    }
}

/*
 * PLAN 03 §P2: "fired after every instruction including a block's last"
 * The request is made in the translation callback, where the instruction's
 * facts are served; the record is kept with the translation's other
 * callback data and freed with it at the flush, or behind the flush where a
 * vCPU keeps it for a system call in flight (plugin_after_keep()).
 * PLAN 04 §2.2: "the current value of `facts->dst[i]` read from `env` at its
 * declared offset,"
 */
void qemu_plugin_register_after_insn_cb(struct qemu_plugin_insn *insn,
                                        qemu_plugin_after_insn_cb_t cb,
                                        void *userdata)
{
    const InsnFacts *f = qemu_plugin_insn_facts(insn);
    unsigned int n_lane = insn->lanes ? insn->lanes->len : 0;
    unsigned int n_rule = n_lane ? insn->lane_rules->len : 0;
    unsigned int n_load = f->n_dst * DIV_ROUND_UP(f->n_loads, 64);
    size_t dsts = f->n_dst * sizeof(struct qemu_plugin_after_dst);
    size_t size = sizeof(struct qemu_plugin_after) + dsts +
                  (n_lane + n_load) * sizeof(uint64_t) +
                  n_rule * sizeof(uint16_t);
    GArray *keep = g_array_sized_new(false, true, 1, size);
    struct qemu_plugin_after *rec;
    uint64_t *lane;

    g_assert(!n_lane || (f->vec && n_lane == f->vec->n_operands));
    g_array_set_size(keep, size);
    rec = (struct qemu_plugin_after *)keep->data;
    rec->cb = cb;
    rec->udata = userdata;
    rec->keep = keep;
    rec->next_pc = f->pc + f->len;
    rec->kind = f->kind;
    rec->chooses = (f->flags & FLAG_CONDITIONAL) || f->kind == KIND_SELFLOOP;
    /*
     * PLAN 04 §2.2: "`vector` for a `SYSCALL|CONDITIONAL` that did not fire =
     * the target's trap vector"
     */
    rec->trap = insn_facts_trap_of(f);
    rec->slot = f->delay_slot;
    rec->slot_follows = f->slot_follows;
    rec->n_dst = f->n_dst;
    for (unsigned int i = 0; i < f->n_dst; i++) {
        InsnFactsRegBytes *bytes;
        InsnFactsRegRead *read;
        intptr_t offset;
        uint16_t width;

        /*
         * PLAN 04 §2.2: "the read goes through `cpu_compute_eflags`"
         * A register the target reads is kept by its reader, and one not
         * every CPU has as declared by the function that says how much of
         * it this one has.
         */
        if (insn_facts_reg_place(&f->dst[i], cpu_env(current_cpu), &offset,
                                 &width, &read, &bytes)) {
            rec->dst[i].offset = offset;
            rec->dst[i].len = MIN(width, QEMU_PLUGIN_VALUE_MAX);
            rec->dst[i].read = read;
            rec->dst[i].bytes = bytes;
            rec->dst[i].arch_id = f->dst[i].arch_id;
        }
    }
    lane = (uint64_t *)((char *)rec->dst + dsts);
    if (n_lane) {
        memcpy(lane, insn->lanes->data, n_lane * sizeof(uint64_t));
    }
    rec->n_lane = n_lane;
    rec->lane = lane;
    /*
     * PLAN 04 §2.5: "the load position recorded in `cpu->plugin_spec_absent`
     * for the instruction; `helper_plugin_after` turns it into `exec.absent`"
     * The masks it is turned by are kept between the lanes and the rules.
     */
    after_dst_loads(rec, f, lane + n_lane);
    if (n_rule) {
        rec->rule = memcpy(lane + n_lane + n_load, insn->lane_rules->data,
                           n_rule * sizeof(uint16_t));
    }
    qemu_plugin_add_dyn_cb_arr(keep);
    insn->after = rec;
}

/*
 * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
 * return."
 * The record is the translation's own until the translation callback
 * returns, and is marked in place.
 */
void qemu_plugin_after_insn_mark(struct qemu_plugin_insn *insn,
                                 enum qemu_plugin_after_mark mark)
{
    g_assert(insn->after);
    ((struct qemu_plugin_after *)insn->after)->mark = mark;
}

/*
 * PLAN 04 §2.2: "whichever runs first disarms it so it delivers once"
 * Arming is one store of the instruction's record; an instruction with
 * lanes to read at its execution is armed by the call that reads them.
 * PLAN 02 §6.3: "Privilege and translation regime stay as they were at the
 * terminator."
 * PLAN 02 §6.1: "Past a syscall or an exception-return instruction, fetch
 * therefore continues sequentially"
 * A system call or an exception return is delivered once its transfer is
 * made, and in user mode once the host has answered the call; the fetch that
 * went on past it met neither.  The machine's state is kept as such an
 * instruction begins: a session opened at its delivery runs from there.
 */
static void gen_arm_after(const struct qemu_plugin_after *rec)
{
    TCGv_ptr ptr = tcg_constant_ptr((intptr_t)rec);

    if (rec->kind == KIND_SYSCALL || rec->kind == KIND_ERET) {
        gen_helper_plugin_spec_keep(tcg_env, ptr);
    }
    if (rec->rule) {
        gen_helper_plugin_arm_lanes(tcg_env, ptr);
    } else {
        tcg_gen_st_ptr(ptr, tcg_env, offsetof(CPUState, plugin_after) -
                                     offsetof(ArchCPU, env));
    }
}

/*
 * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
 * return."
 * In a block's quiet form (CF_PLUGIN_QUIET) an instruction is untested where
 * nothing inside it can turn its vCPU loud: it is one the translated code
 * leaves undelivered for a quiet vCPU (plugin_after_inline()), armed by a
 * store, with no call that may change the vCPU and no callback of its own.
 * What a vCPU is owed and the level it is at change on its own thread, in a
 * delivery, in a callback or in such a call, and a memory callback is made
 * at the level of no quiet vCPU (plugin_mem_deliver()).  So a vCPU quiet
 * ahead of a run of such instructions is quiet through it, and the run is
 * what the loud form makes of it for a quiet vCPU: each instruction counted,
 * none delivered, no access told.
 */
static bool insn_untested(const struct qemu_plugin_insn *insn)
{
    const struct qemu_plugin_after *rec = insn->after;

    return (tb_cflags(tcg_ctx->gen_tb) & CF_PLUGIN_QUIET) && rec &&
           plugin_after_inline(rec) && !rec->rule && !insn->calls_helpers &&
           !(insn->insn_cbs && insn->insn_cbs->len);
}

/* Whether the block's instruction @idx opens a run of untested ones. */
static bool insn_opens_run(const struct qemu_plugin_tb *ptb, int idx)
{
    return insn_untested(g_ptr_array_index(ptb->insns, idx)) &&
           !(idx && insn_untested(g_ptr_array_index(ptb->insns, idx - 1)));
}

/*
 * PLAN 02 §8.5: "position and thread identity are kept exactly."
 * The one test a run of untested instructions is entered by, ahead of its
 * first: a vCPU found loud leaves the block here for the loud form of the
 * @left instructions it has yet to run (helper_plugin_loud()), by an exit
 * that chains to no block.  The exit is this pass's own and no
 * instruction's: it takes no delivery (plugin_gen_tb_end()).
 */
static void gen_leave_if_loud(unsigned int left)
{
    TCGLabel *quiet = gen_new_label();
    TCGv_i32 t = tcg_temp_ebb_new_i32();

    tcg_gen_ld8u_i32(t, tcg_env, offsetof(CPUState, plugin_after_quiet) -
                                 offsetof(ArchCPU, env));
    tcg_gen_brcondi_i32(TCG_COND_NE, t, 0, quiet);
    tcg_temp_free_i32(t);
    gen_helper_plugin_loud(tcg_env, tcg_constant_i32(left));
    tcg_gen_exit_tb(NULL, 0);
    gen_set_label(quiet);
}

/*
 * An instruction left undelivered is one more retired in the vCPU's block,
 * its record cleared, as the call's skip path does both
 * (plugin_after_skip()).
 * PLAN 04 §2.2: "whichever runs first disarms it so it delivers once"
 */
static void gen_after_left(void)
{
    intptr_t cpu = -(intptr_t)offsetof(ArchCPU, env);
    TCGv_i32 t = tcg_temp_ebb_new_i32();

    tcg_gen_st_ptr(tcg_constant_ptr(0), tcg_env,
                   cpu + offsetof(CPUState, plugin_after));
    tcg_gen_ld_i32(t, tcg_env, cpu + offsetof(CPUState, plugin_skipped.n));
    tcg_gen_addi_i32(t, t, 1);
    tcg_gen_st_i32(t, tcg_env, cpu + offsetof(CPUState, plugin_skipped.n));
    tcg_temp_free_i32(t);
}

/*
 * PLAN 04 §2.2: "`plugin_gen_insn_end`, after the instruction's own ops"
 * The delivery at an instruction's end.  For an instruction with no mark
 * that ends no block the translated code tests the vCPU itself: where it is
 * quiet (nothing owed, and the plugin has not asked for every instruction)
 * the instruction is left undelivered (gen_after_left()) and no call is
 * made; an untested one is left so with no test.  The exit a block's last
 * instruction leaves by, emitted behind this, then finds nothing pending and
 * counts nothing again.
 * PLAN 04 §2.2: "whichever runs first disarms it so it delivers once"
 * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
 * return."
 */
static void gen_after_insn(const struct qemu_plugin_insn *insn)
{
    intptr_t cpu = -(intptr_t)offsetof(ArchCPU, env);
    TCGLabel *quiet, *done;
    TCGv_i32 t;

    if (!plugin_after_inline(insn->after)) {
        gen_helper_plugin_after(tcg_env);
        return;
    }
    if (insn_untested(insn)) {
        gen_after_left();
        return;
    }
    quiet = gen_new_label();
    done = gen_new_label();
    t = tcg_temp_ebb_new_i32();
    tcg_gen_ld8u_i32(t, tcg_env, cpu + offsetof(CPUState, plugin_after_quiet));
    tcg_gen_brcondi_i32(TCG_COND_NE, t, 0, quiet);
    tcg_temp_free_i32(t);
    gen_helper_plugin_after(tcg_env);
    tcg_gen_br(done);
    gen_set_label(quiet);
    gen_after_left();
    gen_set_label(done);
}

/*
 * The delivery at a block exit, with where the exit goes and whether the
 * translator stated it on the taken side.  The placeholder stands
 * immediately before the exit's own op.
 * PLAN 04 §2.2: "A conditional branch emits two exits and gets two calls;
 * one runs."
 */
static void gen_after_exit_call(TCGOp *placeholder, uint64_t insn_pc,
                                bool taken_side)
{
    TCGOp *exit = QTAILQ_NEXT(placeholder, link);
    TCGv_i32 side = tcg_constant_i32(taken_side);
    uint64_t pc = 0;

    if (exit && exit->opc == INDEX_op_goto_tb) {
        switch (insn_facts_exit_pc(exit, &pc)) {
        case INSN_FACTS_EXIT_PC_CONST:
            gen_helper_plugin_after_jump(tcg_env, tcg_constant_i64(pc), side);
            return;
        case INSN_FACTS_EXIT_PC_UNKNOWN:
            error_report("plugin: the instruction at 0x%" PRIx64 " chains "
                         "an exit to a PC that is no constant", insn_pc);
            abort();
        case INSN_FACTS_EXIT_PC_WRITTEN:
            break;
        }
    }
    gen_helper_plugin_after_exit(tcg_env, side);
}

/*
 * PLAN 03 §T4: "an ungated context's `after` callbacks apply events and
 * return."
 * Where the instruction that takes the exit is one the translated code may
 * leave undelivered (plugin_after_inline_exit()), it tests the vCPU itself:
 * quiet, the pending record is cleared and the vCPU's place kept as the
 * call's skip path keeps it, with the block a branch enters left to begin
 * at the translation block that runs next (gen_block_begins()).  An exit
 * reached with no record pending, the second of a chained pair, does
 * nothing, as the call does nothing there.
 */
static void gen_after_at_exit(TCGOp *placeholder,
                              const struct qemu_plugin_insn *insn,
                              bool taken_side)
{
    const struct qemu_plugin_after *rec = insn->after;
    intptr_t cpu = -(intptr_t)offsetof(ArchCPU, env);
    TCGLabel *quiet, *done;
    TCGv_ptr pending;
    TCGv_i32 t;

    if (!plugin_after_inline_exit(rec)) {
        gen_after_exit_call(placeholder, insn->vaddr, taken_side);
        return;
    }
    quiet = gen_new_label();
    done = gen_new_label();
    pending = tcg_temp_ebb_new_ptr();
    tcg_gen_ld_ptr(pending, tcg_env, cpu + offsetof(CPUState, plugin_after));
    tcg_gen_brcondi_ptr(TCG_COND_EQ, pending, 0, done);
    tcg_temp_free_ptr(pending);
    t = tcg_temp_ebb_new_i32();
    tcg_gen_ld8u_i32(t, tcg_env, cpu +
                     (rec->mark == QEMU_PLUGIN_AFTER_WATCH ?
                      offsetof(CPUState, plugin_after_quiet_watch) :
                      offsetof(CPUState, plugin_after_quiet)));
    tcg_gen_brcondi_i32(TCG_COND_NE, t, 0, quiet);
    tcg_temp_free_i32(t);
    gen_after_exit_call(placeholder, insn->vaddr, taken_side);
    tcg_gen_br(done);
    gen_set_label(quiet);
    tcg_gen_st_ptr(tcg_constant_ptr(0), tcg_env,
                   cpu + offsetof(CPUState, plugin_after));
    if (rec->kind == KIND_NONE) {
        t = tcg_temp_ebb_new_i32();
        tcg_gen_ld_i32(t, tcg_env,
                       cpu + offsetof(CPUState, plugin_skipped.n));
        tcg_gen_addi_i32(t, t, 1);
        tcg_gen_st_i32(t, tcg_env,
                       cpu + offsetof(CPUState, plugin_skipped.n));
        tcg_temp_free_i32(t);
    } else {
        tcg_gen_st_i32(tcg_constant_i32(0), tcg_env,
                       cpu + offsetof(CPUState, plugin_skipped.n));
        tcg_gen_st8_i32(tcg_constant_i32(1), tcg_env,
                        cpu + offsetof(CPUState, plugin_skipped.entered));
        tcg_gen_st8_i32(tcg_constant_i32(1), tcg_env,
                        cpu + offsetof(CPUState, plugin_skipped.fresh));
    }
    gen_set_label(done);
}

/*
 * PLAN 03 §1: "A **block start** is a PC that execution reaches by a
 * redirect: a branch target, a terminator's fall-through"
 * The block a branch entered whose exit the translated code left undelivered
 * begins at this translation block, the one the exit went to.
 */
static void gen_block_begins(uint64_t pc)
{
    intptr_t cpu = -(intptr_t)offsetof(ArchCPU, env);
    TCGLabel *known = gen_new_label();
    TCGv_i32 fresh = tcg_temp_ebb_new_i32();

    tcg_gen_ld8u_i32(fresh, tcg_env,
                     cpu + offsetof(CPUState, plugin_skipped.fresh));
    tcg_gen_brcondi_i32(TCG_COND_EQ, fresh, 0, known);
    tcg_temp_free_i32(fresh);
    tcg_gen_st_i64(tcg_constant_i64(pc), tcg_env,
                   cpu + offsetof(CPUState, plugin_skipped.block_pc));
    tcg_gen_st8_i32(tcg_constant_i32(0), tcg_env,
                    cpu + offsetof(CPUState, plugin_skipped.fresh));
    gen_set_label(known);
}

/*
 * PLAN 04 §2.6: "the instrumentation's wall time never reaches the guest
 * clock"
 * A block whose instructions are delivered turns the clock at its entry on
 * a vCPU that has every instruction delivered, or that holds the clock yet
 * from such a block (helper_plugin_turn()); any other vCPU passes it with
 * two loads.  A block no `after` is registered in never takes the hold, so
 * a plugin that delivers nothing leaves the clock to its dispatches.  There
 * is no such clock in user mode.
 */
static void gen_clock_turn(const struct qemu_plugin_tb *ptb)
{
#ifndef CONFIG_USER_ONLY
    const struct qemu_plugin_insn *first;
    intptr_t cpu = -(intptr_t)offsetof(ArchCPU, env);
    TCGLabel *none;
    TCGv_i32 level, block;

    first = ptb->n ? g_ptr_array_index(ptb->insns, 0) : NULL;
    if (!first || !first->after) {
        return;
    }
    none = gen_new_label();
    level = tcg_temp_ebb_new_i32();
    block = tcg_temp_ebb_new_i32();
    tcg_gen_ld8u_i32(level, tcg_env,
                     cpu + offsetof(CPUState, plugin_after_level));
    tcg_gen_ld8u_i32(block, tcg_env,
                     cpu + offsetof(CPUState, plugin_vclock_block));
    tcg_gen_setcondi_i32(TCG_COND_EQ, level, level, QEMU_PLUGIN_AFTER_ALL);
    tcg_gen_or_i32(level, level, block);
    tcg_gen_brcondi_i32(TCG_COND_EQ, level, 0, none);
    tcg_temp_free_i32(level);
    tcg_temp_free_i32(block);
    gen_helper_plugin_turn(tcg_env);
    gen_set_label(none);
#endif
}

/*
 * Every vCPU that reaches a translation executes it, so a vCPU's index is a
 * constant of the translation only where no second vCPU can: one thread in
 * user mode, where a second sets CF_PARALLEL and flushes every translation,
 * and a machine of one vCPU in system mode.  The round-robin accelerator
 * runs any number of vCPUs with CF_PARALLEL clear, and a callback there is
 * handed the index of the vCPU that executes, not of the one that translated.
 * PLAN 02a §4: "On request, for the executing vCPU: the privilege level;
 * the address-space root (and that it is"
 */
static bool one_vcpu_executes(void)
{
#ifdef CONFIG_USER_ONLY
    return !tcg_cflags_has(current_cpu, CF_PARALLEL);
#else
    return current_machine->smp.max_cpus == 1;
#endif
}

static TCGv_i32 gen_cpu_index(void)
{
    /*
     * Optimize when we run with a single vcpu. All values using cpu_index,
     * including scoreboard index, will be optimized out.
     * User-mode calls tb_flush when setting this flag. In system-mode, all
     * vcpus are created before generating code.
     */
    if (one_vcpu_executes()) {
        return tcg_constant_i32(current_cpu->cpu_index);
    }
    TCGv_i32 cpu_index = tcg_temp_ebb_new_i32();
    tcg_gen_ld_i32(cpu_index, tcg_env,
                   -offsetof(ArchCPU, env) + offsetof(CPUState, cpu_index));
    return cpu_index;
}

/*
 * PLAN 02a §6: "the virtual clock stands still while the plugin runs between
 * two guest instructions"
 * A callback registered at a block's entry or at an instruction is made by
 * a call that holds the clock still round it, which reads what the callback
 * was registered to read.
 */
static void gen_udata_call(void *f, const TCGHelperInfo *info, void *userp)
{
    TCGv_ptr cb = tcg_constant_ptr((intptr_t)f);
    TCGv_ptr udata = tcg_constant_ptr(userp);

    if (info->flags & TCG_CALL_NO_READ_GLOBALS) {
        gen_helper_plugin_exec(tcg_env, cb, udata);
    } else {
        gen_helper_plugin_exec_regs(tcg_env, cb, udata);
    }
}

static void gen_udata_cb(struct qemu_plugin_regular_cb *cb)
{
    gen_udata_call(cb->f.vcpu_udata, cb->info, cb->userp);
}

/*
 * PLAN 03 §P3: "so each event is applied before the facts of the"
 * A callback that goes with the deliveries is made unless the vCPU is quiet.
 */
static void gen_udata_owed_cb(struct qemu_plugin_regular_cb *cb)
{
    TCGLabel *quiet = gen_new_label();
    TCGv_i32 t = tcg_temp_ebb_new_i32();

    tcg_gen_ld8u_i32(t, tcg_env, offsetof(CPUState, plugin_after_quiet) -
                                 offsetof(ArchCPU, env));
    tcg_gen_brcondi_i32(TCG_COND_NE, t, 0, quiet);
    tcg_temp_free_i32(t);
    gen_udata_cb(cb);
    gen_set_label(quiet);
}

static TCGv_ptr gen_plugin_u64_ptr(qemu_plugin_u64 entry)
{
    TCGv_ptr ptr = tcg_temp_ebb_new_ptr();

    GArray *arr = entry.score->data;
    char *base_ptr = arr->data + entry.offset;
    size_t entry_size = g_array_get_element_size(arr);

    TCGv_i32 cpu_index = gen_cpu_index();
    tcg_gen_muli_i32(cpu_index, cpu_index, entry_size);
    tcg_gen_ext_i32_ptr(ptr, cpu_index);
    tcg_temp_free_i32(cpu_index);
    tcg_gen_addi_ptr(ptr, ptr, (intptr_t) base_ptr);

    return ptr;
}

static TCGCond plugin_cond_to_tcgcond(enum qemu_plugin_cond cond)
{
    switch (cond) {
    case QEMU_PLUGIN_COND_EQ:
        return TCG_COND_EQ;
    case QEMU_PLUGIN_COND_NE:
        return TCG_COND_NE;
    case QEMU_PLUGIN_COND_LT:
        return TCG_COND_LTU;
    case QEMU_PLUGIN_COND_LE:
        return TCG_COND_LEU;
    case QEMU_PLUGIN_COND_GT:
        return TCG_COND_GTU;
    case QEMU_PLUGIN_COND_GE:
        return TCG_COND_GEU;
    default:
        /* ALWAYS and NEVER conditions should never reach */
        g_assert_not_reached();
    }
}

static void gen_udata_cond_cb(struct qemu_plugin_conditional_cb *cb)
{
    TCGv_ptr ptr = gen_plugin_u64_ptr(cb->entry);
    TCGv_i64 val = tcg_temp_ebb_new_i64();
    TCGLabel *after_cb = gen_new_label();

    /* Condition should be negated, as calling the cb is the "else" path */
    TCGCond cond = tcg_invert_cond(plugin_cond_to_tcgcond(cb->cond));

    tcg_gen_ld_i64(val, ptr, 0);
    tcg_gen_brcondi_i64(cond, val, cb->imm, after_cb);
    /*
     * PLAN 02a §6: "the virtual clock stands still while the plugin runs
     * between two guest instructions"
     * The callback a condition lets through is made as one registered with
     * no condition is.
     */
    gen_udata_call(cb->f.vcpu_udata, cb->info, cb->userp);
    gen_set_label(after_cb);

    tcg_temp_free_i64(val);
    tcg_temp_free_ptr(ptr);
}

static void gen_inline_add_u64_cb(struct qemu_plugin_inline_cb *cb)
{
    TCGv_ptr ptr = gen_plugin_u64_ptr(cb->entry);
    TCGv_i64 val = tcg_temp_ebb_new_i64();

    tcg_gen_ld_i64(val, ptr, 0);
    tcg_gen_addi_i64(val, val, cb->imm);
    tcg_gen_st_i64(val, ptr, 0);

    tcg_temp_free_i64(val);
    tcg_temp_free_ptr(ptr);
}

static void gen_inline_store_u64_cb(struct qemu_plugin_inline_cb *cb)
{
    TCGv_ptr ptr = gen_plugin_u64_ptr(cb->entry);
    TCGv_i64 val = tcg_constant_i64(cb->imm);

    tcg_gen_st_i64(val, ptr, 0);

    tcg_temp_free_ptr(ptr);
}

static void gen_mem_cb(struct qemu_plugin_regular_cb *cb,
                       qemu_plugin_meminfo_t meminfo, TCGv_i64 addr)
{
    TCGv_ptr f = tcg_constant_ptr((intptr_t)cb->f.vcpu_mem);
    TCGv_ptr udata = tcg_constant_ptr(cb->userp);
    TCGv_i32 info = tcg_constant_i32(meminfo);

    /*
     * PLAN 02a §2: "Each memory access as it happens**: address, size,
     * direction, and the value moved"
     * The callback is made by a call that tests the vCPU's level, which
     * reads what the callback was registered to read.
     */
    if (cb->info->flags & TCG_CALL_NO_READ_GLOBALS) {
        gen_helper_plugin_mem(tcg_env, f, udata, info, addr);
    } else {
        gen_helper_plugin_mem_regs(tcg_env, f, udata, info, addr);
    }
}

static void inject_cb(struct qemu_plugin_dyn_cb *cb)

{
    switch (cb->type) {
    case PLUGIN_CB_REGULAR:
        gen_udata_cb(&cb->regular);
        break;
    case PLUGIN_CB_REGULAR_OWED:
        gen_udata_owed_cb(&cb->regular);
        break;
    case PLUGIN_CB_COND:
        gen_udata_cond_cb(&cb->cond);
        break;
    case PLUGIN_CB_INLINE_ADD_U64:
        gen_inline_add_u64_cb(&cb->inline_insn);
        break;
    case PLUGIN_CB_INLINE_STORE_U64:
        gen_inline_store_u64_cb(&cb->inline_insn);
        break;
    default:
        g_assert_not_reached();
    }
}

static void inject_mem_cb(struct qemu_plugin_dyn_cb *cb,
                          enum qemu_plugin_mem_rw rw,
                          qemu_plugin_meminfo_t meminfo, TCGv_i64 addr,
                          bool untested)
{
    switch (cb->type) {
    case PLUGIN_CB_MEM_REGULAR:
        /*
         * PLAN 02a §2: "Each memory access as it happens**: address, size,
         * direction, and the value moved"
         * The callback's call tests the vCPU's level (plugin_mem_deliver()),
         * and an untested instruction runs at no level that has it made:
         * the call is not emitted.
         */
        if ((rw & cb->regular.rw) && !untested) {
            gen_mem_cb(&cb->regular, meminfo, addr);
        }
        break;
    case PLUGIN_CB_INLINE_ADD_U64:
    case PLUGIN_CB_INLINE_STORE_U64:
        if (rw & cb->inline_insn.rw) {
            inject_cb(cb);
        }
        break;
    default:
        g_assert_not_reached();
    }
}

static void plugin_gen_inject(struct qemu_plugin_tb *plugin_tb)
{
    TCGOp *op, *next;
    int insn_idx = -1;
    /* PLAN 02a §2: "a coincident edge reports its real direction (02 §2)." */
    bool taken_side = false;

    if (unlikely(qemu_loglevel_mask(LOG_TB_OP_PLUGIN)
                 && qemu_log_in_addr_range(tcg_ctx->plugin_db->pc_first))) {
        FILE *logfile = qemu_log_trylock();
        if (logfile) {
            fprintf(logfile, "OP before plugin injection:\n");
            tcg_dump_ops(tcg_ctx, logfile, false);
            fprintf(logfile, "\n");
            qemu_log_unlock(logfile);
        }
    }

    /*
     * While injecting code, we cannot afford to reuse any ebb temps
     * that might be live within the existing opcode stream.
     * The simplest solution is to release them all and create new.
     */
    tcg_temp_ebb_reset_freed(tcg_ctx);

    QTAILQ_FOREACH_SAFE(op, &tcg_ctx->ops, link, next) {
        switch (op->opc) {
        case INDEX_op_insn_start:
            insn_idx++;
            /* PLAN 02a §2: "a coincident edge reports its real direction" */
            taken_side = false;
            break;

        case INDEX_op_plugin_cb:
        {
            enum plugin_gen_from from = op->args[0];
            struct qemu_plugin_insn *insn = NULL;
            const GArray *cbs;
            int i, n;

            if (insn_idx >= 0) {
                insn = g_ptr_array_index(plugin_tb->insns, insn_idx);
            }

            tcg_ctx->emit_before_op = op;

            switch (from) {
            case PLUGIN_GEN_AFTER_TB:
                if (plugin_tb->mem_helper) {
                    gen_disable_mem_helper();
                }
                break;

            /*
             * PLAN 04 §2.2: "the instruction whose translation ends the
             * block"
             */
            case PLUGIN_GEN_BEFORE_EXIT:
                if (insn && insn->after) {
                    gen_after_at_exit(op, insn, taken_side);
                }
                break;

            case PLUGIN_GEN_TAKEN_SIDE:
                taken_side = true;
                break;

            case PLUGIN_GEN_AFTER_INSN:
                assert(insn != NULL);
                if (insn->mem_helper) {
                    gen_disable_mem_helper();
                }
                if (insn->after) {
                    gen_after_insn(insn);
                }
                break;

            case PLUGIN_GEN_FROM_TB:
                gen_block_begins(tcg_ctx->plugin_db->pc_first);
                assert(insn == NULL);
                /*
                 * PLAN 04 §2.6: "the instrumentation's wall time never
                 * reaches the guest clock"
                 */
                gen_clock_turn(plugin_tb);

                cbs = plugin_tb->cbs;
                for (i = 0, n = (cbs ? cbs->len : 0); i < n; i++) {
                    inject_cb(
                        &g_array_index(cbs, struct qemu_plugin_dyn_cb, i));
                }
                break;

            case PLUGIN_GEN_FROM_INSN:
                assert(insn != NULL);

                gen_enable_mem_helper(plugin_tb, insn);
                /*
                 * PLAN 03 §T4: "an ungated context's `after` callbacks
                 * apply events and return."
                 * A run of untested instructions is tested once, here.
                 */
                if (insn_opens_run(plugin_tb, insn_idx)) {
                    gen_leave_if_loud(plugin_tb->n - insn_idx);
                }
                /*
                 * PLAN 04 §2.2: "`plugin_gen_insn_start` arms it (a helper
                 * call"
                 */
                if (insn->after) {
                    gen_arm_after(insn->after);
                }

                cbs = insn->insn_cbs;
                for (i = 0, n = (cbs ? cbs->len : 0); i < n; i++) {
                    inject_cb(
                        &g_array_index(cbs, struct qemu_plugin_dyn_cb, i));
                }
                break;

            default:
                g_assert_not_reached();
            }

            tcg_ctx->emit_before_op = NULL;
            tcg_op_remove(tcg_ctx, op);
            break;
        }

        case INDEX_op_plugin_mem_cb:
        {
            TCGv_i64 addr = temp_tcgv_i64(arg_temp(op->args[0]));
            qemu_plugin_meminfo_t meminfo = op->args[1];
            enum qemu_plugin_mem_rw rw =
                (qemu_plugin_mem_is_store(meminfo)
                 ? QEMU_PLUGIN_MEM_W : QEMU_PLUGIN_MEM_R);
            struct qemu_plugin_insn *insn;
            const GArray *cbs;
            int i, n;

            assert(insn_idx >= 0);
            insn = g_ptr_array_index(plugin_tb->insns, insn_idx);

            tcg_ctx->emit_before_op = op;

            /*
             * PLAN 02a §2: "Nothing an instruction's implementation does
             * beyond the architecture is reported: no merge reads, no
             * temporaries"
             * Where the translator states the accesses, only its
             * statements are delivered.
             */
            cbs = insn->mem_cbs;
            if (insn->mem_stated && !(meminfo & QEMU_PLUGIN_MEMINFO_STATED)) {
                cbs = NULL;
            }
            for (i = 0, n = (cbs ? cbs->len : 0); i < n; i++) {
                inject_mem_cb(&g_array_index(cbs, struct qemu_plugin_dyn_cb, i),
                              rw, meminfo, addr, insn_untested(insn));
            }

            tcg_ctx->emit_before_op = NULL;
            tcg_op_remove(tcg_ctx, op);
            break;
        }

        default:
            /* plugins don't care about any other ops */
            break;
        }
    }
}

bool plugin_gen_tb_start(CPUState *cpu, const DisasContextBase *db)
{
    /*
     * PLAN 04 §2.1: "runs the same translator in decode-only mode
     * (`CF_NO_GOTO_TB`, no code generation retained, no execution)"
     * A decode-only translation collects statements whether or not a
     * plugin translates.
     */
    struct qemu_plugin_tb *ptb;
    bool translating = test_bit(QEMU_PLUGIN_EV_VCPU_TB_TRANS,
                                cpu->plugin_state->event_mask);

    if (!insn_facts_tb_start(db, translating) && !translating) {
        return false;
    }

    tcg_ctx->plugin_db = db;
    tcg_ctx->plugin_insn = NULL;
    ptb = tcg_ctx->plugin_tb;

    if (ptb) {
        /* Reset callbacks */
        if (ptb->cbs) {
            g_array_set_size(ptb->cbs, 0);
        }
        ptb->n = 0;
        ptb->mem_helper = false;
    } else {
        ptb = g_new0(struct qemu_plugin_tb, 1);
        tcg_ctx->plugin_tb = ptb;
        ptb->insns = g_ptr_array_new();
    }

    tcg_gen_plugin_cb(PLUGIN_GEN_FROM_TB);
    return true;
}

void plugin_gen_insn_start(CPUState *cpu, const DisasContextBase *db)
{
    struct qemu_plugin_tb *ptb = tcg_ctx->plugin_tb;
    struct qemu_plugin_insn *insn;
    size_t n = db->num_insns;
    vaddr pc;

    assert(n >= 1);
    ptb->n = n;
    if (n <= ptb->insns->len) {
        insn = g_ptr_array_index(ptb->insns, n - 1);
    } else {
        assert(n - 1 == ptb->insns->len);
        insn = g_new0(struct qemu_plugin_insn, 1);
        g_ptr_array_add(ptb->insns, insn);
    }

    tcg_ctx->plugin_insn = insn;
    insn->calls_helpers = false;
    insn->mem_helper = false;
    /* PLAN 03 §P2: "fired after every instruction including a block's last" */
    insn->after = NULL;
    insn->mem_stated = false;
    if (insn->lanes) {
        g_array_set_size(insn->lanes, 0);
        g_array_set_size(insn->lane_rules, 0);
    }
    if (insn->insn_cbs) {
        g_array_set_size(insn->insn_cbs, 0);
    }
    if (insn->mem_cbs) {
        g_array_set_size(insn->mem_cbs, 0);
    }

    pc = db->pc_next;
    insn->vaddr = pc;

    tcg_gen_plugin_cb(PLUGIN_GEN_FROM_INSN);
}

void plugin_gen_insn_end(void)
{
    const DisasContextBase *db = tcg_ctx->plugin_db;
    struct qemu_plugin_insn *pinsn = tcg_ctx->plugin_insn;

    pinsn->len = db->fake_insn ? db->record_len : db->pc_next - pinsn->vaddr;

    /*
     * PLAN 04 §2.1: "runs at each `insn_start` boundary over the ops of the
     * instruction just translated"
     */
    insn_facts_finish(tcg_ctx->insn_facts);

    tcg_gen_plugin_cb(PLUGIN_GEN_AFTER_INSN);
}

/*
 * There are cases where we never get to finalise a translation - for
 * example a page fault during translation. As a result we shouldn't
 * do any clean-up here and make sure things are reset in
 * plugin_gen_tb_start.
 */
void plugin_gen_tb_end(CPUState *cpu, size_t num_insns)
{
    struct qemu_plugin_tb *ptb = tcg_ctx->plugin_tb;

    /* translator may have removed instructions, update final count */
    g_assert(num_insns <= ptb->n);
    ptb->n = num_insns;

    /*
     * PLAN 03 §P1: "`const InsnFacts *qemu_plugin_insn_facts(const
     * qemu_plugin_insn *)`, valid during the translation callback."
     * A decode-only translation dispatches no callback and injects nothing.
     */
    if (insn_facts_tb_end(num_insns)) {
        /*
         * PLAN 04 §2.6: "instrumentation's wall time never reaches the guest
         * clock"
         * From here the block is the plugins' as much as the translator's:
         * their callback, their operations, and host code that is mostly
         * theirs.  The clock is held until that code is written
         * (setjmp_gen_code()); the translator's own work, ahead of this,
         * is charged to the guest as it is with no plugin.
         */
        ptb->held = true;
        cpu_plugin_vclock_pause(cpu);

        /* collect instrumentation requests */
        qemu_plugin_tb_trans_cb(cpu, ptb);

        /*
         * PLAN 04 §2.2: "called by the three block-exit emitters in
         * `tcg/tcg-op.c`"
         * The translation is over, and what the pass emits is no
         * instruction's own: a call it emits marks no instruction as one
         * that calls a helper (tcg_gen_callN()), and an exit it emits takes
         * no delivery (plugin_gen_before_exit()).
         */
        tcg_ctx->plugin_insn = NULL;

        /* inject the instrumentation at the appropriate places */
        plugin_gen_inject(ptb);
    }
    insn_facts_tb_done();

    /* reset plugin translation state (plugin_tb is reused between blocks) */
    tcg_ctx->plugin_db = NULL;
    tcg_ctx->plugin_insn = NULL;
}
