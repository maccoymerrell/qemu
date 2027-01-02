/*
 * Copyright (C) 2017, Emilio G. Cota <cota@braap.org>
 *
 * License: GNU GPL, version 2 or later.
 *   See the COPYING file in the top-level directory.
 *
 * plugin-gen.h - TCG-dependent definitions for generating plugin code
 *
 * This header should be included only from plugin.c and C files that emit
 * TCG code.
 */
#ifndef QEMU_PLUGIN_GEN_H
#define QEMU_PLUGIN_GEN_H

#include "tcg/tcg.h"

struct DisasContextBase;

#ifdef CONFIG_PLUGIN

bool plugin_gen_tb_start(CPUState *cpu, const struct DisasContextBase *db);
void plugin_gen_tb_end(CPUState *cpu, size_t num_insns);
void plugin_gen_insn_start(CPUState *cpu, const struct DisasContextBase *db);
void plugin_gen_insn_end(void);

void plugin_gen_disable_mem_helpers(void);

/*
 * Called by each block-exit emitter immediately before the exit's op: where
 * the instruction in translation has an `after`, it is delivered there.
 * PLAN 04 §2.2: "called by the three block-exit emitters in
 * `tcg/tcg-op.c`"
 */
void plugin_gen_before_exit(void);

/*
 * What a translator states for the delivery of the `after`.
 *
 * plugin_gen_taken_side: the exits it emits from here to the instruction's
 * end are the taken side of its conditional branch.
 * PLAN 02 §2: "a branch whose target is its own fall-through still has a
 * direction"
 *
 * plugin_gen_lanes: the lanes of each operand of the geometry the target
 * stated that take part, operand by operand as the geometry counts them.
 * @fixed holds the lanes the encoding fixes.  @rule says, in a code only
 * the target reads, where its active_lanes hook reads an operand's lanes at
 * each execution; 0 is nowhere, and NULL is nowhere for every operand: the
 * encoding's lanes stand.
 * PLAN 04 §2.2: "`TCGCPUOps::active_lanes`: SVE predicate bits, AVX-512
 * mask, RVV `vl`"
 *
 * plugin_gen_address_only: the instruction operates by address at @addr
 * and moves no datum; @store gives the direction its position was stated
 * with, and @mmu_idx the MMU index the instruction addresses memory at.
 * PLAN 04 §2.2: "Address-only operations fire one callback with `size = 0`
 * at the synthesized address"
 *
 * plugin_gen_store_unless: the instruction's accesses are what is stated
 * here and not the memory operations its translation is made of: a store
 * of @val at @addr, of the size @oi gives, made unless @failed is non-zero.
 * PLAN 02 §1.5: "A store-exclusive that fails writes its status and performs
 * no store."
 */
void plugin_gen_taken_side(void);
void plugin_gen_lanes(const uint64_t fixed[], const uint16_t rule[],
                      unsigned int n);
void plugin_gen_address_only(TCGv_i64 addr, int mmu_idx, bool store);
void plugin_gen_store_unless(TCGv_i64 failed, TCGv_i64 addr, TCGv_i64 val,
                             MemOpIdx oi);

/*
 * plugin_gen_access: one access of the instruction, of @bytes at @addr,
 * whatever pieces the emulator moves it in and whether its own operations
 * report them or not: like plugin_gen_store_unless() it makes the
 * instruction's accesses what its translator states.  It is stated once
 * the emulator has made the access, with the MMU index @mmu_idx it was
 * made at: the translation it had.  @held says memory still holds the
 * datum there (false: the instruction has since stored over what it
 * loaded), and then the datum of an access of at most
 * QEMU_PLUGIN_VALUE_MAX bytes is read back for the callback that asks.
 * PLAN 02a §2: "an access the emulator performs in pieces is reported as
 * the one access the architecture performs"
 * PLAN 04 §2.2: "else a read-back of the bytes just transferred"
 */
void plugin_gen_access(TCGv_i64 addr, TCGv_i32 bytes, int mmu_idx, bool store,
                       bool held);

/*
 * plugin_gen_load_of: the load of an instruction whose accesses its
 * translator states (plugin_gen_store_unless()): of the datum @low, with
 * @high where the access @oi gives is of 16 bytes (else NULL), at @addr.
 * PLAN 02a §2: "The value is the datum transferred, read at the access."
 */
void plugin_gen_load_of(TCGv_i64 addr, TCGv_i64 low, TCGv_i64 high,
                        MemOpIdx oi);

/*
 * The decode-statement collector's part of a plugin translation
 * (accel/tcg/insn-facts.c).
 * PLAN 04 §2.1: "`InsnFactsCtx` hangs off `TCGContext` (allocated on first
 * translation, reused, never a thread-local)"
 * PLAN 04 §2.1: "runs at each `insn_start` boundary over the ops of the
 * instruction just translated"
 * PLAN 04 §2.1: "runs the same translator in decode-only mode
 * (`CF_NO_GOTO_TB`, no code generation retained, no execution)"
 *
 * insn_facts_tb_start: a translation begins; @translating says a plugin
 * translates it.  Returns true when it is a decode-only translation, which
 * collects statements whether or not a plugin translates.
 * insn_facts_tb_end: the instructions are in; returns whether the plugin's
 * translation callback runs (it does not for a decode-only translation).
 * insn_facts_tb_done: the translation's facts are no longer served.
 */
bool insn_facts_tb_start(const struct DisasContextBase *db, bool translating);
bool insn_facts_tb_end(size_t num_insns);
void insn_facts_tb_done(void);

#else /* !CONFIG_PLUGIN */

static inline
bool plugin_gen_tb_start(CPUState *cpu, const struct DisasContextBase *db)
{
    return false;
}

static inline
void plugin_gen_insn_start(CPUState *cpu, const struct DisasContextBase *db)
{ }

static inline void plugin_gen_insn_end(void)
{ }

static inline void plugin_gen_tb_end(CPUState *cpu, size_t num_insns)
{ }

static inline void plugin_gen_disable_mem_helpers(void)
{ }

/*
 * PLAN 04 §2.1: "called by the translators; each a no-op when
 * `plugin_enabled` is off"
 */
static inline void plugin_gen_before_exit(void)
{ }

static inline void plugin_gen_taken_side(void)
{ }

static inline void plugin_gen_lanes(const uint64_t fixed[],
                                    const uint16_t rule[], unsigned int n)
{ }

static inline void plugin_gen_address_only(TCGv_i64 addr, int mmu_idx,
                                           bool store)
{ }

static inline void plugin_gen_store_unless(TCGv_i64 failed, TCGv_i64 addr,
                                           TCGv_i64 val, MemOpIdx oi)
{ }

static inline void plugin_gen_access(TCGv_i64 addr, TCGv_i32 bytes,
                                     int mmu_idx, bool store, bool held)
{ }

/* PLAN 02a §2: "The value is the datum transferred, read at the access." */
static inline void plugin_gen_load_of(TCGv_i64 addr, TCGv_i64 low,
                                      TCGv_i64 high, MemOpIdx oi)
{ }

#endif /* CONFIG_PLUGIN */

#endif /* QEMU_PLUGIN_GEN_H */

