/*
 * ChampSim Tracer instrument, part P1: the decode-statement collector
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * PLAN 04 §1.2: "new: the decode-statement collector — per-translation
 * scratch, the op-walk that derives register sets and the dependency map,
 * the statement entry points the translators call"
 *
 * A decode site states the facts of the instruction it is translating
 * through the entry points below; insn_facts_finish() turns the statements
 * and the instruction's own TCG ops into the InsnFacts that
 * qemu_plugin_insn_facts() hands to a plugin.  The shared types (Kind,
 * Flags, RegRef, RegRole, AccessDir, InsnFacts) are the public interface's,
 * declared in qemu/qemu-plugin.h.
 *
 * SKELETON: declarations only.  Part P1 writes accel/tcg/insn-facts.c
 * behind them and adds nothing to this header.
 */

#ifndef EXEC_INSN_FACTS_H
#define EXEC_INSN_FACTS_H

#include "qemu/qemu-plugin.h"

/*
 * The per-translation scratch.
 *
 * PLAN 04 §2.1: "`InsnFactsCtx` hangs off `TCGContext` (allocated on first
 * translation, reused, never a thread-local)"
 *
 * For the instruction being translated it holds the statement fields a
 * decode site wrote, the op-walk tables and the InsnFacts being filled
 * (04 §2.1 "Scratch").  Its layout is private to accel/tcg/insn-facts.c.
 */
typedef struct InsnFactsCtx InsnFactsCtx;

/*
 * Statement entry points.
 *
 * PLAN 04 §2.1: "called by the translators; each a no-op when
 * `plugin_enabled` is off"
 */

/*
 * The generic word the decode rule names; the per-target table
 * target/<isa>/insn-facts-words.tsv is the source of the strings.
 *
 * PLAN 04 §2.1: "Exactly one per instruction; a second call is a translator
 * bug and aborts."
 */
void insn_facts_word(InsnFactsCtx *ctx, const char *word);

/*
 * The architecture's full operand set for this instruction: the register
 * fields of the encoding plus the class's implicit operands from
 * target/<isa>/insn-facts-implicit.tsv.
 *
 * PLAN 04 §2.1: "every register the instruction may read and may write,
 * from the decode rule"
 * PLAN 04 §2.1: "Width and extent of each write as the rule gives them."
 *
 * @src: the registers the instruction may read, @n_src of them
 * @dst: the registers the instruction may write, @n_dst of them
 */
void insn_facts_operands(InsnFactsCtx *ctx,
                         const RegRef src[], unsigned int n_src,
                         const RegRef dst[], unsigned int n_dst);

/*
 * A set of indices, as a statement names its sources, its load positions
 * or its places in the dependency map.  Index i is bit (i % 64) of
 * limb[i / 64].
 *
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 *
 * The set is as wide as the widest map a template carries: its source,
 * load-position and store-position counts are one byte each, so 255
 * sources, 255 load positions and the immediate are 511 indices.
 *
 * PLAN format §4.4: "max_dep_loads : u8 ; template-static MAX load count"
 */
#define INSN_FACTS_MASK_LIMBS 8

typedef struct InsnFactsMask {
    uint64_t limb[INSN_FACTS_MASK_LIMBS];
} InsnFactsMask;

/*
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit"
 *
 * The untaken source of a conditional move, an operand the translator
 * folded.  insn_facts_finish() ORs these into dep.dst_dep.
 *
 * @dst_index: index into the stated dst[]
 * @src_mask: index i names the stated src[i]; NULL names none
 * @load_mask: index j names load position j; NULL names none
 */
void insn_facts_dep(InsnFactsCtx *ctx, unsigned int dst_index,
                    const InsnFactsMask *src_mask,
                    const InsnFactsMask *load_mask);

/*
 * All that a destination depends on, where the emulator forms it with an
 * operand of which none of it is a function: the low half of an accumulator
 * added to as one value with the high half, flags a helper returns with a
 * result.  It holds whatever the ops or another statement show.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 *
 * The parameters are insn_facts_dep()'s.
 */
void insn_facts_only(InsnFactsCtx *ctx, unsigned int dst_index,
                     const InsnFactsMask *src_mask,
                     const InsnFactsMask *load_mask);

/*
 * The branch kind and flags and, for a DIRECT kind, the target the
 * translator computed for its own block chaining.
 *
 * PLAN 04 §2.1: "The default when never called is `kind = NONE, flags = 0`."
 *
 * @flags: a combination of Flags bits
 * @static_target: meaningful only when @has_static
 */
void insn_facts_branch(InsnFactsCtx *ctx, Kind kind, Flags flags,
                       uint64_t static_target, bool has_static);

/*
 * PLAN 04 §2.1: "MIPS: this instruction is the preceding branch's slot."
 */
void insn_facts_delay_slot(InsnFactsCtx *ctx);

/*
 * The transforms of an address term, the @ea_ext flags of
 * insn_facts_helper_access().
 *
 * PLAN 04 §2.1: "a bitset over the instruction's sources, with the
 * folded-PC and bit-offset transforms as flags"
 */
typedef enum InsnFactsEaExt {
    /* the PC is an address term the translator already folded in */
    INSN_FACTS_EA_FOLDED_PC = 1 << 0,
    /* a register term enters the address as a bit offset */
    INSN_FACTS_EA_BIT_OFFSET = 1 << 1,
} InsnFactsEaExt;

/*
 * PLAN 04 §2.1: "one load or store position the instruction performs
 * inside a helper, invisible to the op-walk"
 *
 * Bulk memory, state saves, atomics under CF_PARALLEL, and address-only
 * operations, which state @width = 0.  The positions stated here follow
 * the op-walk's own positions, in statement order.
 *
 * PLAN 04 §2.1: "for a store, the registers and loads its data depends on"
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 *
 * @dir: ACCESS_LOAD or ACCESS_STORE
 * @width: bytes the access moves; 0 for an address-only operation
 * @src_terms: the registers the address depends on; index i names src[i]
 * @data_terms: a store's data dependencies, indexed as the dependency
 *              map; NULL for a load and for an address-only operation
 * @ea_ext: a combination of InsnFactsEaExt bits
 */
void insn_facts_helper_access(InsnFactsCtx *ctx, AccessDir dir,
                              unsigned int width,
                              const InsnFactsMask *src_terms,
                              const InsnFactsMask *data_terms,
                              unsigned int ea_ext);

/*
 * The vector geometry of the instruction (03 P1 `vec`).
 *
 * PLAN 03 §P1: "pos_operand[]: load/store position → operand index"
 *
 * @elem_width: bytes per element
 * @lanes_per_operand: the lane count of each stated operand
 * @pos_operand: for each memory position, the operand it fills or drains,
 *     or INSN_FACTS_NO_OPERAND
 * @lane_parallel: the operation is lane-parallel
 *
 * Memory fills a register lane for lane from its lowest active lane, each
 * access as many lanes as it spans in elements.  A register it fills
 * otherwise (only some of the lanes written, or one element for several
 * lanes) is stated once more as memory fills it: an operand after the
 * stated ones, which its positions name, whose lane count is the lanes
 * memory holds for it.  An access fills the next active lanes of that
 * operand and with each the lanes a multiple of the count above it.
 * Registers an execution fills or drains one after another, how many of
 * them and which accesses each takes being the execution's to say, are
 * stated once more with the first of them last, and their positions name
 * that one: an access whose operand has no lane left moves the next lanes
 * of the operand before it.
 */
#define INSN_FACTS_NO_OPERAND UINT16_MAX
void insn_facts_vec(InsnFactsCtx *ctx, uint8_t elem_width,
                    const uint8_t lanes_per_operand[],
                    const uint16_t pos_operand[], bool lane_parallel);

/*
 * The declared register file.
 *
 * PLAN 04 §2.1: "called once at target init for every architectural
 * register the target keeps in `env`"
 *
 * The declaration lets the op-walk name a register from an env offset and
 * give it its role; the same table is what the `after` values and the
 * register-file records read (04 §2.4).
 *
 * PLAN 04 §2.1: "A write to an `env` offset with no declaration is an
 * emulator-internal temporary and is not an operand"
 *
 * @env_offset: the register's offset in the target's CPUArchState
 * @role: its architectural role
 * @arch_id: the target's own number within the role
 * @width: bytes of the whole register
 */
void insn_facts_regfile_role(intptr_t env_offset, RegRole role,
                             uint16_t arch_id, uint16_t width);

/*
 * The op-walk.
 *
 * PLAN 04 §2.1: "runs at each `insn_start` boundary over the ops of the
 * instruction just translated"
 * PLAN 04 §2.1: "it never adds to or removes from `src`/`dst` on its own"
 *
 * The four steps of 04 §2.1, in order:
 *  1. walk the ops: a load from env at a declared offset gives its result
 *     that register as a term; a qemu_ld opens the next load position;
 *     arithmetic propagates the union of its inputs' terms; a qemu_st
 *     closes the next store position with its address and data terms; a
 *     store to env at a declared offset records dst_dep for that
 *     destination;
 *  2. add the helper-stated positions after the op-walk's, total n_loads
 *     and n_stores, and OR in the insn_facts_dep() statements;
 *  3. cross-check: a register the op-walk read that is not in the stated
 *     src, or wrote that is not in the stated dst, is a statement gap and
 *     aborts the translation naming the decode site, the register and the
 *     PC; the merge read of a partial write and the block-ending PC store
 *     are exempt;
 *  4. fill the InsnFacts; an instruction whose decode produced no ops but
 *     an exception raise gets the UNDEFINED word, its length and no
 *     operands.
 *
 * PLAN 04 §2.1: "A stated register the op-walk never touched is kept"
 */
void insn_facts_finish(InsnFactsCtx *ctx);

#endif /* EXEC_INSN_FACTS_H */
