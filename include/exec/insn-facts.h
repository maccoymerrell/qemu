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
 * The entry points are 04 §2.1's, and beside them those that carry what its
 * steps need and no entry point of its list delivers, and those that state
 * nothing and serve the sites that state by index or state late.  Of the
 * first, insn_facts_site() names the decode site for the refusals that must
 * name it, insn_facts_imm() states the immediate that step 4 fills and
 * insn_facts_imm_feeds() and insn_facts_imm_feeds_all() the further
 * destinations it feeds, and
 * insn_facts_own_mem() marks the memory operations that are the emulator's
 * own and open no position, and insn_facts_own_deposit() the ops that are
 * its way to write part of a register; of the second, insn_facts_index()
 * gives a stated
 * register's index, insn_facts_count() the number of operands stated so far,
 * and insn_facts_scratch() a place to keep what a site collects of the
 * instruction before it can state it.  Each says where it is declared what
 * it is for, as every entry point a later part adds does.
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
 * The index of a stated register in src[] (@write false) or dst[]: what
 * insn_facts_dep() and insn_facts_helper_access() name an operand by.  The
 * register must have been stated; naming one that was not is a translator
 * bug and aborts.
 *
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
unsigned int insn_facts_index(InsnFactsCtx *ctx, bool write, RegRole role,
                              uint16_t arch_id);

/*
 * The number of sources (@write false) or destinations stated so far: the
 * index the next one stated will have, and the number of entries the
 * geometry of insn_facts_vec() has for that direction.
 *
 * PLAN 04 §2.1: "Fill `InsnFacts` (`pc`, `len`, `bytes`, `word`, `kind`,
 * `flags`, `static_target`, `delay_slot`, `src`, `dst` in statement order,"
 */
unsigned int insn_facts_count(InsnFactsCtx *ctx, bool write);

/*
 * Operand @i of the sources (@write false) or of the destinations stated so
 * far, as the collector holds it: its width the declared register's, its
 * extent the widest stated.  NULL past the last.  A target whose decode rule
 * names its vector operands reads them back to state their geometry.
 *
 * PLAN 02a §1: "the element width and lane count of each
 * vector operand"
 */
const RegRef *insn_facts_operand(InsnFactsCtx *ctx, bool write, unsigned int i);

/*
 * @size bytes a decode site keeps of the instruction it is translating until
 * it can state it: operands whose statement waits for one another (the
 * registers of a vector group, which depend on every group the instruction
 * names).  The bytes are zero when a decode attempt begins, so what a
 * declined attempt collected is gone with what it stated.  NULL when no
 * statement is being collected.
 *
 * PLAN 04 §2.1: "A decode site is the unit that states facts; the set of
 * sites per target is closed and enumerable from the base's own sources"
 */
void *insn_facts_scratch(InsnFactsCtx *ctx, size_t size);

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

static inline void insn_facts_mask_set(InsnFactsMask *m, unsigned int i)
{
    m->limb[i / 64] |= 1ull << (i % 64);
}

static inline bool insn_facts_mask_test(const InsnFactsMask *m, unsigned int i)
{
    return (m->limb[i / 64] >> (i % 64)) & 1;
}

/*
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit"
 *
 * The untaken source of a conditional move, an operand the translator
 * folded.  insn_facts_finish() ORs these into dep.dst_dep.
 *
 * With both sets empty the statement says the destination is no function of
 * the instruction's operands (a mark set, a constant written), and it holds:
 * the destination depends on nothing, whatever the ops or another statement
 * show for it.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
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
 * The dependencies of whatever the instruction's own ops leave without one.
 * A target that computes results in helpers states, once for the
 * instruction, what such a result depends on; the op-walk keeps every
 * dependency it can see and takes these only where it sees none.
 *
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit"
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 *
 * One per instruction; a second call is a translator bug and aborts.
 *
 * @every: sources every destination and every store's data depend on,
 *         whatever the ops show for them (a carry-in that comes out of a
 *         helper); NULL names none
 * @unshown: sources a destination or a store's data depends on where the
 *           ops show no source for it and no insn_facts_dep() names it (a
 *           result a helper computes); NULL names none
 * @unshown_loads: there, every load position as well
 * @address: sources the address of a memory position depends on where the
 *           ops show none (a PC the translator folded into a constant);
 *           NULL names none
 */
void insn_facts_rest(InsnFactsCtx *ctx, const InsnFactsMask *every,
                     const InsnFactsMask *unshown, bool unshown_loads,
                     const InsnFactsMask *address);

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
 * MIPS: this instruction is a branch whose delay slot follows it.
 * PLAN 04 §2.1: "every branch and jump except the compact (R6) forms"
 */
void insn_facts_slot_follows(InsnFactsCtx *ctx);

/*
 * The trap a conditional trap raises where it fires, by the target's own
 * number for it, as the target's syscall_vector hook is asked: an execution
 * that does not fire names the handler it would have entered by this.
 * insn_facts_trap_of() is the number stated of the instruction @facts are
 * of, 0 where none was.
 * PLAN 04 §2.5: "also supplies `InsnExec.vector` for an unfired conditional
 * trap (P2)"
 */
void insn_facts_trap(InsnFactsCtx *ctx, int number);
int insn_facts_trap_of(const InsnFacts *facts);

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
 * Where the load positions begin in the @data_terms of
 * insn_facts_helper_access(): past every index a source can have, so the set
 * reads the same whatever is stated before or after it.
 *
 * PLAN 04 §2.1: "for a store, the registers and loads its data depends on"
 */
#define INSN_FACTS_DATA_LOADS 256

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
 * @data_terms: a store's data dependencies: an index i below
 *              INSN_FACTS_DATA_LOADS names src[i], and the index
 *              INSN_FACTS_DATA_LOADS + l names load position l, and an empty
 *              set is a constant; NULL for a load, for an address-only
 *              operation, and for a store whose data insn_facts_rest() says
 * @ea_ext: a combination of InsnFactsEaExt bits
 */

void insn_facts_helper_access(InsnFactsCtx *ctx, AccessDir dir,
                              unsigned int width,
                              const InsnFactsMask *src_terms,
                              const InsnFactsMask *data_terms,
                              unsigned int ea_ext);

/*
 * PLAN 02a §1: "their number stated by the rule as the most the instruction
 * may perform"
 *
 * What the @index-th helper position of @dir may also be, for an instruction
 * whose helper makes one of several sequences of accesses: @width,
 * @src_terms and @data_terms, as insn_facts_helper_access() takes them, join
 * what the position was stated with.  Where @index is the number of helper
 * positions of @dir stated so far, the position is added.
 */
void insn_facts_helper_also(InsnFactsCtx *ctx, AccessDir dir,
                            unsigned int index, unsigned int width,
                            const InsnFactsMask *src_terms,
                            const InsnFactsMask *data_terms);

/*
 * The memory operations the translator emits between a call with @begin
 * true and the next with @begin false are the emulator's own: how it
 * implements an access the architecture defines otherwise (the load,
 * compare and store behind a store-exclusive, which is one store and may be
 * none).  The op-walk opens no position for them and what they load carries
 * no term; the decode site states the architectural access with
 * insn_facts_helper_access().
 *
 * PLAN 02a §2: "Nothing an instruction's implementation does beyond the
 * architecture is reported: no merge reads, no temporaries"
 * PLAN 02 §1.5: "a load- or store-exclusive is a load or a store, each
 * flagged atomic"
 */
void insn_facts_own_mem(InsnFactsCtx *ctx, bool begin);

/*
 * The ops emitted since @after deposit the bits [@ofs, @ofs + @len) of
 * @field into @into, which keeps the rest of its value: how a translator
 * writes part of a register.  Where @into is a register the instruction
 * writes and the field covers the extent it writes of it, the op-walk takes
 * the ops as one write of the value deposited, and the old value they read
 * is the emulator's merge; any other deposit is the arithmetic its ops show.
 * Stated by the TCG front end (tcg_gen_deposit_i32, tcg_gen_deposit_i64),
 * for every translator.
 *
 * PLAN 02 §1.1: "A narrow write (`AL`, a `W` register, one lane) is the
 * same register as the wide one, with the extent written recorded; the
 * consumer applies its own merge."
 */
void insn_facts_own_deposit(InsnFactsCtx *ctx, const struct TCGOp *after,
                            struct TCGTemp *into, struct TCGTemp *field,
                            unsigned int ofs, unsigned int len);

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
 * The decoded immediate of the instruction and what it feeds: the
 * destination @feeds_dst (one of the stated dst[], NULL for none), the
 * address of every memory position (@feeds_address) and the data of every
 * store position (@feeds_store_data).  One per instruction; a second call
 * is a translator bug and aborts, as a second word does.
 *
 * PLAN 04 §2.1: "Fill `InsnFacts` (`pc`, `len`, `bytes`, `word`, `kind`,
 * `flags`, `static_target`, `delay_slot`, `src`, `dst` in statement order,
 * `imm`, `n_loads`, `n_stores`, `dep`, `vec`)."
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
void insn_facts_imm(InsnFactsCtx *ctx, int64_t imm, const RegRef *feeds_dst,
                    bool feeds_address, bool feeds_store_data);

/*
 * A further destination the immediate feeds, by its index into the stated
 * dst[]: insn_facts_imm() names one register, and a destination operand
 * that is a group of registers is several.  Stated once the immediate and
 * the destination are; otherwise a translator bug, and it aborts.
 *
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
void insn_facts_imm_feeds(InsnFactsCtx *ctx, unsigned int dst_index);

/*
 * The immediate feeds every destination stated so far that no statement has
 * made a constant: the results of an operation the immediate is an operand
 * of.  Stated once the immediate and those destinations are; otherwise a
 * translator bug, and it aborts.
 *
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
void insn_facts_imm_feeds_all(InsnFactsCtx *ctx);

/*
 * The decode site about to state the instruction's facts: called once per
 * decode attempt, before the attempt states anything.  The statements of an
 * earlier attempt at the same instruction, which declined the encoding, are
 * not the instruction's and are dropped.
 *
 * PLAN 04 §2.1: "A decode site is the unit that states facts; the set of
 * sites per target is closed and enumerable from the base's own sources"
 * PLAN 04 §2.1: "is a **statement gap**: the translation aborts naming the
 * decode site, the register and the PC"
 *
 * @site: the site's name as the per-target tables spell it; a string that
 *        outlives the translation
 */
void insn_facts_site(InsnFactsCtx *ctx, const char *site);

/*
 * insn_facts_site_is() - the instruction's site is a finer one
 *
 * The site named handed the encoding on (a table row to an arm of an opcode
 * switch): what was stated since stands, and a refusal names @site.
 *
 * PLAN 04 §2.1: "is a **statement gap**: the translation aborts naming the
 * decode site, the register and the PC"
 *
 * @site: as for insn_facts_site()
 */
void insn_facts_site_is(InsnFactsCtx *ctx, const char *site);

/*
 * insn_facts_undefined() - the site finds the encoding undefined
 *
 * The decode site accepted the encoding's pattern and then found that the
 * machine has no instruction of it (a system register it has not): the
 * instruction is the undefined encoding it would be had every site declined
 * it, with no word and no operand, whatever the attempt states.  The site
 * raises the exception as it did; one that raises none is a translator bug
 * and aborts.
 *
 * PLAN 02a §1: "whether the bytes decode at all (an undefined
 * encoding is stated as such, with its length, never dropped: 02 §1.6)"
 */
void insn_facts_undefined(InsnFactsCtx *ctx);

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
 * A register of the declared file the architecture hardwires to zero, each
 * that it has.  An instruction that states it as a source takes it
 * wherever it takes an operand, and the emulator's operations, given a
 * constant, show none of it: every row of that instruction's dependency
 * map names it, but that of a destination stated to depend on nothing.
 * Naming it is always right: no value waits on a register that has no
 * writer, so which rows it feeds is not told apart.  One that states it as
 * a destination drops what it wrote there: that destination depends on
 * nothing.
 *
 * PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register
 * the architecture names, so a read or write of it is recorded"
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit (the untaken source of a conditional move, an operand the
 * translator folded)"
 */
void insn_facts_regfile_zero(RegRole role, uint16_t arch_id);

/*
 * A register of the declared file whose value the target reads: @read
 * writes its @width bytes, at most QEMU_PLUGIN_VALUE_MAX, to @buf.  One
 * that env keeps at no one place the op-walk never meets: what an
 * instruction does to it is its decode site's statement alone.  One
 * declared at its place before this, which env keeps there in a form of
 * its own, the op-walk names by the place, and its value is @read's.
 * PLAN 04 §2.2: "is materialised first: the translator emits
 * `gen_update_cc_op` at every instruction boundary while a plugin is loaded"
 * PLAN 03 §0: "No interface mentions a translation block, a TLB, a cflag or
 * a host address; it answers in the architecture's terms."
 */
typedef void InsnFactsRegRead(CPUArchState *env, uint16_t arch_id,
                              uint8_t *buf);
void insn_facts_regfile_reader(RegRole role, uint16_t arch_id, uint16_t width,
                               InsnFactsRegRead *read);

/*
 * A register of the declared file, declared before this, that not every CPU
 * has as it is declared: @bytes says how many of its bytes, from the low
 * one, the CPU whose state @env is has now, INSN_FACTS_REG_WHOLE for all it
 * is declared with, and 0 where that CPU has no such register.  The
 * declaration is the target's and serves every model and every vector
 * length; a register a CPU lacks is no register of that CPU's file, and one
 * it has narrower is the narrower register wherever its value goes
 * (insn_facts_regfile_in_force(), insn_facts_reg_place()).
 * PLAN 02 §5.2: "shared by a `clone` without a new TLS, absent on MIPS
 * without `UserLocal`"
 * PLAN 02a §10: "Report a value it did not observe as if it had (01
 * §4.7): an absent value is reported absent."
 */
#define INSN_FACTS_REG_WHOLE    UINT16_MAX
typedef uint16_t InsnFactsRegBytes(CPUArchState *env, uint16_t arch_id);
void insn_facts_regfile_model(RegRole role, uint16_t arch_id,
                              InsnFactsRegBytes *bytes);

/*
 * The registers of @role that the target has by number, hundreds of them in
 * a table of its own, and declares none of one by one: @read writes the
 * value of number @arch_id, as many bytes as the statement that names it
 * gives it, and @has says whether the CPU of @env has a value there that
 * can be read and nothing else come of it (the end-of-interrupt register of
 * a controller has none).  They are the processor's and not a thread's, and
 * the enumerated file is without them.
 * PLAN 04 §2.2: "`dst_values[i]` = the current value of `facts->dst[i]`"
 */
typedef bool InsnFactsRegHas(CPUArchState *env, uint16_t arch_id);
void insn_facts_regfile_numbered(RegRole role, InsnFactsRegRead *read,
                                 InsnFactsRegHas *has);

/*
 * Where the CPU of @env keeps @reg: its width and its env offset or, in
 * @read, the function that reads it; in @bytes, the function that says how
 * many of its bytes a CPU has, or NULL for a register every CPU has as it
 * is declared.  False for a register whose value cannot be read.
 * PLAN 04 §2.4: "declaration serves the op-walk, the `after` values and the
 * register-file records."
 */
bool insn_facts_reg_place(const RegRef *reg, CPUArchState *env,
                          intptr_t *env_offset, uint16_t *width,
                          InsnFactsRegRead **read, InsnFactsRegBytes **bytes);

/*
 * The declared register file, in declaration order: register @i as a
 * RegRef (its extent its width).  Returns the name of its role, or NULL
 * past the last register.  insn_facts_regfile_bytes() copies the
 * register's bytes, as many as its width, as @env holds them, and
 * insn_facts_regfile_in_force() says how many of them, from the low one,
 * the CPU of @env has now: 0 where it has no such register.
 * PLAN 04 §2.4: "enumerate and read the declared regfile (P1's
 * `insn_facts_regfile_role` table) — one register"
 */
const char *insn_facts_regfile_at(unsigned int i, RegRef *reg);
void insn_facts_regfile_bytes(unsigned int i, CPUArchState *env,
                              uint8_t *buf);
uint16_t insn_facts_regfile_in_force(unsigned int i, CPUArchState *env);

/*
 * The code page at @addr for the translation in progress, as
 * get_page_addr_code_hostp() gives it: its host memory in @hostp and the
 * number the block locks the page by.  It is the translator's lookup of a
 * block's second page.  A decode-only translation reads a page only where
 * a fetch at the vCPU's privilege would reach it, and leaves no mark of
 * having read it; where no fetch would, the translation is abandoned and
 * its block is the @insns_before instructions it had whole.
 * PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an
 * address that would fault is skipped and counted."
 */
uint64_t insn_facts_code_page(CPUArchState *env, uint64_t addr, void **hostp,
                              size_t insns_before);

/*
 * The translation in progress has come to a PC where no instruction is
 * fetched: the page is the guest's by its flags and the OS answers a fetch
 * from it.  A decode-only translation is abandoned there, its block the
 * @insns_before instructions it had whole; any other returns, and its
 * translator leaves as the fetch does.
 * PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an
 * address that would fault is skipped and counted."
 */
void insn_facts_no_fetch(size_t insns_before);

/*
 * Whether @role's register @arch_id is among the sources (@write false) or
 * the destinations stated so far: what a site reads of the statement the
 * decode rule's implicit row made before it, such as the mask register of
 * a masked vector form.
 * PLAN 04 §2.1: "plus the class's implicit operands from a per-target table"
 */
bool insn_facts_stated(InsnFactsCtx *ctx, bool write, RegRole role,
                       uint16_t arch_id);

/*
 * Where a chained exit goes.  A translator emits `goto_tb`, then the ops
 * that write the PC, then `exit_tb`, and once the exit is chained the ops
 * between the two never run: the PC they write is known only here, as the
 * constant they store to the declared PC.  With no PC write in that run the
 * translator wrote the PC before the `goto_tb`, and the emulator's state
 * holds it at the exit.
 * PLAN 03 §P1: "static_target?: PC                    -- DIRECT kinds only;
 * translator-resolved"
 */
typedef enum InsnFactsExitPc {
    INSN_FACTS_EXIT_PC_WRITTEN,     /* before the goto_tb: read it at the exit */
    INSN_FACTS_EXIT_PC_CONST,       /* after it: *@pc is the constant */
    INSN_FACTS_EXIT_PC_UNKNOWN,     /* after it, and not a constant */
} InsnFactsExitPc;

struct TCGOp;
InsnFactsExitPc insn_facts_exit_pc(const struct TCGOp *goto_tb, uint64_t *pc);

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

/*
 * Whether the translation in progress is a decode-only one: a translator
 * whose blocks end where its execution needs them to may end them where
 * the decode's block ends instead.
 * PLAN 04 §2.1: "returns the facts up to and including the first `kind !=
 * NONE` instruction and, on MIPS, its slot."
 */
bool insn_facts_decoding(void);

#endif /* EXEC_INSN_FACTS_H */
