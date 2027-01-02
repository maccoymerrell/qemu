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
 * A decode site states what its decode rule says about the instruction it
 * translates; at the instruction's end the op-walk reads the instruction's
 * own TCG ops for the dependency map's provenance and cross-checks the
 * statement against them; the facts are kept per instruction of the
 * translation until the plugin's translation callback has read them.
 *
 * PLAN 03 §P1: "the emulator's own operations supply the dependency map's
 * provenance (which load feeds which destination, what an address depends
 * on) and cross-check the statement, never shrink it."
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "cpu.h"
#include "tcg/tcg.h"
#include "tcg/helper-info.h"
#include "tcg/insn-start-words.h"
#include "exec/exec-all.h"
#include "exec/translator.h"
#include "exec/plugin-gen.h"
#include "exec/insn-facts.h"
#include "accel/tcg/cpu-ops.h"
#include "qemu/plugin.h"
#include "tb-internal.h"
#include "internal-common.h"

/*
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 * PLAN format §4.4: "max_dep_loads      : u8         ; template-static MAX
 * load count"
 *
 * A template's operand and position counts are one byte each, so a mask
 * of INSN_FACTS_MASK_LIMBS limbs holds every map a template can carry.
 */
#define IF_MAX_REGS     255
#define IF_MAX_POS      255
#define IF_MAX_DEPS     64
#define IF_MAX_OWN      16
#define IF_MASK_BITS    (64 * INSN_FACTS_MASK_LIMBS)
#define IF_MAX_BYTES    16
/*
 * PLAN 04 §2.1: "It holds, for the instruction being translated: the
 * statement fields a decode site wrote"
 * A site's scratch has room for the vector register of every memory position
 * an instruction may have, which AArch64's sites keep until its geometry is
 * stated.
 */
#define IF_SCRATCH      1024

/*
 * One declared architectural register: at its place in env
 * (insn_facts_regfile_role), behind the function that reads it
 * (insn_facts_regfile_reader), or both.  One env keeps at no one place has
 * an offset no op has; one env keeps at a place in a form of its own has
 * the place, by which an op names it, and the function, which gives its
 * value.  One env keeps at several places (AArch64's four flags) is
 * declared at each: the first is the register, and the others are places
 * alone (if_places), by which an op names it too.
 * PLAN 04 §2.2: "the read goes through `cpu_compute_eflags`"
 * PLAN 03 §0: "No interface mentions a translation block, a TLB, a cflag or
 * a host address; it answers in the architecture's terms."
 */
typedef struct IFReg {
    intptr_t offset;
    uint16_t width;
    uint16_t arch_id;
    uint8_t role;
    InsnFactsRegRead *read;
    InsnFactsRegBytes *bytes;   /* NULL: every CPU has it as declared */
} IFReg;

/*
 * PLAN 04 §2.1: "called once at target init for every architectural
 * register the target keeps in `env`"
 */
static GArray *if_regfile;

/*
 * The registers of a role the target has by number and declares none of one
 * by one: how each is read.
 * PLAN 04 §2.2: "`dst_values[i]` = the current value of `facts->dst[i]`"
 */
static struct {
    InsnFactsRegRead *read;
    InsnFactsRegHas *has;
} if_numbered[REG_ROLE_SYS + 1];

/*
 * The further places of a register declared at more than one.  The file
 * holds a register once, whatever the number of its places.
 * PLAN 04 §2.4: "declaration serves the op-walk, the `after` values and the
 * register-file records."
 */
static GArray *if_places;

/*
 * The registers the architecture hardwires to zero, as the target declared
 * them.  The translators give the operations a constant for one, so the
 * op-walk meets no read of it: fill_zero() names it.
 * PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register
 * the architecture names, so a read or write of it is recorded"
 */
static RegRef if_zero[2];
static unsigned int if_n_zero;

void insn_facts_regfile_zero(RegRole role, uint16_t arch_id)
{
    g_assert(if_n_zero < ARRAY_SIZE(if_zero));
    if_zero[if_n_zero++] = (RegRef) { .arch_id = arch_id, .role = role };
}

/* The terms a TCG value carries: which sources, which load positions. */
typedef struct IFTerms {
    InsnFactsMask src;
    InsnFactsMask load;
} IFTerms;

/*
 * PLAN 04 §2.1: "one load or store position the instruction performs
 * inside a helper, invisible to the op-walk"
 */
typedef struct IFHelperPos {
    uint8_t dir;                /* AccessDir */
    unsigned int width;
    unsigned int ea_ext;
    InsnFactsMask addr;         /* over src[] */
    IFTerms data;               /* a store's: sources and load positions */
    bool data_stated;           /* they are all of them: none, a constant */
} IFHelperPos;

/*
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit"
 */
typedef struct IFDep {
    unsigned int dst_index;
    bool only;                  /* insn_facts_only() */
    IFTerms terms;
} IFDep;

/*
 * A run of ops the translator emitted that are the emulator's own: the ops
 * after @after up to and including @last.  Its memory operations are no
 * positions.  Where it is a deposit into the value it keeps, it puts @size
 * bytes of @field at byte @at of @into; @into is NULL where it is none.
 * PLAN 02a §2: "Nothing an instruction's implementation does beyond the
 * architecture is reported: no merge reads, no temporaries"
 */
typedef struct IFOwnRun {
    const TCGOp *after, *last;
    TCGTemp *into, *field;
    uint8_t at, size;
} IFOwnRun;

/* Where a walk over the instruction's ops stands among those runs. */
typedef struct IFOwnCursor {
    unsigned int run;
    bool inside;
} IFOwnCursor;

/* A load or store position the op-walk found. */
typedef struct IFPos {
    uint8_t dir;
    IFTerms addr;
    IFTerms data;               /* stores only */
} IFPos;

/*
 * A register the op-walk read that the statement does not name.
 * PLAN 04 §2.1: "A register the op-walk read that is not in the stated
 * `src`, or wrote that is not in the stated `dst`, is a **statement gap**"
 */
typedef struct IFUnstated {
    uint16_t arch_id;
    uint8_t role;
    bool used;                  /* fed anything at all */
    bool escaped;               /* fed anything but its own merge write */
} IFUnstated;

/* What a slot records when the statement and the emulator disagree. */
typedef enum IFGapKind {
    IF_GAP_NONE,
    IF_GAP_NO_WORD,
    IF_GAP_READ,
    IF_GAP_WRITE,
    IF_GAP_NO_VALUE,            /* a destination nothing can give a value of */
} IFGapKind;

/* The statements a decode site made for the instruction being translated. */
typedef struct IFStatement {
    const char *site;
    const char *word;
    /*
     * insn_facts_undefined().
     * PLAN 02a §1: "whether the bytes decode at all (an undefined
     * encoding is stated as such, with its length, never dropped: 02 §1.6)"
     */
    bool undefined;
    uint8_t kind, flags;
    bool has_static, delay_slot, slot_follows;
    int trap;                               /* insn_facts_trap() */
    uint64_t static_target;
    bool has_imm, imm_has_dst, imm_address, imm_store_data;
    int64_t imm;
    RegRef imm_dst;
    InsnFactsMask imm_dsts;     /* the destinations it feeds, by index */
    RegRef src[IF_MAX_REGS], dst[IF_MAX_REGS];
    unsigned int n_src, n_dst;
    IFHelperPos helper[IF_MAX_POS];
    unsigned int n_helper;
    IFOwnRun own[IF_MAX_OWN];
    unsigned int n_own;
    bool own_open;
    IFDep deps[IF_MAX_DEPS];
    unsigned int n_deps;
    bool has_vec, lane_parallel;
    uint8_t elem_width;
    uint8_t lanes[2 * IF_MAX_REGS];
    unsigned int n_lanes, n_vec_regs;   /* operands; the stated ones of them */
    uint16_t pos_operand[2 * IF_MAX_POS];
    unsigned int n_pos_operand;
    uint64_t scratch[IF_SCRATCH / 8];   /* insn_facts_scratch() */
    bool scratch_used;
    /*
     * insn_facts_rest().
     * PLAN 04 §2.1: "an architectural dependency the implementation does
     * not exhibit"
     */
    bool has_rest, rest_loads;
    InsnFactsMask rest_every, rest_unshown, rest_address;
} IFStatement;

/*
 * A temporary the emulator keeps in env: the terms of what the instruction
 * stored at an offset no register is declared at.
 * PLAN 04 §2.1: "A write to an `env` offset with no declaration is an
 * emulator-internal temporary and is not an operand (02 §1.1)."
 */
#define IF_ENV_TEMPS    16
typedef struct IFEnvTemp {
    intptr_t offset;
    int size;
    uint32_t run;
    IFTerms terms;
} IFEnvTemp;

/* The op-walk tables of the instruction being translated. */
typedef struct IFWalk {
    uint32_t stamp;                         /* this instruction's stamp */
    uint32_t temp_stamp[TCG_MAX_TEMPS];     /* terms valid when == stamp */
    IFTerms temp_terms[TCG_MAX_TEMPS];
    /*
     * The straight run of ops the walk is in, counted from the labels and
     * branches seen, and the run each temporary was last defined in.
     * PLAN 04 §2.1: "arithmetic propagates the union of its inputs' terms"
     */
    uint32_t run;
    uint32_t temp_run[TCG_MAX_TEMPS];
    /*
     * A temporary that is env plus a constant, a pointer into env, while
     * its stamp is the instruction's.
     * PLAN 04 §2.1: "A `ld_i32/i64` from `env` at a declared offset makes
     * the result temporary carry that register as a term"
     */
    uint32_t ptr_stamp[TCG_MAX_TEMPS];
    intptr_t ptr_offset[TCG_MAX_TEMPS];
    /*
     * What the instruction stored at env offsets no register is declared
     * at, for its later loads there; past the table, what any such load
     * may carry.
     * PLAN 04 §2.1: "A write to an `env` offset with no declaration is an
     * emulator-internal temporary and is not an operand (02 §1.1)."
     */
    IFEnvTemp env_temp[IF_ENV_TEMPS];
    unsigned int n_env_temp;
    IFTerms env_temp_rest;
    /*
     * The bytes of each stated destination its stores covered, and whether
     * the instruction called a helper, whose stores are not seen.
     * PLAN 02a §1: "A read-modify-write that keeps part of a register (a
     * merge) names the old value as a read"
     */
    uint64_t dst_cover[IF_MAX_REGS];
    /*
     * For each stated destination the instruction has stored to, one more
     * than the run of its first store.  A later store that covers the
     * register in that run replaces what was stored: no label or branch
     * stands between them by which the earlier value could be the last.
     * PLAN 04 §2.1: "a `st_i32/i64` to `env` at a declared offset
     * records, for the stated destination at that offset, `dst_dep[d]` =
     * the stored temporary's terms."
     */
    uint32_t dst_run[IF_MAX_REGS];
    bool called;
    IFPos pos[2 * IF_MAX_POS];
    unsigned int n_loads, n_stores, n_pos;
    IFTerms dst_terms[IF_MAX_REGS];
    IFUnstated unstated[IF_MASK_BITS];
    unsigned int n_unstated;
    bool read_declared, wrote_declared, noreturn_call, pc_pending;
    IFGapKind gap;
    RegRef gap_reg;
} IFWalk;

/* The finished facts of one instruction, kept for the translation. */
typedef struct IFSlot {
    InsnFacts facts;
    uint8_t bytes[IF_MAX_BYTES];
    RegRef *regs;                           /* src then dst */
    size_t regs_cap;
    uint64_t *masks;                        /* every dep mask, back to back */
    size_t masks_cap;
    InsnVec vec;
    uint8_t *lanes;
    uint16_t *pos_operand;
    size_t vec_cap;
    IFGapKind gap;
    RegRef gap_reg;
    const char *site;                       /* the decode site, for a refusal */
    int trap;                               /* insn_facts_trap() */
} IFSlot;

struct InsnFactsCtx {
    bool active;                /* this translation collects statements */
    bool decode_only;           /* a qemu_plugin_decode_at() translation */
    bool decode_pending;        /* the next translation is decode-only */
    /*
     * PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an
     * address that would fault is skipped and counted."
     * The instructions a decode-only translation had whole when it met a
     * page no fetch would reach.
     */
    size_t decode_whole;
    bool in_callback;           /* the plugin's translation callback runs */
    /*
     * The instructions of this translation whose facts are finished.
     * PLAN 04 §2.1: "runs at each `insn_start` boundary over the ops of the
     * instruction just translated"
     */
    size_t finished;
    IFStatement st;
    IFWalk walk;
    GPtrArray *slots;           /* IFSlot by instruction index */
};

/*
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
static void mask_or(InsnFactsMask *a, const InsnFactsMask *b)
{
    for (int i = 0; i < INSN_FACTS_MASK_LIMBS; i++) {
        a->limb[i] |= b->limb[i];
    }
}

static void terms_or(IFTerms *a, const IFTerms *b)
{
    mask_or(&a->src, &b->src);
    mask_or(&a->load, &b->load);
}

static bool live(InsnFactsCtx *ctx)
{
    return ctx && ctx->active;
}

static void reset_statements(InsnFactsCtx *ctx)
{
    IFStatement *st = &ctx->st;

    st->site = NULL;
    st->word = NULL;
    /*
     * PLAN 04 §2.1: "It holds, for the instruction being translated: the
     * statement fields a decode site wrote"
     */
    st->undefined = false;
    st->kind = KIND_NONE;
    st->flags = 0;
    st->has_static = st->delay_slot = st->slot_follows = false;
    st->trap = 0;
    st->static_target = 0;
    st->has_imm = st->imm_has_dst = false;
    st->imm_address = st->imm_store_data = false;
    st->imm_dsts = (InsnFactsMask) {};
    st->n_src = st->n_dst = st->n_helper = st->n_deps = 0;
    st->n_own = 0;
    st->own_open = false;
    st->has_vec = false;
    st->has_rest = false;
    st->n_lanes = st->n_pos_operand = 0;
    if (st->scratch_used) {
        memset(st->scratch, 0, sizeof(st->scratch));
        st->scratch_used = false;
    }
}

/*
 * A context is only ever made live by a plugin translation (CONFIG_PLUGIN);
 * without plugins every entry point is the no-op 04 §2.1 names.
 * PLAN 04 §2.1: "called by the translators; each a no-op when
 * `plugin_enabled` is off"
 */
static uint64_t insn_pc(void)
{
#ifdef CONFIG_PLUGIN
    struct qemu_plugin_insn *insn = tcg_ctx->plugin_insn;

    return insn ? insn->vaddr : 0;
#else
    return 0;
#endif
}

static void report_earlier_gaps(void);

/*
 * A statement the collector cannot take ends the translation at once.  A
 * gap recorded for an earlier instruction of the same translation would
 * otherwise never be reported (it is refused when the plugin asks for the
 * facts), so it is said first.
 * PLAN 04 §2.1: "At run time a translated instruction whose site never
 * stated a word is a statement gap and aborts the translation naming the
 * site"
 */
static G_NORETURN void translator_bug(const char *what)
{
    report_earlier_gaps();
    error_report("insn-facts: %s at pc 0x%" PRIx64 " (" TARGET_NAME ")",
                 what, insn_pc());
    abort();
}

/*
 * PLAN 04 §2.1: "Exactly one per instruction; a second call is a
 * translator bug and aborts."
 */
void insn_facts_word(InsnFactsCtx *ctx, const char *word)
{
    if (!live(ctx)) {
        return;
    }
    if (ctx->st.word) {
        translator_bug("a second word stated for one instruction");
    }
    ctx->st.word = word;
}

#ifdef CONFIG_PLUGIN
/*
 * PLAN 04 §2.1: "A `ld_i32/i64` from `env` at a declared offset makes the
 * result temporary carry that register as a term"
 * An env access names the register declared at its offset, and that one
 * alone where the access runs on past the register's end.  A further place
 * of a register names it as its first place does.
 */
static const IFReg *declared_by_offset(intptr_t offset)
{
    GArray *const held[] = { if_regfile, if_places };

    for (unsigned int k = 0; if_regfile && k < ARRAY_SIZE(held); k++) {
        for (guint i = 0; i < held[k]->len; i++) {
            const IFReg *r = &g_array_index(held[k], IFReg, i);

            if (offset >= r->offset && offset < r->offset + r->width) {
                return r;
            }
        }
    }
    return NULL;
}
#endif

static const IFReg *declared_by_id(uint8_t role, uint16_t arch_id)
{
    if (!if_regfile) {
        return NULL;
    }
    for (guint i = 0; i < if_regfile->len; i++) {
        const IFReg *r = &g_array_index(if_regfile, IFReg, i);

        if (r->role == role && r->arch_id == arch_id) {
            return r;
        }
    }
    return NULL;
}

static int find_reg(const RegRef *set, unsigned int n, uint8_t role,
                    uint16_t arch_id)
{
    for (unsigned int i = 0; i < n; i++) {
        if (set[i].role == role && set[i].arch_id == arch_id) {
            return i;
        }
    }
    return -1;
}

/*
 * A register stated twice in one direction is one entry; its width is the
 * declaration's where there is one, its extent the widest stated.
 */
static void add_reg(RegRef *set, unsigned int *n, const RegRef *r)
{
    const IFReg *decl = declared_by_id(r->role, r->arch_id);
    int i = find_reg(set, *n, r->role, r->arch_id);

    if (i >= 0) {
        set[i].extent = r->extent ? MAX(set[i].extent, r->extent)
                                  : set[i].width;
        return;
    }
    if (*n >= IF_MAX_REGS) {
        translator_bug("more operands stated than a template holds");
    }
    set[*n] = *r;
    if (decl) {
        set[*n].width = decl->width;
    } else if (set[*n].width == 0) {
        /* no storage in env (a register a helper serves): as stated */
        set[*n].width = set[*n].extent;
    }
    if (set[*n].extent == 0) {
        set[*n].extent = set[*n].width;   /* no extent stated: all of it */
    }
    if (set[*n].width == 0) {
        translator_bug("a register with no declaration stated with no size");
    }
    (*n)++;
}

/*
 * PLAN 04 §2.1: "every register the instruction may read and may write,
 * from the decode rule"
 * PLAN 04 §2.1: "Fill `InsnFacts` (`pc`, `len`, `bytes`, `word`, `kind`,
 * `flags`, `static_target`, `delay_slot`, `src`, `dst` in statement order,
 * `imm`, `n_loads`, `n_stores`, `dep`, `vec`)."
 */
void insn_facts_operands(InsnFactsCtx *ctx,
                         const RegRef src[], unsigned int n_src,
                         const RegRef dst[], unsigned int n_dst)
{
    if (!live(ctx)) {
        return;
    }
    for (unsigned int i = 0; i < n_src; i++) {
        add_reg(ctx->st.src, &ctx->st.n_src, &src[i]);
    }
    for (unsigned int i = 0; i < n_dst; i++) {
        add_reg(ctx->st.dst, &ctx->st.n_dst, &dst[i]);
    }
}

/*
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 * The index a statement names a stated register by.
 */
unsigned int insn_facts_index(InsnFactsCtx *ctx, bool write, RegRole role,
                              uint16_t arch_id)
{
    int i;

    if (!live(ctx)) {
        return 0;
    }
    i = write ? find_reg(ctx->st.dst, ctx->st.n_dst, role, arch_id)
              : find_reg(ctx->st.src, ctx->st.n_src, role, arch_id);
    if (i < 0) {
        translator_bug("a statement names a register that was not stated");
    }
    return i;
}

/*
 * PLAN 04 §2.1: "Fill `InsnFacts` (`pc`, `len`, `bytes`, `word`, `kind`,
 * `flags`, `static_target`, `delay_slot`, `src`, `dst` in statement order,"
 * The operands stated so far in one direction: the index the next will have.
 */
unsigned int insn_facts_count(InsnFactsCtx *ctx, bool write)
{
    if (!live(ctx)) {
        return 0;
    }
    return write ? ctx->st.n_dst : ctx->st.n_src;
}

/*
 * PLAN 02a §1: "the element width and lane count of each
 * vector operand"
 * Operand @i of one direction as the statement holds it, its width the
 * declaration's and its extent the widest stated; none past the last.
 */
const RegRef *insn_facts_operand(InsnFactsCtx *ctx, bool write, unsigned int i)
{
    if (!live(ctx) || i >= (write ? ctx->st.n_dst : ctx->st.n_src)) {
        return NULL;
    }
    return write ? &ctx->st.dst[i] : &ctx->st.src[i];
}

/*
 * PLAN 04 §2.1: "plus the class's implicit operands from a per-target table"
 * Whether a register is among those stated so far: what a site reads of the
 * statement its decode rule's implicit row made before it.
 */
bool insn_facts_stated(InsnFactsCtx *ctx, bool write, RegRole role,
                       uint16_t arch_id)
{
    if (!live(ctx)) {
        return false;
    }
    return (write ? find_reg(ctx->st.dst, ctx->st.n_dst, role, arch_id)
                  : find_reg(ctx->st.src, ctx->st.n_src, role, arch_id)) >= 0;
}

/*
 * PLAN 04 §2.1: "A decode site is the unit that states facts; the set of
 * sites per target is closed and enumerable from the base's own sources"
 * What a site keeps of the instruction until it can state it, zeroed with the
 * statements when a decode attempt begins.
 */
void *insn_facts_scratch(InsnFactsCtx *ctx, size_t size)
{
    if (!live(ctx)) {
        return NULL;
    }
    if (size > sizeof(ctx->st.scratch)) {
        translator_bug("a decode site asks for more scratch than is kept");
    }
    ctx->st.scratch_used = true;
    return ctx->st.scratch;
}

/*
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit (the untaken source of a conditional move, an operand the
 * translator folded): the op-walk ORs these into `dep.dst_dep`."
 */
static void state_dep(InsnFactsCtx *ctx, unsigned int dst_index,
                      const InsnFactsMask *src_mask,
                      const InsnFactsMask *load_mask, bool only)
{
    IFDep *d;

    if (!live(ctx)) {
        return;
    }
    if (ctx->st.n_deps >= IF_MAX_DEPS) {
        translator_bug("too many dependency statements");
    }
    d = &ctx->st.deps[ctx->st.n_deps++];
    memset(d, 0, sizeof(*d));
    d->dst_index = dst_index;
    d->only = only;
    if (src_mask) {
        d->terms.src = *src_mask;
    }
    if (load_mask) {
        d->terms.load = *load_mask;
    }
}

void insn_facts_dep(InsnFactsCtx *ctx, unsigned int dst_index,
                    const InsnFactsMask *src_mask,
                    const InsnFactsMask *load_mask)
{
    state_dep(ctx, dst_index, src_mask, load_mask, false);
}

void insn_facts_only(InsnFactsCtx *ctx, unsigned int dst_index,
                     const InsnFactsMask *src_mask,
                     const InsnFactsMask *load_mask)
{
    state_dep(ctx, dst_index, src_mask, load_mask, true);
}

/*
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit"
 * Kept with the statement; the op-walk applies it once it knows which
 * dependencies the ops show (fill_rest).
 */
void insn_facts_rest(InsnFactsCtx *ctx, const InsnFactsMask *every,
                     const InsnFactsMask *unshown, bool unshown_loads,
                     const InsnFactsMask *address)
{
    static const InsnFactsMask none;
    IFStatement *st;

    if (!live(ctx)) {
        return;
    }
    st = &ctx->st;
    if (st->has_rest) {
        translator_bug("the rest of the dependencies stated twice");
    }
    st->has_rest = true;
    st->rest_loads = unshown_loads;
    st->rest_every = every ? *every : none;
    st->rest_unshown = unshown ? *unshown : none;
    st->rest_address = address ? *address : none;
}

/*
 * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the target the
 * translator computed for its own block chaining (03 P1)."
 */
void insn_facts_branch(InsnFactsCtx *ctx, Kind kind, Flags flags,
                       uint64_t static_target, bool has_static)
{
    if (!live(ctx)) {
        return;
    }
    ctx->st.kind = kind;
    ctx->st.flags = flags;
    ctx->st.has_static = has_static;
    ctx->st.static_target = has_static ? static_target : 0;
}

/* PLAN 04 §2.1: "MIPS: this instruction is the preceding branch's slot." */
void insn_facts_delay_slot(InsnFactsCtx *ctx)
{
    if (live(ctx)) {
        ctx->st.delay_slot = true;
    }
}

/* PLAN 04 §2.1: "every branch and jump except the compact (R6) forms" */
void insn_facts_slot_follows(InsnFactsCtx *ctx)
{
    if (live(ctx)) {
        ctx->st.slot_follows = true;
    }
}

/*
 * PLAN 04 §2.5: "also supplies `InsnExec.vector` for an unfired conditional
 * trap (P2)"
 * The number is the emulator's and stays beside the facts, which are the
 * architecture's.
 * PLAN 03 §0: "No interface mentions a translation block, a TLB, a cflag or a
 * host address; it answers in the architecture's terms."
 */
void insn_facts_trap(InsnFactsCtx *ctx, int number)
{
    if (live(ctx)) {
        ctx->st.trap = number;
    }
}

int insn_facts_trap_of(const InsnFacts *facts)
{
    return container_of(facts, IFSlot, facts)->trap;
}

/*
 * PLAN 04 §2.1: "the registers its address depends on (`src_terms`, a
 * bitset over the instruction's sources, with the folded-PC and bit-offset
 * transforms as flags) and, for a store, the registers and loads its data
 * depends on."
 */
void insn_facts_helper_access(InsnFactsCtx *ctx, AccessDir dir,
                              unsigned int width,
                              const InsnFactsMask *src_terms,
                              const InsnFactsMask *data_terms,
                              unsigned int ea_ext)
{
    IFHelperPos *p;

    if (!live(ctx)) {
        return;
    }
    if (ctx->st.n_helper >= IF_MAX_POS) {
        translator_bug("more helper positions stated than a template holds");
    }
    p = &ctx->st.helper[ctx->st.n_helper++];
    memset(p, 0, sizeof(*p));
    p->dir = dir;
    p->width = width;
    p->ea_ext = ea_ext;
    if (src_terms) {
        p->addr = *src_terms;
    }
    if (!data_terms || dir != ACCESS_STORE) {
        return;
    }
    p->data_stated = true;
    /* sources below INSN_FACTS_DATA_LOADS, load positions from it on */
    for (unsigned int i = 0; i < IF_MASK_BITS; i++) {
        if (!insn_facts_mask_test(data_terms, i)) {
            continue;
        }
        if (i < INSN_FACTS_DATA_LOADS) {
            insn_facts_mask_set(&p->data.src, i);
        } else {
            insn_facts_mask_set(&p->data.load, i - INSN_FACTS_DATA_LOADS);
        }
    }
}

/*
 * PLAN 02a §1: "their number stated by the rule as the most the instruction
 * may perform"
 * An instruction whose helper makes one of several sequences of accesses
 * states each position as all it may be: the terms here join those the
 * @index-th helper position of @dir was stated with, and where it is the
 * next one the position is added.
 */
void insn_facts_helper_also(InsnFactsCtx *ctx, AccessDir dir,
                            unsigned int index, unsigned int width,
                            const InsnFactsMask *src_terms,
                            const InsnFactsMask *data_terms)
{
    IFHelperPos *p = NULL, also;

    if (!live(ctx)) {
        return;
    }
    for (unsigned int i = 0; i < ctx->st.n_helper && !p; i++) {
        if (ctx->st.helper[i].dir == dir && index-- == 0) {
            p = &ctx->st.helper[i];
        }
    }
    insn_facts_helper_access(ctx, dir, width, src_terms, data_terms, 0);
    if (!p) {
        if (index) {
            translator_bug("a helper position stated past the next one");
        }
        return;
    }
    also = ctx->st.helper[--ctx->st.n_helper];
    p->width = MAX(p->width, also.width);
    mask_or(&p->addr, &also.addr);
    terms_or(&p->data, &also.data);
    p->data_stated = p->data_stated && also.data_stated;
}

/*
 * PLAN 02a §2: "Nothing an instruction's implementation does beyond the
 * architecture is reported: no merge reads, no temporaries"
 * A run that emitted nothing is no run.
 */
void insn_facts_own_mem(InsnFactsCtx *ctx, bool begin)
{
    IFStatement *st;

    if (!live(ctx)) {
        return;
    }
    st = &ctx->st;
    if (begin == st->own_open) {
        translator_bug(begin ? "own memory operations begun twice"
                             : "own memory operations ended, none begun");
    }
    st->own_open = begin;
    if (begin) {
        if (st->n_own >= IF_MAX_OWN) {
            translator_bug("more runs of own memory operations than fit");
        }
        st->own[st->n_own] = (IFOwnRun) { .after = tcg_last_op() };
        return;
    }
    st->own[st->n_own].last = tcg_last_op();
    st->n_own += st->own[st->n_own].last != st->own[st->n_own].after;
}

/*
 * PLAN 02 §1.1: "A narrow write (`AL`, a `W` register, one lane) is the
 * same register as the wide one, with the extent written recorded; the
 * consumer applies its own merge."
 * Kept for the op-walk where the value deposited into is a global and the
 * field is of whole bytes; any other deposit is the arithmetic its ops show,
 * as is one among the emulator's own memory operations.
 */
void insn_facts_own_deposit(InsnFactsCtx *ctx, const TCGOp *after,
                            TCGTemp *into, TCGTemp *field, unsigned int ofs,
                            unsigned int len)
{
    IFStatement *st;

    if (!live(ctx) || into->kind != TEMP_GLOBAL || ofs % 8 || len % 8 ||
        tcg_last_op() == after || ctx->st.own_open) {
        return;
    }
    st = &ctx->st;
    if (st->n_own >= IF_MAX_OWN) {
        translator_bug("more runs of own operations than fit");
    }
    st->own[st->n_own++] = (IFOwnRun) {
        .after = after, .last = tcg_last_op(), .into = into, .field = field,
        .at = ofs / 8, .size = len / 8,
    };
}

#ifdef CONFIG_PLUGIN
/*
 * Step a walk onto @op, the op after @prev: the run of the emulator's own
 * operations @op lies in, NULL where it lies in none.
 */
static const IFOwnRun *own_step(const IFStatement *st, IFOwnCursor *c,
                                const TCGOp *prev, const TCGOp *op)
{
    const IFOwnRun *run;

    if (!c->inside && c->run < st->n_own && prev == st->own[c->run].after) {
        c->inside = true;
    }
    run = c->inside ? &st->own[c->run] : NULL;
    if (c->inside && op == st->own[c->run].last) {
        c->inside = false;
        c->run++;
    }
    return run;
}

static bool is_mem_op(TCGOpcode opc)
{
    switch (opc) {
    case INDEX_op_qemu_ld_i32:
    case INDEX_op_qemu_ld_i64:
    case INDEX_op_qemu_ld_i128:
    case INDEX_op_qemu_st_i32:
    case INDEX_op_qemu_st8_i32:
    case INDEX_op_qemu_st_i64:
    case INDEX_op_qemu_st_i128:
        return true;
    default:
        return false;
    }
}
#endif

/* The memory positions the instruction's ops and statements hold so far. */
static unsigned int positions_so_far(InsnFactsCtx *ctx)
{
    unsigned int n = ctx->st.n_helper;
#ifdef CONFIG_PLUGIN
    TCGOp *prev = tcg_ctx->plugin_db->insn_start;
    IFOwnCursor own = {};

    for (TCGOp *op = QTAILQ_NEXT(prev, link); op;
         prev = op, op = QTAILQ_NEXT(op, link)) {
        n += !own_step(&ctx->st, &own, prev, op) && is_mem_op(op->opc);
    }
#endif
    return n;
}

/*
 * PLAN 03 §P1: "vec? { elem_width, lanes_per_operand[], pos_operand[]:
 * load/store position → operand index,"
 *
 * @lanes_per_operand holds one count per operand stated so far, then one per
 * register stated once more as memory fills it, up to the highest one the
 * positions name, and @pos_operand one index per position the instruction
 * holds so far, so a decode site states the geometry once its operands and
 * positions are in; insn_facts_finish() refuses a geometry the instruction
 * then outgrew.
 */
void insn_facts_vec(InsnFactsCtx *ctx, uint8_t elem_width,
                    const uint8_t lanes_per_operand[],
                    const uint16_t pos_operand[], bool lane_parallel)
{
    IFStatement *st;

    if (!live(ctx)) {
        return;
    }
    st = &ctx->st;
    st->has_vec = true;
    st->elem_width = elem_width;
    st->lane_parallel = lane_parallel;
    st->n_pos_operand = positions_so_far(ctx);
    if (st->n_pos_operand > ARRAY_SIZE(st->pos_operand)) {
        translator_bug("vector geometry over more positions than a template");
    }
    memcpy(st->pos_operand, pos_operand,
           st->n_pos_operand * sizeof(uint16_t));
    st->n_vec_regs = st->n_lanes = st->n_src + st->n_dst;
    for (unsigned int i = 0; i < st->n_pos_operand; i++) {
        if (pos_operand[i] != INSN_FACTS_NO_OPERAND) {
            st->n_lanes = MAX(st->n_lanes, pos_operand[i] + 1u);
        }
    }
    if (st->n_lanes > ARRAY_SIZE(st->lanes)) {
        translator_bug("vector geometry over more operands than a template");
    }
    memcpy(st->lanes, lanes_per_operand, st->n_lanes);
}

/*
 * PLAN 04 §2.1: "Fill `InsnFacts` (`pc`, `len`, `bytes`, `word`, `kind`,
 * `flags`, `static_target`, `delay_slot`, `src`, `dst` in statement order,
 * `imm`, `n_loads`, `n_stores`, `dep`, `vec`)."
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
void insn_facts_imm(InsnFactsCtx *ctx, int64_t imm, const RegRef *feeds_dst,
                    bool feeds_address, bool feeds_store_data)
{
    IFStatement *st;

    if (!live(ctx)) {
        return;
    }
    st = &ctx->st;
    if (st->has_imm) {
        translator_bug("a second immediate stated for one instruction");
    }
    st->has_imm = true;
    st->imm = imm;
    st->imm_has_dst = feeds_dst != NULL;
    if (feeds_dst) {
        st->imm_dst = *feeds_dst;
    }
    st->imm_address = feeds_address;
    st->imm_store_data = feeds_store_data;
}

/*
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 * By index, as a dependency is stated: the site names a destination it has
 * stated, one of a group, and the immediate is the one it has stated.
 */
void insn_facts_imm_feeds(InsnFactsCtx *ctx, unsigned int dst_index)
{
    if (!live(ctx)) {
        return;
    }
    if (!ctx->st.has_imm) {
        translator_bug("an immediate not stated feeds a destination");
    }
    if (dst_index >= ctx->st.n_dst) {
        translator_bug("the immediate feeds a destination not stated");
    }
    insn_facts_mask_set(&ctx->st.imm_dsts, dst_index);
}

/*
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 * A destination a statement so far says is no function of the operands (both
 * sets empty, as fill_stated_deps() reads it) is none of the immediate either.
 */
void insn_facts_imm_feeds_all(InsnFactsCtx *ctx)
{
    static const IFTerms none;
    InsnFactsMask constant = {};
    IFStatement *st;

    if (!live(ctx)) {
        return;
    }
    st = &ctx->st;
    if (!st->has_imm) {
        translator_bug("an immediate not stated feeds the destinations");
    }
    for (unsigned int i = 0; i < st->n_deps; i++) {
        if (st->deps[i].dst_index < st->n_dst &&
            !memcmp(&st->deps[i].terms, &none, sizeof(none))) {
            insn_facts_mask_set(&constant, st->deps[i].dst_index);
        }
    }
    for (unsigned int d = 0; d < st->n_dst; d++) {
        if (!insn_facts_mask_test(&constant, d)) {
            insn_facts_mask_set(&st->imm_dsts, d);
        }
    }
}

/*
 * PLAN 04 §2.1: "A decode site is the unit that states facts; the set of
 * sites per target is closed and enumerable from the base's own sources"
 * A new decode attempt at the instruction: what an earlier attempt stated
 * before it declined the encoding is dropped, and the site is kept for the
 * refusals that name it.
 */
void insn_facts_site(InsnFactsCtx *ctx, const char *site)
{
    if (live(ctx)) {
        reset_statements(ctx);
        ctx->st.site = site;
    }
}

/*
 * PLAN 04 §2.1: "is a **statement gap**: the translation aborts naming the
 * decode site, the register and the PC"
 * The site of the instruction turns out to be a finer one, which the one
 * named handed the encoding on to (an arm of an opcode switch): what is
 * stated stands, and the refusals name the finer site.
 */
void insn_facts_site_is(InsnFactsCtx *ctx, const char *site)
{
    if (live(ctx)) {
        ctx->st.site = site;
    }
}

/*
 * PLAN 02a §1: "whether the bytes decode at all (an undefined
 * encoding is stated as such, with its length, never dropped: 02 §1.6)"
 * The site accepted the encoding's pattern and finds that the machine has no
 * instruction of it: it is the undefined encoding, whatever word the accepted
 * pattern goes on to state.
 */
void insn_facts_undefined(InsnFactsCtx *ctx)
{
    if (live(ctx)) {
        ctx->st.undefined = true;
    }
}

/*
 * PLAN 04 §2.1: "A write to an `env` offset with no declaration is an
 * emulator-internal temporary and is not an operand (02 §1.1)."
 * A register declared again (one call per vCPU at its init) is one
 * declaration.  A register declared at a second place is the one register
 * still: the place goes beside the file.
 */
static bool declared_at(const GArray *held, const IFReg *r)
{
    for (guint i = 0; i < held->len; i++) {
        const IFReg *d = &g_array_index(held, IFReg, i);

        if (d->offset == r->offset && d->role == r->role &&
            d->arch_id == r->arch_id) {
            return true;
        }
    }
    return false;
}

static void regfile_declare(IFReg r)
{
    if (!if_regfile) {
        if_regfile = g_array_new(false, false, sizeof(IFReg));
        if_places = g_array_new(false, false, sizeof(IFReg));
    }
    if (declared_at(if_regfile, &r) || declared_at(if_places, &r)) {
        return;
    }
    if (declared_by_id(r.role, r.arch_id)) {
        g_array_append_val(if_places, r);
    } else {
        g_array_append_val(if_regfile, r);
    }
}

void insn_facts_regfile_role(intptr_t env_offset, RegRole role,
                             uint16_t arch_id, uint16_t width)
{
    regfile_declare((IFReg) {
        .offset = env_offset, .role = role, .arch_id = arch_id,
        .width = width,
    });
}

/*
 * PLAN 04 §2.2: "the read goes through `cpu_compute_eflags`"
 * A value holds what @read writes.  A register declared at its place keeps
 * the place, and its value is @read's from here on.
 * PLAN 03 §0: "No interface mentions a translation block, a TLB, a cflag or
 * a host address; it answers in the architecture's terms."
 */
void insn_facts_regfile_reader(RegRole role, uint16_t arch_id, uint16_t width,
                               InsnFactsRegRead *read)
{
    g_assert(width <= QEMU_PLUGIN_VALUE_MAX);
    for (guint i = 0; if_regfile && i < if_regfile->len; i++) {
        IFReg *placed = &g_array_index(if_regfile, IFReg, i);

        if (placed->role == role && placed->arch_id == arch_id) {
            g_assert(placed->width == width);
            placed->read = read;
            return;
        }
    }
    regfile_declare((IFReg) {
        .offset = INTPTR_MIN, .role = role, .arch_id = arch_id,
        .width = width, .read = read,
    });
}

/*
 * PLAN 02 §5.2: "shared by a `clone` without a new TLS, absent on MIPS
 * without `UserLocal`"
 */
void insn_facts_regfile_model(RegRole role, uint16_t arch_id,
                              InsnFactsRegBytes *bytes)
{
    for (guint i = 0; if_regfile && i < if_regfile->len; i++) {
        IFReg *placed = &g_array_index(if_regfile, IFReg, i);

        if (placed->role == role && placed->arch_id == arch_id) {
            placed->bytes = bytes;
            return;
        }
    }
    g_assert_not_reached();
}

/*
 * PLAN 04 §2.2: "`dst_values[i]` = the current value of `facts->dst[i]`"
 */
void insn_facts_regfile_numbered(RegRole role, InsnFactsRegRead *read,
                                 InsnFactsRegHas *has)
{
    if_numbered[role].read = read;
    if_numbered[role].has = has;
}

#ifndef CONFIG_PLUGIN
/*
 * Without plugins no translation collects statements, so there is no
 * instruction to finish.
 * PLAN 04 §2.1: "called by the translators; each a no-op when
 * `plugin_enabled` is off"
 */
void insn_facts_finish(InsnFactsCtx *ctx)
{
}

/* No translation collects statements, so none has a gap to report. */
static void report_earlier_gaps(void)
{
}

/*
 * No translation is decode-only, so the lookup is the translator's own.
 * PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an
 * address that would fault is skipped and counted."
 */
uint64_t insn_facts_code_page(CPUArchState *env, uint64_t addr, void **hostp,
                              size_t insns_before)
{
    return get_page_addr_code_hostp(env, addr, hostp);
}

/*
 * No translation is decode-only, so none is abandoned.
 * PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an
 * address that would fault is skipped and counted."
 */
void insn_facts_no_fetch(size_t insns_before)
{
}

/*
 * No translation is decode-only, so a translator ends its blocks where its
 * execution needs them to.
 * PLAN 04 §2.1: "runs the same translator in decode-only mode
 * (`CF_NO_GOTO_TB`, no code generation retained, no execution)"
 */
bool insn_facts_decoding(void)
{
    return false;
}
#else

/*
 * The op-walk.
 *
 * PLAN 04 §2.1: "A `ld_i32/i64` from `env` at a declared offset makes the
 * result temporary carry that register as a term"
 *
 * TCG keeps most architectural registers as globals whose memory is env at
 * the register's offset; a use of such a global is that load and a
 * definition of it that store, so the walk treats them alike.
 */

static IFTerms *temp_terms(IFWalk *w, TCGTemp *ts)
{
    size_t i = temp_idx(ts);

    if (w->temp_stamp[i] != w->stamp) {
        w->temp_stamp[i] = w->stamp;
        memset(&w->temp_terms[i], 0, sizeof(IFTerms));
    }
    return &w->temp_terms[i];
}

static bool temp_defined(IFWalk *w, TCGTemp *ts)
{
    return w->temp_stamp[temp_idx(ts)] == w->stamp;
}

static bool is_env_global(TCGTemp *ts)
{
    return ts->kind == TEMP_GLOBAL && ts->mem_base == tcgv_ptr_temp(tcg_env);
}

/*
 * A term for the read of declared register @r: its src index, or an
 * index past the stated sources for a register the statement omits.
 */
static void read_reg(InsnFactsCtx *ctx, const IFReg *r, IFTerms *out)
{
    IFWalk *w = &ctx->walk;
    int i = find_reg(ctx->st.src, ctx->st.n_src, r->role, r->arch_id);
    unsigned int k;

    w->read_declared = true;
    if (i >= 0) {
        insn_facts_mask_set(&out->src, i);
        return;
    }
    for (k = 0; k < w->n_unstated; k++) {
        if (w->unstated[k].role == r->role &&
            w->unstated[k].arch_id == r->arch_id) {
            break;
        }
    }
    if (k == w->n_unstated) {
        if (ctx->st.n_src + k >= IF_MASK_BITS) {
            translator_bug("too many registers read");
        }
        w->unstated[k] = (IFUnstated) {
            .role = r->role, .arch_id = r->arch_id,
        };
        w->n_unstated++;
    }
    insn_facts_mask_set(&out->src, ctx->st.n_src + k);
}

/* The terms the value of argument @arg carries. */
static IFTerms arg_terms(InsnFactsCtx *ctx, TCGArg arg)
{
    IFWalk *w = &ctx->walk;
    TCGTemp *ts = arg_temp(arg);
    IFTerms t = {};

    if (temp_defined(w, ts)) {
        return *temp_terms(w, ts);
    }
    if (is_env_global(ts)) {
        const IFReg *r = declared_by_offset(ts->mem_offset);

        if (r) {
            read_reg(ctx, r, &t);
        }
    }
    return t;
}

/*
 * @terms reached the write of a register (@own) or something else (@own
 * NULL): an unstated read among them is used, and where what it reached is
 * not the write of the register it named, it is not the merge read of a
 * partial write.
 * PLAN 04 §2.1: "Exempt: the merge read of a partial write (a `ld` from an
 * offset the same instruction `st`s with a narrower extent, feeding only
 * that `st`)"
 */
static void escape(InsnFactsCtx *ctx, const IFTerms *terms, const IFReg *own)
{
    IFWalk *w = &ctx->walk;

    for (unsigned int k = 0; k < w->n_unstated; k++) {
        IFUnstated *u = &w->unstated[k];

        if (!insn_facts_mask_test(&terms->src, ctx->st.n_src + k)) {
            continue;
        }
        u->used = true;
        if (!own || own->role != u->role || own->arch_id != u->arch_id) {
            u->escaped = true;
        }
    }
}

/*
 * PLAN 04 §2.1: "a `st_i32/i64` to `env` at a declared offset records, for
 * the stated destination at that offset, `dst_dep[d]` = the stored
 * temporary's terms."
 */
/* The bytes [@at, @at + @size) of a register, as bits; 64 bytes are kept. */
static uint64_t cover_bits(unsigned int at, unsigned int size)
{
    if (at >= 64 || !size) {
        return 0;
    }
    return MAKE_64BIT_MASK(at, MIN(size, 64 - at));
}

/* @at and @size: the bytes of the register the store covers. */
static void write_reg(InsnFactsCtx *ctx, const IFReg *r, const IFTerms *t,
                      unsigned int at, unsigned int size)
{
    IFWalk *w = &ctx->walk;
    int d = find_reg(ctx->st.dst, ctx->st.n_dst, r->role, r->arch_id);

    escape(ctx, t, r);
    w->wrote_declared |= r->role != REG_ROLE_PC;
    if (d >= 0) {
        const RegRef *dst = &ctx->st.dst[d];

        /*
         * The register's value is its last store's, where that covers it
         * and every store to it was made in one run: `pop %rsp` moves the
         * stack pointer past the word and then writes the word over it.
         */
        if (w->dst_run[d] == w->run + 1 && dst->extent && !at &&
            size >= dst->extent) {
            w->dst_terms[d] = *t;
        } else {
            terms_or(&w->dst_terms[d], t);
        }
        if (!w->dst_run[d]) {
            w->dst_run[d] = w->run + 1;
        }
        /*
         * PLAN 02a §1: "A read-modify-write that keeps part of a register
         * (a merge) names the old value as a read"
         */
        w->dst_cover[d] |= cover_bits(at, size);
        return;
    }
    if (r->role == REG_ROLE_PC) {
        /* PLAN 04 §2.1: "the PC-update `st` that ends a translated block" */
        w->pc_pending = true;
        return;
    }
    if (w->gap == IF_GAP_NONE) {
        w->gap = IF_GAP_WRITE;
        w->gap_reg = (RegRef) { .role = r->role, .arch_id = r->arch_id };
    }
}

/*
 * Give output @arg the terms @t; a definition of an env global is a write
 * of the register it holds.
 */
static void set_out(InsnFactsCtx *ctx, TCGArg arg, const IFTerms *t)
{
    IFWalk *w = &ctx->walk;
    TCGTemp *ts = arg_temp(arg);
    bool had = temp_defined(w, ts);
    IFTerms *dst = temp_terms(w, ts);

    if (had && w->temp_run[temp_idx(ts)] != w->run) {
        /* a label or branch between them: both definitions may reach a use */
        terms_or(dst, t);
    } else {
        *dst = *t;
    }
    w->temp_run[temp_idx(ts)] = w->run;
    w->ptr_stamp[temp_idx(ts)] = 0;
    if (is_env_global(ts)) {
        const IFReg *r = declared_by_offset(ts->mem_offset);

        if (r) {
            /*
             * PLAN 02a §1: "a narrow write names the whole register with
             * its extent"
             */
            write_reg(ctx, r, t, ts->mem_offset - r->offset,
                      tcg_type_size(ts->type));
        } else {
            escape(ctx, t, NULL);
        }
    }
}

/*
 * An op of @run, where the run is a deposit into the value it keeps.  Where
 * that value is a register and the field covers the extent the instruction
 * writes of it, what is kept lies outside what is recorded: the run is one
 * write of the value deposited and the read of the old value the emulator's
 * merge.  The walk takes it so at the run's last op and none of its ops as
 * arithmetic: true.  Any other deposit is the arithmetic its ops show.
 * PLAN 02 §1.1: "Nothing the emulator does to implement an instruction (a
 * merge read to build a partial write, an internal temporary, a PC write
 * at the end of a translated block) is an architectural operand and none
 * appears."
 */
static bool walk_deposit(InsnFactsCtx *ctx, const IFOwnRun *run,
                         const TCGOp *op)
{
    TCGTemp *into = run->into;
    const IFReg *r = into && is_env_global(into)
                     ? declared_by_offset(into->mem_offset) : NULL;
    int d = r ? find_reg(ctx->st.dst, ctx->st.n_dst, r->role, r->arch_id)
              : -1;

    if (d < 0 || into->mem_offset - r->offset + run->at ||
        run->size < ctx->st.dst[d].extent) {
        return false;
    }
    if (op == run->last) {
        IFTerms field = arg_terms(ctx, temp_arg(run->field));

        set_out(ctx, temp_arg(into), &field);
    }
    return true;
}

/* Bytes an env load or store moves; 0 for any other opcode. */
static int env_access_size(TCGOp *op)
{
    switch (op->opc) {
    case INDEX_op_ld8u_i32: case INDEX_op_ld8s_i32:
    case INDEX_op_ld8u_i64: case INDEX_op_ld8s_i64:
    case INDEX_op_st8_i32: case INDEX_op_st8_i64:
        return 1;
    case INDEX_op_ld16u_i32: case INDEX_op_ld16s_i32:
    case INDEX_op_ld16u_i64: case INDEX_op_ld16s_i64:
    case INDEX_op_st16_i32: case INDEX_op_st16_i64:
        return 2;
    case INDEX_op_ld_i32: case INDEX_op_ld32u_i64: case INDEX_op_ld32s_i64:
    case INDEX_op_st_i32: case INDEX_op_st32_i64:
        return 4;
    case INDEX_op_ld_i64: case INDEX_op_st_i64:
        return 8;
    case INDEX_op_ld_vec: case INDEX_op_st_vec:
        return tcg_type_size(TCGOP_TYPE(op));
    case INDEX_op_dupm_vec:
        return 1 << TCGOP_VECE(op);
    default:
        return 0;
    }
}

static bool env_store(TCGOpcode opc)
{
    switch (opc) {
    case INDEX_op_st8_i32: case INDEX_op_st16_i32: case INDEX_op_st_i32:
    case INDEX_op_st8_i64: case INDEX_op_st16_i64: case INDEX_op_st32_i64:
    case INDEX_op_st_i64: case INDEX_op_st_vec:
        return true;
    default:
        return false;
    }
}

/*
 * PLAN 04 §2.1: "A `ld_i32/i64` from `env` at a declared offset makes the
 * result temporary carry that register as a term"
 * and the matching store; a base other than env is ordinary arithmetic.
 */
/*
 * Whether @ts is env, or env plus a constant: a pointer to a register or to
 * a scratch area of env, as a translator makes for a helper and for the
 * loads and stores of a register's parts.
 * PLAN 04 §2.1: "A `ld_i32/i64` from `env` at a declared offset makes the
 * result temporary carry that register as a term"
 */
static bool env_pointer(IFWalk *w, TCGTemp *ts, intptr_t *offset)
{
    if (ts == tcgv_ptr_temp(tcg_env)) {
        *offset = 0;
        return true;
    }
    if (w->ptr_stamp[temp_idx(ts)] == w->stamp) {
        *offset = w->ptr_offset[temp_idx(ts)];
        return true;
    }
    return false;
}

/* Whether @op adds a constant to a pointer into env; the sum's offset. */
static bool adds_to_env(IFWalk *w, TCGOp *op, intptr_t *offset)
{
    TCGTemp *k;

    if (op->opc != INDEX_op_add_i32 && op->opc != INDEX_op_add_i64) {
        return false;
    }
    k = arg_temp(op->args[2]);
    if (k->kind != TEMP_CONST ||
        !env_pointer(w, arg_temp(op->args[1]), offset)) {
        return false;
    }
    *offset += k->val;
    return true;
}

/*
 * The temporaries the emulator keeps in env.  A store there replaces what
 * the same bytes held when no label or branch lies between the two, and is
 * joined to it otherwise; a load carries what every overlapping store left.
 * PLAN 04 §2.1: "A write to an `env` offset with no declaration is an
 * emulator-internal temporary and is not an operand (02 §1.1)."
 */
static void env_temp_put(IFWalk *w, intptr_t offset, int size,
                         const IFTerms *t)
{
    for (unsigned int i = 0; i < w->n_env_temp; i++) {
        IFEnvTemp *e = &w->env_temp[i];

        if (e->offset == offset && e->size == size) {
            if (e->run == w->run) {
                e->terms = *t;
            } else {
                terms_or(&e->terms, t);
            }
            e->run = w->run;
            return;
        }
    }
    if (w->n_env_temp == IF_ENV_TEMPS) {
        terms_or(&w->env_temp_rest, t);
        return;
    }
    w->env_temp[w->n_env_temp++] = (IFEnvTemp) {
        .offset = offset, .size = size, .run = w->run, .terms = *t,
    };
}

static IFTerms env_temp_get(IFWalk *w, intptr_t offset, int size)
{
    IFTerms t = w->env_temp_rest;

    for (unsigned int i = 0; i < w->n_env_temp; i++) {
        const IFEnvTemp *e = &w->env_temp[i];

        if (e->offset < offset + size && offset < e->offset + e->size) {
            terms_or(&t, &e->terms);
        }
    }
    return t;
}

/*
 * The terms of a load of bytes [@at, @at + @size) of declared register @r.
 * A register the statement names a destination and no source holds the
 * instruction's own result where its stores covered those bytes, or where a
 * helper it called has run, whose stores the ops do not show: the load is
 * then no read of the register, and carries what the stores left.
 * PLAN 02a §2: "Nothing an instruction's implementation does beyond the
 * architecture is reported: no merge reads, no temporaries"
 */
static IFTerms load_reg(InsnFactsCtx *ctx, const IFReg *r, unsigned int at,
                        unsigned int size)
{
    IFWalk *w = &ctx->walk;
    int d = find_reg(ctx->st.dst, ctx->st.n_dst, r->role, r->arch_id);
    uint64_t want = cover_bits(at, size);
    IFTerms t = {};

    if (d >= 0 &&
        find_reg(ctx->st.src, ctx->st.n_src, r->role, r->arch_id) < 0 &&
        (w->called || (want && (w->dst_cover[d] & want) == want))) {
        return w->dst_terms[d];
    }
    read_reg(ctx, r, &t);
    return t;
}

static void walk_env_access(InsnFactsCtx *ctx, TCGOp *op)
{
    IFWalk *w = &ctx->walk;
    bool store = env_store(op->opc);
    int size = env_access_size(op);
    intptr_t offset = op->args[2], base;
    bool in_env = env_pointer(w, arg_temp(op->args[1]), &base);
    const IFReg *r = NULL;
    IFTerms t = {};

    /*
     * A base that points into env is env at that offset; what is stored
     * where no register is declared is kept for the loads that follow.
     * PLAN 04 §2.1: "A write to an `env` offset with no declaration is an
     * emulator-internal temporary and is not an operand (02 §1.1)."
     */
    if (in_env) {
        offset += base;
        r = declared_by_offset(offset);
    }
    if (store) {
        IFTerms data = arg_terms(ctx, op->args[0]);

        if (r) {
            write_reg(ctx, r, &data, offset - r->offset, size);
        } else {
            escape(ctx, &data, NULL);
            if (in_env) {
                env_temp_put(w, offset, size, &data);
            }
        }
        return;
    }
    if (r) {
        t = load_reg(ctx, r, offset - r->offset, size);
    } else if (in_env) {
        t = env_temp_get(w, offset, size);
    } else {
        t = arg_terms(ctx, op->args[1]);
    }
    set_out(ctx, op->args[0], &t);
}

/*
 * PLAN 04 §2.1: "a `qemu_ld` op opens load position `L` (in order) and its
 * result carries the term "load L""
 * PLAN 04 §2.1: "a `qemu_st` op closes store position `S` with
 * `store_addr_dep[S]` = the address temporary's register terms and
 * `store_data_dep[S]` = the data temporary's terms"
 */
static void walk_mem(InsnFactsCtx *ctx, TCGOp *op, bool own)
{
    IFWalk *w = &ctx->walk;
    const TCGOpDef *def = &tcg_op_defs[op->opc];
    unsigned int no = def->nb_oargs, ni = def->nb_iargs;
    IFPos *p;

    if (own) {
        /*
         * PLAN 02a §2: "Nothing an instruction's implementation does beyond
         * the architecture is reported: no merge reads, no temporaries"
         */
        IFTerms none = {};

        for (unsigned int i = 0; i < no; i++) {
            set_out(ctx, op->args[i], &none);
        }
        return;
    }

    if (w->n_pos >= ARRAY_SIZE(w->pos)) {
        translator_bug("more memory operations than a template holds");
    }
    p = &w->pos[w->n_pos++];
    memset(p, 0, sizeof(*p));
    p->addr = arg_terms(ctx, op->args[no + ni - 1]);
    escape(ctx, &p->addr, NULL);
    if (no) {
        IFTerms t = {};

        p->dir = ACCESS_LOAD;
        insn_facts_mask_set(&t.load, w->n_loads++);
        for (unsigned int i = 0; i < no; i++) {
            set_out(ctx, op->args[i], &t);
        }
        return;
    }
    p->dir = ACCESS_STORE;
    w->n_stores++;
    for (unsigned int i = 0; i + 1 < ni; i++) {
        IFTerms d = arg_terms(ctx, op->args[i]);

        terms_or(&p->data, &d);
    }
    escape(ctx, &p->data, NULL);
}

/* PLAN 04 §2.1: "arithmetic propagates the union of its inputs' terms" */
static void walk_arith(InsnFactsCtx *ctx, TCGOp *op, unsigned int no,
                       unsigned int ni, bool sink)
{
    IFTerms u = {};

    for (unsigned int i = 0; i < ni; i++) {
        IFTerms t = arg_terms(ctx, op->args[no + i]);

        terms_or(&u, &t);
    }
    if (sink) {
        escape(ctx, &u, NULL);
    }
    for (unsigned int i = 0; i < no; i++) {
        set_out(ctx, op->args[i], &u);
    }
}

/*
 * A helper call.  What a helper computes is behind the op stream: it reads
 * env as well as its arguments, so the walk gives its results no terms and
 * invents none.  An instruction whose ops show no dependency at all carries
 * no dependency block, which the wire reads as every destination depending
 * on every source; where the ops show part of the truth the decode site
 * states the rest (insn_facts_dep, insn_facts_helper_access).
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit"
 * PLAN 04 §3.10: "`VEC`, `LANE_PARALLEL`, `HAS_DEP_BLOCK` when any dep bit
 * is set"
 */
static void walk_call(InsnFactsCtx *ctx, TCGOp *op)
{
    IFWalk *w = &ctx->walk;
    unsigned int no = TCGOP_CALLO(op), ni = TCGOP_CALLI(op);
    const TCGHelperInfo *info = (void *)(uintptr_t)op->args[no + ni + 1];
    IFTerms args = {}, none = {};

    for (unsigned int i = 0; i < ni; i++) {
        IFTerms t = arg_terms(ctx, op->args[no + i]);

        terms_or(&args, &t);
    }
    /* the arguments are read all the same: they are no merge reads */
    escape(ctx, &args, NULL);
    for (unsigned int i = 0; i < no; i++) {
        set_out(ctx, op->args[i], &none);
    }
    /*
     * PLAN 02a §1: "A read-modify-write that keeps part of a register (a
     * merge) names the old value as a read"
     * What a helper stores into a register is not in the op stream.  One
     * that does not return stores nothing the instruction goes on with: the
     * ops behind it are those of the instruction where it is not called.
     */
    w->pc_pending = false;
    if (info->flags & TCG_CALL_NO_RETURN) {
        w->noreturn_call = true;
    } else {
        w->called = true;
    }
}

static void walk_op(InsnFactsCtx *ctx, TCGOp *op, bool own)
{
    const TCGOpDef *def = &tcg_op_defs[op->opc];
    IFWalk *w = &ctx->walk;

    switch (op->opc) {
    case INDEX_op_insn_start: case INDEX_op_plugin_cb:
    case INDEX_op_plugin_mem_cb: case INDEX_op_discard: case INDEX_op_mb:
        return;
    case INDEX_op_set_label: case INDEX_op_br:
        w->run++;
        return;
    case INDEX_op_call:
        walk_call(ctx, op);
        return;
    case INDEX_op_exit_tb: case INDEX_op_goto_tb:
        w->pc_pending = false;
        return;
    default:
        break;
    }
    if (env_access_size(op)) {
        walk_env_access(ctx, op);
    } else if (is_mem_op(op->opc)) {
        walk_mem(ctx, op, own);
    } else {
        bool control = def->flags & (TCG_OPF_BB_END | TCG_OPF_BB_EXIT);
        intptr_t offset = 0;
        /* before the op's output is redefined: it may be its own input */
        bool pointer = adds_to_env(w, op, &offset);

        walk_arith(ctx, op, def->nb_oargs, def->nb_iargs, control);
        if (pointer) {
            /*
             * PLAN 04 §2.1: "A `ld_i32/i64` from `env` at a declared offset
             * makes the result temporary carry that register as a term"
             */
            size_t out = temp_idx(arg_temp(op->args[0]));

            w->ptr_stamp[out] = w->stamp;
            w->ptr_offset[out] = offset;
        }
        if (control) {
            w->run++;
        }
        if (def->flags & TCG_OPF_BB_EXIT) {
            w->pc_pending = false;
        }
    }
}

static void walk_reset(IFWalk *w)
{
    if (++w->stamp == 0) {
        memset(w->temp_stamp, 0, sizeof(w->temp_stamp));
        /*
         * PLAN 04 §2.1: "arithmetic propagates the union of its inputs'
         * terms"
         */
        memset(w->ptr_stamp, 0, sizeof(w->ptr_stamp));
        w->stamp = 1;
    }
    /* PLAN 04 §2.1: "arithmetic propagates the union of its inputs' terms" */
    w->run = 0;
    w->n_env_temp = 0;
    memset(&w->env_temp_rest, 0, sizeof(w->env_temp_rest));
    memset(w->dst_cover, 0, sizeof(w->dst_cover));
    memset(w->dst_run, 0, sizeof(w->dst_run));
    w->called = false;
    w->n_loads = w->n_stores = w->n_pos = 0;
    w->n_unstated = 0;
    w->read_declared = w->wrote_declared = false;
    w->noreturn_call = w->pc_pending = false;
    w->gap = IF_GAP_NONE;
}

/*
 * PLAN 04 §2.1: "A register the op-walk read that is not in the stated
 * `src`, or wrote that is not in the stated `dst`, is a **statement gap**"
 * PLAN 04 §2.1: "Exempt: the merge read of a partial write (a `ld` from an
 * offset the same instruction `st`s with a narrower extent, feeding only
 * that `st`), and the PC-update `st` that ends a translated block (02
 * §1.1)."
 */
static void cross_check(InsnFactsCtx *ctx)
{
    IFWalk *w = &ctx->walk;

    if (w->pc_pending && w->gap == IF_GAP_NONE) {
        const IFReg *pc = NULL;

        for (guint i = 0; if_regfile && i < if_regfile->len; i++) {
            if (g_array_index(if_regfile, IFReg, i).role == REG_ROLE_PC) {
                pc = &g_array_index(if_regfile, IFReg, i);
                break;
            }
        }
        w->gap = IF_GAP_WRITE;
        w->gap_reg = (RegRef) { .role = REG_ROLE_PC,
                                .arch_id = pc ? pc->arch_id : 0 };
    }
    for (unsigned int k = 0; k < w->n_unstated && w->gap == IF_GAP_NONE;
         k++) {
        IFUnstated *u = &w->unstated[k];
        int d = find_reg(ctx->st.dst, ctx->st.n_dst, u->role, u->arch_id);
        bool merge = !u->escaped && d >= 0 &&
                     ctx->st.dst[d].extent < ctx->st.dst[d].width;

        /*
         * PLAN 02 §1.1: "Nothing the emulator does to implement an
         * instruction (a merge read to build a partial write, an internal
         * temporary, a PC write at the end of a translated block) is an
         * architectural operand and none appears."
         * A value read that reaches no register, no memory position, no
         * helper and no branch is such a temporary.
         */
        if (!merge && u->used) {
            w->gap = IF_GAP_READ;
            w->gap_reg = (RegRef) { .role = u->role, .arch_id = u->arch_id };
        }
    }
    /*
     * PLAN 04 §2.1: "called once at target init for every architectural
     * register the target keeps in `env`"
     * A destination the target declares neither by itself nor with its role's
     * numbers is one whose value no execution could be asked for.
     */
    for (unsigned int d = 0; d < ctx->st.n_dst && w->gap == IF_GAP_NONE; d++) {
        const RegRef *r = &ctx->st.dst[d];

        if (!declared_by_id(r->role, r->arch_id) &&
            !if_numbered[r->role].read) {
            w->gap = IF_GAP_NO_VALUE;
            w->gap_reg = *r;
        }
    }
}

/*
 * PLAN 04 §2.1: "An instruction whose decode produced no ops but an
 * exception raise (an undefined encoding) gets `word = UNDEFINED` with its
 * length and no operands."
 *
 * The test: no word was stated and the instruction's ops call a helper that
 * does not return.  Where decode sites were named, each declined the
 * encoding, and whatever ops a site emitted before it declined are not the
 * instruction's.  Where none was named, the instruction has no load or
 * store position, reads no declared register and writes none but one of
 * role PC.  A site that accepted the encoding's pattern and found the
 * encoding undefined says so itself (insn_facts_undefined): the word its
 * pattern states is not the instruction's, and it must have raised the
 * exception.
 */
static bool undefined_encoding(InsnFactsCtx *ctx)
{
    IFWalk *w = &ctx->walk;

    if (ctx->st.undefined) {
        if (!w->noreturn_call) {
            translator_bug("an encoding stated undefined raises no exception");
        }
        return true;
    }
    if (ctx->st.word || !w->noreturn_call) {
        return false;
    }
    return ctx->st.site ||
           (w->n_pos == 0 && !w->read_declared && !w->wrote_declared);
}

static IFSlot *slot_at(GPtrArray *slots, size_t i)
{
    while (slots->len <= i) {
        g_ptr_array_add(slots, g_new0(IFSlot, 1));
    }
    return g_ptr_array_index(slots, i);
}

static void slot_reserve(IFSlot *s, size_t regs, size_t masks, size_t vec)
{
    if (s->regs_cap < regs) {
        s->regs = g_renew(RegRef, s->regs, regs);
        s->regs_cap = regs;
    }
    if (s->masks_cap < masks) {
        s->masks = g_renew(uint64_t, s->masks, masks);
        s->masks_cap = masks;
    }
    if (s->vec_cap < vec) {
        s->lanes = g_renew(uint8_t, s->lanes, vec);
        s->pos_operand = g_renew(uint16_t, s->pos_operand, vec);
        s->vec_cap = vec;
    }
}

/*
 * Write @t into the dependency mask @m: src bits, then load bits after
 * @n_src, and the immediate bit at @n_src + @n_loads when @imm.
 */
static void put_mask(uint64_t *m, unsigned int limbs, const IFTerms *t,
                     unsigned int n_src, unsigned int n_loads, bool imm)
{
    InsnFactsMask out = {};

    for (unsigned int i = 0; i < n_src; i++) {
        if (insn_facts_mask_test(&t->src, i)) {
            insn_facts_mask_set(&out, i);
        }
    }
    for (unsigned int l = 0; l < n_loads; l++) {
        if (insn_facts_mask_test(&t->load, l)) {
            insn_facts_mask_set(&out, n_src + l);
        }
    }
    if (imm) {
        insn_facts_mask_set(&out, n_src + n_loads);
    }
    memcpy(m, out.limb, limbs * sizeof(uint64_t));
}

/* The terms of the address a helper position states. */
static IFTerms helper_addr(InsnFactsCtx *ctx, const IFHelperPos *h)
{
    IFTerms t = { .src = h->addr };

    if (h->ea_ext & INSN_FACTS_EA_FOLDED_PC) {
        for (unsigned int i = 0; i < ctx->st.n_src; i++) {
            if (ctx->st.src[i].role == REG_ROLE_PC) {
                insn_facts_mask_set(&t.src, i);
            }
        }
    }
    return t;
}

/* The position of the @want-direction access numbered @k among all. */
typedef struct IFPosRef {
    bool helper;
    const IFPos *walk;
    const IFHelperPos *stated;
} IFPosRef;

static IFPosRef nth_pos(InsnFactsCtx *ctx, uint8_t want, unsigned int k)
{
    IFWalk *w = &ctx->walk;

    for (unsigned int i = 0; i < w->n_pos; i++) {
        if (w->pos[i].dir == want && k-- == 0) {
            return (IFPosRef) { .walk = &w->pos[i] };
        }
    }
    for (unsigned int i = 0; i < ctx->st.n_helper; i++) {
        if (ctx->st.helper[i].dir == want && k-- == 0) {
            return (IFPosRef) { .helper = true, .stated = &ctx->st.helper[i] };
        }
    }
    g_assert_not_reached();
}

/*
 * PLAN 04 §2.1: "Add the helper-stated positions after the op-walk's
 * positions (statement order); `n_loads`, `n_stores` are the totals. OR
 * the `insn_facts_dep` statements into `dst_dep`."
 */
static void fill_dep(InsnFactsCtx *ctx, IFSlot *s, unsigned int n_loads,
                     unsigned int n_stores)
{
    IFStatement *st = &ctx->st;
    unsigned int n_src = st->n_src, n_dst = st->n_dst;
    unsigned int limbs = DIV_ROUND_UP(n_src + n_loads + 1, 64);
    uint64_t *m;

    slot_reserve(s, n_src + n_dst, (n_dst + n_loads + 2 * n_stores) * limbs,
                 0);
    m = s->masks;
    s->facts.dep.limbs = limbs;
    s->facts.dep.dst_dep = m;
    for (unsigned int d = 0; d < n_dst; d++, m += limbs) {
        put_mask(m, limbs, &ctx->walk.dst_terms[d], n_src, n_loads,
                 insn_facts_mask_test(&st->imm_dsts, d));
    }
    s->facts.dep.store_data_dep = m;
    for (unsigned int k = 0; k < n_stores; k++, m += limbs) {
        IFPosRef p = nth_pos(ctx, ACCESS_STORE, k);
        bool imm = st->has_imm && st->imm_store_data;

        put_mask(m, limbs, p.helper ? &p.stated->data : &p.walk->data, n_src,
                 n_loads, imm);
    }
    s->facts.dep.load_addr_dep = m;
    for (unsigned int dir = ACCESS_LOAD; dir <= ACCESS_STORE; dir++) {
        unsigned int n = dir == ACCESS_LOAD ? n_loads : n_stores;

        if (dir == ACCESS_STORE) {
            s->facts.dep.store_addr_dep = m;
        }
        for (unsigned int k = 0; k < n; k++, m += limbs) {
            IFPosRef p = nth_pos(ctx, dir, k);
            IFTerms t = p.helper ? helper_addr(ctx, p.stated) : p.walk->addr;

            put_mask(m, limbs, &t, n_src, n_loads,
                     st->has_imm && st->imm_address);
        }
    }
}

/*
 * A map with no bit set is not written, and the wire reads its absence as
 * every destination and store depending on every source and load.  Where a
 * destination was stated to depend on nothing that reading would take the
 * statement back: there the absence is written out, each other row given
 * everything it could name, and the stated destination's row left empty.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 * PLAN 02a §1: "for each destination, which sources and which loads it
 * depends on"
 */
static void fill_absent(InsnFactsCtx *ctx, IFSlot *s, unsigned int n_loads,
                        unsigned int n_stores, const InsnFactsMask *constant)
{
    static const InsnFactsMask none;
    IFStatement *st = &ctx->st;
    unsigned int limbs = s->facts.dep.limbs;
    unsigned int rows = st->n_dst + n_loads + 2 * n_stores;
    IFTerms all = {}, registers = {};
    uint64_t *m = s->masks;

    if (!memcmp(constant, &none, sizeof(none))) {
        return;
    }
    for (unsigned int i = 0; i < rows * limbs; i++) {
        if (m[i]) {
            return;
        }
    }
    for (unsigned int i = 0; i < st->n_src; i++) {
        insn_facts_mask_set(&all.src, i);
    }
    for (unsigned int l = 0; l < n_loads; l++) {
        insn_facts_mask_set(&all.load, l);
    }
    registers.src = all.src;
    for (unsigned int r = 0; r < rows; r++, m += limbs) {
        /* the rows: destinations, store data, then the addresses */
        bool address = r >= st->n_dst + n_stores;

        if (r < st->n_dst && insn_facts_mask_test(constant, r)) {
            continue;
        }
        put_mask(m, limbs, address ? &registers : &all, st->n_src, n_loads,
                 st->has_imm);
    }
}

/*
 * A declared zero register, where the instruction states it as a source,
 * in every row of the map: each destination no statement @settled, each
 * store's datum, each address.  A map with no bit set is not written,
 * and reads as every row depending on every source, the zero register among
 * them: it stays unwritten.
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit (the untaken source of a conditional move, an operand the
 * translator folded)"
 */
static void fill_zero(InsnFactsCtx *ctx, IFSlot *s, unsigned int n_loads,
                      unsigned int n_stores, const InsnFactsMask *settled)
{
    IFStatement *st = &ctx->st;
    unsigned int limbs = s->facts.dep.limbs;
    unsigned int rows = st->n_dst + n_loads + 2 * n_stores;
    bool written = false;

    for (unsigned int i = 0; i < rows * limbs; i++) {
        written |= s->masks[i] != 0;
    }
    for (unsigned int z = 0; written && z < if_n_zero; z++) {
        int zero = find_reg(st->src, st->n_src, if_zero[z].role,
                            if_zero[z].arch_id);

        for (unsigned int r = 0; zero >= 0 && r < rows; r++) {
            if (r >= st->n_dst || !insn_facts_mask_test(settled, r)) {
                s->masks[r * limbs + zero / 64] |= 1ULL << (zero % 64);
            }
        }
    }
}

static void fill_vec(InsnFactsCtx *ctx, IFSlot *s, unsigned int n_pos)
{
    IFStatement *st = &ctx->st;

    if (!st->has_vec) {
        s->facts.vec = NULL;
        return;
    }
    if (st->n_vec_regs != st->n_src + st->n_dst ||
        st->n_pos_operand != n_pos) {
        translator_bug("vector geometry stated before the instruction's "
                       "operands and positions were all in");
    }
    slot_reserve(s, 0, 0, MAX(st->n_lanes, n_pos));
    memcpy(s->lanes, st->lanes, st->n_lanes);
    s->vec.n_operands = st->n_lanes;
    memcpy(s->pos_operand, st->pos_operand, n_pos * sizeof(uint16_t));
    s->vec.elem_width = st->elem_width;
    s->vec.lane_parallel = st->lane_parallel;
    s->vec.lanes_per_operand = s->lanes;
    s->vec.pos_operand = s->pos_operand;
    s->facts.vec = &s->vec;
}

static unsigned int count_dir(InsnFactsCtx *ctx, uint8_t dir)
{
    unsigned int n = 0;

    for (unsigned int i = 0; i < ctx->walk.n_pos; i++) {
        n += ctx->walk.pos[i].dir == dir;
    }
    for (unsigned int i = 0; i < ctx->st.n_helper; i++) {
        n += ctx->st.helper[i].dir == dir;
    }
    return n;
}

/* PLAN 04 §2.1 step 4, the operand half: `src`, `dst` in statement order. */
static void fill_regs(InsnFactsCtx *ctx, IFSlot *s)
{
    IFStatement *st = &ctx->st;

    memcpy(s->regs, st->src, st->n_src * sizeof(RegRef));
    memcpy(s->regs + st->n_src, st->dst, st->n_dst * sizeof(RegRef));
    s->facts.n_src = st->n_src;
    s->facts.n_dst = st->n_dst;
    s->facts.src = s->regs;
    s->facts.dst = s->regs + st->n_src;
}

/*
 * The facts of an undefined encoding: its identity, and where it stands.  One
 * in a branch's delay slot is the last instruction of the branch's block as
 * any slot is, by the translator's statement of it.
 * PLAN 02 §1.6: "The instruction is classified as illegal, with its length,
 * in its block's template."
 */
static void fill_undefined(const IFStatement *st, IFSlot *s)
{
    s->facts.word = QEMU_PLUGIN_WORD_UNDEFINED;
    s->facts.kind = KIND_NONE;
    s->facts.flags = 0;
    s->facts.delay_slot = st->delay_slot;
    s->facts.n_src = s->facts.n_dst = 0;
    s->facts.n_loads = s->facts.n_stores = 0;
    s->facts.has_imm = false;
    s->facts.dep.limbs = 0;
    s->facts.vec = NULL;
}

/*
 * PLAN 04 §2.1: "OR the `insn_facts_dep` statements into `dst_dep`."
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 * Where a statement says all that its destination depends on, what the ops
 * or another statement gave the destination goes, and it is one of @settled:
 * insn_facts_only()'s, and one with both sets empty, whose destination is no
 * function of the operands (a mark set, a constant written) and one of
 * @constant as well.
 */
static void fill_stated_deps(InsnFactsCtx *ctx, InsnFactsMask *constant,
                             InsnFactsMask *settled)
{
    static const IFTerms none;
    IFStatement *st = &ctx->st;
    IFTerms *terms = ctx->walk.dst_terms;

    for (unsigned int i = 0; i < st->n_deps; i++) {
        const IFDep *d = &st->deps[i];
        bool empty = !memcmp(&d->terms, &none, sizeof(none));

        if (d->dst_index >= st->n_dst) {
            translator_bug("a dependency names a destination not stated");
        }
        if (empty) {
            insn_facts_mask_set(constant, d->dst_index);
        }
        if (empty || d->only) {
            insn_facts_mask_set(settled, d->dst_index);
            terms[d->dst_index] = none;
        }
    }
    for (unsigned int i = 0; i < st->n_deps; i++) {
        const IFDep *d = &st->deps[i];

        if (d->only || !insn_facts_mask_test(settled, d->dst_index)) {
            terms_or(&terms[d->dst_index], &d->terms);
        }
    }
}

/*
 * A write of the zero register leaves it zero, whatever was computed for it:
 * it is a function of no operand, whether its decode site has the emulator
 * compute the value and drop it, states what went into it, or has it dropped
 * by a helper.
 * PLAN 02a §1: "for each destination, which sources and which loads it
 * depends on"
 */
static void fill_dropped(InsnFactsCtx *ctx, InsnFactsMask *constant,
                         InsnFactsMask *settled)
{
    IFStatement *st = &ctx->st;

    for (unsigned int z = 0; z < if_n_zero; z++) {
        int zero = find_reg(st->dst, st->n_dst, if_zero[z].role,
                            if_zero[z].arch_id);

        if (zero >= 0) {
            ctx->walk.dst_terms[zero] = (IFTerms) {};
            st->imm_dsts.limb[zero / 64] &= ~(1ull << (zero % 64));
            insn_facts_mask_set(constant, zero);
            insn_facts_mask_set(settled, zero);
        }
    }
}

/*
 * A destination the instruction wrote in part keeps the rest of its old
 * value, so it depends on it where the statement names that value a read.
 * Its stores are all in the op stream when the instruction called no
 * helper: they wrote in part when they covered less than the extent stated.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a
 * merge) names the old value as a read"
 */
static void fill_kept(InsnFactsCtx *ctx)
{
    IFStatement *st = &ctx->st;
    IFWalk *w = &ctx->walk;

    for (unsigned int d = 0; !w->called && d < st->n_dst; d++) {
        const RegRef *r = &st->dst[d];
        uint64_t all = cover_bits(0, r->extent);
        int old = find_reg(st->src, st->n_src, r->role, r->arch_id);

        if (old >= 0 && w->dst_cover[d] && (w->dst_cover[d] & all) != all) {
            insn_facts_mask_set(&w->dst_terms[d].src, old);
        }
    }
}

/* Whether @t names a stated source or a load position. */
static bool shows_source(const IFTerms *t, unsigned int n_src)
{
    static const InsnFactsMask none;

    for (unsigned int i = 0; i < n_src; i++) {
        if (insn_facts_mask_test(&t->src, i)) {
            return true;
        }
    }
    return memcmp(&t->load, &none, sizeof(none)) != 0;
}

/*
 * Whether the address @t is formed from no load and from no source besides
 * the ones @stated names: it is the address the statement is of, of which
 * the ops show the registers the emulator adds (a segment's base) and none
 * it folded into a constant.
 * PLAN 02a §1: "for each load, which registers its address depends on"
 */
static bool formed_within(const IFTerms *t, const InsnFactsMask *stated,
                          unsigned int n_src)
{
    static const InsnFactsMask none;

    for (unsigned int i = 0; i < n_src; i++) {
        if (insn_facts_mask_test(&t->src, i) &&
            !insn_facts_mask_test(stated, i)) {
            return false;
        }
    }
    return memcmp(&t->load, &none, sizeof(none)) == 0;
}

/*
 * One destination's or one store's data: what insn_facts_rest() gives it.
 * Where a statement says what is @stored, one of no source is a constant.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void rest_row(const IFStatement *st, IFTerms *t, unsigned int n_loads,
                     bool stored)
{
    if (!stored && !shows_source(t, st->n_src)) {
        mask_or(&t->src, &st->rest_unshown);
        for (unsigned int l = 0; st->rest_loads && l < n_loads; l++) {
            insn_facts_mask_set(&t->load, l);
        }
    }
    mask_or(&t->src, &st->rest_every);
}

/*
 * Apply the insn_facts_rest() statement: to each destination no statement
 * @settled, to each store's data, and to each address the ops gave no source
 * besides the ones the statement names for it.
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit"
 * PLAN 02a §1: "for each destination, which sources and which loads it
 * depends on"
 */
static void fill_rest(InsnFactsCtx *ctx, const InsnFactsMask *settled,
                      unsigned int n_loads)
{
    IFStatement *st = &ctx->st;
    IFWalk *w = &ctx->walk;

    if (!st->has_rest) {
        return;
    }
    for (unsigned int d = 0; d < st->n_dst; d++) {
        if (!insn_facts_mask_test(settled, d)) {
            rest_row(st, &w->dst_terms[d], n_loads, false);
        }
    }
    for (unsigned int i = 0; i < w->n_pos; i++) {
        IFPos *p = &w->pos[i];

        if (p->dir == ACCESS_STORE) {
            rest_row(st, &p->data, n_loads, false);
        }
        if (formed_within(&p->addr, &st->rest_address, st->n_src)) {
            mask_or(&p->addr.src, &st->rest_address);
        }
    }
    for (unsigned int i = 0; i < st->n_helper; i++) {
        IFHelperPos *p = &st->helper[i];

        if (p->dir == ACCESS_STORE) {
            rest_row(st, &p->data, n_loads, p->data_stated);
        }
    }
}

static void fill_facts(InsnFactsCtx *ctx, IFSlot *s)
{
    IFStatement *st = &ctx->st;
    unsigned int n_loads = count_dir(ctx, ACCESS_LOAD);
    unsigned int n_stores = count_dir(ctx, ACCESS_STORE);
    InsnFactsMask constant = {}, settled = {};

    if (n_loads > IF_MAX_POS || n_stores > IF_MAX_POS) {
        translator_bug("more positions than a template holds");
    }
    if (st->has_imm && st->imm_has_dst) {
        int named = find_reg(st->dst, st->n_dst, st->imm_dst.role,
                             st->imm_dst.arch_id);

        if (named < 0) {
            translator_bug("the immediate feeds a register not stated");
        }
        /*
         * The register insn_facts_imm() named joins the destinations the
         * immediate feeds.
         * PLAN 03 §P1: "bits index src[], then load positions, then imm"
         */
        insn_facts_mask_set(&st->imm_dsts, named);
    }
    fill_kept(ctx);
    fill_stated_deps(ctx, &constant, &settled);
    fill_dropped(ctx, &constant, &settled);
    fill_rest(ctx, &settled, n_loads);
    s->facts.word = st->word;
    s->facts.kind = st->kind;
    s->facts.flags = st->flags;
    s->facts.delay_slot = st->delay_slot;
    s->facts.slot_follows = st->slot_follows;
    s->trap = st->trap;
    s->facts.has_static_target = st->has_static;
    s->facts.static_target = st->static_target;
    s->facts.has_imm = st->has_imm;
    s->facts.imm = st->imm;
    s->facts.n_loads = n_loads;
    s->facts.n_stores = n_stores;
    fill_dep(ctx, s, n_loads, n_stores);
    fill_absent(ctx, s, n_loads, n_stores, &constant);
    /*
     * Last, so that it sees whether the steps above leave a map to write.
     * PLAN 02a §1: "for each destination, which sources and which loads it
     * depends on"
     */
    fill_zero(ctx, s, n_loads, n_stores, &settled);
    fill_regs(ctx, s);
    fill_vec(ctx, s, n_loads + n_stores);
}

/*
 * PLAN 04 §2.1: "runs at each `insn_start` boundary over the ops of the
 * instruction just translated. It supplies the dependency map's provenance
 * and cross-checks the statement; it never adds to or removes from
 * `src`/`dst` on its own"
 *
 * A gap is kept with the instruction until the translation ends, where the
 * instruction's bytes can be read, and is refused there (insn_facts_tb_end).
 */
void insn_facts_finish(InsnFactsCtx *ctx)
{
    const DisasContextBase *db = tcg_ctx->plugin_db;
    struct qemu_plugin_insn *insn = tcg_ctx->plugin_insn;
    IFOwnCursor own = {};
    IFSlot *s;

    if (!live(ctx) || !db || !insn) {
        return;
    }
    if (db->num_insns <= ctx->finished) {
        /*
         * The translator took the instruction back (it left it to the next
         * block): there is none to finish, and what it stated is not kept.
         * PLAN 04 §2.1: "runs at each `insn_start` boundary over the ops of
         * the instruction just translated"
         */
        reset_statements(ctx);
        return;
    }
    ctx->finished = db->num_insns;
    if (!ctx->st.word) {
        /*
         * No site accepted the encoding: what the last attempt stated before
         * it declined is not the instruction's.  Where the instruction
         * stands is the translator's own statement, made of any encoding: a
         * branch's delay slot is one whatever it holds.
         * PLAN 02 §1.6: "The instruction is classified as illegal, with its
         * length, in its block's template."
         */
        const char *site = ctx->st.site;
        bool slot = ctx->st.delay_slot;

        reset_statements(ctx);
        ctx->st.site = site;
        ctx->st.delay_slot = slot;
    }
    walk_reset(&ctx->walk);
    memset(ctx->walk.dst_terms, 0, ctx->st.n_dst * sizeof(IFTerms));
    if (ctx->st.own_open) {
        translator_bug("own memory operations begun and not ended");
    }
    for (TCGOp *prev = db->insn_start, *op = QTAILQ_NEXT(prev, link); op;
         prev = op, op = QTAILQ_NEXT(op, link)) {
        const IFOwnRun *run = own_step(&ctx->st, &own, prev, op);

        if (!run || !walk_deposit(ctx, run, op)) {
            walk_op(ctx, op, run && !run->into);
        }
    }
    /*
     * PLAN 04 §2.1: "the PC-update `st` that ends a translated block (02
     * §1.1)"
     * A translator may emit the exit only after its last instruction is
     * finished; that it ends the block here is decided by now.
     */
    if (db->is_jmp != DISAS_NEXT) {
        ctx->walk.pc_pending = false;
    }
    cross_check(ctx);
    s = slot_at(ctx->slots, db->num_insns - 1);
    memset(&s->facts, 0, sizeof(s->facts));
    s->facts.pc = insn->vaddr;
    s->facts.len = insn->len;
    s->facts.bytes = s->bytes;
    s->gap = ctx->walk.gap;
    s->gap_reg = ctx->walk.gap_reg;
    s->site = ctx->st.site;
    if (undefined_encoding(ctx)) {
        fill_undefined(&ctx->st, s);
        s->gap = IF_GAP_NONE;
        /*
         * PLAN 04 §2.1: "An instruction whose decode produced no ops but an
         * exception raise (an undefined encoding) gets `word = UNDEFINED`
         * with its length and no operands."
         * With no operand there is no lane of one: the lanes a site stated
         * before the translator found the encoding undefined go with the
         * rest of its statement.
         */
        plugin_gen_lanes(NULL, NULL, 0);
    } else {
        fill_facts(ctx, s);
        if (!ctx->st.word) {
            s->gap = IF_GAP_NO_WORD;
        }
    }
    reset_statements(ctx);
}

/*
 * The translation lifecycle, from plugin-gen.c.
 *
 * PLAN 04 §2.1: "`InsnFactsCtx` hangs off `TCGContext` (allocated on first
 * translation, reused, never a thread-local)"
 */
bool insn_facts_tb_start(const DisasContextBase *db, bool translating)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    bool decode_only = ctx && ctx->decode_pending;

    if (!ctx && !translating) {
        return false;
    }
    if (!ctx) {
        ctx = g_new0(InsnFactsCtx, 1);
        ctx->slots = g_ptr_array_new();
        tcg_ctx->insn_facts = ctx;
    }
    ctx->decode_pending = false;
    ctx->decode_only = decode_only;
    ctx->active = translating || decode_only;
    ctx->in_callback = false;
    ctx->finished = 0;
    reset_statements(ctx);
    return decode_only;
}

/*
 * PLAN 04 §2.1: "Fill `InsnFacts` (`pc`, `len`, `bytes`, `word`, `kind`,
 * `flags`, `static_target`, `delay_slot`, `src`, `dst` in statement order,
 * `imm`, `n_loads`, `n_stores`, `dep`, `vec`)."
 *
 * The bytes are read once the translation knows its size.  Returns whether
 * the plugin's translation callback runs for this translation.
 *
 * PLAN 04 §2.1: "is a **statement gap**: the translation aborts naming the
 * decode site, the register and the PC"
 */
static G_NORETURN void refuse_gap(const IFSlot *s);

bool insn_facts_tb_end(size_t num_insns)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    const DisasContextBase *db = tcg_ctx->plugin_db;

    if (!live(ctx)) {
        return true;
    }
    for (size_t i = 0; i < num_insns && i < ctx->slots->len; i++) {
        IFSlot *s = g_ptr_array_index(ctx->slots, i);
        size_t len = MIN(s->facts.len, IF_MAX_BYTES);

        memset(s->bytes, 0, sizeof(s->bytes));
        translator_st(db, s->bytes, s->facts.pc, len);
        if (s->gap != IF_GAP_NONE) {
            refuse_gap(s);
        }
    }
    ctx->in_callback = !ctx->decode_only;
    return !ctx->decode_only;
}

void insn_facts_tb_done(void)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;

    if (ctx) {
        ctx->in_callback = false;
        ctx->active = false;
    }
}

static const char *role_name(uint8_t role)
{
    static const char *const names[] = {
        [REG_ROLE_GPR] = "GPR", [REG_ROLE_FPR] = "FPR",
        [REG_ROLE_VEC] = "VEC", [REG_ROLE_PRED] = "PRED",
        [REG_ROLE_FLAGS] = "FLAGS", [REG_ROLE_FPCTRL] = "FPCTRL",
        [REG_ROLE_VECCTRL] = "VECCTRL", [REG_ROLE_THREADPTR] = "THREADPTR",
        [REG_ROLE_SP] = "SP", [REG_ROLE_PC] = "PC", [REG_ROLE_LR] = "LR",
        [REG_ROLE_SYS] = "SYS",
    };

    return role < ARRAY_SIZE(names) && names[role] ? names[role] : "?";
}

/*
 * PLAN 04 §2.4: "enumerate and read the declared regfile (P1's
 * `insn_facts_regfile_role` table) — one register"
 */
const char *insn_facts_regfile_at(unsigned int i, RegRef *reg)
{
    const IFReg *r;

    if (!if_regfile || i >= if_regfile->len) {
        return NULL;
    }
    r = &g_array_index(if_regfile, IFReg, i);
    *reg = (RegRef) {
        .arch_id = r->arch_id, .role = r->role, .width = r->width,
        .extent = r->width,
    };
    return role_name(r->role);
}

/*
 * PLAN 04 §2.4: "declaration serves the op-walk, the `after` values and the
 * register-file records."
 */
void insn_facts_regfile_bytes(unsigned int i, CPUArchState *env,
                              uint8_t *buf)
{
    const IFReg *r = &g_array_index(if_regfile, IFReg, i);

    if (r->read) {
        r->read(env, r->arch_id, buf);
    } else {
        memcpy(buf, (const uint8_t *)env + r->offset, r->width);
    }
}

uint16_t insn_facts_regfile_in_force(unsigned int i, CPUArchState *env)
{
    const IFReg *r = &g_array_index(if_regfile, IFReg, i);

    return r->bytes ? MIN(r->bytes(env, r->arch_id), r->width) : r->width;
}

/*
 * PLAN 04 §2.1: "At run time a translated instruction whose site never
 * stated a word is a statement gap and aborts the translation naming the
 * site (the same refusal as a missing word: the emulator and the statement
 * disagree)."
 *
 * The report names the decode site, the target, the PC and the bytes; the
 * word when one was stated; for a cross-check gap the register and whether
 * it was read or written.
 */
static void report_gap(const IFSlot *s)
{
    g_autoptr(GString) msg = g_string_new(NULL);

    g_string_append_printf(msg, "insn-facts: statement gap (" TARGET_NAME
                           ") at decode site %s, pc 0x%" PRIx64 " bytes ",
                           s->site ? s->site : "(none)", s->facts.pc);
    for (unsigned int i = 0; i < s->facts.len && i < IF_MAX_BYTES; i++) {
        g_string_append_printf(msg, "%02x", s->bytes[i]);
    }
    g_string_append_printf(msg, " word %s: ",
                           s->facts.word ? s->facts.word : "(none)");
    if (s->gap == IF_GAP_NO_WORD) {
        g_string_append(msg, "no decode site stated a word");
    } else {
        g_string_append_printf(msg, "register %s %u %s",
                               role_name(s->gap_reg.role), s->gap_reg.arch_id,
                               s->gap == IF_GAP_READ ? "read but not stated" :
                               s->gap == IF_GAP_WRITE ?
                               "written but not stated" :
                               "stated as written but not declared");
    }
    error_report("%s", msg->str);
}

static G_NORETURN void refuse_gap(const IFSlot *s)
{
    report_gap(s);
    abort();
}

/* The gaps of the instructions this translation has already finished. */
static void report_earlier_gaps(void)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    const DisasContextBase *db = tcg_ctx->plugin_db;

    if (!live(ctx) || !db) {
        return;
    }
    for (int i = 0; i + 1 < db->num_insns && i < (int)ctx->slots->len; i++) {
        const IFSlot *s = g_ptr_array_index(ctx->slots, i);

        if (s->gap != IF_GAP_NONE) {
            report_gap(s);
        }
    }
}

/*
 * PLAN 04 §2.1: "`const InsnFacts *qemu_plugin_insn_facts(const struct
 * qemu_plugin_insn *)`, valid inside the translation callback"
 */
const InsnFacts *qemu_plugin_insn_facts(const struct qemu_plugin_insn *insn)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    struct qemu_plugin_tb *ptb = tcg_ctx->plugin_tb;

    if (!ctx || !ctx->in_callback || !ptb) {
        error_report("insn-facts: qemu_plugin_insn_facts outside the "
                     "translation callback");
        abort();
    }
    for (size_t i = 0; i < ptb->n && i < ctx->slots->len; i++) {
        if (g_ptr_array_index(ptb->insns, i) == insn) {
            return &((const IFSlot *)g_ptr_array_index(ctx->slots, i))->facts;
        }
    }
    error_report("insn-facts: an instruction of no current translation");
    abort();
}

/*
 * PLAN 04 §2.4: "declaration serves the op-walk, the `after` values and the
 * register-file records."
 */
bool insn_facts_reg_place(const RegRef *reg, CPUArchState *env,
                          intptr_t *env_offset, uint16_t *width,
                          InsnFactsRegRead **read, InsnFactsRegBytes **bytes)
{
    const IFReg *r = declared_by_id(reg->role, reg->arch_id);

    *bytes = NULL;
    if (!r) {
        *env_offset = INTPTR_MIN;
        *width = reg->width;
        *read = if_numbered[reg->role].read;
        return if_numbered[reg->role].has(env, reg->arch_id);
    }
    *env_offset = r->offset;
    *width = r->width;
    *read = r->read;
    *bytes = r->bytes;
    return true;
}

/* The declared PC, where @ts is the env global that holds it. */
static bool is_pc_global(TCGTemp *ts)
{
    const IFReg *r = is_env_global(ts) ? declared_by_offset(ts->mem_offset)
                                       : NULL;

    return r && r->role == REG_ROLE_PC;
}

/*
 * PLAN 04 §2.1: "the target the translator computed for its own block
 * chaining (03 P1)"
 */
InsnFactsExitPc insn_facts_exit_pc(const TCGOp *goto_tb, uint64_t *pc)
{
    InsnFactsExitPc found = INSN_FACTS_EXIT_PC_WRITTEN;

    for (TCGOp *op = QTAILQ_NEXT(goto_tb, link);
         op && op->opc != INDEX_op_exit_tb; op = QTAILQ_NEXT(op, link)) {
        const TCGOpDef *def = &tcg_op_defs[op->opc];
        bool mov = op->opc == INDEX_op_mov_i32 || op->opc == INDEX_op_mov_i64;

        for (unsigned int i = 0; i < def->nb_oargs; i++) {
            TCGTemp *src;

            if (!is_pc_global(arg_temp(op->args[i]))) {
                continue;
            }
            src = mov ? arg_temp(op->args[1]) : NULL;
            if (!src || src->kind != TEMP_CONST) {
                return INSN_FACTS_EXIT_PC_UNKNOWN;
            }
            /*
             * The PC the exit leaves in env: a 32-bit global holds the
             * low 32 bits of a constant TCG keeps sign-extended.
             * PLAN 04 §2.2: "`target` = the PC now in `env` (every exit"
             */
            *pc = src->base_type == TCG_TYPE_I32 ? (uint32_t)src->val
                                                 : src->val;
            found = INSN_FACTS_EXIT_PC_CONST;
        }
    }
    return found;
}

/* Copy the facts of @from into @to, so they outlive the translation. */
static const InsnFacts *slot_copy(IFSlot *to, const IFSlot *from)
{
    const InsnFacts *f = &from->facts;
    size_t limbs = f->dep.limbs;
    size_t masks = (f->n_dst + f->n_loads + 2 * f->n_stores) * limbs;
    size_t npos = f->n_loads + f->n_stores;

    slot_reserve(to, f->n_src + f->n_dst, masks,
                 f->vec ? MAX(f->vec->n_operands, npos) : 0);
    to->facts = *f;
    memcpy(to->bytes, from->bytes, sizeof(to->bytes));
    to->facts.bytes = to->bytes;
    memcpy(to->regs, from->regs, (f->n_src + f->n_dst) * sizeof(RegRef));
    to->facts.src = to->regs;
    to->facts.dst = to->regs + f->n_src;
    memcpy(to->masks, from->masks, masks * sizeof(uint64_t));
    to->facts.dep.dst_dep = to->masks;
    to->facts.dep.store_data_dep = to->masks + f->n_dst * limbs;
    to->facts.dep.load_addr_dep = to->facts.dep.store_data_dep +
                                  f->n_stores * limbs;
    to->facts.dep.store_addr_dep = to->facts.dep.load_addr_dep +
                                   f->n_loads * limbs;
    if (f->vec) {
        to->vec = from->vec;
        memcpy(to->lanes, from->lanes, f->vec->n_operands);
        memcpy(to->pos_operand, from->pos_operand, npos * sizeof(uint16_t));
        to->vec.lanes_per_operand = to->lanes;
        to->vec.pos_operand = to->pos_operand;
        to->facts.vec = &to->vec;
    }
    return &to->facts;
}

/*
 * The first half of tb_gen_code's translation, on a block that is never
 * allocated in the code buffer nor linked: the target's translator runs,
 * and no host code is generated.
 */
static int decode_setjmp(CPUState *cpu, TranslationBlock *tb, vaddr pc,
                         void *host_pc, int *max_insns)
{
    int ret = sigsetjmp(tcg_ctx->jmp_trans, 0);

    if (unlikely(ret != 0)) {
        return ret;
    }
    tcg_func_start(tcg_ctx);
    tcg_ctx->cpu = cpu;
    tcg_ctx->insn_facts->decode_pending = true;
    cpu->cc->tcg_ops->translate_code(cpu, tb, max_insns, pc, host_pc);
    tcg_ctx->cpu = NULL;
    return 0;
}

static void decode_tb_init(CPUState *cpu, TranslationBlock *tb, vaddr pc,
                           tb_page_addr_t phys_pc, uint32_t cflags)
{
    vaddr cur_pc;
    uint64_t cs_base;
    uint32_t flags;

    cpu_get_tb_cpu_state(cpu_env(cpu), &cur_pc, &cs_base, &flags);
    memset(tb, 0, sizeof(*tb));
    if (!(cflags & CF_PCREL)) {
        tb->pc = pc;
    }
    tb->cs_base = cs_base;
    tb->flags = flags;
    tb->cflags = cflags;
    tb_set_page_addr0(tb, phys_pc);
    tb_set_page_addr1(tb, -1);
    tcg_ctx->gen_tb = tb;
    tcg_ctx->addr_type = TARGET_LONG_BITS == 32 ? TCG_TYPE_I32 : TCG_TYPE_I64;
#ifdef CONFIG_SOFTMMU
    tcg_ctx->page_bits = TARGET_PAGE_BITS;
    tcg_ctx->page_mask = TARGET_PAGE_MASK;
    tcg_ctx->tlb_dyn_max_bits = CPU_TLB_DYN_MAX_BITS;
#endif
    tcg_ctx->insn_start_words = TARGET_INSN_START_WORDS;
#ifdef TCG_GUEST_DEFAULT_MO
    tcg_ctx->guest_mo = TCG_GUEST_DEFAULT_MO;
#else
    tcg_ctx->guest_mo = TCG_MO_ALL;
#endif
}

/*
 * PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an
 * address that would fault is skipped and counted."
 * How a decode-only translation leaves when its next byte is in a page no
 * fetch would reach: beside tb_gen_code's own restarts, -1 to -3, and
 * PLAN 04 §2.7: "where it cannot extend it ends the block before the
 * sequence's first instruction" (TRANSLATOR_NOSPLIT_RESTART, -5).
 */
#define DECODE_UNFETCHABLE (-4)

uint64_t insn_facts_code_page(CPUArchState *env, uint64_t addr, void **hostp,
                              size_t insns_before)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    CPUState *cpu = env_cpu(env);
    uint64_t page;

    if (!ctx || !ctx->decode_only) {
        return get_page_addr_code_hostp(env, addr, hostp);
    }
    if (!plugin_fetch_page(cpu, addr, plugin_priv_level(cpu), hostp, &page)) {
        ctx->decode_whole = insns_before;
        siglongjmp(tcg_ctx->jmp_trans, DECODE_UNFETCHABLE);
    }
    return page;
}

/*
 * PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an
 * address that would fault is skipped and counted."
 */
void insn_facts_no_fetch(size_t insns_before)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;

    if (ctx && ctx->decode_only) {
        ctx->decode_whole = insns_before;
        siglongjmp(tcg_ctx->jmp_trans, DECODE_UNFETCHABLE);
    }
}

/*
 * Decode one translation block at @pc in decode-only mode, of at most
 * @limit instructions (the caller asked for no more); its facts are in
 * ctx->slots[0 .. *n_insns).  Returns the PC after its last instruction.
 * A block no fetch would reach the first byte of has no instruction.
 */
static vaddr decode_block(CPUState *cpu, vaddr pc, int limit, size_t *n_insns)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    TranslationBlock tb;
    void *host_pc;
    uint64_t page;
    tb_page_addr_t phys_pc;
    uint32_t cflags = (curr_cflags(cpu) & ~CF_COUNT_MASK) | CF_NO_GOTO_TB;
    int max_insns = MIN(TCG_MAX_INSNS, limit), allowed = max_insns, ret;

    *n_insns = 0;
    if (!plugin_fetch_page(cpu, pc, plugin_priv_level(cpu), &host_pc, &page)) {
        return pc;
    }
    phys_pc = page;
    decode_tb_init(cpu, &tb, pc, phys_pc, cflags);
    tb_lock_page0(phys_pc);
    while ((ret = decode_setjmp(cpu, &tb, pc, host_pc, &max_insns)) != 0) {
        /*
         * tb_gen_code's restarts: -2 halves the block, -3 re-locks and is
         * allowed what the attempt was, and
         * PLAN 04 §2.7: "where it cannot extend it ends the block before
         * the sequence's first instruction" (max_insns already shortened)
         */
        if (ret == -2) {
            assert(max_insns > 1);
            max_insns /= 2;
        } else if (ret == -3) {
            max_insns = allowed;
        }
        if ((ret == -2 || ret == TRANSLATOR_NOSPLIT_RESTART) &&
            tb_page_addr1(&tb) != -1) {
            tb_unlock_page1(phys_pc, tb_page_addr1(&tb));
            tb_set_page_addr1(&tb, -1);
        }
        /* the decode's own: the block is the instructions it had whole */
        if (ret == DECODE_UNFETCHABLE) {
            max_insns = ctx->decode_whole;
            if (max_insns == 0) {
                /* none: the abandoned translation is the last, and is over */
                insn_facts_tb_done();
                tcg_ctx->cpu = NULL;
                tb.icount = 0;
                tb.size = 0;
                break;
            }
        }
        allowed = max_insns;
    }
    tb_unlock_pages(&tb);
    tcg_ctx->gen_tb = NULL;
    *n_insns = tb.icount;
    return pc + tb.size;
}

/*
 * PLAN 04 §2.1: "runs the same translator in decode-only mode
 * (`CF_NO_GOTO_TB`, no code generation retained, no execution)"
 */
bool insn_facts_decoding(void)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;

    return ctx && ctx->decode_only;
}

static void slot_free(gpointer slot)
{
    IFSlot *s = slot;

    g_free(s->regs);
    g_free(s->masks);
    g_free(s->lanes);
    g_free(s->pos_operand);
    g_free(s);
}

/*
 * Append the facts of the decoded block to @out from @n, over the copies in
 * @decoded; true once the block holds the first instruction with
 * kind != NONE (and its slot).
 * PLAN 02 §0: "up to and including the next instruction with a branch
 * type (§2), plus, on MIPS, that branch's delay slot"
 * A slot met here begins the decode, its branch behind it: the decode ends
 * after the slot.  A branch whose slot its block does not hold, with
 * instructions before it, is the next block's first instead (@again), so
 * that it is decoded with its slot; a block's first is its decode's end.
 */
static bool decode_collect(InsnFactsCtx *ctx, size_t n_insns, int max,
                           GPtrArray *decoded, InsnFacts *out, int *n,
                           uint64_t *again)
{
    for (size_t i = 0; i < n_insns && *n < max; i++) {
        const IFSlot *s = g_ptr_array_index(ctx->slots, i);
        IFSlot *keep;

        if (s->facts.slot_follows && i > 0 && i + 1 == n_insns) {
            *again = s->facts.pc;
            return false;
        }
        keep = slot_at(decoded, *n);
        out[(*n)++] = *slot_copy(keep, s);
        if (s->facts.delay_slot) {
            return true;
        }
        if (s->facts.kind == KIND_NONE) {
            continue;
        }
        if (i + 1 < n_insns && *n < max) {
            const IFSlot *next = g_ptr_array_index(ctx->slots, i + 1);

            if (next->facts.delay_slot) {
                keep = slot_at(decoded, *n);
                out[(*n)++] = *slot_copy(keep, next);
            }
        }
        return true;
    }
    return false;
}

/*
 * PLAN 04 §2.1: "runs the same translator in decode-only mode
 * (`CF_NO_GOTO_TB`, no code generation retained, no execution) and returns
 * the facts up to and including the first `kind != NONE` instruction and,
 * on MIPS, its slot."
 *
 * The facts in @out stay valid until the vCPU's next call.  The scratch the
 * decode is made in is the TCGContext's, which every thread of a user-mode
 * process shares under the mapping lock: it is looked at with the lock held,
 * where only this thread's own translation can have a callback running.
 *
 * Every code page the decode reads is judged as a fetch at the vCPU's
 * privilege is, and reached without one being made: the decode ends before
 * the first instruction a byte of which no fetch would reach, the guest
 * takes no fault, and no TLB entry or accessed bit is left behind.
 * PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an
 * address that would fault is skipped and counted."
 */
int qemu_plugin_decode_at(unsigned int vcpu_index, uint64_t vaddr,
                          int max, InsnFacts *out)
{
    CPUState *cpu = current_cpu;
    InsnFactsCtx *ctx;
    bool done = false;
    int n = 0;

    if (!cpu || cpu->cpu_index != vcpu_index) {
        error_report("insn-facts: decode_at for vCPU %u from another vCPU",
                     vcpu_index);
        abort();
    }
    mmap_lock();
    ctx = tcg_ctx->insn_facts;
    if (ctx && ctx->in_callback) {
        error_report("insn-facts: decode_at inside a translation callback");
        abort();
    }
    if (!ctx) {
        insn_facts_tb_start(NULL, true);
        insn_facts_tb_done();
        ctx = tcg_ctx->insn_facts;
    }
    if (!cpu->plugin_decoded) {
        cpu->plugin_decoded = g_ptr_array_new_with_free_func(slot_free);
    }
    while (!done && n < max) {
        size_t n_insns = 0;
        uint64_t next = decode_block(cpu, vaddr, max - n, &n_insns);

        done = decode_collect(ctx, n_insns, max, cpu->plugin_decoded, out, &n,
                              &next) ||
               n_insns == 0;
        vaddr = next;
    }
    mmap_unlock();
    return n;
}

#endif /* CONFIG_PLUGIN */
