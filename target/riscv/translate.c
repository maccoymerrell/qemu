/*
 * RISC-V emulation for qemu: main translation routines.
 *
 * Copyright (c) 2016-2017 Sagar Karandikar, sagark@eecs.berkeley.edu
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2 or later, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "cpu.h"
#include "tcg/tcg-op.h"
#include "exec/exec-all.h"
#include "exec/helper-proto.h"
#include "exec/helper-gen.h"

#include "exec/translator.h"
#include "exec/cpu_ldst.h"
#include "exec/translation-block.h"
#include "exec/log.h"
#include "semihosting/semihost.h"

#include "internals.h"

#define HELPER_H "helper.h"
#include "exec/helper-info.c.inc"
#undef  HELPER_H

#include "tcg/tcg-cpu.h"
#include "exec/insn-facts.h"
/* PLAN 04 §2.2: "Address-only operations fire one callback with `size = 0`" */
#include "exec/plugin-gen.h"

/*
 * The decode statements.
 *
 * PLAN 04 §2.1: "every register the instruction may read and may write, from
 * the decode rule — the register fields of the encoding (decodetree arguments
 * on AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on x86) plus the
 * class's implicit operands from a per-target table"
 *
 * A register field is stated where the translator consumes it, in the register
 * accessors below; the implicit operands and the word come from
 * target/riscv/insn-facts-implicit.tsv and insn-facts-words.tsv through the
 * generated decoders, which name a register by the C constant
 * INSN_FACTS_REG_<name>: its number within its role.  A system register's
 * number is its CSR address, and so are the FP and vector control registers';
 * the PC is number 0 of its role.
 * PLAN 03 §P1: "RegRef { arch reg id, role, width, extent }"
 */
#define INSN_FACTS_REG_pc           0
#define INSN_FACTS_REG_frm          CSR_FRM
#define INSN_FACTS_REG_vl           CSR_VL
#define INSN_FACTS_REG_vtype        CSR_VTYPE
#define INSN_FACTS_REG_vxrm         CSR_VXRM
#define INSN_FACTS_REG_vxsat        CSR_VXSAT
#define INSN_FACTS_REG_mstatus      CSR_MSTATUS
#define INSN_FACTS_REG_sepc         CSR_SEPC
#define INSN_FACTS_REG_mepc         CSR_MEPC
#define INSN_FACTS_REG_mnepc        CSR_MNEPC
#define INSN_FACTS_REG_mnstatus     CSR_MNSTATUS
#define INSN_FACTS_REG_jvt          CSR_JVT
#define INSN_FACTS_REG_ssp          CSR_SSP
#define INSN_FACTS_REG_v0           0

/*
 * A state a cell of the implicit table is conditional on, named by the C
 * constant INSN_FACTS_HAS_<name>.  mstatus.FS exists with the F registers:
 * under Zfinx it is hardwired to zero and no instruction marks it dirty.
 * PLAN 02 §1.1: "a register leaves the set only for an architectural reason,
 * never because the emulator's translation elided it"
 */
#define INSN_FACTS_HAS_fs           has_ext(ctx, RVF)

/*
 * In a user-mode build the OS that services an ecall is outside the trace,
 * and the register it returns in is the call's destination.
 * PLAN 02 §3.2: "the registers it changed (the return value and whatever
 * else it wrote) are recorded as the syscall's destinations"
 */
#define INSN_FACTS_REG_a0           xA0
#ifdef CONFIG_USER_ONLY
#define INSN_FACTS_HAS_user         1
#else
#define INSN_FACTS_HAS_user         0
#endif

/*
 * One register the decode rule names, read (@write false) or written.  The
 * width is the declaration's (riscv_translate_init); the extent is all of it.
 * PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real register
 * the architecture names, so a read or write of it is recorded"
 */
static void facts_reg(RegRole role, int num, bool write)
{
    RegRef r = { .arch_id = num, .role = role };

    if (write) {
        insn_facts_operands(tcg_ctx->insn_facts, NULL, 0, &r, 1);
    } else {
        insn_facts_operands(tcg_ctx->insn_facts, &r, 1, NULL, 0);
    }
}

/*
 * The decoded immediate and what it feeds: the GPR or FPR @dst (negative for
 * none), or the address of the memory positions (@address).
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 * PLAN 04 §2.1: "Fill `InsnFacts` (`pc`, `len`, `bytes`, `word`, `kind`,
 * `flags`, `static_target`, `delay_slot`, `src`, `dst` in statement order,
 * `imm`, `n_loads`, `n_stores`, `dep`, `vec`)."
 */
static void facts_imm(target_long imm, int dst, bool address)
{
    RegRef r = { .arch_id = dst, .role = REG_ROLE_GPR };

    insn_facts_imm(tcg_ctx->insn_facts, imm, dst < 0 ? NULL : &r, address,
                   false);
}

/*
 * Add the stated source @num of @role to a set of sources, and give the
 * stated destination @num of @role a set to depend on.  A statement names a
 * register here, and its index where the collector takes one.
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
static void facts_src(InsnFactsMask *set, RegRole role, int num)
{
    insn_facts_mask_set(set, insn_facts_index(tcg_ctx->insn_facts, false,
                                              role, num));
}

static void facts_dep(RegRole role, int num, const InsnFactsMask *set)
{
    insn_facts_dep(tcg_ctx->insn_facts,
                   insn_facts_index(tcg_ctx->insn_facts, true, role, num),
                   set, NULL);
}

/*
 * rd of jal, jalr and auipc holds a value computed from the PC, which the
 * translator folds into a constant: rd depends on the PC, the row's implicit
 * read.  Stated once rd is.
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit (the untaken source of a conditional move, an operand the translator
 * folded)"
 */
static void facts_link_pc(int rd)
{
    InsnFactsMask pc = {};

    facts_src(&pc, REG_ROLE_PC, INSN_FACTS_REG_pc);
    facts_dep(REG_ROLE_GPR, rd, &pc);
}

/*
 * The registers of a TLB maintenance operation, which the emulator, flushing
 * everything, never reads: rs1 holds the address and rs2 the address-space
 * identifier.  With @by_va, rs1 is a virtual address and, unless it is x0
 * (every address), the operation's one address-only position.
 * PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB
 * maintenance operation by address carry a synthesized effective address"
 * PLAN 02 §1.2: "An operation with no address (by ASID, by set,
 * whole-structure) carries none."
 */
static G_GNUC_UNUSED void facts_tlb(int rs1, int rs2, bool by_va)
{
    InsnFactsMask addr = {};

    facts_reg(REG_ROLE_GPR, rs1, false);
    facts_reg(REG_ROLE_GPR, rs2, false);
    facts_src(&addr, REG_ROLE_GPR, rs1);
    if (by_va && rs1 != 0) {
        insn_facts_helper_access(tcg_ctx->insn_facts, ACCESS_LOAD, 0, &addr,
                                 NULL, 0);
    }
}

/* global register indices */
static TCGv cpu_gpr[32], cpu_gprh[32], cpu_pc, cpu_vl, cpu_vstart;
static TCGv_i64 cpu_fpr[32]; /* assume F and D extensions */
static TCGv load_res;
static TCGv load_val;

/*
 * If an operation is being performed on less than TARGET_LONG_BITS,
 * it may require the inputs to be sign- or zero-extended; which will
 * depend on the exact operation being performed.
 */
typedef enum {
    EXT_NONE,
    EXT_SIGN,
    EXT_ZERO,
} DisasExtend;

typedef struct DisasContext {
    DisasContextBase base;
    target_ulong cur_insn_len;
    target_ulong pc_save;
    target_ulong priv_ver;
    RISCVMXL misa_mxl_max;
    RISCVMXL xl;
    RISCVMXL address_xl;
    uint32_t misa_ext;
    uint32_t opcode;
    RISCVExtStatus mstatus_fs;
    RISCVExtStatus mstatus_vs;
    uint32_t mem_idx;
    uint32_t priv;
    /*
     * Remember the rounding mode encoded in the previous fp instruction,
     * which we have already installed into env->fp_status.  Or -1 for
     * no previous fp instruction.  Note that we exit the TB when writing
     * to any system register, which includes CSR_FRM, so we do not have
     * to reset this known value.
     */
    int frm;
    RISCVMXL ol;
    bool virt_inst_excp;
    bool virt_enabled;
    const RISCVCPUConfig *cfg_ptr;
    /* vector extension */
    bool vill;
    /*
     * Encode LMUL to lmul as follows:
     *     LMUL    vlmul    lmul
     *      1       000       0
     *      2       001       1
     *      4       010       2
     *      8       011       3
     *      -       100       -
     *     1/8      101      -3
     *     1/4      110      -2
     *     1/2      111      -1
     */
    int8_t lmul;
    uint8_t sew;
    uint8_t vta;
    uint8_t vma;
    bool cfg_vta_all_1s;
    bool vstart_eq_zero;
    bool vl_eq_vlmax;
    /*
     * The GPRs the instruction being translated has written so far, a bit
     * each: a later read of one reads the instruction's own result.
     * PLAN 02 §1.1: "Nothing the emulator does to implement an instruction (a
     * merge read to build a partial write, an internal temporary"
     */
    uint32_t facts_gpr_written;
    CPUState *cs;
    TCGv zero;
    /* actual address width */
    uint8_t addr_xl;
    bool addr_signed;
    /* Ztso */
    bool ztso;
    /* Use icount trigger for native debug */
    bool itrigger;
    /* FRM is known to contain a valid value. */
    bool frm_valid;
    bool insn_start_updated;
    const GPtrArray *decoders;
    /* zicfilp extension. fcfi_enabled, lp expected or not */
    bool fcfi_enabled;
    bool fcfi_lp_expected;
    /* zicfiss extension, if shadow stack was enabled during TB gen */
    bool bcfi_enabled;
} DisasContext;

static inline bool has_ext(DisasContext *ctx, uint32_t ext)
{
    return ctx->misa_ext & ext;
}

#ifdef TARGET_RISCV32
#define get_xl(ctx)    MXL_RV32
#elif defined(CONFIG_USER_ONLY)
#define get_xl(ctx)    MXL_RV64
#else
#define get_xl(ctx)    ((ctx)->xl)
#endif

#ifdef TARGET_RISCV32
#define get_address_xl(ctx)    MXL_RV32
#elif defined(CONFIG_USER_ONLY)
#define get_address_xl(ctx)    MXL_RV64
#else
#define get_address_xl(ctx)    ((ctx)->address_xl)
#endif

#define mxl_memop(ctx) ((get_xl(ctx) + 1) | MO_TE)

/* The word size for this machine mode. */
static inline int __attribute__((unused)) get_xlen(DisasContext *ctx)
{
    return 16 << get_xl(ctx);
}

/* The operation length, as opposed to the xlen. */
#ifdef TARGET_RISCV32
#define get_ol(ctx)    MXL_RV32
#else
#define get_ol(ctx)    ((ctx)->ol)
#endif

static inline int get_olen(DisasContext *ctx)
{
    return 16 << get_ol(ctx);
}

/* The maximum register length */
#ifdef TARGET_RISCV32
#define get_xl_max(ctx)    MXL_RV32
#else
#define get_xl_max(ctx)    ((ctx)->misa_mxl_max)
#endif

/*
 * RISC-V requires NaN-boxing of narrower width floating point values.
 * This applies when a 32-bit value is assigned to a 64-bit FP register.
 * For consistency and simplicity, we nanbox results even when the RVD
 * extension is not present.
 */
static void gen_nanbox_s(TCGv_i64 out, TCGv_i64 in)
{
    tcg_gen_ori_i64(out, in, MAKE_64BIT_MASK(32, 32));
}

static void gen_nanbox_h(TCGv_i64 out, TCGv_i64 in)
{
    tcg_gen_ori_i64(out, in, MAKE_64BIT_MASK(16, 48));
}

/*
 * A narrow n-bit operation, where n < FLEN, checks that input operands
 * are correctly Nan-boxed, i.e., all upper FLEN - n bits are 1.
 * If so, the least-significant bits of the input are used, otherwise the
 * input value is treated as an n-bit canonical NaN (v2.2 section 9.2).
 *
 * Here, the result is always nan-boxed, even the canonical nan.
 */
static void gen_check_nanbox_h(TCGv_i64 out, TCGv_i64 in)
{
    TCGv_i64 t_max = tcg_constant_i64(0xffffffffffff0000ull);
    TCGv_i64 t_nan = tcg_constant_i64(0xffffffffffff7e00ull);

    tcg_gen_movcond_i64(TCG_COND_GEU, out, in, t_max, in, t_nan);
}

static void gen_check_nanbox_s(TCGv_i64 out, TCGv_i64 in)
{
    TCGv_i64 t_max = tcg_constant_i64(0xffffffff00000000ull);
    TCGv_i64 t_nan = tcg_constant_i64(0xffffffff7fc00000ull);

    tcg_gen_movcond_i64(TCG_COND_GEU, out, in, t_max, in, t_nan);
}

static void decode_save_opc(DisasContext *ctx, target_ulong excp_uw2)
{
    assert(!ctx->insn_start_updated);
    ctx->insn_start_updated = true;
    tcg_set_insn_start_param(ctx->base.insn_start, 1, ctx->opcode);
    tcg_set_insn_start_param(ctx->base.insn_start, 2, excp_uw2);
}

static void gen_pc_plus_diff(TCGv target, DisasContext *ctx,
                             target_long diff)
{
    target_ulong dest = ctx->base.pc_next + diff;

    assert(ctx->pc_save != -1);
    if (tb_cflags(ctx->base.tb) & CF_PCREL) {
        tcg_gen_addi_tl(target, cpu_pc, dest - ctx->pc_save);
        if (get_xl(ctx) == MXL_RV32) {
            tcg_gen_ext32s_tl(target, target);
        }
    } else {
        if (get_xl(ctx) == MXL_RV32) {
            dest = (int32_t)dest;
        }
        tcg_gen_movi_tl(target, dest);
    }
}

static void gen_update_pc(DisasContext *ctx, target_long diff)
{
    gen_pc_plus_diff(cpu_pc, ctx, diff);
    ctx->pc_save = ctx->base.pc_next + diff;
}

static void generate_exception(DisasContext *ctx, RISCVException excp)
{
    gen_update_pc(ctx, 0);
    gen_helper_raise_exception(tcg_env, tcg_constant_i32(excp));
    ctx->base.is_jmp = DISAS_NORETURN;
}

static void gen_exception_illegal(DisasContext *ctx)
{
    tcg_gen_st_i32(tcg_constant_i32(ctx->opcode), tcg_env,
                   offsetof(CPURISCVState, bins));
    if (ctx->virt_inst_excp) {
        generate_exception(ctx, RISCV_EXCP_VIRT_INSTRUCTION_FAULT);
    } else {
        generate_exception(ctx, RISCV_EXCP_ILLEGAL_INST);
    }
}

static void gen_exception_inst_addr_mis(DisasContext *ctx, TCGv target)
{
    tcg_gen_st_tl(target, tcg_env, offsetof(CPURISCVState, badaddr));
    generate_exception(ctx, RISCV_EXCP_INST_ADDR_MIS);
}

static void lookup_and_goto_ptr(DisasContext *ctx)
{
#ifndef CONFIG_USER_ONLY
    if (ctx->itrigger) {
        gen_helper_itrigger_match(tcg_env);
    }
#endif
    tcg_gen_lookup_and_goto_ptr();
}

static void exit_tb(DisasContext *ctx)
{
#ifndef CONFIG_USER_ONLY
    if (ctx->itrigger) {
        gen_helper_itrigger_match(tcg_env);
    }
#endif
    tcg_gen_exit_tb(NULL, 0);
}

static void gen_goto_tb(DisasContext *ctx, int n, target_long diff)
{
    target_ulong dest = ctx->base.pc_next + diff;

     /*
      * Under itrigger, instruction executes one by one like singlestep,
      * direct block chain benefits will be small.
      */
    if (translator_use_goto_tb(&ctx->base, dest) && !ctx->itrigger) {
        /*
         * For pcrel, the pc must always be up-to-date on entry to
         * the linked TB, so that it can use simple additions for all
         * further adjustments.  For !pcrel, the linked TB is compiled
         * to know its full virtual address, so we can delay the
         * update to pc to the unlinked path.  A long chain of links
         * can thus avoid many updates to the PC.
         */
        if (tb_cflags(ctx->base.tb) & CF_PCREL) {
            gen_update_pc(ctx, diff);
            tcg_gen_goto_tb(n);
        } else {
            tcg_gen_goto_tb(n);
            gen_update_pc(ctx, diff);
        }
        tcg_gen_exit_tb(ctx->base.tb, n);
    } else {
        gen_update_pc(ctx, diff);
        lookup_and_goto_ptr(ctx);
    }
}

/*
 * Wrappers for getting reg values.
 *
 * The $zero register does not have cpu_gpr[0] allocated -- we supply the
 * constant zero as a source, and an uninitialized sink as destination.
 *
 * Further, we may provide an extension for word operations.
 */
/*
 * A read of a GPR through its accessor.  A register the instruction has
 * already written is read back as its own result (cm.popret jumps to the ra
 * it popped) and is no source; x0 is never written, so a read of it always is.
 * PLAN 04 §2.1: "every register the instruction may read and may write,
 * from the decode rule"
 * PLAN 02 §1.1: "Nothing the emulator does to implement an instruction (a
 * merge read to build a partial write, an internal temporary"
 */
static void facts_gpr_read(DisasContext *ctx, int reg_num)
{
    if (reg_num == 0 || !(ctx->facts_gpr_written & (1u << reg_num))) {
        facts_reg(REG_ROLE_GPR, reg_num, false);
    }
}

/*
 * A write of a GPR through its accessor.
 * PLAN 04 §2.1: "every register the instruction may read and may write,
 * from the decode rule"
 */
static void facts_gpr_write(DisasContext *ctx, int reg_num)
{
    facts_reg(REG_ROLE_GPR, reg_num, true);
    ctx->facts_gpr_written |= 1u << reg_num;
}

static TCGv get_gpr(DisasContext *ctx, int reg_num, DisasExtend ext)
{
    TCGv t;

    facts_gpr_read(ctx, reg_num);
    if (reg_num == 0) {
        return ctx->zero;
    }

    switch (get_ol(ctx)) {
    case MXL_RV32:
        switch (ext) {
        case EXT_NONE:
            break;
        case EXT_SIGN:
            t = tcg_temp_new();
            tcg_gen_ext32s_tl(t, cpu_gpr[reg_num]);
            return t;
        case EXT_ZERO:
            t = tcg_temp_new();
            tcg_gen_ext32u_tl(t, cpu_gpr[reg_num]);
            return t;
        default:
            g_assert_not_reached();
        }
        break;
    case MXL_RV64:
    case MXL_RV128:
        break;
    default:
        g_assert_not_reached();
    }
    return cpu_gpr[reg_num];
}

static TCGv get_gprh(DisasContext *ctx, int reg_num)
{
    assert(get_xl(ctx) == MXL_RV128);
    /*
     * PLAN 04 §2.1: "every register the instruction may read and may write,
     * from the decode rule"
     */
    facts_gpr_read(ctx, reg_num);
    if (reg_num == 0) {
        return ctx->zero;
    }
    return cpu_gprh[reg_num];
}

/*
 * PLAN 04 §2.3: "RISC-V a GPR write to `x4` (`tp`) emitted by the translator
 * at S/M privilege, excluding the `csrrw tp, sscratch, tp` trap-entry/exit
 * swap"
 * A write of tp at any privilege but the user's is watched (tp_watched()).
 * A watched write's destination is a temporary (dest_gpr(), dest_fpr()),
 * so the value it replaces is still in tp when the write is set:
 * tp_watch() takes it there through a helper, the instrument's own look (a
 * copy in the ops would be a read of tp the instruction does not make), and
 * tp_written() hands it to the helper, which reads the value written.
 */
#ifndef CONFIG_USER_ONLY
/*
 * An instruction that reads a trap's scratch register into tp: the swap at
 * a trap's entry and exit, or the read by which a trap taken in the kernel
 * takes back the value its entry swapped away.  The CSR, rd = tp and the
 * SYSTEM opcode (0x73) name it, whatever it writes to the CSR.
 * PLAN 02a §3: "**A kernel write of the per-thread pointer register to a
 * different value**, excluding the architecture's trap-scratch swaps"
 */
static bool tp_from_scratch(DisasContext *ctx)
{
    uint32_t csr = ctx->opcode >> 20;

    if ((ctx->opcode & 0xfff) != (4 << 7 | 0x73)) {
        return false;
    }
    return ctx->priv == PRV_M ? csr == CSR_MSCRATCH || csr == CSR_MNSCRATCH :
                                csr == CSR_SSCRATCH;
}
#endif

static bool tp_watched(DisasContext *ctx, int reg_num)
{
#ifdef CONFIG_USER_ONLY
    return false;
#else
    return reg_num == 4 && ctx->base.plugin_enabled && ctx->priv != PRV_U &&
           !tp_from_scratch(ctx);
#endif
}

static TCGv tp_watch(DisasContext *ctx, int reg_num)
{
    TCGv was = NULL;

#ifndef CONFIG_USER_ONLY
    if (tp_watched(ctx, reg_num)) {
        was = tcg_temp_new();
        gen_helper_plugin_tp_was(was, tcg_env);
    }
#endif
    return was;
}

static void tp_written(TCGv was)
{
#ifndef CONFIG_USER_ONLY
    if (was) {
        gen_helper_plugin_tp_write(tcg_env, was);
    }
#endif
}

static TCGv dest_gpr(DisasContext *ctx, int reg_num)
{
    if (reg_num == 0 || get_olen(ctx) < TARGET_LONG_BITS ||
        tp_watched(ctx, reg_num)) {
        return tcg_temp_new();
    }
    return cpu_gpr[reg_num];
}

static TCGv dest_gprh(DisasContext *ctx, int reg_num)
{
    if (reg_num == 0) {
        return tcg_temp_new();
    }
    return cpu_gprh[reg_num];
}

static void gen_set_gpr(DisasContext *ctx, int reg_num, TCGv t)
{
    /*
     * PLAN 04 §2.3: "a GPR write to `x4` (`tp`) emitted by the translator at
     * S/M privilege"
     */
    TCGv tp_was = tp_watch(ctx, reg_num);

    /*
     * PLAN 04 §2.1: "every register the instruction may read and may write,
     * from the decode rule"
     */
    facts_gpr_write(ctx, reg_num);
    if (reg_num != 0) {
        switch (get_ol(ctx)) {
        case MXL_RV32:
            tcg_gen_ext32s_tl(cpu_gpr[reg_num], t);
            break;
        case MXL_RV64:
        case MXL_RV128:
            tcg_gen_mov_tl(cpu_gpr[reg_num], t);
            break;
        default:
            g_assert_not_reached();
        }

        if (get_xl_max(ctx) == MXL_RV128) {
            tcg_gen_sari_tl(cpu_gprh[reg_num], cpu_gpr[reg_num], 63);
        }
    }
    tp_written(tp_was);
}

static void gen_set_gpri(DisasContext *ctx, int reg_num, target_long imm)
{
    TCGv tp_was = tp_watch(ctx, reg_num);

    /*
     * PLAN 04 §2.1: "every register the instruction may read and may write,
     * from the decode rule"
     */
    facts_gpr_write(ctx, reg_num);
    if (reg_num != 0) {
        switch (get_ol(ctx)) {
        case MXL_RV32:
            tcg_gen_movi_tl(cpu_gpr[reg_num], (int32_t)imm);
            break;
        case MXL_RV64:
        case MXL_RV128:
            tcg_gen_movi_tl(cpu_gpr[reg_num], imm);
            break;
        default:
            g_assert_not_reached();
        }

        if (get_xl_max(ctx) == MXL_RV128) {
            tcg_gen_movi_tl(cpu_gprh[reg_num], -(imm < 0));
        }
    }
    tp_written(tp_was);
}

static void gen_set_gpr128(DisasContext *ctx, int reg_num, TCGv rl, TCGv rh)
{
    TCGv tp_was = tp_watch(ctx, reg_num);

    assert(get_ol(ctx) == MXL_RV128);
    /*
     * PLAN 04 §2.1: "every register the instruction may read and may write,
     * from the decode rule"
     */
    facts_gpr_write(ctx, reg_num);
    if (reg_num != 0) {
        tcg_gen_mov_tl(cpu_gpr[reg_num], rl);
        tcg_gen_mov_tl(cpu_gprh[reg_num], rh);
    }
    tp_written(tp_was);
}

/*
 * An FP register field: an FPR, or under Zfinx the GPR (and on RV32, for a
 * double, the pair) that holds the value.
 * PLAN 04 §2.1: "the register fields of the encoding (decodetree arguments on
 * AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on x86)"
 */
static void facts_fpr(DisasContext *ctx, int reg_num, bool pair, bool write)
{
    if (!ctx->cfg_ptr->ext_zfinx) {
        facts_reg(REG_ROLE_FPR, reg_num, write);
        return;
    }
    facts_reg(REG_ROLE_GPR, reg_num, write);
    if (pair && get_xl(ctx) == MXL_RV32 && reg_num != 0) {
        facts_reg(REG_ROLE_GPR, reg_num + 1, write);
    }
}

static TCGv_i64 get_fpr_hs(DisasContext *ctx, int reg_num)
{
    facts_fpr(ctx, reg_num, false, false);
    if (!ctx->cfg_ptr->ext_zfinx) {
        return cpu_fpr[reg_num];
    }

    if (reg_num == 0) {
        return tcg_constant_i64(0);
    }
    switch (get_xl(ctx)) {
    case MXL_RV32:
#ifdef TARGET_RISCV32
    {
        TCGv_i64 t = tcg_temp_new_i64();
        tcg_gen_ext_i32_i64(t, cpu_gpr[reg_num]);
        return t;
    }
#else
    /* fall through */
    case MXL_RV64:
        return cpu_gpr[reg_num];
#endif
    default:
        g_assert_not_reached();
    }
}

static TCGv_i64 get_fpr_d(DisasContext *ctx, int reg_num)
{
    facts_fpr(ctx, reg_num, true, false);
    if (!ctx->cfg_ptr->ext_zfinx) {
        return cpu_fpr[reg_num];
    }

    if (reg_num == 0) {
        return tcg_constant_i64(0);
    }
    switch (get_xl(ctx)) {
    case MXL_RV32:
    {
        TCGv_i64 t = tcg_temp_new_i64();
        tcg_gen_concat_tl_i64(t, cpu_gpr[reg_num], cpu_gpr[reg_num + 1]);
        return t;
    }
#ifdef TARGET_RISCV64
    case MXL_RV64:
        return cpu_gpr[reg_num];
#endif
    default:
        g_assert_not_reached();
    }
}

static TCGv_i64 dest_fpr(DisasContext *ctx, int reg_num)
{
    if (!ctx->cfg_ptr->ext_zfinx) {
        return cpu_fpr[reg_num];
    }

    if (reg_num == 0) {
        return tcg_temp_new_i64();
    }

    switch (get_xl(ctx)) {
    case MXL_RV32:
        return tcg_temp_new_i64();
#ifdef TARGET_RISCV64
    case MXL_RV64:
        /*
         * PLAN 04 §2.3: "a GPR write to `x4` (`tp`) emitted by the
         * translator at S/M privilege": a watched write is set through a
         * temporary (tp_watched())
         */
        return tp_watched(ctx, reg_num) ? tcg_temp_new_i64() :
                                          cpu_gpr[reg_num];
#endif
    default:
        g_assert_not_reached();
    }
}

/* assume it is nanboxing (for normal) or sign-extended (for zfinx) */
static void gen_set_fpr_hs(DisasContext *ctx, int reg_num, TCGv_i64 t)
{
    /*
     * PLAN 04 §2.1: "every register the instruction may read and may write,
     * from the decode rule"
     */
    TCGv tp_was;

    facts_fpr(ctx, reg_num, false, true);
    if (!ctx->cfg_ptr->ext_zfinx) {
        tcg_gen_mov_i64(cpu_fpr[reg_num], t);
        return;
    }
    tp_was = tp_watch(ctx, reg_num);
    if (reg_num != 0) {
        switch (get_xl(ctx)) {
        case MXL_RV32:
#ifdef TARGET_RISCV32
            tcg_gen_extrl_i64_i32(cpu_gpr[reg_num], t);
            break;
#else
        /* fall through */
        case MXL_RV64:
            tcg_gen_mov_i64(cpu_gpr[reg_num], t);
            break;
#endif
        default:
            g_assert_not_reached();
        }
    }
    tp_written(tp_was);
}

static void gen_set_fpr_d(DisasContext *ctx, int reg_num, TCGv_i64 t)
{
    TCGv tp_was;

    /*
     * PLAN 04 §2.1: "every register the instruction may read and may write,
     * from the decode rule"
     */
    facts_fpr(ctx, reg_num, true, true);
    if (!ctx->cfg_ptr->ext_zfinx) {
        tcg_gen_mov_i64(cpu_fpr[reg_num], t);
        return;
    }

    tp_was = tp_watch(ctx, reg_num);
    if (reg_num != 0) {
        switch (get_xl(ctx)) {
        case MXL_RV32:
#ifdef TARGET_RISCV32
            tcg_gen_extr_i64_i32(cpu_gpr[reg_num], cpu_gpr[reg_num + 1], t);
            break;
#else
            tcg_gen_ext32s_i64(cpu_gpr[reg_num], t);
            tcg_gen_sari_i64(cpu_gpr[reg_num + 1], t, 32);
            break;
        case MXL_RV64:
            tcg_gen_mov_i64(cpu_gpr[reg_num], t);
            break;
#endif
        default:
            g_assert_not_reached();
        }
    }
    tp_written(tp_was);
}

#ifndef CONFIG_USER_ONLY
/*
 * Direct calls
 * - jal x1;
 * - jal x5;
 * - c.jal.
 * - cm.jalt.
 *
 * Direct jumps
 * - jal x0;
 * - c.j;
 * - cm.jt.
 *
 * Other direct jumps
 * - jal rd where rd != x1 and rd != x5 and rd != x0;
 */
static void gen_ctr_jal(DisasContext *ctx, int rd, target_ulong imm)
{
    TCGv dest = tcg_temp_new();
    TCGv src = tcg_temp_new();
    TCGv type;

    /*
     * If rd is x1 or x5 link registers, treat this as direct call otherwise
     * its a direct jump.
     */
    if (rd == 1 || rd == 5) {
        type = tcg_constant_tl(CTRDATA_TYPE_DIRECT_CALL);
    } else if (rd == 0) {
        type = tcg_constant_tl(CTRDATA_TYPE_DIRECT_JUMP);
    } else {
        type = tcg_constant_tl(CTRDATA_TYPE_OTHER_DIRECT_JUMP);
    }

    gen_pc_plus_diff(dest, ctx, imm);
    gen_pc_plus_diff(src, ctx, 0);
    gen_helper_ctr_add_entry(tcg_env, src, dest, type);
}
#endif

/*
 * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the target the
 * translator computed for its own block chaining (03 P1)."
 */
static void gen_jal(DisasContext *ctx, int rd, target_ulong imm)
{
    TCGv succ_pc = dest_gpr(ctx, rd);

    insn_facts_branch(tcg_ctx->insn_facts, KIND_DIRECT, rd ? FLAG_CALL : 0,
                      ctx->base.pc_next + imm, true);
    facts_imm(imm, -1, false);

    /* check misaligned: */
    if (!riscv_cpu_allow_16bit_insn(ctx->cfg_ptr,
                                    ctx->priv_ver,
                                    ctx->misa_ext)) {
        if ((imm & 0x3) != 0) {
            TCGv target_pc = tcg_temp_new();
            gen_pc_plus_diff(target_pc, ctx, imm);
            gen_exception_inst_addr_mis(ctx, target_pc);
            return;
        }
    }

#ifndef CONFIG_USER_ONLY
    if (ctx->cfg_ptr->ext_smctr || ctx->cfg_ptr->ext_ssctr) {
        gen_ctr_jal(ctx, rd, imm);
    }
#endif

    gen_pc_plus_diff(succ_pc, ctx, ctx->cur_insn_len);
    gen_set_gpr(ctx, rd, succ_pc);
    /* stated with the write: a jal whose target is misaligned writes no rd */
    facts_link_pc(rd);

    gen_goto_tb(ctx, 0, imm); /* must use this for safety */
    ctx->base.is_jmp = DISAS_NORETURN;
}

/* Compute a canonical address from a register plus offset. */
static TCGv get_address(DisasContext *ctx, int rs1, int imm)
{
    TCGv addr = tcg_temp_new();
    TCGv src1 = get_gpr(ctx, rs1, EXT_NONE);

    tcg_gen_addi_tl(addr, src1, imm);
    if (ctx->addr_signed) {
        tcg_gen_sextract_tl(addr, addr, 0, ctx->addr_xl);
    } else {
        tcg_gen_extract_tl(addr, addr, 0, ctx->addr_xl);
    }

    return addr;
}

/*
 * The one callback of an operation by address, at the address it names: rs1
 * plus @imm.  The ops that compute it are emitted for a plugin only.
 * PLAN 04 §2.2: "Address-only operations fire one callback with `size = 0`
 * at the synthesized address"
 */
static G_GNUC_UNUSED void facts_address_only(DisasContext *ctx, int rs1,
                                             int imm)
{
    if (ctx->base.plugin_enabled) {
        TCGv_i64 addr = tcg_temp_new_i64();

        tcg_gen_extu_tl_i64(addr, get_address(ctx, rs1, imm));
        plugin_gen_address_only(addr, ctx->mem_idx, false);
    }
}

/*
 * The block a cbo.zero has zeroed, the one of @bytes that holds @addr: its
 * helper zeroes it through a host pointer, which reports nothing, or a
 * byte at a time, each byte a store to a plugin, and it is stated whole
 * once the helper has.  The ops are emitted for a plugin only.
 * PLAN 02 §1.2: "A block zero (DC ZVA, CBO.ZERO) is one block-sized store."
 */
static G_GNUC_UNUSED void facts_block_store(DisasContext *ctx, TCGv addr,
                                            unsigned int bytes)
{
    if (ctx->base.plugin_enabled) {
        TCGv_i64 block = tcg_temp_new_i64();

        tcg_gen_extu_tl_i64(block, addr);
        tcg_gen_andi_i64(block, block, -(int64_t)bytes);
        plugin_gen_access(block, tcg_constant_i32(bytes), ctx->mem_idx, true,
                          true);
    }
}

/*
 * The store a store-conditional made, of @val at @addr, unless @failed.  The
 * compare-and-swap that carries the instruction out is the emulator's: it
 * reads the word, and where the swap fails one translation writes the word
 * back and the other reports a store it did not make.  The ops are emitted
 * for a plugin only.
 * PLAN 02 §1.5: "A store-exclusive that fails writes its status and performs
 * no store."
 */
static void facts_store_unless(DisasContext *ctx, TCGv failed, TCGv addr,
                               TCGv val, MemOp mop)
{
    if (ctx->base.plugin_enabled) {
        TCGv_i64 f = tcg_temp_new_i64();
        TCGv_i64 a = tcg_temp_new_i64();
        TCGv_i64 v = tcg_temp_new_i64();

        tcg_gen_extu_tl_i64(f, failed);
        tcg_gen_extu_tl_i64(a, addr);
        tcg_gen_extu_tl_i64(v, val);
        plugin_gen_store_unless(f, a, v, make_memop_idx(mop, ctx->mem_idx));
    }
}

/* Compute a canonical address from a register plus reg offset. */
static TCGv get_address_indexed(DisasContext *ctx, int rs1, TCGv offs)
{
    TCGv addr = tcg_temp_new();
    TCGv src1 = get_gpr(ctx, rs1, EXT_NONE);

    tcg_gen_add_tl(addr, src1, offs);
    if (ctx->addr_signed) {
        tcg_gen_sextract_tl(addr, addr, 0, ctx->addr_xl);
    } else {
        tcg_gen_extract_tl(addr, addr, 0, ctx->addr_xl);
    }

    return addr;
}

#ifndef CONFIG_USER_ONLY
/*
 * We will have already diagnosed disabled state,
 * and need to turn initial/clean into dirty.
 */
static void mark_fs_dirty(DisasContext *ctx)
{
    TCGv tmp;

    if (!has_ext(ctx, RVF)) {
        return;
    }

    if (ctx->mstatus_fs != EXT_STATUS_DIRTY) {
        /* Remember the state change for the rest of the TB. */
        ctx->mstatus_fs = EXT_STATUS_DIRTY;

        tmp = tcg_temp_new();
        tcg_gen_ld_tl(tmp, tcg_env, offsetof(CPURISCVState, mstatus));
        tcg_gen_ori_tl(tmp, tmp, MSTATUS_FS);
        tcg_gen_st_tl(tmp, tcg_env, offsetof(CPURISCVState, mstatus));

        if (ctx->virt_enabled) {
            tcg_gen_ld_tl(tmp, tcg_env, offsetof(CPURISCVState, mstatus_hs));
            tcg_gen_ori_tl(tmp, tmp, MSTATUS_FS);
            tcg_gen_st_tl(tmp, tcg_env, offsetof(CPURISCVState, mstatus_hs));
        }
    }
}
#else
static inline void mark_fs_dirty(DisasContext *ctx) { }
#endif

#ifndef CONFIG_USER_ONLY
/*
 * We will have already diagnosed disabled state,
 * and need to turn initial/clean into dirty.
 */
static void mark_vs_dirty(DisasContext *ctx)
{
    TCGv tmp;

    if (ctx->mstatus_vs != EXT_STATUS_DIRTY) {
        /* Remember the state change for the rest of the TB.  */
        ctx->mstatus_vs = EXT_STATUS_DIRTY;

        tmp = tcg_temp_new();
        tcg_gen_ld_tl(tmp, tcg_env, offsetof(CPURISCVState, mstatus));
        tcg_gen_ori_tl(tmp, tmp, MSTATUS_VS);
        tcg_gen_st_tl(tmp, tcg_env, offsetof(CPURISCVState, mstatus));

        if (ctx->virt_enabled) {
            tcg_gen_ld_tl(tmp, tcg_env, offsetof(CPURISCVState, mstatus_hs));
            tcg_gen_ori_tl(tmp, tmp, MSTATUS_VS);
            tcg_gen_st_tl(tmp, tcg_env, offsetof(CPURISCVState, mstatus_hs));
        }
    }
}
#else
static inline void mark_vs_dirty(DisasContext *ctx) { }
#endif

/*
 * The vector operands of the instruction being translated, kept in the
 * collector's scratch from the checks that consume the register fields to
 * where QEMU finishes the instruction and its scalar operands are stated.
 *
 * A block's facts are stated by whichever translation of its bytes comes
 * first and serve every later one, whatever vtype it runs under, so nothing
 * stated here depends on vtype.  An operand is every register its group can
 * have under some vtype the encoding is legal for, each register an operand
 * of its own; a memory position is every access the instruction can make;
 * and the execution reports which registers and lanes took part.
 * PLAN 02 §1.1: "every register it may read and every register it may write,
 * whether or not this execution used it"
 * PLAN 02a §1: "Static facts list what MAY occur (registers, dependencies)"
 */
typedef enum FactsVKind {
    FACTS_V_GROUP,      /* a group of EMUL = LMUL << rel, elements SEW << rel */
    FACTS_V_EEW,        /* a group whose element width the encoding fixes */
    FACTS_V_MASK,       /* one register, read or written as a mask */
    FACTS_V_ELEM,       /* element 0 of one register */
    FACTS_V_WHOLE,      /* whole registers, as many as the encoding says */
} FactsVKind;

typedef struct FactsVOp {
    uint8_t reg;
    uint8_t kind;       /* FactsVKind */
    int8_t rel;         /* GROUP, ELEM: log2 of the element's width over SEW */
    uint8_t eew;        /* EEW, WHOLE: log2 of an element's bytes */
    uint8_t nf;         /* GROUP, EEW: fields, a group each; WHOLE: registers */
    bool read, write;
    bool always;        /* ELEM: read whatever vl and vstart are */
    uint8_t members;    /* the registers it names: the most any vtype gives */
    uint8_t lanes;      /* the lanes one of them holds: the most, up to 64 */
} FactsVOp;

typedef struct FactsVec {
    bool collected;     /* a site collected, if only that there is nothing */
    bool stated;
    bool dst_read;      /* the destination's old value is an operand */
    bool imm;           /* an immediate is an operand of every element */
    bool memory;        /* op[0] is loaded or stored; op[1], if any, indexes */
    bool masked;        /* memory: v0 decides which elements move */
    bool v0;            /* the decode rule's implicit row stated v0 */
    bool select;        /* that v0 is an operand: every element takes part */
    bool merge;         /* and chooses, an element at a time, what is read */
    bool has_stride;
    bool across;        /* a result element depends on others than its own */
    bool slid_in;       /* the scalar operand is element 0's alone */
    uint8_t egs;        /* the elements a cipher computes together, or 0 */
    uint8_t sews;       /* and the element widths it is defined for */
    const uint16_t *takes;  /* and those of each operand an element takes */
    uint8_t dst_kind;   /* op[0] is written within a bound (facts_vbound): */
    uint8_t dst_bound;  /* how, and what bounds it as the lane rule says it */
    uint8_t dst_kept;   /* the registers of it that keep elements, at most */
    uint8_t dst_spared; /* and those that keep every one under any vtype */
    uint8_t src_kind;   /* op[1] is permuted (facts_vsource): how, */
    uint8_t src_bound;  /* and what says which of its elements are read */
    uint8_t base, stride;       /* memory: the GPRs of the address */
    uint8_t n;
    uint16_t vlmax;     /* the most elements any vtype gives a group */
    FactsVOp op[4];
} FactsVec;

static FactsVec *facts_vec(void)
{
    FactsVec *v = insn_facts_scratch(tcg_ctx->insn_facts, sizeof(FactsVec));

    if (v) {
        v->collected = true;
    }
    return v;
}

/*
 * One vector operand of the instruction, kept in the order its site names
 * them.
 * PLAN 04 §2.1: "every register the instruction may read and may write"
 */
static void facts_vop(int reg, FactsVKind kind, int rel, int eew, int nf,
                      bool write)
{
    FactsVec *v = facts_vec();

    if (!v) {
        return;
    }
    g_assert(v->n < ARRAY_SIZE(v->op));
    v->op[v->n++] = (FactsVOp) {
        .reg = reg, .kind = kind, .rel = rel, .eew = eew, .nf = nf,
        .read = !write, .write = write,
    };
}

static void facts_vgroup(int reg, int rel, bool write)
{
    facts_vop(reg, FACTS_V_GROUP, rel, 0, 1, write);
}

static void facts_vmask(int reg, bool write)
{
    facts_vop(reg, FACTS_V_MASK, 0, 0, 1, write);
}

/*
 * Element 0 of a register, 2^@rel times as wide as SEW.
 * PLAN 04 §2.1: "every register the instruction may read and may write"
 */
static void facts_velem(int reg, int rel, bool write)
{
    facts_vop(reg, FACTS_V_ELEM, rel, 0, 1, write);
}

/*
 * Element 0 as a move to a scalar reads it: whatever vl and vstart are.
 * PLAN 02 §1.3: "the opcode kind only says where to read them"
 */
static void facts_velem_always(int reg)
{
    FactsVec *v = facts_vec();

    facts_velem(reg, 0, false);
    if (v) {
        v->op[v->n - 1].always = true;
    }
}

static void facts_vwhole(int reg, int n, bool write)
{
    facts_vop(reg, FACTS_V_WHOLE, 0, 0, n, write);
}

/*
 * The operands of one of QEMU's vext_check_<shape> forms, a letter each as
 * QEMU's names have them: the destination, then vs2, then vs1; 's' is a group
 * of EMUL = LMUL, 'd' one of twice that, 'm' a mask register.
 * PLAN 04 §2.1: "the register fields of the encoding (decodetree arguments
 * on AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on x86)"
 */
static void facts_vshape(const char *shape, int vd, int vs2, int vs1)
{
    const int reg[] = { vd, vs2, vs1 };

    for (int i = 0; shape[i]; i++) {
        if (shape[i] == 'm') {
            facts_vmask(reg[i], i == 0);
        } else {
            facts_vgroup(reg[i], shape[i] == 'd', i == 0);
        }
    }
}

/* The instruction has no vector operand (vsetvl and its forms). */
static void facts_vnone(void)
{
    facts_vec();
}

/*
 * A result element depends on more than the same element of each source, and
 * nothing the encoding holds says on which: the prefix of a mask.
 */
static void facts_vacross(void)
{
    FactsVec *v = facts_vec();

    if (v) {
        v->across = true;
    }
}

/*
 * A cipher or hash round works on groups of @egs elements, each of them
 * computed from every element of its group in each operand.  It is defined
 * for the element widths of @sews, a set of MO_32 and MO_64.  Where an
 * element takes only some of a group, @takes says which: for each operand,
 * in the order they were stated, the elements that element e of the result
 * takes are the bits of the e-th four.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void facts_vegroup(int egs, int sews, const uint16_t *takes)
{
    FactsVec *v = facts_vec();

    if (v) {
        v->egs = egs;
        v->sews = sews;
        v->takes = takes;
    }
}

/*
 * The destination is not written at every active element.  A slide up writes
 * from the element its offset names (@kind VLANE_FROM; @bound the GPR that
 * holds the offset, or 32 + the offset the encoding holds); a compress writes
 * as many elements as its selector, the mask register @bound, has bits set
 * (VLANE_COUNT).  The lanes are read from them when the instruction executes.
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 */
static void facts_vbound(VLaneKind kind, int bound)
{
    FactsVec *v = facts_vec();

    if (v) {
        v->dst_kind = kind;
        v->dst_bound = bound;
    }
}

/*
 * The instruction permutes a group, its second operand, and which element of
 * it each element of the result is, @kind says.  A slide down reads the
 * element its offset above each one it writes (VLANE_ABOVE) and a slide up
 * the one below (VLANE_BELOW); @bound is the GPR that holds the offset, or
 * 32 + the offset the encoding holds or the form fixes.  A slide down by one
 * element takes its last element from a scalar (VLANE_NEXT).  A gather by a
 * scalar index reads the one element the index names (VLANE_AT), by a
 * vector of them any (VLANE_ANY).  A compress reads the elements a selector
 * selects, the mask register @bound (VLANE_COUNT).
 * PLAN 02 §1.3: "Each element access is recorded with the register lane it
 * fills or drains."
 */
static void facts_vsource(VLaneKind kind, int bound)
{
    FactsVec *v = facts_vec();

    if (v) {
        v->src_kind = kind;
        v->src_bound = bound;
    }
}

/* The scalar operand is slid into element 0, and no other is made of it. */
static void facts_vslid_in(void)
{
    FactsVec *v = facts_vec();

    if (v) {
        v->slid_in = true;
    }
}

/*
 * The destination's old value is an operand: the addend of a multiply-add,
 * the state a cipher round works on.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 */
static void facts_vdst_read(void)
{
    FactsVec *v = facts_vec();

    if (v) {
        v->dst_read = true;
    }
}

/*
 * The immediate of a vector instruction is an operand as vs1 or rs1 is in
 * the forms that take one: every register of the destination depends on it,
 * and vxsat where the form saturates.
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
static void facts_vimm(target_long imm)
{
    FactsVec *v = facts_vec();

    facts_imm(imm, -1, false);
    if (v) {
        v->imm = true;
    }
}

/*
 * The v0 a carry or a merge names where its vm bit is clear is an operand,
 * not a mask: no element is left out for it.
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 */
static void facts_vselect(void)
{
    FactsVec *v = facts_vec();

    if (v) {
        v->select = true;
    }
}

/*
 * The v0 a merge names chooses between its operands, element by element:
 * vs2 is read where its bit is clear, and vs1, where the form has one,
 * where it is set.
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 */
static void facts_vmerge(void)
{
    FactsVec *v = facts_vec();

    if (v) {
        v->select = v->merge = true;
    }
}

/*
 * A vector load or store: the data operand was collected first and the index
 * operand, if there is one, second.  @rs2 is the stride's GPR, or negative.
 */
static void facts_vmem(bool masked, int rs1, int rs2)
{
    FactsVec *v = facts_vec();

    if (v) {
        v->memory = true;
        v->masked = masked;
        v->base = rs1;
        v->has_stride = rs2 >= 0;
        v->stride = MAX(rs2, 0);
    }
}

/* log2 of group @op's EMUL under a vtype of SEW 2^@sew bytes, LMUL 2^@lmul. */
static int facts_vemul(const FactsVOp *op, int sew, int lmul)
{
    return op->kind == FACTS_V_EEW ? lmul + op->eew - sew : lmul + op->rel;
}

/*
 * Whether the destination, of the fields of group @dst, may lie where it does
 * beside source @src under a vtype.  It may be the registers of a group of
 * its own EMUL, the first of one whose elements are wider, and the last of
 * the destination where its own elements are the wider and the source fills a
 * register; a mask, the one element group of a cipher's .vs form, what a
 * gather reads and what a segment load is indexed by it may not overlap.
 * PLAN 02a §1: "Static facts list what MAY occur (registers, dependencies)"
 */
static bool facts_vclear(const FactsVec *v, const FactsVOp *dst,
                         const FactsVOp *src, int sew, int lmul)
{
    bool group = src->kind == FACTS_V_GROUP || src->kind == FACTS_V_EEW;
    bool mask = dst->kind == FACTS_V_MASK;
    bool apart = v->src_kind == VLANE_ANY || dst->nf > 1;
    int from = group ? facts_vemul(src, sew, lmul) : 0;
    int to = mask ? 0 : facts_vemul(dst, sew, lmul);
    int n_src = 1 << MAX(from, 0), n_dst = 1 << MAX(to, 0);

    if (src->kind == FACTS_V_ELEM || (mask && !group)) {
        return true;
    }
    for (int f = 0; f < dst->nf; f++) {
        int at = dst->reg + f * n_dst;

        if (at + n_dst <= src->reg || src->reg + n_src <= at) {
            continue;
        }
        if (!group || apart ||
            (mask || to <= from ? at != src->reg :
             from < 0 || at + n_dst != src->reg + n_src)) {
            return false;
        }
    }
    return true;
}

/*
 * Whether no register is read as elements of two widths under a vtype, a
 * mask's being one bit: the V specification's section 5.2, which QEMU's
 * checks keep to.  The destination is among the operands read where its old
 * value is one.  A source over v0 as the mask is over it under every vtype,
 * and rules none out.
 * PLAN 02a §1: "Static facts list what MAY occur (registers, dependencies)"
 */
static bool facts_vwidths(const FactsVec *v, int sew, int lmul)
{
    int first[ARRAY_SIZE(v->op)], end[ARRAY_SIZE(v->op)];
    int width[ARRAY_SIZE(v->op)];

    for (int i = v->op[0].write && !v->dst_read ? 1 : 0; i < v->n; i++) {
        const FactsVOp *op = &v->op[i];
        bool group = op->kind == FACTS_V_GROUP || op->kind == FACTS_V_EEW;
        int emul = group ? MAX(facts_vemul(op, sew, lmul), 0) : 0;

        first[i] = op->reg;
        end[i] = op->reg + (op->nf << emul);
        width[i] = op->kind == FACTS_V_MASK ? 0 :
                   op->kind == FACTS_V_EEW ? op->eew + 3 : sew + op->rel + 3;
        for (int j = v->op[0].write && !v->dst_read ? 1 : 0; j < i; j++) {
            if (width[i] != width[j] &&
                first[i] < end[j] && first[j] < end[i]) {
                return false;
            }
        }
    }
    return true;
}

/*
 * Whether QEMU's checks let the instruction's groups have a vtype: SEW is no
 * wider than ELEN, nor than a fractional LMUL leaves of VLEN, and is one the
 * operation is defined for where its site named them; a group's EMUL
 * is 8 at most, and 1/8 at least where the encoding fixes its element width;
 * its number is a multiple of its EMUL, and its fields are within eight
 * registers ending by v31; an element widened or narrowed from SEW is between
 * a byte and ELEN; no register is read at two widths (facts_vwidths()); and
 * the destination, where it is a group or a mask, lies over a source only
 * where it may (facts_vclear()).
 */
static bool facts_vlegal(DisasContext *ctx, const FactsVec *v, int sew,
                         int lmul)
{
    int elen = ctz32(ctx->cfg_ptr->elen) - 3;

    if (sew > elen || (lmul < 0 && sew > ctz32(ctx->cfg_ptr->vlenb) + lmul) ||
        (v->sews && !(v->sews & (1 << sew)))) {
        return false;
    }
    for (int i = 0; i < v->n; i++) {
        const FactsVOp *op = &v->op[i];
        bool group = op->kind == FACTS_V_GROUP;
        int emul, regs;

        if (!group && op->kind != FACTS_V_EEW) {
            continue;
        }
        emul = facts_vemul(op, sew, lmul);
        regs = op->nf << MAX(emul, 0);
        if (emul > 3 || (!group && emul < -3) ||
            (op->reg & ((1 << MAX(emul, 0)) - 1)) ||
            regs > 8 || op->reg + regs > 32 ||
            (group && (sew + op->rel < 0 || sew + op->rel > elen))) {
            return false;
        }
    }
    /*
     * PLAN 02a §1: "every architectural register the instruction may read and
     * every one it may write"
     * A vtype that puts the destination over a source wrongly is none of its,
     * nor is one that has a register read at two widths.
     */
    if (!facts_vwidths(v, sew, lmul)) {
        return false;
    }
    if (!v->op[0].write || v->op[0].kind == FACTS_V_ELEM ||
        v->op[0].kind == FACTS_V_WHOLE) {
        return true;
    }
    for (int i = 1; i < v->n; i++) {
        if (!facts_vclear(v, &v->op[0], &v->op[i], sew, lmul)) {
            return false;
        }
    }
    return true;
}

/* The registers operand @op has under a vtype. */
static unsigned int facts_vregs(const FactsVOp *op, int sew, int lmul)
{
    switch (op->kind) {
    case FACTS_V_GROUP:
    case FACTS_V_EEW:
        return op->nf << MAX(facts_vemul(op, sew, lmul), 0);
    case FACTS_V_WHOLE:
        return op->nf;
    default:
        return 1;
    }
}

/*
 * The lanes a register of operand @op holds when SEW is 2^@sew bytes.  A
 * mask's are its bits; a load or a store moves it as bytes (@bytes), and its
 * lanes there are those.
 * PLAN 02a §1: "the element width and lane count of each vector operand, and
 * which operand each load or store position in the dependency map fills or
 * drains"
 */
static unsigned int facts_vlanes(DisasContext *ctx, const FactsVOp *op,
                                 int sew, bool bytes)
{
    unsigned int vlenb = ctx->cfg_ptr->vlenb;

    switch (op->kind) {
    case FACTS_V_GROUP:
        return MIN(vlenb >> (sew + op->rel), 64);
    case FACTS_V_MASK:
        return MIN(bytes ? vlenb : vlenb * 8, 64);
    case FACTS_V_ELEM:
        return 1;
    default:
        return MIN(vlenb >> op->eew, 64);
    }
}

/* The elements a register holds when each is 2^@eew bytes. */
static unsigned int facts_velems(DisasContext *ctx, int eew)
{
    return ctx->cfg_ptr->vlenb >> eew;
}

/* VLMAX under a vtype. */
static unsigned int facts_vmost(DisasContext *ctx, int sew, int lmul)
{
    unsigned int n = facts_velems(ctx, sew);

    return lmul < 0 ? n >> -lmul : n << lmul;
}

/*
 * The registers of the group a slide up writes that keep elements under a
 * vtype: those holding one below the offset, which may be past them all where
 * a GPR holds it.  x0 holds none, and below it there is no element.
 * PLAN 02a §1: "every architectural register the instruction may read and
 * every one it may write"
 */
static unsigned int facts_vkept(DisasContext *ctx, const FactsVec *v, int sew,
                                int lmul)
{
    unsigned int most = facts_vmost(ctx, sew, lmul), offset = v->dst_bound;

    if (v->dst_kind != VLANE_FROM || !offset) {
        return 0;
    }
    return DIV_ROUND_UP(offset < 32 ? most : MIN(offset - 32, most),
                        facts_velems(ctx, sew));
}

/* And those whose every element is below it, which only a constant says. */
static unsigned int facts_vspared(DisasContext *ctx, const FactsVec *v, int sew)
{
    if (v->dst_kind != VLANE_FROM || v->dst_bound < 32) {
        return 0;
    }
    return (v->dst_bound - 32) / facts_velems(ctx, sew);
}

/*
 * What the operands come to over every vtype the instruction is legal under:
 * the registers an operand names and the lanes one of them holds are the most
 * any vtype gives, and so are the registers a slide up keeps elements of and
 * the number of elements, which is the most accesses a field of a load or
 * store makes.  QEMU accepted the encoding under its own vtype, so there is
 * one.
 */
static void facts_vextents(DisasContext *ctx, FactsVec *v)
{
    v->dst_spared = UINT8_MAX;
    for (int sew = 0; sew <= 3; sew++) {
        for (int lmul = -3; lmul <= 3; lmul++) {
            if (!facts_vlegal(ctx, v, sew, lmul)) {
                continue;
            }
            v->vlmax = MAX(v->vlmax, facts_vmost(ctx, sew, lmul));
            v->dst_kept = MAX(v->dst_kept, facts_vkept(ctx, v, sew, lmul));
            v->dst_spared = MIN(v->dst_spared, facts_vspared(ctx, v, sew));
            for (int i = 0; i < v->n; i++) {
                FactsVOp *op = &v->op[i];

                op->members = MAX(op->members, facts_vregs(op, sew, lmul));
                op->lanes = MAX(op->lanes,
                                facts_vlanes(ctx, op, sew, v->memory));
            }
        }
    }
    g_assert(v->vlmax);
}

/*
 * Register @m of a destination keeps part of its old value whatever vtype
 * says, and so reads it: a mask register, its bits past vl, and those of the
 * group a slide up writes that hold elements below the offset.  What a group
 * keeps under a tail- or mask-undisturbed vtype is not stated.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 * PLAN 01 §3.10: "FPSR/`fflags` accumulation, RVV `vstart`/tail-undisturbed"
 */
static bool facts_vkeeps(const FactsVec *v, const FactsVOp *op, unsigned int m)
{
    return op->write && (op->kind == FACTS_V_MASK || m < v->dst_kept);
}

static bool facts_vreads(const FactsVec *v, const FactsVOp *op, unsigned int m)
{
    return op->read || (op->write && v->dst_read) || facts_vkeeps(v, op, m);
}

static unsigned int facts_vindex(const FactsVOp *op, unsigned int m, bool write)
{
    return insn_facts_index(tcg_ctx->insn_facts, write, REG_ROLE_VEC,
                            op->reg + m);
}

static void facts_vstate_operands(const FactsVec *v)
{
    for (int i = 0; i < v->n; i++) {
        const FactsVOp *op = &v->op[i];

        for (unsigned int m = 0; m < op->members; m++) {
            if (facts_vreads(v, op, m)) {
                facts_reg(REG_ROLE_VEC, op->reg + m, false);
            }
            if (op->write) {
                facts_reg(REG_ROLE_VEC, op->reg + m, true);
            }
        }
    }
}

/*
 * The sources stated before the vector operands were: the configuration, v0
 * of a masked form, the rounding mode, the scalar operand.  Every result
 * depends on them, but for the base and the stride of a load, which its
 * positions' addresses depend on and its data does not, and for vxsat, which
 * a form that saturates adds to: what it held reaches itself alone.
 * PLAN 02 §1.3: "A vector instruction reads the vector configuration
 * (`vl`/`vtype`, `ZCR`/`FFR`) that decides how many elements it processes"
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 */
static InsnFactsMask facts_vcommon(const FactsVec *v)
{
    unsigned int n = insn_facts_count(tcg_ctx->insn_facts, false);
    InsnFactsMask set = {}, apart = {};

    if (v->memory) {
        facts_src(&apart, REG_ROLE_GPR, v->base);
        if (v->has_stride) {
            facts_src(&apart, REG_ROLE_GPR, v->stride);
        }
    }
    if (insn_facts_stated(tcg_ctx->insn_facts, false, REG_ROLE_SYS,
                          INSN_FACTS_REG_vxsat)) {
        facts_src(&apart, REG_ROLE_SYS, INSN_FACTS_REG_vxsat);
    }
    for (unsigned int i = 0; i < n; i++) {
        if (!insn_facts_mask_test(&apart, i)) {
            insn_facts_mask_set(&set, i);
        }
    }
    return set;
}

/*
 * Turn the span @lo to @hi of the result's elements into the span of the
 * elements of the group permuted that they are taken from.  An offset or an
 * index the encoding holds, or x0 does, gives them exactly; one another
 * register holds gives the side of the result's own they are on, as it does
 * for a compress, which packs the elements it selects downwards.
 */
static void facts_vpermuted(const FactsVec *v, int *lo, int *hi)
{
    bool known = v->src_bound == 0 || v->src_bound >= 32;
    int by = v->src_bound ? v->src_bound - 32 : 0;

    switch (v->src_kind) {
    case VLANE_ABOVE:
        *lo += known ? by : 0;
        *hi = known ? *hi + by : INT_MAX;
        break;
    case VLANE_BELOW:
        *lo = known ? *lo - by : 0;
        *hi -= known ? by : 0;
        break;
    case VLANE_NEXT:
        *lo += 1;
        *hi += 1;
        break;
    case VLANE_AT:
        *lo = known ? by : 0;
        *hi = known ? by : INT_MAX;
        break;
    case VLANE_COUNT:
        *hi = INT_MAX;
        break;
    default:
        *lo = 0;
        *hi = INT_MAX;
        break;
    }
}

/*
 * The elements of its group in operand @k that element @e of a group a
 * cipher computes together takes, a bit each.
 */
static unsigned int facts_vegroup_takes(const FactsVec *v, int k, int e)
{
    return v->takes ? extract32(v->takes[k], 4 * e, 4) : (1u << v->egs) - 1;
}

/*
 * The registers of source operand @k, a bit each, that the elements @lo to
 * @hi of a cipher's result are computed from where the source holds @held
 * elements to a register.
 */
static unsigned int facts_vciphered(const FactsVec *v, int k, int lo, int hi,
                                    int held)
{
    unsigned int regs = 0;

    for (int i = lo; i <= hi; i++) {
        unsigned int from = facts_vegroup_takes(v, k, i % v->egs);

        for (int e = 0; e < v->egs; e++) {
            regs |= (from >> e & 1) << (i - i % v->egs + e) / held;
        }
    }
    return regs;
}

/*
 * The registers of source operand @k, a bit each, that register @j of
 * destination operand @d is computed from under a vtype.  Between groups,
 * element i of the result comes of element i of the source, of the element
 * a permutation puts there, or of the group of elements a cipher computes it
 * with; the registers of a whole-register move pair one for one.  Anything
 * else (a mask register, the one element of a scalar, a reduction) takes
 * every register of the source.
 */
static unsigned int facts_vtakes(DisasContext *ctx, const FactsVec *v,
                                 const FactsVOp *d, unsigned int j, int k,
                                 int sew, int lmul)
{
    const FactsVOp *s = &v->op[k];
    unsigned int all = (1u << facts_vregs(s, sew, lmul)) - 1;
    int most = facts_vmost(ctx, sew, lmul), each, held, lo, hi;

    if (d->kind == FACTS_V_WHOLE && s->kind == FACTS_V_WHOLE) {
        return 1u << j;
    }
    if (d->kind != FACTS_V_GROUP ||
        (s->kind != FACTS_V_GROUP && s->kind != FACTS_V_EEW)) {
        return all;
    }
    each = facts_velems(ctx, sew + d->rel);
    held = facts_velems(ctx, s->kind == FACTS_V_EEW ? s->eew : sew + s->rel);
    lo = j * each;
    hi = MIN(lo + each, most) - 1;
    if (v->egs) {
        return facts_vciphered(v, k, lo, hi, held) & all;
    }
    if (k == 1 && v->src_kind) {
        facts_vpermuted(v, &lo, &hi);
    }
    lo = MAX(lo, 0);
    hi = MIN(hi, most - 1);
    return lo > hi ? 0 : MAKE_64BIT_MASK(lo / held, hi / held - lo / held + 1);
}

/*
 * Add to @set the registers of source operand @k that register @j of
 * destination operand @d may be computed from: those it is under any vtype
 * the instruction is legal for.
 * PLAN 02a §1: "A dependency the architecture defines between a destination
 * and a source is stated with them where the implementation does not exhibit
 * it."
 * PLAN 02a §1: "Static facts list what MAY occur (registers, dependencies)"
 */
static void facts_vfeeds(DisasContext *ctx, const FactsVec *v,
                         InsnFactsMask *set, const FactsVOp *d,
                         unsigned int j, int k)
{
    unsigned int regs = 0;

    for (int sew = 0; sew <= 3; sew++) {
        for (int lmul = -3; lmul <= 3; lmul++) {
            if (facts_vlegal(ctx, v, sew, lmul) &&
                j < facts_vregs(d, sew, lmul)) {
                regs |= facts_vtakes(ctx, v, d, j, k, sew, lmul);
            }
        }
    }
    for (; regs; regs &= regs - 1) {
        insn_facts_mask_set(set, facts_vindex(&v->op[k], ctz32(regs), false));
    }
}

/*
 * Of the sources @common to every element, those of register @j's: the scalar
 * a slide by one brings in is element 0 alone, and v0 decides nothing of a
 * register that a slide up keeps whole.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static InsnFactsMask facts_vshared(const FactsVec *v, unsigned int j,
                                   const InsnFactsMask *common)
{
    unsigned int n = insn_facts_count(tcg_ctx->insn_facts, false);
    InsnFactsMask set = {};

    for (unsigned int i = 0; i < n; i++) {
        RegRole role = insn_facts_operand(tcg_ctx->insn_facts, false, i)->role;
        bool scalar = role == REG_ROLE_GPR || role == REG_ROLE_FPR;

        if (insn_facts_mask_test(common, i) &&
            !(v->slid_in && scalar && j > 0) &&
            !(role == REG_ROLE_VEC && j < v->dst_spared)) {
            insn_facts_mask_set(&set, i);
        }
    }
    return set;
}

/*
 * What each vector register written is made of: the sources of every element,
 * the registers of each source operand it is computed from, and of what the
 * destination keeps its own old value alone.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void facts_vstate_deps(DisasContext *ctx, const FactsVec *v,
                              const InsnFactsMask *common)
{
    for (int i = 0; i < v->n; i++) {
        const FactsVOp *d = &v->op[i];

        for (unsigned int j = 0; d->write && j < d->members; j++) {
            InsnFactsMask set = facts_vshared(v, j, common);

            for (int k = 0; k < v->n; k++) {
                if (k == i && facts_vkeeps(v, d, j)) {
                    insn_facts_mask_set(&set, facts_vindex(d, j, false));
                } else if (facts_vreads(v, &v->op[k], j)) {
                    facts_vfeeds(ctx, v, &set, d, j, k);
                }
            }
            insn_facts_dep(tcg_ctx->insn_facts, facts_vindex(d, j, true),
                           &set, NULL);
        }
    }
}

/*
 * The first @n destinations, stated before the vector operands were, are no
 * vector registers: the scalar of vmv.x.s or vcpop, vl as a fault-only-first
 * load trims it, vxsat, the dirty mark.  With the vector registers'
 * dependencies stated, each keeps what a destination has where nothing is
 * stated: it depends on every source.  The dirty mark does not: its row of
 * the implicit table states it a constant, and that holds over this.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void facts_vstate_scalars(unsigned int n)
{
    unsigned int n_src = insn_facts_count(tcg_ctx->insn_facts, false);
    InsnFactsMask all = {};

    for (unsigned int i = 0; i < n_src; i++) {
        insn_facts_mask_set(&all, i);
    }
    for (unsigned int d = 0; d < n; d++) {
        insn_facts_dep(tcg_ctx->insn_facts, d, &all, NULL);
    }
}

/*
 * The most accesses a vector load or store performs: one for each element of
 * each field, a byte of mask for every eight elements, every element of the
 * registers a whole-register form names.
 * PLAN 03 §P1: "the memory positions the instruction may fill: stated by the
 * decode rule"
 */
static unsigned int facts_vpositions(DisasContext *ctx, const FactsVec *v)
{
    const FactsVOp *data = &v->op[0];

    switch (data->kind) {
    case FACTS_V_MASK:
        return facts_velems(ctx, 0);
    case FACTS_V_WHOLE:
        return data->nf * facts_velems(ctx, data->eew);
    default:
        return data->nf * v->vlmax;
    }
}

/*
 * Whether the access at position @k may move an element of register @r of
 * the data operand.  The accesses run element by element, a field at a time:
 * the access is of field k % nf and is the (k / nf)th element that moves,
 * which is that element itself or, where v0 masks earlier ones off, a later
 * one.  Under a vtype that gives the operand an EMUL of 2^j a field is 2^j
 * registers and element i lies in the (i / elements per register)th of them;
 * it may under any vtype the instruction is legal for.
 * PLAN 02a §1: "Static facts list what MAY occur (registers, dependencies)"
 */
static bool facts_vmay(DisasContext *ctx, const FactsVec *v, unsigned int r,
                       unsigned int k)
{
    const FactsVOp *data = &v->op[0];
    unsigned int field = k % data->nf, rank = k / data->nf;

    if (data->kind == FACTS_V_MASK) {
        return true;
    }
    if (data->kind == FACTS_V_WHOLE) {
        return k / facts_velems(ctx, data->eew) == r;
    }
    for (int sew = 0; sew <= 3; sew++) {
        for (int lmul = -3; lmul <= 3; lmul++) {
            int j = MAX(facts_vemul(data, sew, lmul), 0);
            int e = data->kind == FACTS_V_GROUP ? sew : data->eew;
            unsigned int at = r & ((1u << j) - 1);
            unsigned int first = rank / facts_velems(ctx, e);

            if (facts_vlegal(ctx, v, sew, lmul) && r >> j == field &&
                (v->masked ? at >= first : at == first)) {
                return true;
            }
        }
    }
    return false;
}

/*
 * Add to @addr the registers of the index operand that the address of
 * position @k may depend on: the one holding the index of the element the
 * access moves.
 */
static void facts_vindexed(DisasContext *ctx, const FactsVec *v,
                           unsigned int k, InsnFactsMask *addr)
{
    const FactsVOp *index = &v->op[1];
    unsigned int first, last;

    if (v->n < 2) {
        return;
    }
    first = k / v->op[0].nf / facts_velems(ctx, index->eew);
    last = v->masked ? index->members : MIN(first + 1, index->members);
    for (unsigned int q = first; q < last; q++) {
        insn_facts_mask_set(addr, facts_vindex(index, q, false));
    }
}

/*
 * The registers of the data operand stated once more as memory moves them
 * (insn_facts_vec): those of a group.  vtype says how many registers a field
 * of it has and how many elements each holds, so which register an access
 * moves is the execution's to say.  They are stated a field's together, as
 * many to a field as any vtype gives it, the one its accesses move first
 * last: that one the field's positions name.  Whole registers and a mask
 * are moved as they are stated.
 * PLAN 02 §1.3: "Each element access is recorded with the register lane it
 * fills or drains."
 */
static unsigned int facts_vrestated(const FactsVec *v)
{
    const FactsVOp *data = &v->op[0];
    bool group = data->kind == FACTS_V_GROUP || data->kind == FACTS_V_EEW;

    return v->memory && group ? data->members : 0;
}

/*
 * The positions of a vector load or store, each with the registers its
 * address and (a store) its data may depend on, and for a load the positions
 * each destination register may be filled from.  @pos receives, for each
 * position, the operand it fills or drains: of a group, the first register
 * of its field as memory moves them (facts_vrestated); of whole registers
 * and a mask, the register its place gives it.  More positions than a
 * template holds are refused where they are stated.
 * PLAN 04 §2.1: "one load or store position the instruction performs inside a
 * helper, invisible to the op-walk"
 * PLAN 03 §P1: "pos_operand[]: load/store position → operand index"
 */
static void facts_vstate_memory(DisasContext *ctx, const FactsVec *v,
                                const InsnFactsMask *common, uint16_t *pos)
{
    const FactsVOp *data = &v->op[0];
    unsigned int n = facts_vpositions(ctx, v);
    /* SEW-wide data moves an ELEN-wide element at most */
    unsigned int width = data->kind == FACTS_V_GROUP ? ctx->cfg_ptr->elen / 8
                                                     : 1 << data->eew;
    unsigned int n_src = insn_facts_count(tcg_ctx->insn_facts, false);
    unsigned int n_regs = n_src + insn_facts_count(tcg_ctx->insn_facts, true);
    unsigned int field = facts_vrestated(v) / data->nf;
    bool load = data->write;
    InsnFactsMask base = {};

    facts_src(&base, REG_ROLE_GPR, v->base);
    if (v->has_stride) {
        facts_src(&base, REG_ROLE_GPR, v->stride);
    }
    for (unsigned int k = 0; k < n; k++) {
        InsnFactsMask addr = base, value = *common;
        unsigned int first = 0;

        facts_vindexed(ctx, v, k, &addr);
        for (unsigned int r = data->members; r-- > 0;) {
            if (facts_vmay(ctx, v, r, k)) {
                first = facts_vindex(data, r, load);
                insn_facts_mask_set(&value, first);
            }
        }
        insn_facts_helper_access(tcg_ctx->insn_facts,
                                 load ? ACCESS_LOAD : ACCESS_STORE, width,
                                 &addr, load ? NULL : &value, 0);
        pos[k] = field ? n_regs + (k % data->nf + 1) * field - 1
                       : (load ? n_src : 0) + first;
    }
    for (unsigned int r = 0; load && r < data->members; r++) {
        InsnFactsMask from = *common, loads = {};

        if (facts_vreads(v, data, r)) {
            insn_facts_mask_set(&from, facts_vindex(data, r, false));
        }
        for (unsigned int k = 0; k < n; k++) {
            if (facts_vmay(ctx, v, r, k)) {
                insn_facts_mask_set(&loads, k);
            }
        }
        insn_facts_dep(tcg_ctx->insn_facts, facts_vindex(data, r, true),
                       &from, &loads);
    }
}

/*
 * The operation is lane-parallel when it writes a vector register and lane
 * k of each one it writes is of lane k of every vector source and of no
 * other lane, whatever vtype is.  An element is at one lane of one register
 * only among groups of one EMUL, and a bit of v0 is an element of a group of
 * any number of registers: operands of two layouts, and a form v0 masks or
 * selects for, keep no lane's place under every vtype.
 * PLAN 02a §1: "the accesses that occur (02 §1.3); whether the operation
 * is lane-parallel"
 */
static bool facts_vparallel(const FactsVec *v)
{
    const FactsVOp *first = &v->op[0];
    bool parallel = !v->across && !v->src_kind && !v->egs && !v->v0;
    bool written = false;

    for (int i = 0; i < v->n; i++) {
        const FactsVOp *op = &v->op[i];

        parallel &= op->kind == first->kind && op->rel == first->rel;
        written |= op->write;
    }
    return parallel && written;
}

/*
 * A lane count is the most lanes the register can hold, 64 at most: the
 * element width, and with it the count an execution has, is vtype's unless
 * the encoding fixes it, and the width stated is 0 where it does not.  A
 * vector register the instruction names outside its operands is v0, a mask.
 * A register stated once more as memory moves it holds for memory every
 * lane it has.
 * PLAN 02a §1: "the element width and lane count of each vector operand, and
 * which operand each load or store position in the dependency map fills or
 * drains"
 */
static void facts_vstate_geometry(DisasContext *ctx, const FactsVec *v,
                                  const uint16_t *pos)
{
    unsigned int n_src = insn_facts_count(tcg_ctx->insn_facts, false);
    unsigned int n_dst = insn_facts_count(tcg_ctx->insn_facts, true);
    unsigned int again = facts_vrestated(v);
    const FactsVOp *first = &v->op[0];
    bool fixed = v->memory && first->kind != FACTS_V_GROUP;
    uint8_t lanes[2 * 255 + 8] = {};

    for (int i = 0; i < v->n; i++) {
        const FactsVOp *op = &v->op[i];

        for (unsigned int m = 0; m < op->members; m++) {
            if (facts_vreads(v, op, m)) {
                uint8_t *l = &lanes[facts_vindex(op, m, false)];

                *l = MAX(*l, op->lanes);
            }
            if (op->write) {
                uint8_t *l = &lanes[n_src + facts_vindex(op, m, true)];

                *l = MAX(*l, op->lanes);
            }
        }
    }
    for (unsigned int i = 0; i < n_src + n_dst; i++) {
        const RegRef *r = insn_facts_operand(tcg_ctx->insn_facts, i >= n_src,
                                             i < n_src ? i : i - n_src);

        if (r->role == REG_ROLE_VEC && !lanes[i]) {
            lanes[i] = MIN(ctx->cfg_ptr->vlenb * 8, 64);
        }
    }
    memset(&lanes[n_src + n_dst], first->lanes, again);
    insn_facts_vec(tcg_ctx->insn_facts, fixed ? 1 << first->eew : 0, lanes,
                   pos, facts_vparallel(v));
}

/*
 * The rule of operand @i as it is read, or as it is written: its kind, its
 * element width and its fields.  The group a slide, a gather or a compress
 * permutes is vs2, the operand collected second, and the site stated the
 * kind and what holds the offset, the index or the selector.  Where a
 * vector's data says which of its elements are read every one may be, and
 * v0, which selects destinations, selects none of them; elsewhere the
 * elements read are those the destinations v0 leaves active take, or the
 * selector selects.  A merge reads vs2 where v0 does not
 * select the other operand.  A destination written within a bound has the
 * kind and the bound its site stated.
 * PLAN 02 §1.3: "Each element access is recorded with the register lane it
 * fills or drains."
 */
static uint32_t facts_vrule(const FactsVec *v, int i, bool write)
{
    static const uint8_t kind[] = {
        [FACTS_V_GROUP] = VLANE_GROUP, [FACTS_V_EEW] = VLANE_EEW,
        [FACTS_V_MASK] = VLANE_MASK, [FACTS_V_ELEM] = VLANE_ELEM,
        [FACTS_V_WHOLE] = VLANE_WHOLE,
    };
    const FactsVOp *op = &v->op[i];
    uint32_t rule = FIELD_DP32(0, VLANE, KIND, kind[op->kind]);

    if (!write && i == 1 && v->src_kind) {
        /* read where the elements v0 leaves active take their values from */
        rule = FIELD_DP32(0, VLANE, KIND, v->src_kind);
        rule = FIELD_DP32(rule, VLANE, BOUND, v->src_bound);
        return FIELD_DP32(rule, VLANE, MASKED, v->v0 && !v->select);
    }
    if (!write && i == 1 && v->merge && op->kind == FACTS_V_GROUP) {
        return FIELD_DP32(0, VLANE, KIND, VLANE_ELSE);
    }
    if (write && i == 0 && v->dst_kind) {
        rule = FIELD_DP32(0, VLANE, KIND, v->dst_kind);
        rule = FIELD_DP32(rule, VLANE, BOUND, v->dst_bound);
    } else {
        /* a mask a load or a store moves is read and written as bytes */
        rule = FIELD_DP32(rule, VLANE, PARAM,
                          op->kind == FACTS_V_GROUP ? op->rel + 3 :
                          op->kind == FACTS_V_ELEM ? op->always :
                          op->kind == FACTS_V_MASK ? v->memory : op->eew);
        rule = FIELD_DP32(rule, VLANE, NF, MAX(op->nf, 1) - 1);
    }
    /* a merge's vs1 is read where v0 selects it, and every element written */
    return FIELD_DP32(rule, VLANE, MASKED,
                      v->v0 && (!v->select || (v->merge && !write)));
}

static bool facts_vrule_grouped(uint32_t rule)
{
    VLaneKind kind = FIELD_EX32(rule, VLANE, KIND);

    return kind == VLANE_GROUP || kind == VLANE_EEW || kind == VLANE_ANY ||
           kind >= VLANE_COUNT;
}

/* Whether a rule reads its register a bit to a lane, as a mask is read. */
static bool facts_vrule_bits(uint32_t rule)
{
    VLaneKind kind = FIELD_EX32(rule, VLANE, KIND);

    return kind == VLANE_MASK || kind == VLANE_MASK_KEEP;
}

/*
 * Give a source its rule: where the register is a source in more than one
 * way, the rule of all that is read of it.  A written mask register keeps
 * the bits it is not given, and that is a read of them; where it is read as
 * a mask as well, every bit of it is read.  A register read a bit to a lane
 * (a mask, a carry, a selector) and as elements has no one lane to count
 * in, and every bit of it is recorded: RVV reserves a register that provides
 * operands of two element widths, QEMU raises for it where it asks
 * vext_check_input_eew(), and it executes a reduction, a compare, a carry,
 * a store or a compress that names one.  A register whose element 0 a
 * reduction starts from and which is one the group it reduces could hold has
 * the group's rule, marked for that element.  A merge whose two operands
 * are one register reads it wherever it writes.  A register two groups
 * could each hold under some vtype has the rule of the group it is the lower
 * member of: groups are aligned to their size, which leaves it in the other
 * only where the two are one.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 */
static void facts_vrule_read(uint16_t *at, uint32_t rule, bool keeps)
{
    VLaneKind was = FIELD_EX32(*at, VLANE, KIND);
    bool grouped = facts_vrule_grouped(*at) && facts_vrule_grouped(rule);
    unsigned int had = FIELD_EX32(*at, VLANE, MEMBER);
    unsigned int member = FIELD_EX32(rule, VLANE, MEMBER);

    if (was == VLANE_MASK_ALL) {
        return;
    }
    if (keeps) {
        rule = FIELD_DP32(rule, VLANE, KIND, VLANE_MASK_KEEP);
    }
    if (*at && (keeps || was == VLANE_MASK_KEEP ||
                facts_vrule_bits(*at) != facts_vrule_bits(rule))) {
        rule = FIELD_DP32(0, VLANE, KIND, VLANE_MASK_ALL);
    } else if (was == VLANE_ELEM && facts_vrule_grouped(rule)) {
        rule = FIELD_DP32(rule, VLANE, FIRST, 1);
    } else if (facts_vrule_grouped(*at) &&
               FIELD_EX32(rule, VLANE, KIND) == VLANE_ELEM) {
        rule = FIELD_DP32(*at, VLANE, FIRST, 1);
    } else if (grouped && was == VLANE_ELSE && had == member) {
        rule = FIELD_DP32(rule, VLANE, MASKED, 0);
    } else if (grouped && had <= member) {
        return;
    }
    *at = rule;
}

/*
 * Where the lanes of each operand are read when the instruction executes: a
 * rule to an operand, for the hook that reads them (riscv_active_lanes).  v0
 * as the decode rule's implicit row states it is read as a mask, a bit to an
 * element, and masks the others unless the form makes it an operand.  The
 * bits a written mask register keeps are lanes of its old value only where
 * the operation is lane-parallel, and no lane written takes one of them:
 * elsewhere every source lane feeds the lanes written, which a kept bit
 * does not, nor an element a slide up keeps.  No lane is the encoding's to
 * fix: vl, vstart and v0 decide every one as the instruction executes.  A
 * register of a group stated once more as memory moves it (facts_vrestated)
 * has the group's rule as a group of one field, of which it is the register
 * its place among its field's says, the last of them the first: none of its
 * lanes takes part where the field has fewer.
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 * PLAN 02 §1.1: "with the extent written recorded; the consumer applies its
 * own merge"
 */
static void facts_vstate_lanes(const FactsVec *v)
{
    unsigned int n_src = insn_facts_count(tcg_ctx->insn_facts, false);
    unsigned int n_dst = insn_facts_count(tcg_ctx->insn_facts, true);
    unsigned int again = facts_vrestated(v);
    bool parallel = facts_vparallel(v), load = v->op[0].write;
    uint64_t fixed[2 * 255 + 8] = {};
    uint16_t rule[2 * 255 + 8] = {};

    if (v->v0) {
        rule[insn_facts_index(tcg_ctx->insn_facts, false, REG_ROLE_VEC,
                              INSN_FACTS_REG_v0)] =
            FIELD_DP32(0, VLANE, KIND, VLANE_MASK);
    }
    for (int i = 0; i < v->n; i++) {
        const FactsVOp *op = &v->op[i];
        uint32_t read = facts_vrule(v, i, false);
        uint32_t written = FIELD_DP32(facts_vrule(v, i, true), VLANE, WRITE, 1);
        bool keeps = !op->read && !v->dst_read;

        for (unsigned int m = 0; m < op->members; m++) {
            if (facts_vreads(v, op, m) && (parallel || !keeps)) {
                facts_vrule_read(&rule[facts_vindex(op, m, false)],
                                 FIELD_DP32(read, VLANE, MEMBER, m), keeps);
            }
            if (op->write) {
                rule[n_src + facts_vindex(op, m, true)] =
                    FIELD_DP32(written, VLANE, MEMBER, m);
            }
        }
    }
    for (unsigned int r = 0; r < again; r++) {
        unsigned int field = again / v->op[0].nf;
        uint32_t moved = FIELD_DP32(facts_vrule(v, 0, load), VLANE, NF, 0);

        moved = FIELD_DP32(moved, VLANE, WRITE, load);
        rule[n_src + n_dst + r] = FIELD_DP32(moved, VLANE, MEMBER,
                                             field - 1 - r % field);
    }
    plugin_gen_lanes(fixed, rule, n_src + n_dst + again);
}

/*
 * State the vector operands the checks collected, with their dependencies,
 * their memory positions and their geometry.  Called where QEMU finishes a
 * vector instruction, when its scalar operands are stated; a site that
 * reaches here having collected nothing is a translator bug.
 * PLAN 04 §2.1: "every register the instruction may read and may write, from
 * the decode rule"
 */
static void facts_vstate(DisasContext *ctx)
{
    FactsVec *v = insn_facts_scratch(tcg_ctx->insn_facts, sizeof(FactsVec));
    uint16_t pos[255] = {};
    InsnFactsMask common;
    unsigned int n_scalar;

    if (!v) {
        return;
    }
    g_assert(v->collected && !v->stated);
    v->stated = true;
    if (v->n == 0) {
        return;
    }
    /*
     * PLAN 04 §2.1: "plus the class's implicit operands from a per-target
     * table"
     * The table's row has stated v0 by now if the form is masked, and no
     * vector operand is stated yet.
     */
    v->v0 = insn_facts_stated(tcg_ctx->insn_facts, false, REG_ROLE_VEC,
                              INSN_FACTS_REG_v0);
    facts_vextents(ctx, v);
    common = facts_vcommon(v);
    n_scalar = insn_facts_count(tcg_ctx->insn_facts, true);
    facts_vstate_operands(v);
    if (v->memory) {
        facts_vstate_memory(ctx, v, &common, pos);
    } else {
        facts_vstate_deps(ctx, v, &common);
    }
    facts_vstate_scalars(n_scalar);
    /*
     * PLAN 03 §P1: "bits index src[], then load positions, then imm"
     * An immediate feeds what the instruction computes with it: every
     * register of the destination and vxsat.  The dirty mark is a constant.
     */
    if (v->imm) {
        insn_facts_imm_feeds_all(tcg_ctx->insn_facts);
    }
    facts_vstate_geometry(ctx, v, pos);
    facts_vstate_lanes(v);
}

static void finalize_rvv_inst(DisasContext *ctx)
{
    facts_vstate(ctx);
    mark_vs_dirty(ctx);
    ctx->vstart_eq_zero = true;
}

/*
 * An instruction that names one of the two reserved rounding modes raises
 * whatever the machine's state, so it is the undefined encoding, and not the
 * operation whose generation goes on behind the exception.
 * PLAN 02 §1.6: "The instruction is classified as illegal, with its length,
 * in its block's template"
 */
static void gen_set_rm(DisasContext *ctx, int rm)
{
    if (rm == 5 || rm == 6) {
        insn_facts_undefined(tcg_ctx->insn_facts);
        gen_exception_illegal(ctx);
        return;
    }
    if (ctx->frm == rm) {
        return;
    }
    ctx->frm = rm;

    if (rm == RISCV_FRM_DYN) {
        /* The helper will return only if frm valid. */
        ctx->frm_valid = true;
    }

    /* The helper may raise ILLEGAL_INSN -- record binv for unwind. */
    decode_save_opc(ctx, 0);
    gen_helper_set_rounding_mode(tcg_env, tcg_constant_i32(rm));
}

static void gen_set_rm_chkfrm(DisasContext *ctx, int rm)
{
    if (ctx->frm == rm && ctx->frm_valid) {
        return;
    }
    ctx->frm = rm;
    ctx->frm_valid = true;

    /* The helper may raise ILLEGAL_INSN -- record binv for unwind. */
    decode_save_opc(ctx, 0);
    gen_helper_set_rounding_mode_chkfrm(tcg_env, tcg_constant_i32(rm));
}

static int ex_plus_1(DisasContext *ctx, int nf)
{
    return nf + 1;
}

#define EX_SH(amount) \
    static int ex_shift_##amount(DisasContext *ctx, int imm) \
    {                                         \
        return imm << amount;                 \
    }
EX_SH(1)
EX_SH(2)
EX_SH(3)
EX_SH(4)
/*
 * The offset of a Zicbop prefetch, imm[11:5] of the encoding.
 * PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB
 * maintenance operation by address carry a synthesized effective address"
 */
EX_SH(5)
EX_SH(12)

#define REQUIRE_EXT(ctx, ext) do { \
    if (!has_ext(ctx, ext)) {      \
        return false;              \
    }                              \
} while (0)

#define REQUIRE_32BIT(ctx) do {    \
    if (get_xl(ctx) != MXL_RV32) { \
        return false;              \
    }                              \
} while (0)

#define REQUIRE_64BIT(ctx) do {     \
    if (get_xl(ctx) != MXL_RV64) {  \
        return false;               \
    }                               \
} while (0)

#define REQUIRE_128BIT(ctx) do {    \
    if (get_xl(ctx) != MXL_RV128) { \
        return false;               \
    }                               \
} while (0)

#define REQUIRE_64_OR_128BIT(ctx) do { \
    if (get_xl(ctx) == MXL_RV32) {     \
        return false;                  \
    }                                  \
} while (0)

#define REQUIRE_EITHER_EXT(ctx, A, B) do {       \
    if (!ctx->cfg_ptr->ext_##A &&                \
        !ctx->cfg_ptr->ext_##B) {                \
        return false;                            \
    }                                            \
} while (0)

static int ex_rvc_register(DisasContext *ctx, int reg)
{
    return 8 + reg;
}

static int ex_sreg_register(DisasContext *ctx, int reg)
{
    return reg < 2 ? reg + 8 : reg + 16;
}

static int ex_rvc_shiftli(DisasContext *ctx, int imm)
{
    /* For RV128 a shamt of 0 means a shift by 64. */
    if (get_ol(ctx) == MXL_RV128) {
        imm = imm ? imm : 64;
    }
    return imm;
}

static int ex_rvc_shiftri(DisasContext *ctx, int imm)
{
    /*
     * For RV128 a shamt of 0 means a shift by 64, furthermore, for right
     * shifts, the shamt is sign-extended.
     */
    if (get_ol(ctx) == MXL_RV128) {
        imm = imm | (imm & 32) << 1;
        imm = imm ? imm : 64;
    }
    return imm;
}

/* Include the auto-generated decoder for 32 bit insn */
#include "decode-insn32.c.inc"

/*
 * The destination of a generator that computes rd from the registers it read
 * depends on each of them.  QEMU's ops do not always show it: x0 reaches the
 * generator as a constant, and a computation done in a helper shows nothing.
 * rd is stated here, ahead of the accessor that will write it, so that the
 * statement stands where the generator has read its sources.
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit (the untaken source of a conditional move, an operand the translator
 * folded)"
 */
static void facts_rd_from(DisasContext *ctx, int rd, int rs1, int rs2)
{
    InsnFactsMask srcs = {};

    facts_src(&srcs, REG_ROLE_GPR, rs1);
    if (rs2 >= 0) {
        facts_src(&srcs, REG_ROLE_GPR, rs2);
    }
    facts_gpr_write(ctx, rd);
    facts_dep(REG_ROLE_GPR, rd, &srcs);
}

static bool gen_logic_imm_fn(DisasContext *ctx, arg_i *a,
                             void (*func)(TCGv, TCGv, target_long))
{
    TCGv dest = dest_gpr(ctx, a->rd);
    TCGv src1 = get_gpr(ctx, a->rs1, EXT_NONE);

    facts_rd_from(ctx, a->rd, a->rs1, -1);

    /* PLAN 03 §P1: "bits index src[], then load positions, then imm" */
    facts_imm(a->imm, a->rd, false);
    func(dest, src1, a->imm);

    if (get_xl(ctx) == MXL_RV128) {
        TCGv src1h = get_gprh(ctx, a->rs1);
        TCGv desth = dest_gprh(ctx, a->rd);

        func(desth, src1h, -(a->imm < 0));
        gen_set_gpr128(ctx, a->rd, dest, desth);
    } else {
        gen_set_gpr(ctx, a->rd, dest);
    }

    return true;
}

static bool gen_logic(DisasContext *ctx, arg_r *a,
                      void (*func)(TCGv, TCGv, TCGv))
{
    TCGv dest = dest_gpr(ctx, a->rd);
    TCGv src1 = get_gpr(ctx, a->rs1, EXT_NONE);
    TCGv src2 = get_gpr(ctx, a->rs2, EXT_NONE);

    facts_rd_from(ctx, a->rd, a->rs1, a->rs2);

    func(dest, src1, src2);

    if (get_xl(ctx) == MXL_RV128) {
        TCGv src1h = get_gprh(ctx, a->rs1);
        TCGv src2h = get_gprh(ctx, a->rs2);
        TCGv desth = dest_gprh(ctx, a->rd);

        func(desth, src1h, src2h);
        gen_set_gpr128(ctx, a->rd, dest, desth);
    } else {
        gen_set_gpr(ctx, a->rd, dest);
    }

    return true;
}

static bool gen_arith_imm_fn(DisasContext *ctx, arg_i *a, DisasExtend ext,
                             void (*func)(TCGv, TCGv, target_long),
                             void (*f128)(TCGv, TCGv, TCGv, TCGv, target_long))
{
    TCGv dest = dest_gpr(ctx, a->rd);
    TCGv src1 = get_gpr(ctx, a->rs1, ext);

    facts_rd_from(ctx, a->rd, a->rs1, -1);

    facts_imm(a->imm, a->rd, false);
    if (get_ol(ctx) < MXL_RV128) {
        func(dest, src1, a->imm);
        gen_set_gpr(ctx, a->rd, dest);
    } else {
        if (f128 == NULL) {
            return false;
        }

        TCGv src1h = get_gprh(ctx, a->rs1);
        TCGv desth = dest_gprh(ctx, a->rd);

        f128(dest, desth, src1, src1h, a->imm);
        gen_set_gpr128(ctx, a->rd, dest, desth);
    }
    return true;
}

static bool gen_arith_imm_tl(DisasContext *ctx, arg_i *a, DisasExtend ext,
                             void (*func)(TCGv, TCGv, TCGv),
                             void (*f128)(TCGv, TCGv, TCGv, TCGv, TCGv, TCGv))
{
    TCGv dest = dest_gpr(ctx, a->rd);
    TCGv src1 = get_gpr(ctx, a->rs1, ext);
    TCGv src2 = tcg_constant_tl(a->imm);

    facts_rd_from(ctx, a->rd, a->rs1, -1);

    /*
     * PLAN 03 §P1: "bits index src[], then load positions, then imm"
     */
    facts_imm(a->imm, a->rd, false);
    if (get_ol(ctx) < MXL_RV128) {
        func(dest, src1, src2);
        gen_set_gpr(ctx, a->rd, dest);
    } else {
        if (f128 == NULL) {
            return false;
        }

        TCGv src1h = get_gprh(ctx, a->rs1);
        TCGv src2h = tcg_constant_tl(-(a->imm < 0));
        TCGv desth = dest_gprh(ctx, a->rd);

        f128(dest, desth, src1, src1h, src2, src2h);
        gen_set_gpr128(ctx, a->rd, dest, desth);
    }
    return true;
}

static bool gen_arith(DisasContext *ctx, arg_r *a, DisasExtend ext,
                      void (*func)(TCGv, TCGv, TCGv),
                      void (*f128)(TCGv, TCGv, TCGv, TCGv, TCGv, TCGv))
{
    TCGv dest = dest_gpr(ctx, a->rd);
    TCGv src1 = get_gpr(ctx, a->rs1, ext);
    TCGv src2 = get_gpr(ctx, a->rs2, ext);

    facts_rd_from(ctx, a->rd, a->rs1, a->rs2);

    if (get_ol(ctx) < MXL_RV128) {
        func(dest, src1, src2);
        gen_set_gpr(ctx, a->rd, dest);
    } else {
        if (f128 == NULL) {
            return false;
        }

        TCGv src1h = get_gprh(ctx, a->rs1);
        TCGv src2h = get_gprh(ctx, a->rs2);
        TCGv desth = dest_gprh(ctx, a->rd);

        f128(dest, desth, src1, src1h, src2, src2h);
        gen_set_gpr128(ctx, a->rd, dest, desth);
    }
    return true;
}

static bool gen_arith_per_ol(DisasContext *ctx, arg_r *a, DisasExtend ext,
                             void (*f_tl)(TCGv, TCGv, TCGv),
                             void (*f_32)(TCGv, TCGv, TCGv),
                             void (*f_128)(TCGv, TCGv, TCGv, TCGv, TCGv, TCGv))
{
    int olen = get_olen(ctx);

    if (olen != TARGET_LONG_BITS) {
        if (olen == 32) {
            f_tl = f_32;
        } else if (olen != 128) {
            g_assert_not_reached();
        }
    }
    return gen_arith(ctx, a, ext, f_tl, f_128);
}

static bool gen_shift_imm_fn(DisasContext *ctx, arg_shift *a, DisasExtend ext,
                             void (*func)(TCGv, TCGv, target_long),
                             void (*f128)(TCGv, TCGv, TCGv, TCGv, target_long))
{
    TCGv dest, src1;
    int max_len = get_olen(ctx);

    if (a->shamt >= max_len) {
        return false;
    }

    dest = dest_gpr(ctx, a->rd);
    src1 = get_gpr(ctx, a->rs1, ext);

    facts_rd_from(ctx, a->rd, a->rs1, -1);
    /*
     * PLAN 03 §P1: "bits index src[], then load positions, then imm"
     */
    facts_imm(a->shamt, a->rd, false);

    if (max_len < 128) {
        func(dest, src1, a->shamt);
        gen_set_gpr(ctx, a->rd, dest);
    } else {
        TCGv src1h = get_gprh(ctx, a->rs1);
        TCGv desth = dest_gprh(ctx, a->rd);

        if (f128 == NULL) {
            return false;
        }
        f128(dest, desth, src1, src1h, a->shamt);
        gen_set_gpr128(ctx, a->rd, dest, desth);
    }
    return true;
}

static bool gen_shift_imm_fn_per_ol(DisasContext *ctx, arg_shift *a,
                                    DisasExtend ext,
                                    void (*f_tl)(TCGv, TCGv, target_long),
                                    void (*f_32)(TCGv, TCGv, target_long),
                                    void (*f_128)(TCGv, TCGv, TCGv, TCGv,
                                                  target_long))
{
    int olen = get_olen(ctx);
    if (olen != TARGET_LONG_BITS) {
        if (olen == 32) {
            f_tl = f_32;
        } else if (olen != 128) {
            g_assert_not_reached();
        }
    }
    return gen_shift_imm_fn(ctx, a, ext, f_tl, f_128);
}

static bool gen_shift_imm_tl(DisasContext *ctx, arg_shift *a, DisasExtend ext,
                             void (*func)(TCGv, TCGv, TCGv))
{
    TCGv dest, src1, src2;
    int max_len = get_olen(ctx);

    if (a->shamt >= max_len) {
        return false;
    }

    dest = dest_gpr(ctx, a->rd);
    src1 = get_gpr(ctx, a->rs1, ext);
    src2 = tcg_constant_tl(a->shamt);

    facts_rd_from(ctx, a->rd, a->rs1, -1);
    /*
     * PLAN 03 §P1: "bits index src[], then load positions, then imm"
     */
    facts_imm(a->shamt, a->rd, false);

    func(dest, src1, src2);

    gen_set_gpr(ctx, a->rd, dest);
    return true;
}

static bool gen_shift(DisasContext *ctx, arg_r *a, DisasExtend ext,
                      void (*func)(TCGv, TCGv, TCGv),
                      void (*f128)(TCGv, TCGv, TCGv, TCGv, TCGv))
{
    TCGv src2 = get_gpr(ctx, a->rs2, EXT_NONE);
    TCGv ext2 = tcg_temp_new();
    int max_len = get_olen(ctx);

    tcg_gen_andi_tl(ext2, src2, max_len - 1);

    TCGv dest = dest_gpr(ctx, a->rd);
    TCGv src1 = get_gpr(ctx, a->rs1, ext);

    facts_rd_from(ctx, a->rd, a->rs1, a->rs2);

    if (max_len < 128) {
        func(dest, src1, ext2);
        gen_set_gpr(ctx, a->rd, dest);
    } else {
        TCGv src1h = get_gprh(ctx, a->rs1);
        TCGv desth = dest_gprh(ctx, a->rd);

        if (f128 == NULL) {
            return false;
        }
        f128(dest, desth, src1, src1h, ext2);
        gen_set_gpr128(ctx, a->rd, dest, desth);
    }
    return true;
}

static bool gen_shift_per_ol(DisasContext *ctx, arg_r *a, DisasExtend ext,
                             void (*f_tl)(TCGv, TCGv, TCGv),
                             void (*f_32)(TCGv, TCGv, TCGv),
                             void (*f_128)(TCGv, TCGv, TCGv, TCGv, TCGv))
{
    int olen = get_olen(ctx);
    if (olen != TARGET_LONG_BITS) {
        if (olen == 32) {
            f_tl = f_32;
        } else if (olen != 128) {
            g_assert_not_reached();
        }
    }
    return gen_shift(ctx, a, ext, f_tl, f_128);
}

static bool gen_unary(DisasContext *ctx, arg_r2 *a, DisasExtend ext,
                      void (*func)(TCGv, TCGv))
{
    TCGv dest = dest_gpr(ctx, a->rd);
    TCGv src1 = get_gpr(ctx, a->rs1, ext);

    /*
     * PLAN 04 §2.1: "an architectural dependency the implementation does
     * not exhibit"
     */
    facts_rd_from(ctx, a->rd, a->rs1, -1);

    func(dest, src1);

    gen_set_gpr(ctx, a->rd, dest);
    return true;
}

static bool gen_unary_per_ol(DisasContext *ctx, arg_r2 *a, DisasExtend ext,
                             void (*f_tl)(TCGv, TCGv),
                             void (*f_32)(TCGv, TCGv))
{
    int olen = get_olen(ctx);

    if (olen != TARGET_LONG_BITS) {
        if (olen == 32) {
            f_tl = f_32;
        } else {
            /*
             * No form at this operand length: not an instruction this hart
             * has (upstream asserts here, for clz and ctz under x-rv128).
             * PLAN 02 §1.6: "Bytes the CPU cannot execute raise an
             * illegal-instruction exception at execute."
             */
            return false;
        }
    }
    return gen_unary(ctx, a, ext, f_tl);
}

/*
 * Under CF_PARALLEL an atomic is a helper call and its accesses are invisible
 * to the op-walk: its load and its store are stated, both at the address in
 * @addr; the value stored depends on the registers of @data and, with @keeps,
 * on the value loaded, which the registers of @dst receive.  Those are stated
 * here, ahead of the accessor that will write them.
 * PLAN 04 §2.1: "one load or store position the instruction performs inside a
 * helper, invisible to the op-walk (bulk memory, state saves, atomics under
 * `CF_PARALLEL`, address-only operations with `width = 0`)"
 */
typedef struct FactsAtomic {
    int addr;
    int data[4];
    unsigned int n_data;
    int dst[2];
    unsigned int n_dst;
    bool keeps;
    unsigned int width;
} FactsAtomic;

static void facts_atomic(DisasContext *ctx, const FactsAtomic *f)
{
    InsnFactsMask addr = {}, data = {}, loaded = {};

    /* without CF_PARALLEL the ops show the accesses themselves */
    if (!(tb_cflags(ctx->base.tb) & CF_PARALLEL)) {
        return;
    }
    facts_src(&addr, REG_ROLE_GPR, f->addr);
    for (unsigned int i = 0; i < f->n_data; i++) {
        facts_src(&data, REG_ROLE_GPR, f->data[i]);
    }
    if (f->keeps) {
        insn_facts_mask_set(&data, INSN_FACTS_DATA_LOADS);
    }
    insn_facts_mask_set(&loaded, 0);
    insn_facts_helper_access(tcg_ctx->insn_facts, ACCESS_LOAD, f->width, &addr,
                             NULL, 0);
    insn_facts_helper_access(tcg_ctx->insn_facts, ACCESS_STORE, f->width,
                             &addr, &data, 0);
    for (unsigned int i = 0; i < f->n_dst; i++) {
        facts_gpr_write(ctx, f->dst[i]);
        insn_facts_dep(tcg_ctx->insn_facts,
                       insn_facts_index(tcg_ctx->insn_facts, true,
                                        REG_ROLE_GPR, f->dst[i]),
                       NULL, &loaded);
    }
}

/*
 * The store-conditional is a store: only its store is stated, at the address
 * in rs1, under either translation, since the compare-and-store on the
 * reservation that implements it is the emulator's own; and rd, the outcome,
 * depends on rs1, which the ops compare against the reservation in a branch.
 * Stated once rd is.
 * PLAN 02 §1.5: "a load- or store-exclusive is a load or a store, each
 * flagged atomic"
 * PLAN 02 §1.5: "A store-exclusive that fails writes its status and performs
 * no store."
 */
static void facts_sc(int rd, int rs1, int rs2, unsigned int width)
{
    InsnFactsMask addr = {}, data = {};

    facts_src(&addr, REG_ROLE_GPR, rs1);
    facts_src(&data, REG_ROLE_GPR, rs2);
    insn_facts_helper_access(tcg_ctx->insn_facts, ACCESS_STORE, width, &addr,
                             &data, 0);
    facts_dep(REG_ROLE_GPR, rd, &addr);
}

static bool gen_amo(DisasContext *ctx, arg_atomic *a,
                    void(*func)(TCGv, TCGv, TCGv, TCGArg, MemOp),
                    MemOp mop)
{
    TCGv dest = dest_gpr(ctx, a->rd);
    TCGv src1, src2 = get_gpr(ctx, a->rs2, EXT_NONE);
    MemOp size = mop & MO_SIZE;

    if (ctx->cfg_ptr->ext_zama16b && size >= MO_32) {
        mop |= MO_ATOM_WITHIN16;
    } else {
        mop |= MO_ALIGN;
    }

    decode_save_opc(ctx, RISCV_UW2_ALWAYS_STORE_AMO);
    src1 = get_address(ctx, a->rs1, 0);
    /*
     * PLAN 04 §2.1: "one load or store position the instruction performs
     * inside a helper, invisible to the op-walk"
     */
    facts_atomic(ctx, &(FactsAtomic) {
        .addr = a->rs1, .data = { a->rs2 }, .n_data = 1,
        .dst = { a->rd }, .n_dst = 1, .width = memop_size(mop),
        .keeps = func != tcg_gen_atomic_xchg_tl });
    func(dest, src1, src2, ctx->mem_idx, mop);

    gen_set_gpr(ctx, a->rd, dest);
    return true;
}

static bool gen_cmpxchg(DisasContext *ctx, arg_atomic *a, MemOp mop)
{
    TCGv dest = get_gpr(ctx, a->rd, EXT_NONE);
    TCGv src1 = get_address(ctx, a->rs1, 0);
    TCGv src2 = get_gpr(ctx, a->rs2, EXT_NONE);

    decode_save_opc(ctx, RISCV_UW2_ALWAYS_STORE_AMO);
    /*
     * PLAN 04 §2.1: "one load or store position the instruction performs
     * inside a helper, invisible to the op-walk"
     */
    facts_atomic(ctx, &(FactsAtomic) {
        .addr = a->rs1, .data = { a->rd, a->rs2 }, .n_data = 2,
        .dst = { a->rd }, .n_dst = 1, .width = memop_size(mop),
        .keeps = true });
    tcg_gen_atomic_cmpxchg_tl(dest, src1, dest, src2, ctx->mem_idx, mop);

    gen_set_gpr(ctx, a->rd, dest);
    return true;
}

static uint32_t opcode_at(DisasContextBase *dcbase, target_ulong pc)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);
    CPUState *cpu = ctx->cs;
    CPURISCVState *env = cpu_env(cpu);

    return cpu_ldl_code(env, pc);
}

#define SS_MMU_INDEX(ctx) (ctx->mem_idx | MMU_IDX_SS_WRITE)

/* Include insn module translation function */
#include "insn_trans/trans_rvi.c.inc"
#include "insn_trans/trans_rvm.c.inc"
#include "insn_trans/trans_rva.c.inc"
#include "insn_trans/trans_rvf.c.inc"
#include "insn_trans/trans_rvd.c.inc"
#include "insn_trans/trans_rvh.c.inc"
#include "insn_trans/trans_rvv.c.inc"
#include "insn_trans/trans_rvb.c.inc"
#include "insn_trans/trans_rvzicond.c.inc"
#include "insn_trans/trans_rvzacas.c.inc"
#include "insn_trans/trans_rvzabha.c.inc"
#include "insn_trans/trans_rvzawrs.c.inc"
#include "insn_trans/trans_rvzicbo.c.inc"
#include "insn_trans/trans_rvzimop.c.inc"
#include "insn_trans/trans_rvzfa.c.inc"
#include "insn_trans/trans_rvzfh.c.inc"
#include "insn_trans/trans_rvk.c.inc"
#include "insn_trans/trans_rvvk.c.inc"
#include "insn_trans/trans_privileged.c.inc"
#include "insn_trans/trans_svinval.c.inc"
#include "insn_trans/trans_rvbf16.c.inc"
#include "decode-xthead.c.inc"
#include "insn_trans/trans_xthead.c.inc"
#include "insn_trans/trans_xventanacondops.c.inc"

/* Include the auto-generated decoder for 16 bit insn */
#include "decode-insn16.c.inc"
#include "insn_trans/trans_rvzce.c.inc"
#include "insn_trans/trans_rvzcmop.c.inc"
#include "insn_trans/trans_rvzicfiss.c.inc"

/* Include decoders for factored-out extensions */
#include "decode-XVentanaCondOps.c.inc"

/* The specification allows for longer insns, but not supported by qemu. */
#define MAX_INSN_LEN  4

static inline int insn_len(uint16_t first_word)
{
    return (first_word & 3) == 3 ? 4 : 2;
}

const RISCVDecoder decoder_table[] = {
    { always_true_p, decode_insn32 },
    { has_xthead_p, decode_xthead},
    { has_XVentanaCondOps_p, decode_XVentanaCodeOps},
};

const size_t decoder_table_size = ARRAY_SIZE(decoder_table);

/*
 * Whether a decoder takes the instruction the context holds (its opcode and
 * its length) in the state of the machine the context holds.  An attempt at
 * the instruction begins with none of its registers written: what an attempt
 * that declined wrote is not the instruction's.
 * PLAN 02a §1: "the facts that do not change between executions"
 * PLAN 02 §1.1: "Nothing the emulator does to implement an instruction (a
 * merge read to build a partial write, an internal temporary"
 */
static bool decode_insn(DisasContext *ctx)
{
    ctx->facts_gpr_written = 0;
    /* Check for compressed insn */
    if (ctx->cur_insn_len == 2) {
        /*
         * The Zca extension is added as way to refer to instructions in the C
         * extension that do not include the floating-point loads and stores
         */
        return (has_ext(ctx, RVC) || ctx->cfg_ptr->ext_zca) &&
               decode_insn16(ctx, ctx->opcode);
    }
    for (guint i = 0; i < ctx->decoders->len; ++i) {
        riscv_cpu_decode_fn func = g_ptr_array_index(ctx->decoders, i);
        if (func(ctx, ctx->opcode)) {
            return true;
        }
    }
    return false;
}

/*
 * The instruction the decoders declined is decoded again where it is being
 * stated, behind its trap, where nothing runs: with the units mstatus has
 * turned off turned on, and, where the CPU has the vector unit and its vector
 * type still declines the instruction, under each vector type vsetvl takes
 * in turn (m1 to m8, then mf2 to mf8, each from e8 to e64) until a decoder
 * takes it.  Whether a unit is on and which vector type is in force are
 * states of the machine and no facts of the instruction, which executes at
 * this PC in another of them: what is stated of it is what it does where it
 * executes, and that is the same under every vector type that takes it.  An
 * instruction no state takes is undefined.  The block ends at the trap
 * whatever the decode leaves.
 * PLAN 02a §1: "the facts that do not change between executions"
 * PLAN 02a §1: "Static facts list what MAY occur (registers, dependencies)"
 */
static void decode_stated(DisasContext *ctx)
{
    const RISCVCPUConfig *cfg = ctx->cfg_ptr;
    bool taken;

    ctx->mstatus_fs = MAX(ctx->mstatus_fs, EXT_STATUS_INITIAL);
    if (cfg->ext_zve32x) {
        ctx->mstatus_vs = MAX(ctx->mstatus_vs, EXT_STATUS_INITIAL);
    }
    taken = decode_insn(ctx);
    for (int v = 0; cfg->ext_zve32x && !taken && v < 7 * 4; v++) {
        int bits = 8 << (v % 4);

        ctx->vill = false;
        ctx->sew = v % 4;
        ctx->lmul = v / 4 < 4 ? v / 4 : 3 - v / 4;
        taken = bits <= cfg->elen &&
                (cfg->vlenb << 3) >> MAX(-ctx->lmul, 0) >= bits &&
                decode_insn(ctx);
    }
    ctx->base.is_jmp = DISAS_NORETURN;
}

static void decode_opc(CPURISCVState *env, DisasContext *ctx, uint16_t opcode)
{
    ctx->virt_inst_excp = false;
    ctx->cur_insn_len = insn_len(opcode);
    ctx->opcode = opcode;
    if (ctx->cur_insn_len != 2) {
        ctx->opcode = deposit32(opcode, 16, 16,
                                translator_lduw(env, &ctx->base,
                                                ctx->base.pc_next + 2));
    }
    if (decode_insn(ctx)) {
        return;
    }
    gen_exception_illegal(ctx);
    if (tcg_ctx->insn_facts) {
        decode_stated(ctx);
    }
}

static void riscv_tr_init_disas_context(DisasContextBase *dcbase, CPUState *cs)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);
    CPURISCVState *env = cpu_env(cs);
    RISCVCPUClass *mcc = RISCV_CPU_GET_CLASS(cs);
    RISCVCPU *cpu = RISCV_CPU(cs);
    uint32_t tb_flags = ctx->base.tb->flags;

    ctx->pc_save = ctx->base.pc_first;
    ctx->priv = FIELD_EX32(tb_flags, TB_FLAGS, PRIV);
    ctx->mem_idx = FIELD_EX32(tb_flags, TB_FLAGS, MEM_IDX);
    ctx->mstatus_fs = FIELD_EX32(tb_flags, TB_FLAGS, FS);
    ctx->mstatus_vs = FIELD_EX32(tb_flags, TB_FLAGS, VS);
    ctx->priv_ver = env->priv_ver;
    ctx->virt_enabled = FIELD_EX32(tb_flags, TB_FLAGS, VIRT_ENABLED);
    ctx->misa_ext = env->misa_ext;
    ctx->frm = -1;  /* unknown rounding mode */
    ctx->cfg_ptr = &(cpu->cfg);
    ctx->vill = FIELD_EX32(tb_flags, TB_FLAGS, VILL);
    ctx->sew = FIELD_EX32(tb_flags, TB_FLAGS, SEW);
    ctx->lmul = sextract32(FIELD_EX32(tb_flags, TB_FLAGS, LMUL), 0, 3);
    ctx->vta = FIELD_EX32(tb_flags, TB_FLAGS, VTA) && cpu->cfg.rvv_ta_all_1s;
    ctx->vma = FIELD_EX32(tb_flags, TB_FLAGS, VMA) && cpu->cfg.rvv_ma_all_1s;
    ctx->cfg_vta_all_1s = cpu->cfg.rvv_ta_all_1s;
    ctx->vstart_eq_zero = FIELD_EX32(tb_flags, TB_FLAGS, VSTART_EQ_ZERO);
    ctx->vl_eq_vlmax = FIELD_EX32(tb_flags, TB_FLAGS, VL_EQ_VLMAX);
    ctx->misa_mxl_max = mcc->misa_mxl_max;
    ctx->xl = FIELD_EX32(tb_flags, TB_FLAGS, XL);
    ctx->address_xl = FIELD_EX32(tb_flags, TB_FLAGS, AXL);
    ctx->cs = cs;
    if (get_xl(ctx) == MXL_RV32) {
        ctx->addr_xl = 32;
        ctx->addr_signed = false;
    } else {
        int pm_pmm = FIELD_EX32(tb_flags, TB_FLAGS, PM_PMM);
        ctx->addr_xl = 64 - riscv_pm_get_pmlen(pm_pmm);
        ctx->addr_signed = FIELD_EX32(tb_flags, TB_FLAGS, PM_SIGNEXTEND);
    }
    ctx->ztso = cpu->cfg.ext_ztso;
    ctx->itrigger = FIELD_EX32(tb_flags, TB_FLAGS, ITRIGGER);
    /*
     * PLAN 03 §P7: "a translation block never ends inside a registered
     * byte pattern" -- except where an instruction-count trigger ends
     * every block.
     */
    ctx->base.arch_step = ctx->itrigger;
    ctx->bcfi_enabled = FIELD_EX32(tb_flags, TB_FLAGS, BCFI_ENABLED);
    ctx->fcfi_lp_expected = FIELD_EX32(tb_flags, TB_FLAGS, FCFI_LP_EXPECTED);
    ctx->fcfi_enabled = FIELD_EX32(tb_flags, TB_FLAGS, FCFI_ENABLED);
    ctx->zero = tcg_constant_tl(0);
    ctx->virt_inst_excp = false;
    ctx->decoders = cpu->decoders;
}

static void riscv_tr_tb_start(DisasContextBase *db, CPUState *cpu)
{
#ifndef CONFIG_USER_ONLY
    DisasContext *ctx = container_of(db, DisasContext, base);

    /*
     * PLAN lessons §2: "RISC-V instruction-count trigger arms a past deadline
     * and miscounts privilege"
     * A block under the trigger is one instruction, so its start is the
     * instruction's.  A pending trigger fires here, in the instruction's place
     * and before anything a plugin has put on it, as a trigger of the
     * address-match types fires before its block is entered; and what matches
     * where an instruction is fetched is what its retirement is a match of.
     */
    if (ctx->itrigger) {
        gen_helper_itrigger_fetch(tcg_env);
    }
#endif
}

static void riscv_tr_insn_start(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);
    target_ulong pc_next = ctx->base.pc_next;

    if (tb_cflags(dcbase->tb) & CF_PCREL) {
        pc_next &= ~TARGET_PAGE_MASK;
    }

    tcg_gen_insn_start(pc_next, 0, 0);
    ctx->insn_start_updated = false;
}

static void riscv_tr_translate_insn(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);
    CPURISCVState *env = cpu_env(cpu);
    uint16_t opcode16 = translator_lduw(env, &ctx->base, ctx->base.pc_next);

    ctx->ol = ctx->xl;
    decode_opc(env, ctx, opcode16);
    ctx->base.pc_next += ctx->cur_insn_len;

    /*
     * If 'fcfi_lp_expected' is still true after processing the instruction,
     * then we did not see an 'lpad' instruction, and must raise an exception.
     * Insert code to raise the exception at the start of the insn; any other
     * code the insn may have emitted will be deleted as dead code following
     * the noreturn exception
     */
    if (ctx->fcfi_lp_expected) {
        /* Emit after insn_start, i.e. before the op following insn_start. */
        tcg_ctx->emit_before_op = QTAILQ_NEXT(ctx->base.insn_start, link);
        tcg_gen_st_tl(tcg_constant_tl(RISCV_EXCP_SW_CHECK_FCFI_TVAL),
                      tcg_env, offsetof(CPURISCVState, sw_check_code));
        gen_helper_raise_exception(tcg_env,
                      tcg_constant_i32(RISCV_EXCP_SW_CHECK));
        tcg_ctx->emit_before_op = NULL;
        ctx->base.is_jmp = DISAS_NORETURN;
    }

    /* Only the first insn within a TB is allowed to cross a page boundary. */
    if (ctx->base.is_jmp == DISAS_NEXT) {
        if (ctx->itrigger || !translator_is_same_page(&ctx->base, ctx->base.pc_next)) {
            ctx->base.is_jmp = DISAS_TOO_MANY;
        } else {
            unsigned page_ofs = ctx->base.pc_next & ~TARGET_PAGE_MASK;

            if (page_ofs > TARGET_PAGE_SIZE - MAX_INSN_LEN) {
                uint16_t next_insn =
                    translator_lduw(env, &ctx->base, ctx->base.pc_next);
                int len = insn_len(next_insn);

                if (!translator_is_same_page(&ctx->base, ctx->base.pc_next + len - 1)) {
                    ctx->base.is_jmp = DISAS_TOO_MANY;
                }
            }
        }
    }
}

static void riscv_tr_tb_stop(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *ctx = container_of(dcbase, DisasContext, base);

    switch (ctx->base.is_jmp) {
    case DISAS_TOO_MANY:
        gen_goto_tb(ctx, 0, 0);
        break;
    case DISAS_NORETURN:
        break;
    default:
        g_assert_not_reached();
    }
}

static const TranslatorOps riscv_tr_ops = {
    .init_disas_context = riscv_tr_init_disas_context,
    .tb_start           = riscv_tr_tb_start,
    .insn_start         = riscv_tr_insn_start,
    .translate_insn     = riscv_tr_translate_insn,
    .tb_stop            = riscv_tr_tb_stop,
};

void riscv_translate_code(CPUState *cs, TranslationBlock *tb,
                          int *max_insns, vaddr pc, void *host_pc)
{
    DisasContext ctx;

    translator_loop(cs, tb, max_insns, pc, host_pc, &riscv_tr_ops, &ctx.base);
}

/*
 * A CSR's value, of its address, which is the number of a system register
 * and of the sticky FP flags: read as a debugger reads it, at any privilege.
 * PLAN 04 §2.2: "`dst_values[i]` = the current value of `facts->dst[i]`"
 */
static void facts_read_csr(CPURISCVState *env, uint16_t arch_id, uint8_t *buf)
{
    target_ulong value = 0;

    riscv_csrrw_debug(env, arch_id, &value, 0, 0);
    stq_le_p(buf, value);
}

/*
 * The entropy source gives a value to the read that takes it and to none
 * beside it.  A user-mode build emulates no privilege above the user's: a
 * supervisor's or a machine's register, which bits 9:8 of its address say it
 * is, has no value there, and what the emulator keeps in its place nothing
 * maintains (mstatus, whose FS and VS a hart marks dirty at every write of
 * the state).
 * PLAN 02a §10: "Report a value it did not observe as if it had (01
 * §4.7): an absent value is reported absent."
 */
static bool facts_has_csr(CPURISCVState *env, uint16_t arch_id)
{
#ifdef CONFIG_USER_ONLY
    if (get_field(arch_id, 0x300) != PRV_U) {
        return false;
    }
#endif
    return arch_id != CSR_SEED;
}

/*
 * The register file the decode statements name.  load_res and load_val are the
 * emulator's reservation, not registers, and are not declared.  The clear of
 * vstart by every vector instruction is not modelled: a csrr/csrw of it states
 * it as any CSR a helper serves, and no other statement names it.
 * PLAN 04 §2.1: "called once at target init for every architectural register
 * the target keeps in `env`, so the op-walk can name a register from an `env`
 * offset and give it its role"
 * PLAN 01 §3.10: "RVV `vstart`/tail-undisturbed). Each is documented with
 * the consequence of hitting it; none is to be silently widened or
 * removed."
 */
#define FACTS_DECLARE(field, role, id) \
    insn_facts_regfile_role(offsetof(CPURISCVState, field), role, id, \
                            sizeof(((CPURISCVState *)0)->field))

/*
 * The registers an extension brings, which a hart without the extension has
 * not.  A floating-point register is as wide as the widest format the hart
 * computes in: eight bytes with D and four with F alone, whose values the
 * emulator keeps in the low half of its own eight.  The rounding mode and
 * the flags come with F, and with Zfinx, which computes in the integer
 * registers.  A register a CSR address names is the address's.
 * PLAN 02a §10: "Report a value it did not observe as if it had (01
 * §4.7): an absent value is reported absent."
 */
static uint16_t facts_bytes_fpr(CPURISCVState *env, uint16_t arch_id)
{
    return riscv_has_ext(env, RVD) ? 8 : riscv_has_ext(env, RVF) ? 4 : 0;
}

static uint16_t facts_bytes_csr(CPURISCVState *env, uint16_t arch_id)
{
    const RISCVCPUConfig *cfg = riscv_cpu_cfg(env);
    bool has;

    switch (arch_id) {
    case CSR_FRM:
    case CSR_FFLAGS:
        has = riscv_has_ext(env, RVF) || cfg->ext_zfinx;
        break;
    case CSR_VL:
    case CSR_VTYPE:
    case CSR_VSTART:
    case CSR_VXRM:
    case CSR_VXSAT:
        has = cfg->ext_zve32x;
        break;
    case CSR_JVT:
        has = cfg->ext_zcmt;
        break;
    case CSR_SSP:
        has = cfg->ext_zicfiss;
        break;
    case CSR_MNEPC:
    case CSR_MNSTATUS:
        has = cfg->ext_smrnmi;
        break;
    case CSR_SEPC:
        has = riscv_has_ext(env, RVS);
        break;
    default:
        g_assert_not_reached();
    }
    return has ? INSN_FACTS_REG_WHOLE : 0;
}

#define FACTS_BROUGHT(field, role, id) \
    do { \
        FACTS_DECLARE(field, role, id); \
        insn_facts_regfile_model(role, id, facts_bytes_csr); \
    } while (0)

static void riscv_insn_facts_regfile(void)
{
    for (int i = 0; i < 32; i++) {
        FACTS_DECLARE(gpr[i], REG_ROLE_GPR, i);
        FACTS_DECLARE(fpr[i], REG_ROLE_FPR, i);
        insn_facts_regfile_model(REG_ROLE_FPR, i, facts_bytes_fpr);
    }
    /*
     * PLAN 02 §1.1: "the zero register (`x0`, `$zero`, `xzr`) is a real
     * register the architecture names, so a read or write of it is recorded"
     */
    insn_facts_regfile_zero(REG_ROLE_GPR, 0);
    FACTS_DECLARE(pc, REG_ROLE_PC, INSN_FACTS_REG_pc);
    FACTS_BROUGHT(frm, REG_ROLE_FPCTRL, INSN_FACTS_REG_frm);
    FACTS_BROUGHT(vl, REG_ROLE_VECCTRL, INSN_FACTS_REG_vl);
    FACTS_BROUGHT(vtype, REG_ROLE_VECCTRL, INSN_FACTS_REG_vtype);
    FACTS_BROUGHT(vxrm, REG_ROLE_SYS, INSN_FACTS_REG_vxrm);
    FACTS_BROUGHT(vxsat, REG_ROLE_SYS, INSN_FACTS_REG_vxsat);
    FACTS_BROUGHT(jvt, REG_ROLE_SYS, INSN_FACTS_REG_jvt);
    FACTS_BROUGHT(ssp, REG_ROLE_SYS, INSN_FACTS_REG_ssp);
    /*
     * The sticky FP flags and vstart are a thread's own as the registers
     * above are, and are read: the flags live in the softfloat status, and
     * vstart's place is not named to the op-walk, which would meet there the
     * clear that is not modelled.
     * PLAN 02 §9.4: "each thread's full register file at its first appearance
     * in a segment"
     */
    insn_facts_regfile_reader(REG_ROLE_FPCTRL, CSR_FFLAGS,
                              sizeof(target_ulong), facts_read_csr);
    insn_facts_regfile_model(REG_ROLE_FPCTRL, CSR_FFLAGS, facts_bytes_csr);
    insn_facts_regfile_reader(REG_ROLE_SYS, CSR_VSTART, sizeof(target_ulong),
                              facts_read_csr);
    insn_facts_regfile_model(REG_ROLE_SYS, CSR_VSTART, facts_bytes_csr);
#ifndef CONFIG_USER_ONLY
    /* Registers of the privileges a user-mode build does not emulate. */
    FACTS_BROUGHT(mnepc, REG_ROLE_SYS, INSN_FACTS_REG_mnepc);
    FACTS_BROUGHT(mnstatus, REG_ROLE_SYS, INSN_FACTS_REG_mnstatus);
    FACTS_DECLARE(mstatus, REG_ROLE_SYS, INSN_FACTS_REG_mstatus);
    FACTS_BROUGHT(sepc, REG_ROLE_SYS, INSN_FACTS_REG_sepc);
    FACTS_DECLARE(mepc, REG_ROLE_SYS, INSN_FACTS_REG_mepc);
#endif
    insn_facts_regfile_numbered(REG_ROLE_SYS, facts_read_csr, facts_has_csr);
}

void riscv_translate_init(void)
{
    int i;

    /*
     * cpu_gpr[0] is a placeholder for the zero register. Do not use it.
     * Use the gen_set_gpr and get_gpr helper functions when accessing regs,
     * unless you specifically block reads/writes to reg 0.
     */
    cpu_gpr[0] = NULL;
    cpu_gprh[0] = NULL;

    for (i = 1; i < 32; i++) {
        cpu_gpr[i] = tcg_global_mem_new(tcg_env,
            offsetof(CPURISCVState, gpr[i]), riscv_int_regnames[i]);
        cpu_gprh[i] = tcg_global_mem_new(tcg_env,
            offsetof(CPURISCVState, gprh[i]), riscv_int_regnamesh[i]);
    }

    for (i = 0; i < 32; i++) {
        cpu_fpr[i] = tcg_global_mem_new_i64(tcg_env,
            offsetof(CPURISCVState, fpr[i]), riscv_fpr_regnames[i]);
    }

    cpu_pc = tcg_global_mem_new(tcg_env, offsetof(CPURISCVState, pc), "pc");
    cpu_vl = tcg_global_mem_new(tcg_env, offsetof(CPURISCVState, vl), "vl");
    cpu_vstart = tcg_global_mem_new(tcg_env, offsetof(CPURISCVState, vstart),
                            "vstart");
    load_res = tcg_global_mem_new(tcg_env, offsetof(CPURISCVState, load_res),
                             "load_res");
    load_val = tcg_global_mem_new(tcg_env, offsetof(CPURISCVState, load_val),
                             "load_val");
    /*
     * PLAN 04 §2.1: "every register the instruction may read and may write,
     * from the decode rule"
     */
    riscv_insn_facts_regfile();
}
