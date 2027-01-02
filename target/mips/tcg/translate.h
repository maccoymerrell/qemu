/*
 *  MIPS translation routines.
 *
 *  Copyright (c) 2004-2005 Jocelyn Mayer
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef TARGET_MIPS_TRANSLATE_H
#define TARGET_MIPS_TRANSLATE_H

#include "cpu.h"
#include "tcg/tcg-op.h"
#include "exec/translator.h"
#include "exec/helper-gen.h"
#include "qemu/log.h"

#define MIPS_DEBUG_DISAS 0

typedef struct DisasContext {
    DisasContextBase base;
    target_ulong saved_pc;
    target_ulong page_start;
    uint32_t opcode;
    uint64_t insn_flags;
    int32_t CP0_Config0;
    int32_t CP0_Config1;
    int32_t CP0_Config2;
    int32_t CP0_Config3;
    int32_t CP0_Config5;
    /* Routine used to access memory */
    int mem_idx;
    MemOp default_tcg_memop_mask;
    uint32_t hflags, saved_hflags;
    target_ulong btarget;
    bool ulri;
    int kscrexist;
    bool rxi;
    int ie;
    bool bi;
    bool bp;
    uint64_t PAMask;
    bool mvh;
    bool eva;
    bool sc;
    int CP0_LLAddr_shift;
    bool ps;
    /*
     * The FPU has the MIPS-3D extension (FIR.3D).
     * PLAN 02 §1.6: "Bytes the CPU cannot execute raise an
     * illegal-instruction exception at execute."
     */
    bool mips3d;
    bool vp;
    bool cmgcr;
    bool mrp;
    bool nan2008;
    bool abs2008;
    bool mi;
    int gi;
    /*
     * The decode statements of the instruction being translated: an arm of
     * an opcode switch has named its site; its word and its immediate are
     * stated; and the translator raised the reserved-instruction exception
     * for it.
     * PLAN 04 §2.1: "A decode site is the unit that states facts; the set of
     * sites per target is closed and enumerable from the base's own sources"
     */
    bool facts_arm;
    bool facts_word;
    bool facts_imm;
    bool facts_ri;
} DisasContext;

#define DISAS_STOP       DISAS_TARGET_0
#define DISAS_EXIT       DISAS_TARGET_1
#define DISAS_SEMIHOST   DISAS_TARGET_2

/* MIPS major opcodes */
#define MASK_OP_MAJOR(op)   (op & (0x3F << 26))

#define OPC_CP1 (0x11 << 26)

/* Coprocessor 1 (rs field) */
#define MASK_CP1(op)                (MASK_OP_MAJOR(op) | (op & (0x1F << 21)))

/* Values for the fmt field in FP instructions */
enum {
    /* 0 - 15 are reserved */
    FMT_S = 16,          /* single fp */
    FMT_D = 17,          /* double fp */
    FMT_E = 18,          /* extended fp */
    FMT_Q = 19,          /* quad fp */
    FMT_W = 20,          /* 32-bit fixed */
    FMT_L = 21,          /* 64-bit fixed */
    FMT_PS = 22,         /* paired single fp */
    /* 23 - 31 are reserved */
};

enum {
    OPC_MFC1     = (0x00 << 21) | OPC_CP1,
    OPC_DMFC1    = (0x01 << 21) | OPC_CP1,
    OPC_CFC1     = (0x02 << 21) | OPC_CP1,
    OPC_MFHC1    = (0x03 << 21) | OPC_CP1,
    OPC_MTC1     = (0x04 << 21) | OPC_CP1,
    OPC_DMTC1    = (0x05 << 21) | OPC_CP1,
    OPC_CTC1     = (0x06 << 21) | OPC_CP1,
    OPC_MTHC1    = (0x07 << 21) | OPC_CP1,
    OPC_BC1      = (0x08 << 21) | OPC_CP1, /* bc */
    OPC_BC1ANY2  = (0x09 << 21) | OPC_CP1,
    OPC_BC1ANY4  = (0x0A << 21) | OPC_CP1,
    OPC_S_FMT    = (FMT_S << 21) | OPC_CP1,
    OPC_D_FMT    = (FMT_D << 21) | OPC_CP1,
    OPC_E_FMT    = (FMT_E << 21) | OPC_CP1,
    OPC_Q_FMT    = (FMT_Q << 21) | OPC_CP1,
    OPC_W_FMT    = (FMT_W << 21) | OPC_CP1,
    OPC_L_FMT    = (FMT_L << 21) | OPC_CP1,
    OPC_PS_FMT   = (FMT_PS << 21) | OPC_CP1,
    OPC_BC1EQZ   = (0x09 << 21) | OPC_CP1,
    OPC_BC1NEZ   = (0x0D << 21) | OPC_CP1,
};

#define MASK_CP1_FUNC(op)           (MASK_CP1(op) | (op & 0x3F))
#define MASK_BC1(op)                (MASK_CP1(op) | (op & (0x3 << 16)))

enum {
    OPC_BC1F     = (0x00 << 16) | OPC_BC1,
    OPC_BC1T     = (0x01 << 16) | OPC_BC1,
    OPC_BC1FL    = (0x02 << 16) | OPC_BC1,
    OPC_BC1TL    = (0x03 << 16) | OPC_BC1,
};

enum {
    OPC_BC1FANY2     = (0x00 << 16) | OPC_BC1ANY2,
    OPC_BC1TANY2     = (0x01 << 16) | OPC_BC1ANY2,
};

enum {
    OPC_BC1FANY4     = (0x00 << 16) | OPC_BC1ANY4,
    OPC_BC1TANY4     = (0x01 << 16) | OPC_BC1ANY4,
};

#define gen_helper_0e1i(name, arg1, arg2) do { \
    gen_helper_##name(tcg_env, arg1, tcg_constant_i32(arg2)); \
    } while (0)

#define gen_helper_1e0i(name, ret, arg1) do { \
    gen_helper_##name(ret, tcg_env, tcg_constant_i32(arg1)); \
    } while (0)

#define gen_helper_0e2i(name, arg1, arg2, arg3) do { \
    gen_helper_##name(tcg_env, arg1, arg2, tcg_constant_i32(arg3));\
    } while (0)

void generate_exception(DisasContext *ctx, int excp);
void generate_exception_err(DisasContext *ctx, int excp, int err);
void generate_exception_end(DisasContext *ctx, int excp);
void generate_exception_break(DisasContext *ctx, int code);
void gen_reserved_instruction(DisasContext *ctx);
/* PLAN 02a §1: "the facts that do not change between executions" */
void gen_reserved_in_state(DisasContext *ctx);

void check_insn(DisasContext *ctx, uint64_t flags);
void check_mips_64(DisasContext *ctx);
/**
 * check_cp0_enabled:
 * Return %true if CP0 is enabled, otherwise return %false
 * and emit a 'coprocessor unusable' exception.
 */
bool check_cp0_enabled(DisasContext *ctx);
void check_cp1_enabled(DisasContext *ctx);
void check_cp1_64bitmode(DisasContext *ctx);
void check_cp1_registers(DisasContext *ctx, int regs);
void check_cop1x(DisasContext *ctx);

void gen_base_offset_addr(DisasContext *ctx, TCGv addr, int base, int offset);
void gen_move_low32(TCGv ret, TCGv_i64 arg);
void gen_move_high32(TCGv ret, TCGv_i64 arg);
void gen_load_gpr(TCGv t, int reg);
void gen_store_gpr(TCGv t, int reg);
#if defined(TARGET_MIPS64)
void gen_load_gpr_hi(TCGv_i64 t, int reg);
void gen_store_gpr_hi(TCGv_i64 t, int reg);
#endif /* TARGET_MIPS64 */
void gen_load_fpr32(DisasContext *ctx, TCGv_i32 t, int reg);
void gen_load_fpr64(DisasContext *ctx, TCGv_i64 t, int reg);
void gen_store_fpr32(DisasContext *ctx, TCGv_i32 t, int reg);
void gen_store_fpr64(DisasContext *ctx, TCGv_i64 t, int reg);
int get_fp_bit(int cc);

void gen_ldxs(DisasContext *ctx, int base, int index, int rd);
void gen_align(DisasContext *ctx, int wordsz, int rd, int rs, int rt, int bp);
void gen_addiupc(DisasContext *ctx, int rx, int imm,
                 int is_64_bit, int extended);

/*
 * Address Computation and Large Constant Instructions
 */
void gen_op_addr_add(DisasContext *ctx, TCGv ret, TCGv arg0, TCGv arg1);
void gen_op_addr_addi(DisasContext *ctx, TCGv ret, TCGv base, target_long ofs);
bool gen_lsa(DisasContext *ctx, int rd, int rt, int rs, int sa);
bool gen_dlsa(DisasContext *ctx, int rd, int rt, int rs, int sa);

void gen_rdhwr(DisasContext *ctx, int rt, int rd, int sel);

extern TCGv cpu_gpr[32], cpu_PC;
#if defined(TARGET_MIPS64)
extern TCGv_i64 cpu_gpr_hi[32];
#endif
extern TCGv cpu_HI[MIPS_DSP_ACC], cpu_LO[MIPS_DSP_ACC];
extern TCGv_i32 fpu_fcr0, fpu_fcr31;
extern TCGv_i64 fpu_f64[32];
extern TCGv bcond;

#define LOG_DISAS(...)                                                        \
    do {                                                                      \
        if (MIPS_DEBUG_DISAS) {                                               \
            qemu_log_mask(CPU_LOG_TB_IN_ASM, ## __VA_ARGS__);                 \
        }                                                                     \
    } while (0)

#define MIPS_INVAL(op)                                                        \
    do {                                                                      \
        if (MIPS_DEBUG_DISAS) {                                               \
            qemu_log_mask(CPU_LOG_TB_IN_ASM,                                  \
                          "%016" VADDR_PRIx                                   \
                          ": %08x Invalid %s %03x %03x %03x\n",               \
                          ctx->base.pc_next, ctx->opcode, op,                 \
                          ctx->opcode >> 26, ctx->opcode & 0x3F,              \
                          ((ctx->opcode >> 16) & 0x1F));                      \
        }                                                                     \
    } while (0)

/* MSA */
void msa_translate_init(void);

/* MXU */
void mxu_translate_init(void);
bool decode_ase_mxu(DisasContext *ctx, uint32_t insn);

bool decode_64bit_enabled(DisasContext *ctx);

/* decodetree generated */
bool decode_isa_rel6(DisasContext *ctx, uint32_t insn);
bool decode_ase_msa(DisasContext *ctx, uint32_t insn);
bool decode_ext_txx9(DisasContext *ctx, uint32_t insn);
bool decode_ext_loongson(DisasContext *ctx, uint32_t insn);
#if defined(TARGET_MIPS64)
bool decode_ase_lcsr(DisasContext *ctx, uint32_t insn);
bool decode_ext_tx79(DisasContext *ctx, uint32_t insn);
bool decode_ext_octeon(DisasContext *ctx, uint32_t insn);
#endif
bool decode_ext_vr54xx(DisasContext *ctx, uint32_t insn);

#include "exec/insn-facts.h"

/*
 * The registers the decode statements name beside the numbered ones.  A cell
 * ROLE:<name> of target/mips/insn-facts-implicit.tsv is the register
 * INSN_FACTS_REG_<name>: its number within its role.  The floating-point
 * registers and the MSA registers are one file, VEC 0 to 31, and the MXU
 * registers XR0 to XR15 are VEC 32 to 47.  A coprocessor 0 register is
 * numbered by its register and select; the accumulators, DSPControl, MSACSR
 * and the MXU control register follow them.  The floating-point condition
 * codes are PRED 0 to 7.
 * PLAN 04 §2.1: "plus the class's implicit operands from a per-target table
 * (`target/<isa>/insn-facts-implicit.tsv`, new: one row per decode site
 * naming the registers the class reads or writes implicitly"
 */
#define MIPS_FACTS_CP0(REG, SEL)    ((REG) * 8 + (SEL))
#define MIPS_FACTS_XR(N)            (32 + (N))

#define INSN_FACTS_REG_v0           2
#define INSN_FACTS_REG_a3           7
#define INSN_FACTS_REG_t8           24
#define INSN_FACTS_REG_gp           28
#define INSN_FACTS_REG_sp           29
#define INSN_FACTS_REG_ra           31
#define INSN_FACTS_REG_pc           0
#define INSN_FACTS_REG_fcsr         0
#define INSN_FACTS_REG_userlocal    0
#define INSN_FACTS_REG_fcc0         0
#define INSN_FACTS_REG_fcc1         1
#define INSN_FACTS_REG_fcc2         2
#define INSN_FACTS_REG_fcc3         3
#define INSN_FACTS_REG_fcc4         4
#define INSN_FACTS_REG_fcc5         5
#define INSN_FACTS_REG_fcc6         6
#define INSN_FACTS_REG_fcc7         7
#define INSN_FACTS_REG_index        MIPS_FACTS_CP0(CP0_REGISTER_00, 0)
#define INSN_FACTS_REG_mvpcontrol   MIPS_FACTS_CP0(CP0_REGISTER_00, 1)
#define INSN_FACTS_REG_vpcontrol    MIPS_FACTS_CP0(CP0_REGISTER_00, 4)
#define INSN_FACTS_REG_random       MIPS_FACTS_CP0(CP0_REGISTER_01, 0)
#define INSN_FACTS_REG_vpecontrol   MIPS_FACTS_CP0(CP0_REGISTER_01, 1)
#define INSN_FACTS_REG_yqmask       MIPS_FACTS_CP0(CP0_REGISTER_01, 4)
#define INSN_FACTS_REG_entrylo0     MIPS_FACTS_CP0(CP0_REGISTER_02, 0)
#define INSN_FACTS_REG_entrylo1     MIPS_FACTS_CP0(CP0_REGISTER_03, 0)
#define INSN_FACTS_REG_pagemask     MIPS_FACTS_CP0(CP0_REGISTER_05, 0)
#define INSN_FACTS_REG_count        MIPS_FACTS_CP0(CP0_REGISTER_09, 0)
#define INSN_FACTS_REG_entryhi      MIPS_FACTS_CP0(CP0_REGISTER_10, 0)
#define INSN_FACTS_REG_status       MIPS_FACTS_CP0(CP0_REGISTER_12, 0)
#define INSN_FACTS_REG_cause        MIPS_FACTS_CP0(CP0_REGISTER_13, 0)
#define INSN_FACTS_REG_badinstr     MIPS_FACTS_CP0(CP0_REGISTER_08, 1)
#define INSN_FACTS_REG_epc          MIPS_FACTS_CP0(CP0_REGISTER_14, 0)
#define INSN_FACTS_REG_config5      MIPS_FACTS_CP0(CP0_REGISTER_16, 5)
#define INSN_FACTS_REG_debug        MIPS_FACTS_CP0(CP0_REGISTER_23, 0)
#define INSN_FACTS_REG_depc         MIPS_FACTS_CP0(CP0_REGISTER_24, 0)
#define INSN_FACTS_REG_errorepc     MIPS_FACTS_CP0(CP0_REGISTER_30, 0)
#define INSN_FACTS_REG_lo0          256
#define INSN_FACTS_REG_lo1          257
#define INSN_FACTS_REG_lo2          258
#define INSN_FACTS_REG_lo3          259
#define INSN_FACTS_REG_hi0          260
#define INSN_FACTS_REG_hi1          261
#define INSN_FACTS_REG_hi2          262
#define INSN_FACTS_REG_hi3          263
#define INSN_FACTS_REG_dspctrl      264
#define INSN_FACTS_REG_msacsr       265
#define INSN_FACTS_REG_mxucr        266

/*
 * NAME(@x) in a cell is INSN_FACTS_FN_NAME(x): the accumulator registers of
 * an accumulator, the registers after one (and the distance LSA shifts by,
 * one more than its field), and an immediate as the instruction takes it.
 * PLAN 04 §2.1: "every register the instruction may read and may write, from
 * the decode rule"
 */
#define INSN_FACTS_FN_lo(ACC)       (INSN_FACTS_REG_lo0 + (ACC))
#define INSN_FACTS_FN_hi(ACC)       (INSN_FACTS_REG_hi0 + (ACC))
#define INSN_FACTS_FN_odd(REG)      ((REG) | 1)
#define INSN_FACTS_FN_next(REG)     ((REG) + 1)
#define INSN_FACTS_FN_next2(REG)    ((REG) + 2)
#define INSN_FACTS_FN_next3(REG)    ((REG) + 3)
#define INSN_FACTS_FN_u8(X)         ((uint8_t)(X))
#define INSN_FACTS_FN_u16(X)        ((uint16_t)(X))
#define INSN_FACTS_FN_x2(X)         ((X) * 2)
#define INSN_FACTS_FN_x4(X)         ((X) << 2)
#define INSN_FACTS_FN_upper(X)      ((X) * 65536)
#define INSN_FACTS_FN_bp(X)         ((X) & 3)
/* whether an element index is the first: INSVE's, which is its source's */
#define INSN_FACTS_FN_not(X)        (!(X))
/* SHILO's shift, and the field masks of WRDSP and RDDSP, each from its field */
#define INSN_FACTS_FN_shilo(CTX)    sextract32((CTX)->opcode, 20, 6)
#define INSN_FACTS_FN_wrdspmask(CTX) extract32((CTX)->opcode, 11, 10)
#define INSN_FACTS_FN_rddspmask(CTX) extract32((CTX)->opcode, 16, 10)
/*
 * The bytes of a coprocessor 0 register with an upper half (EntryLo0,
 * EntryLo1 and the others MFHC0 and MTHC0 name): eight where the processor
 * has those moves.
 */
#define INSN_FACTS_FN_halves(CTX)   ((CTX)->mvh ? 8 : 4)
/*
 * A number the encoding holds that its operations do not show as one: the
 * code of a trap, a break or a system call, which is software's to read, the
 * stype of SYNC, REPL's constant, and the count of a DSP shift of bytes
 * (three bits) or of halfwords (four).  Each instruction set has the field
 * in a place of its own.
 */
#define INSN_FACTS_FN_code20(CTX)   extract32((CTX)->opcode, 6, 20)
#define INSN_FACTS_FN_stype(CTX)    extract32((CTX)->opcode, 6, 5)
#define INSN_FACTS_FN_replqb(CTX)   extract32((CTX)->opcode, 16, 8)
#define INSN_FACTS_FN_replph(CTX)   sextract32((CTX)->opcode, 16, 10)
#define INSN_FACTS_FN_low3(X)       ((X) & 7)
#define INSN_FACTS_FN_low4(X)       ((X) & 15)
#define INSN_FACTS_FN_mmcode10(CTX) extract32((CTX)->opcode, 16, 10)
#define INSN_FACTS_FN_mmstype(CTX)  extract32((CTX)->opcode, 16, 5)
#define INSN_FACTS_FN_mmcode4(CTX)  extract32((CTX)->opcode, 0, 4)
#define INSN_FACTS_FN_mmr6code4(CTX) extract32((CTX)->opcode, 6, 4)
#define INSN_FACTS_FN_m16code6(CTX) extract32((CTX)->opcode, 5, 6)
#define INSN_FACTS_FN_nmcode2(CTX)  extract32((CTX)->opcode, 0, 2)
#define INSN_FACTS_FN_nmcode3(CTX)  extract32((CTX)->opcode, 0, 3)
#define INSN_FACTS_FN_nmcode18(CTX) extract32((CTX)->opcode, 0, 18)
#define INSN_FACTS_FN_nmcode19(CTX) extract32((CTX)->opcode, 0, 19)
/*
 * The operands of the 16-bit branches and of microMIPS's LSA and CACHE, whose
 * arms keep them in no variable: the branch's displacement in bytes, the
 * register BEQZ16 and BNEZ16 test, the distance LSA shifts by, one more than
 * its field, and the offset of CACHE.
 * PLAN 04 §2.1: "every register the instruction may read and may write,
 * from the decode rule"
 */
#define INSN_FACTS_FN_m16off(CTX)   (sextract32((CTX)->opcode, 0, 8) * 2)
#define INSN_FACTS_FN_mmoff7(CTX)   (sextract32((CTX)->opcode, 0, 7) * 2)
#define INSN_FACTS_FN_mmoff10(CTX)  (sextract32((CTX)->opcode, 0, 10) * 2)
#define INSN_FACTS_FN_mmrd(CTX)     mmreg(uMIPS_RD((CTX)->opcode))
#define INSN_FACTS_FN_mmlsa(CTX)    (extract32((CTX)->opcode, 9, 2) + 1)
#define INSN_FACTS_FN_mmoff12(CTX)  sextract32((CTX)->opcode, 0, 12)
/*
 * nanoMIPS names an accumulator in the two high bits of a register field,
 * and its decoder hands most fields to a generator without keeping them:
 * the registers and immediates a row needs, each from its field (the shift
 * of LSA, mmsa, is the byte position of microMIPS's ALIGN too).
 * The shift counts of the DSP shifts lie above the bits of a field that
 * select the instruction.
 * PLAN 04 §2.1: "every register the instruction may read and may write,
 * from the decode rule"
 */
#define INSN_FACTS_FN_aclo(RD)      (INSN_FACTS_REG_lo0 + ((RD) >> 3))
#define INSN_FACTS_FN_achi(RD)      (INSN_FACTS_REG_hi0 + ((RD) >> 3))
#define INSN_FACTS_FN_shr1(X)       ((X) >> 1)
#define INSN_FACTS_FN_shr2(X)       ((X) >> 2)
#define INSN_FACTS_FN_nmrt(CTX)     extract32((CTX)->opcode, 21, 5)
#define INSN_FACTS_FN_nmrs(CTX)     extract32((CTX)->opcode, 16, 5)
#define INSN_FACTS_FN_nmru(CTX)     extract32((CTX)->opcode, 3, 5)
#define INSN_FACTS_FN_nmrd5(CTX)    extract32((CTX)->opcode, 5, 5)
#define INSN_FACTS_FN_nmsa(CTX)     extract32((CTX)->opcode, 0, 5)
#define INSN_FACTS_FN_nmu12(CTX)    extract32((CTX)->opcode, 0, 12)
#define INSN_FACTS_FN_nmu21(CTX)    extract32((CTX)->opcode, 0, 21)
#define INSN_FACTS_FN_mmsa(CTX)     extract32((CTX)->opcode, 9, 2)
#define INSN_FACTS_FN_nmextw(CTX)   extract32((CTX)->opcode, 6, 5)
#define INSN_FACTS_FN_nmreplqb(CTX) extract32((CTX)->opcode, 13, 8)
#define INSN_FACTS_FN_nmreplph(CTX) sextract32((CTX)->opcode, 11, 10)
#define INSN_FACTS_FN_nmshilo(CTX)  sextract32((CTX)->opcode, 16, 6)
#define INSN_FACTS_FN_nms4(CTX) \
    (sextract32((CTX)->opcode, 4, 1) << 3 | extract32((CTX)->opcode, 0, 3))
#define INSN_FACTS_FN_nms21(CTX) \
    (sextract32((CTX)->opcode, 0, 1) << 21 | \
     extract32((CTX)->opcode, 1, 20) << 1)
#define INSN_FACTS_FN_nmlui(CTX) \
    (sextract32((CTX)->opcode, 0, 1) << 31 | \
     extract32((CTX)->opcode, 2, 10) << 21 | \
     extract32((CTX)->opcode, 12, 9) << 12)

/*
 * A state of the CPU being translated for, which a cell of the tables names
 * with ?<name>.  In a user-mode build the OS that services a system call is
 * the emulator: the call returns with its results in v0 and a3.
 * PLAN 04 §2.2: "after `do_syscall` returns and the result registers are
 * written"
 */
#define INSN_FACTS_HAS_r6           (ctx->insn_flags & ISA_MIPS_R6)
#define INSN_FACTS_HAS_pre6         (!(ctx->insn_flags & ISA_MIPS_R6))
#define INSN_FACTS_HAS_noitc        (!(ctx->hflags & MIPS_HFLAG_ITC_CACHE))
#define INSN_FACTS_HAS_vp           (ctx->vp)
/* The FPU's registers are of 64 bits, or of 32 (Status.FR). */
#define INSN_FACTS_HAS_fpr64        (ctx->hflags & MIPS_HFLAG_F64)
#define INSN_FACTS_HAS_fpr32        (!(ctx->hflags & MIPS_HFLAG_F64))
#ifdef CONFIG_USER_ONLY
#define INSN_FACTS_HAS_user         1
#else
#define INSN_FACTS_HAS_user         0
#endif
/*
 * WRDSP writes the fields of DSPControl its mask names, six of them, and
 * keeps the rest: with a field kept the instruction reads the register.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 */
#define INSN_FACTS_HAS_wrdspkeeps   (((ctx->opcode >> 11) & 0x3f) != 0x3f)
/* the same of nanoMIPS's WRDSP, and that its RESTORE is RESTORE.JRC */
#define INSN_FACTS_HAS_nmwrdspkeeps (((ctx->opcode >> 14) & 0x3f) != 0x3f)
#define INSN_FACTS_HAS_nmjrc        ((ctx->opcode & 3) == 3)
/*
 * The control register CFC1 and CTC1 name by number, as their helpers take
 * it: FCCR (25) is the condition codes; FEXR (26) and FENR (28) are fields
 * of FCSR, and a write of one keeps the rest; FCSR (31, and to CFC1 every
 * number that is no other register's) has the condition codes too; UFR and
 * UNFR (1, 4) are Status.FR, and FRE and NFRE (5, 6) are Config5.FRE.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 */
#define INSN_FACTS_HAS_cfccodes \
    (fs != 0 && fs != 1 && fs != 5 && fs != 26 && fs != 28)
#define INSN_FACTS_HAS_ctcfield     (fs == 26 || fs == 28)
#define INSN_FACTS_HAS_ctcfcsr      (fs == 26 || fs == 28 || fs == 31)
#define INSN_FACTS_HAS_ctccodes \
    (fs == 31 || (fs == 25 && !(ctx->insn_flags & ISA_MIPS_R6)))
#define INSN_FACTS_HAS_ctcfr        (fs == 1 || fs == 4)
#define INSN_FACTS_HAS_ctcfre       (fs == 5 || fs == 6)

/*
 * What a decode rule's statements call (scripts/decodetree.py --help): a
 * source that only forms the address of the instruction's accesses, and the
 * elements of its vector operands.
 */
#define INSN_FACTS_ADDRESS(ROLE, NUM) mips_facts_address(ROLE, NUM)
#define INSN_FACTS_LANES(SRC, DST, PARALLEL) \
    mips_facts_lanes(ctx, SRC, DST, PARALLEL)
#define INSN_FACTS_SRC_EL(REG, EL) mips_facts_src_el(ctx, REG, EL)

/*
 * The statement of an arm of an opcode switch: MIPS_FACTS_ARM() stands in
 * the arm, where the arm's translation begins, and is the statements of the
 * arm's row of the tables, which tools/mips_facts_gen.py generates under the
 * name of the file and the line (insn-facts-mips.c.inc).  MIPS_FACTS_OUTER()
 * is the statement of the arm around a switch, where it stands after that
 * switch.
 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the companion
 * `*_translate.c*` files"
 *
 * The translator drops an instruction that changes nothing (a destination of
 * $zero) before it comes to the arm that states it.  MIPS_FACTS_NOP() stands
 * at that exit and states the instruction all the same: it is the statement
 * of the arm the switches after it come to, by the expressions it is given,
 * one for each of those switches.
 * PLAN 02 §1.1: "a real register the architecture names, so a read or write of
 * it is recorded"
 */
#define MIPS_FACTS_ARM() \
    glue(glue(glue(MIPS_FACTS_AT_, MIPS_FACTS_FILE), _), __LINE__)
#define MIPS_FACTS_OUTER() MIPS_FACTS_ARM()
#define MIPS_FACTS_NOP(...) \
    glue(glue(glue(MIPS_FACTS_NOP_, MIPS_FACTS_FILE), _), __LINE__)(__VA_ARGS__)

/* How a row marks a cell: =const, =addr, =dst. */
typedef enum MipsFactsMark {
    MIPS_FACTS_PLAIN,
    MIPS_FACTS_CONST,
    MIPS_FACTS_ADDR,
    MIPS_FACTS_DST,
} MipsFactsMark;

bool mips_facts_arm(DisasContext *ctx, const char *site, bool states);
void mips_facts_reg(DisasContext *ctx, bool write, RegRole role, int reg,
                    int extent, MipsFactsMark mark);
/* A destination none of the instruction's is: what goes into it is lost. */
#define MIPS_FACTS_NOWHERE  UINT16_MAX
void mips_facts_into(RegRole src_role, int src, RegRole dst_role, int dst);
void mips_facts_imm(DisasContext *ctx, int64_t imm, MipsFactsMark mark);
void mips_facts_word(DisasContext *ctx, const char *word, bool address_only);
void mips_facts_address(RegRole role, int reg);
void mips_facts_eva(void);
void mips_facts_lanes(DisasContext *ctx, int src_el, int dst_el,
                      bool parallel);
void mips_facts_selects(void);
void mips_facts_src_el(DisasContext *ctx, int reg, int el);
void mips_facts_pos(DisasContext *ctx, int reg, bool load);
void mips_facts_repeats(void);
void mips_facts_lane_rule(DisasContext *ctx, int reg, bool write,
                          uint64_t lanes, uint16_t rule);
void mips_facts_helper_access(DisasContext *ctx, RegRole role, int reg,
                              bool load, int width);
void mips_facts_branch(DisasContext *ctx, bool conditional, int link,
                       int through);

static inline bool disas_mt_available(DisasContext *ctx)
{
    return ctx->CP0_Config3 & (1 << CP0C3_MT);
}

/*
 * Helpers for implementing sets of trans_* functions.
 * Defer the implementation of NAME to FUNC, with optional extra arguments.
 */
#define TRANS(NAME, FUNC, ...) \
    static bool trans_##NAME(DisasContext *ctx, arg_##NAME *a) \
    { return FUNC(ctx, a, __VA_ARGS__); }

static inline bool disas_is_bigendian(DisasContext *ctx)
{
    return extract32(ctx->CP0_Config0, CP0C0_BE, 1);
}

static inline MemOp mo_endian(DisasContext *dc)
{
    return disas_is_bigendian(dc) ? MO_BE : MO_LE;
}

static inline MemOp mo_endian_rev(DisasContext *dc, bool reversed)
{
    return disas_is_bigendian(dc) ^ reversed ? MO_BE : MO_LE;
}

#endif
