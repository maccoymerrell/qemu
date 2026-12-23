/*
 *  AArch64 translation, common definitions.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#ifndef TARGET_ARM_TRANSLATE_A64_H
#define TARGET_ARM_TRANSLATE_A64_H

TCGv_i64 cpu_reg(DisasContext *s, int reg);
TCGv_i64 cpu_reg_sp(DisasContext *s, int reg);
TCGv_i64 read_cpu_reg(DisasContext *s, int reg, int sf);
TCGv_i64 read_cpu_reg_sp(DisasContext *s, int reg, int sf);
void write_fp_dreg(DisasContext *s, int reg, TCGv_i64 v);

#include "exec/insn-facts.h"

/*
 * The registers the decode statements name beside the numbered ones.  A cell
 * ROLE:<name> of target/arm/insn-facts-implicit.tsv is the register
 * INSN_FACTS_REG_<name>: its number within its role.  A system register is
 * numbered by its encoding (op0, op1, CRn, CRm, op2); the flags, the FP
 * control registers, the thread pointer, the vector length and the
 * first-fault register have roles of their own.
 * PLAN 04 §2.1: "plus the class's implicit operands from a per-target table
 * (`target/<isa>/insn-facts-implicit.tsv`, new: one row per decode site
 * naming the registers the class reads or writes implicitly"
 */
#define FACTS_SYS_ID(op0, op1, crn, crm, op2) \
    ((op0) << 14 | (op1) << 11 | (crn) << 7 | (crm) << 3 | (op2))

#define INSN_FACTS_REG_x0       0
#define INSN_FACTS_REG_x16      16
#define INSN_FACTS_REG_x17      17
#define INSN_FACTS_REG_x30      30
#define INSN_FACTS_REG_sp       0
#define INSN_FACTS_REG_pc       0
#define INSN_FACTS_REG_nzcv     0
#define INSN_FACTS_REG_fpcr     0
#define INSN_FACTS_REG_fpsr     1
#define INSN_FACTS_REG_tpidr    0
#define INSN_FACTS_REG_vl       0
#define INSN_FACTS_REG_ffr      1
#define INSN_FACTS_REG_par_el1  FACTS_SYS_ID(3, 0, 7, 4, 0)
/* the pointer-authentication keys, and what a tag is generated from */
#define INSN_FACTS_REG_apiakeylo FACTS_SYS_ID(3, 0, 2, 1, 0)
#define INSN_FACTS_REG_apiakeyhi FACTS_SYS_ID(3, 0, 2, 1, 1)
#define INSN_FACTS_REG_apibkeylo FACTS_SYS_ID(3, 0, 2, 1, 2)
#define INSN_FACTS_REG_apibkeyhi FACTS_SYS_ID(3, 0, 2, 1, 3)
#define INSN_FACTS_REG_apdakeylo FACTS_SYS_ID(3, 0, 2, 2, 0)
#define INSN_FACTS_REG_apdakeyhi FACTS_SYS_ID(3, 0, 2, 2, 1)
#define INSN_FACTS_REG_apdbkeylo FACTS_SYS_ID(3, 0, 2, 2, 2)
#define INSN_FACTS_REG_apdbkeyhi FACTS_SYS_ID(3, 0, 2, 2, 3)
#define INSN_FACTS_REG_apgakeylo FACTS_SYS_ID(3, 0, 2, 3, 0)
#define INSN_FACTS_REG_apgakeyhi FACTS_SYS_ID(3, 0, 2, 3, 1)
#define INSN_FACTS_REG_rgsr_el1 FACTS_SYS_ID(3, 0, 1, 0, 5)
#define INSN_FACTS_REG_gcr_el1  FACTS_SYS_ID(3, 0, 1, 0, 6)
/* the fields of PSTATE an MSR (immediate) writes, as the registers they are */
#define INSN_FACTS_REG_spsel    FACTS_SYS_ID(3, 0, 4, 2, 0)
#define INSN_FACTS_REG_daif     FACTS_SYS_ID(3, 3, 4, 2, 1)
#define INSN_FACTS_REG_pan      FACTS_SYS_ID(3, 0, 4, 2, 3)
#define INSN_FACTS_REG_uao      FACTS_SYS_ID(3, 0, 4, 2, 4)
#define INSN_FACTS_REG_dit      FACTS_SYS_ID(3, 3, 4, 2, 5)
#define INSN_FACTS_REG_ssbs     FACTS_SYS_ID(3, 3, 4, 2, 6)
#define INSN_FACTS_REG_tco      FACTS_SYS_ID(3, 3, 4, 2, 7)
#define INSN_FACTS_REG_allint   FACTS_SYS_ID(3, 0, 4, 3, 0)

/*
 * A state a cell of the implicit table is conditional on, named by the C
 * constant INSN_FACTS_HAS_<name>.  In a user-mode build the OS that services
 * an SVC is outside the trace, and the register it returns in is the call's
 * destination.
 * PLAN 02 §3.2: "the registers it changed (the return value and whatever
 * else it wrote) are recorded as the syscall's destinations"
 */
#ifdef CONFIG_USER_ONLY
#define INSN_FACTS_HAS_user     1
#else
#define INSN_FACTS_HAS_user     0
#endif

/*
 * The decode statements the translators make (translate-a64.c).
 *
 * A source the implicit table marks =addr is named with INSN_FACTS_ADDRESS:
 * it only forms the address of the instruction's memory accesses.
 * PLAN 02a §1: "each load, which registers its address depends on; for each
 * store, which registers its address and its data depend on"
 *
 * A row of target/arm/insn-facts-lanes.tsv is stated through
 * INSN_FACTS_LANES and INSN_FACTS_SRC_EL: the bytes of an element of the
 * instruction's vector sources and of its vector destinations (0: an operand
 * is one element), whether it works lane by lane, and the vector source
 * @reg whose element is another.  An element or an extent a row gives as
 * NAME(@field) is INSN_FACTS_FN_NAME of the decoded field: the element size
 * an immediate encodes by its lowest set bit, and that of an SVE load's data
 * type; and a form that works lane by lane only on the lower half of a
 * register is so where the field that selects the upper half is not set.
 * PLAN 02a §1: "the element width and lane count of each
 * vector operand, and which operand each load or store position in the
 * dependency map fills or drains"
 *
 * Where the row selects lanes, each vector cell of the side it selects on
 * is stated through INSN_FACTS_PICK or INSN_FACTS_HALF (facts_pick).
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 */
#define INSN_FACTS_ADDRESS(ROLE, NUM) facts_address(ROLE, NUM)
#define INSN_FACTS_LANES(SRC, DST, PARALLEL) facts_lanes(SRC, DST, PARALLEL)
#define INSN_FACTS_SRC_EL(REG, EL) facts_src_el(REG, EL)
#define INSN_FACTS_PICK(ROLE, REG, WRITE, BYTES, EL, PER, FIRST, COUNT) \
    facts_pick(ROLE, REG, WRITE, BYTES, EL, false, PER, FIRST, COUNT)
#define INSN_FACTS_HALF(ROLE, REG, WRITE, BYTES, EL, UPPER) \
    facts_pick(ROLE, REG, WRITE, BYTES, EL, true, 0, UPPER, 0)
#define INSN_FACTS_FN_ctz(X) ctz32(X)
#define INSN_FACTS_FN_odd(X) ((X) & 1)
#define INSN_FACTS_FN_not(X) (!(X))
#define INSN_FACTS_FN_dtype(X) facts_dtype_esz(X)
/*
 * The rotation of a complex multiply and of a complex add in degrees, the
 * option of DSB nXS, and the offset of a structure access, which counts the
 * vectors of two, three or four registers, as the architecture counts each.
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
#define INSN_FACTS_FN_x2(X) ((X) * 2)
#define INSN_FACTS_FN_x3(X) ((X) * 3)
#define INSN_FACTS_FN_x4(X) ((X) * 4)
#define INSN_FACTS_FN_rot(X) ((X) * 90)
#define INSN_FACTS_FN_rotadd(X) ((X) * 180 + 90)
#define INSN_FACTS_FN_nxs(X) ((X) * 4 + 16)
int facts_dtype_esz(int dtype);
void facts_address(RegRole role, int num);
void facts_lanes(int src_el, int dst_el, bool parallel);
void facts_src_el(int reg, int el);
void facts_pick(RegRole role, int reg, bool write, int bytes, int el,
                bool half, int per, int first, int count);
/*
 * The lanes of vector register @reg that take part where the translation
 * decides them: its first statement for a register takes the place of what
 * the decode rule says, and a further one adds to it.
 */
void facts_lane_rule(int reg, bool write, uint64_t lanes, uint16_t rule);
uint64_t facts_first_lanes(unsigned int n);
/* A register no field of the encoding names; @extent 0 is all of it. */
void facts_reg(RegRole role, int num, int extent, bool write);
/* An immediate the translator computes, feeding every destination stated. */
void facts_imm(int64_t imm);
/* An offset the translator computes, which every address is formed with. */
void facts_offset(int64_t offset);
/* The one position of an operation by address, which moves no datum. */
void facts_address_only(unsigned int ea_ext);
/*
 * PLAN 04 §2.2: "Address-only operations fire one callback with `size = 0`
 * at the synthesized address"
 * What the translator delivers of memory itself, for a plugin: the address
 * of an operation by address, and one access of @bytes it states whole.
 */
void gen_plugin_address_only(DisasContext *s, TCGv_i64 addr);
void gen_plugin_whole_access(DisasContext *s, TCGv_i64 addr, int bytes,
                             bool store);
/*
 * The next memory position of the instruction fills, or drains, Vn/Zn @reg
 * lane for lane; with @held it is one of the @held lanes memory holds for a
 * register the load repeats them over.
 */
void facts_vpos(int reg, bool load, unsigned int held);
/*
 * The element accesses of an SVE or SME load, store or prefetch a helper
 * makes, of @width bytes each (0: by address only): @nreg registers from @zt
 * (0: none), governed by predicate @pg (negative for none), over @bytes of a
 * register (0: the whole of it).
 */
void facts_zmem(DisasContext *s, int zt, int nreg, int pg, int width,
                int bytes, bool store);
/*
 * Zn @reg holds the addresses, or the offsets, of a gather, a scatter or a
 * gather prefetch that predicate @pg governs.
 */
void facts_zindex(DisasContext *s, int reg, int pg);
/*
 * The one access of a whole register of @role, number @reg (negative: storage
 * that is no operand): what QEMU moves in pieces.
 */
void facts_whole_access(RegRole role, int reg, bool store);
/* A source the operations reach through a helper feeds every destination. */
void facts_feeds(RegRole role, int num);
/* The load whose datum the operations hand to a helper feeds them too. */
void facts_load_feeds(void);
bool logic_imm_decode_wmask(uint64_t *result, unsigned int immn,
                            unsigned int imms, unsigned int immr);
bool sve_access_check(DisasContext *s);
bool sme_enabled_check(DisasContext *s);
bool sme_enabled_check_with_svcr(DisasContext *s, unsigned);
uint32_t make_svemte_desc(DisasContext *s, unsigned vsz, uint32_t nregs,
                          uint32_t msz, bool is_write, uint32_t data);

/* This function corresponds to CheckStreamingSVEEnabled. */
static inline bool sme_sm_enabled_check(DisasContext *s)
{
    return sme_enabled_check_with_svcr(s, R_SVCR_SM_MASK);
}

/* This function corresponds to CheckSMEAndZAEnabled. */
static inline bool sme_za_enabled_check(DisasContext *s)
{
    return sme_enabled_check_with_svcr(s, R_SVCR_ZA_MASK);
}

/* Note that this function corresponds to CheckStreamingSVEAndZAEnabled. */
static inline bool sme_smza_enabled_check(DisasContext *s)
{
    return sme_enabled_check_with_svcr(s, R_SVCR_SM_MASK | R_SVCR_ZA_MASK);
}

TCGv_i64 clean_data_tbi(DisasContext *s, TCGv_i64 addr);
TCGv_i64 gen_mte_check1(DisasContext *s, TCGv_i64 addr, bool is_write,
                        bool tag_checked, MemOp memop);
TCGv_i64 gen_mte_checkN(DisasContext *s, TCGv_i64 addr, bool is_write,
                        bool tag_checked, int total_size, MemOp memop);

/* We should have at some point before trying to access an FP register
 * done the necessary access check, so assert that
 * (a) we did the check and
 * (b) we didn't then just plough ahead anyway if it failed.
 * Print the instruction pattern in the abort message so we can figure
 * out what we need to fix if a user encounters this problem in the wild.
 */
static inline void assert_fp_access_checked(DisasContext *s)
{
#ifdef CONFIG_DEBUG_TCG
    if (unlikely(s->fp_access_checked <= 0)) {
        fprintf(stderr, "target-arm: FP access check missing for "
                "instruction 0x%08x\n", s->insn);
        abort();
    }
#endif
}

/* Return the offset into CPUARMState of an element of specified
 * size, 'element' places in from the least significant end of
 * the FP/vector register Qn.
 */
static inline int vec_reg_offset(DisasContext *s, int regno,
                                 int element, MemOp size)
{
    int element_size = 1 << size;
    int offs = element * element_size;
#if HOST_BIG_ENDIAN
    /* This is complicated slightly because vfp.zregs[n].d[0] is
     * still the lowest and vfp.zregs[n].d[15] the highest of the
     * 256 byte vector, even on big endian systems.
     *
     * Calculate the offset assuming fully little-endian,
     * then XOR to account for the order of the 8-byte units.
     *
     * For 16 byte elements, the two 8 byte halves will not form a
     * host int128 if the host is bigendian, since they're in the
     * wrong order.  However the only 16 byte operation we have is
     * a move, so we can ignore this for the moment.  More complicated
     * operations will have to special case loading and storing from
     * the zregs array.
     */
    if (element_size < 8) {
        offs ^= 8 - element_size;
    }
#endif
    offs += offsetof(CPUARMState, vfp.zregs[regno]);
    assert_fp_access_checked(s);
    return offs;
}

/* Return the offset info CPUARMState of the "whole" vector register Qn.  */
static inline int vec_full_reg_offset(DisasContext *s, int regno)
{
    assert_fp_access_checked(s);
    return offsetof(CPUARMState, vfp.zregs[regno]);
}

/* Return a newly allocated pointer to the vector register.  */
static inline TCGv_ptr vec_full_reg_ptr(DisasContext *s, int regno)
{
    TCGv_ptr ret = tcg_temp_new_ptr();
    tcg_gen_addi_ptr(ret, tcg_env, vec_full_reg_offset(s, regno));
    return ret;
}

/* Return the byte size of the "whole" vector register, VL / 8.  */
static inline int vec_full_reg_size(DisasContext *s)
{
    return s->vl;
}

/* Return the byte size of the vector register, SVL / 8. */
static inline int streaming_vec_reg_size(DisasContext *s)
{
    return s->svl;
}

/*
 * Return the offset info CPUARMState of the predicate vector register Pn.
 * Note for this purpose, FFR is P16.
 */
static inline int pred_full_reg_offset(DisasContext *s, int regno)
{
    return offsetof(CPUARMState, vfp.pregs[regno]);
}

/* Return the byte size of the whole predicate register, VL / 64.  */
static inline int pred_full_reg_size(DisasContext *s)
{
    return s->vl >> 3;
}

/* Return the byte size of the predicate register, SVL / 64.  */
static inline int streaming_pred_reg_size(DisasContext *s)
{
    return s->svl >> 3;
}

/*
 * Round up the size of a register to a size allowed by
 * the tcg vector infrastructure.  Any operation which uses this
 * size may assume that the bits above pred_full_reg_size are zero,
 * and must leave them the same way.
 *
 * Note that this is not needed for the vector registers as they
 * are always properly sized for tcg vectors.
 */
static inline int size_for_gvec(int size)
{
    if (size <= 8) {
        return 8;
    } else {
        return QEMU_ALIGN_UP(size, 16);
    }
}

static inline int pred_gvec_reg_size(DisasContext *s)
{
    return size_for_gvec(pred_full_reg_size(s));
}

/* Return a newly allocated pointer to the predicate register.  */
static inline TCGv_ptr pred_full_reg_ptr(DisasContext *s, int regno)
{
    TCGv_ptr ret = tcg_temp_new_ptr();
    tcg_gen_addi_ptr(ret, tcg_env, pred_full_reg_offset(s, regno));
    return ret;
}

/*
 * Return the ARMFPStatusFlavour to use based on element size and
 * whether FPCR.AH is set.
 */
static inline ARMFPStatusFlavour select_ah_fpst(DisasContext *s, MemOp esz)
{
    if (s->fpcr_ah) {
        return esz == MO_16 ? FPST_AH_F16 : FPST_AH;
    } else {
        return esz == MO_16 ? FPST_A64_F16 : FPST_A64;
    }
}

bool disas_sve(DisasContext *, uint32_t);
bool disas_sme(DisasContext *, uint32_t);

void gen_gvec_rax1(unsigned vece, uint32_t rd_ofs, uint32_t rn_ofs,
                   uint32_t rm_ofs, uint32_t opr_sz, uint32_t max_sz);
void gen_gvec_xar(unsigned vece, uint32_t rd_ofs, uint32_t rn_ofs,
                  uint32_t rm_ofs, int64_t shift,
                  uint32_t opr_sz, uint32_t max_sz);
void gen_gvec_eor3(unsigned vece, uint32_t d, uint32_t n, uint32_t m,
                   uint32_t a, uint32_t oprsz, uint32_t maxsz);
void gen_gvec_bcax(unsigned vece, uint32_t d, uint32_t n, uint32_t m,
                   uint32_t a, uint32_t oprsz, uint32_t maxsz);

void gen_suqadd_bhs(TCGv_i64 res, TCGv_i64 qc,
                    TCGv_i64 a, TCGv_i64 b, MemOp esz);
void gen_suqadd_d(TCGv_i64 res, TCGv_i64 qc, TCGv_i64 a, TCGv_i64 b);
void gen_gvec_suqadd_qc(unsigned vece, uint32_t rd_ofs,
                        uint32_t rn_ofs, uint32_t rm_ofs,
                        uint32_t opr_sz, uint32_t max_sz);

void gen_usqadd_bhs(TCGv_i64 res, TCGv_i64 qc,
                    TCGv_i64 a, TCGv_i64 b, MemOp esz);
void gen_usqadd_d(TCGv_i64 res, TCGv_i64 qc, TCGv_i64 a, TCGv_i64 b);
void gen_gvec_usqadd_qc(unsigned vece, uint32_t rd_ofs,
                        uint32_t rn_ofs, uint32_t rm_ofs,
                        uint32_t opr_sz, uint32_t max_sz);

void gen_sve_ldr(DisasContext *s, TCGv_ptr, int vofs, int len, int rn, int imm);
void gen_sve_str(DisasContext *s, TCGv_ptr, int vofs, int len, int rn, int imm);

#endif /* TARGET_ARM_TRANSLATE_A64_H */
