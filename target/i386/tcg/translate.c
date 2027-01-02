/*
 *  i386 translation
 *
 *  Copyright (c) 2003 Fabrice Bellard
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
#include "qemu/osdep.h"

#include "qemu/host-utils.h"
#include "cpu.h"
#include "exec/exec-all.h"
#include "exec/translation-block.h"
#include "tcg/tcg-op.h"
#include "tcg/tcg-op-gvec.h"
#include "exec/translator.h"
#include "fpu/softfloat.h"

#include "exec/helper-proto.h"
#include "exec/helper-gen.h"
#include "helper-tcg.h"
#include "decode-new.h"
/* PLAN 04 §2.1: "A decode site is the unit that states facts" */
#include "exec/insn-facts.h"
#include "exec/plugin-gen.h"
#include "qemu/error-report.h"

#include "exec/log.h"

#define HELPER_H "helper.h"
#include "exec/helper-info.c.inc"
#undef  HELPER_H

/* Fixes for Windows namespace pollution.  */
#undef IN
#undef OUT

#define PREFIX_REPZ   0x01
#define PREFIX_REPNZ  0x02
#define PREFIX_LOCK   0x04
#define PREFIX_DATA   0x08
#define PREFIX_ADR    0x10
#define PREFIX_VEX    0x20
#define PREFIX_REX    0x40

#ifdef TARGET_X86_64
# define ctztl  ctz64
# define clztl  clz64
#else
# define ctztl  ctz32
# define clztl  clz32
#endif

/* For a switch indexed by MODRM, match all memory operands for a given OP.  */
#define CASE_MODRM_MEM_OP(OP) \
    case (0 << 6) | (OP << 3) | 0 ... (0 << 6) | (OP << 3) | 7: \
    case (1 << 6) | (OP << 3) | 0 ... (1 << 6) | (OP << 3) | 7: \
    case (2 << 6) | (OP << 3) | 0 ... (2 << 6) | (OP << 3) | 7

#define CASE_MODRM_OP(OP) \
    case (0 << 6) | (OP << 3) | 0 ... (0 << 6) | (OP << 3) | 7: \
    case (1 << 6) | (OP << 3) | 0 ... (1 << 6) | (OP << 3) | 7: \
    case (2 << 6) | (OP << 3) | 0 ... (2 << 6) | (OP << 3) | 7: \
    case (3 << 6) | (OP << 3) | 0 ... (3 << 6) | (OP << 3) | 7

//#define MACRO_TEST   1

/* global register indexes */
static TCGv cpu_cc_dst, cpu_cc_src, cpu_cc_src2;
static TCGv cpu_eip;
static TCGv_i32 cpu_cc_op;
static TCGv cpu_regs[CPU_NB_REGS];
static TCGv cpu_seg_base[6];
static TCGv_i64 cpu_bndl[4];
static TCGv_i64 cpu_bndu[4];

typedef struct DisasContext {
    DisasContextBase base;

    target_ulong pc;       /* pc = eip + cs_base */
    target_ulong cs_base;  /* base of CS segment */
    target_ulong pc_save;

    MemOp aflag;
    MemOp dflag;

    int8_t override; /* -1 if no override, else R_CS, R_DS, etc */
    uint8_t prefix;

    bool has_modrm;
    uint8_t modrm;

#ifndef CONFIG_USER_ONLY
    uint8_t cpl;   /* code priv level */
    uint8_t iopl;  /* i/o priv level */
#endif
    uint8_t vex_l;  /* vex vector length */
    uint8_t vex_v;  /* vex vvvv register, without 1's complement.  */
    uint8_t popl_esp_hack; /* for correct popl with esp base handling */
    uint8_t rip_offset; /* only used in x86_64, but left for simplicity */

#ifdef TARGET_X86_64
    uint8_t rex_r;
    uint8_t rex_x;
    uint8_t rex_b;
#endif
    bool vex_w; /* used by AVX even on 32-bit processors */
    bool jmp_opt; /* use direct block chaining for direct jumps */
    bool cc_op_dirty;

    CCOp cc_op;  /* current CC operation */
    int mem_index; /* select memory access functions */
    uint32_t flags; /* all execution flags */
    int cpuid_features;
    int cpuid_ext_features;
    int cpuid_ext2_features;
    int cpuid_ext3_features;
    int cpuid_7_0_ebx_features;
    int cpuid_7_0_ecx_features;
    int cpuid_7_1_eax_features;
    int cpuid_xsave_features;

    /* TCG local temps */
    TCGv cc_srcT;
    TCGv A0;
    TCGv T0;
    TCGv T1;

    /* TCG local register indexes (only used inside old micro ops) */
    TCGv tmp0;
    TCGv tmp4;
    TCGv_i32 tmp2_i32;
    TCGv_i32 tmp3_i32;
    TCGv_i64 tmp1_i64;

    sigjmp_buf jmpbuf;
    TCGOp *prev_insn_start;
    /*
     * PLAN 04 §2.1: "A decode site is the unit that states facts"
     * The decode statements of the instruction being translated (P1): its
     * site and whether the site states, the decoded instruction, the
     * outcomes the emulator's own branches raised (X86_OUT_*), what the
     * code generators noted for x86_facts_end() (X86_NOTE_*, the branch
     * kind and target, the element of a gather's index vector), the sources
     * read as data, those of the memory operand's address, those every
     * result depends on, the operands as the decode gave them (a code
     * generator and the writeback change those of the decoded instruction),
     * and the x87 registers read and written, bit i the one i below the top.
     */
    const char *facts_name;
    X86DecodedInsn *facts_decode;
    X86DecodedOp facts_op[3];
    uint64_t facts_out;
    unsigned int facts_site, facts_ea_ext, facts_note;
    uint8_t facts_kind, facts_flags, facts_gather, facts_stack[2];
    bool facts_stated, facts_locked;
    target_ulong facts_target;
    InsnFactsMask facts_data, facts_addr, facts_every;
    /*
     * What the statements leave for the execution's delivery (P2), emitted
     * when the instruction's code is in: the accesses a helper makes whole,
     * one of no bytes being the address of an operation by address.
     * PLAN 02a §2: "an access the emulator performs in pieces is reported as
     * the one access the architecture performs"
     */
    struct {
        bool store;
        unsigned int bytes;
    } facts_area[2];
    unsigned int facts_n_area;
    TCGOp *prev_insn_end;
} DisasContext;

/*
 * Point EIP to next instruction before ending translation.
 * For instructions that can change hflags.
 */
#define DISAS_EOB_NEXT         DISAS_TARGET_0

/*
 * Point EIP to next instruction and set HF_INHIBIT_IRQ if not
 * already set.  For instructions that activate interrupt shadow.
 */
#define DISAS_EOB_INHIBIT_IRQ  DISAS_TARGET_1

/*
 * Return to the main loop; EIP might have already been updated
 * but even in that case do not use lookup_and_goto_ptr().
 */
#define DISAS_EOB_ONLY         DISAS_TARGET_2

/*
 * EIP has already been updated.  For jumps that wish to use
 * lookup_and_goto_ptr()
 */
#define DISAS_JUMP             DISAS_TARGET_3

/*
 * EIP has already been updated.  Use updated value of
 * EFLAGS.TF to determine singlestep trap (SYSCALL/SYSRET).
 */
#define DISAS_EOB_RECHECK_TF   DISAS_TARGET_4

/* The environment in which user-only runs is constrained. */
#ifdef CONFIG_USER_ONLY
#define PE(S)     true
#define CPL(S)    3
#define IOPL(S)   0
#define SVME(S)   false
#define GUEST(S)  false
#else
#define PE(S)     (((S)->flags & HF_PE_MASK) != 0)
#define CPL(S)    ((S)->cpl)
#define IOPL(S)   ((S)->iopl)
#define SVME(S)   (((S)->flags & HF_SVME_MASK) != 0)
#define GUEST(S)  (((S)->flags & HF_GUEST_MASK) != 0)
#endif
#if defined(CONFIG_USER_ONLY) && defined(TARGET_X86_64)
#define VM86(S)   false
#define CODE32(S) true
#define SS32(S)   true
#define ADDSEG(S) false
#else
#define VM86(S)   (((S)->flags & HF_VM_MASK) != 0)
#define CODE32(S) (((S)->flags & HF_CS32_MASK) != 0)
#define SS32(S)   (((S)->flags & HF_SS32_MASK) != 0)
#define ADDSEG(S) (((S)->flags & HF_ADDSEG_MASK) != 0)
#endif
#if !defined(TARGET_X86_64)
#define CODE64(S) false
#elif defined(CONFIG_USER_ONLY)
#define CODE64(S) true
#else
#define CODE64(S) (((S)->flags & HF_CS64_MASK) != 0)
#endif
#if defined(CONFIG_USER_ONLY) || defined(TARGET_X86_64)
#define LMA(S)    (((S)->flags & HF_LMA_MASK) != 0)
#else
#define LMA(S)    false
#endif

#ifdef TARGET_X86_64
#define REX_PREFIX(S)  (((S)->prefix & PREFIX_REX) != 0)
#define REX_W(S)       ((S)->vex_w)
#define REX_R(S)       ((S)->rex_r + 0)
#define REX_X(S)       ((S)->rex_x + 0)
#define REX_B(S)       ((S)->rex_b + 0)
#else
#define REX_PREFIX(S)  false
#define REX_W(S)       false
#define REX_R(S)       0
#define REX_X(S)       0
#define REX_B(S)       0
#endif

/*
 * Many system-only helpers are not reachable for user-only.
 * Define stub generators here, so that we need not either sprinkle
 * ifdefs through the translator, nor provide the helper function.
 */
#define STUB_HELPER(NAME, ...) \
    static inline void gen_helper_##NAME(__VA_ARGS__) \
    { qemu_build_not_reached(); }

#ifdef CONFIG_USER_ONLY
STUB_HELPER(clgi, TCGv_env env)
STUB_HELPER(flush_page, TCGv_env env, TCGv addr)
STUB_HELPER(inb, TCGv ret, TCGv_env env, TCGv_i32 port)
STUB_HELPER(inw, TCGv ret, TCGv_env env, TCGv_i32 port)
STUB_HELPER(inl, TCGv ret, TCGv_env env, TCGv_i32 port)
STUB_HELPER(monitor, TCGv_env env, TCGv addr)
STUB_HELPER(mwait, TCGv_env env, TCGv_i32 pc_ofs)
STUB_HELPER(outb, TCGv_env env, TCGv_i32 port, TCGv_i32 val)
STUB_HELPER(outw, TCGv_env env, TCGv_i32 port, TCGv_i32 val)
STUB_HELPER(outl, TCGv_env env, TCGv_i32 port, TCGv_i32 val)
STUB_HELPER(stgi, TCGv_env env)
STUB_HELPER(svm_check_intercept, TCGv_env env, TCGv_i32 type)
STUB_HELPER(vmload, TCGv_env env, TCGv_i32 aflag)
STUB_HELPER(vmmcall, TCGv_env env)
STUB_HELPER(vmrun, TCGv_env env, TCGv_i32 aflag, TCGv_i32 pc_ofs)
STUB_HELPER(vmsave, TCGv_env env, TCGv_i32 aflag)
STUB_HELPER(write_crN, TCGv_env env, TCGv_i32 reg, TCGv val)
#endif

static void gen_jmp_rel(DisasContext *s, MemOp ot, int diff, int tb_num);
static void gen_jmp_rel_csize(DisasContext *s, int diff, int tb_num);
static void gen_exception_gpf(DisasContext *s);

/* i386 shift ops */
enum {
    OP_ROL,
    OP_ROR,
    OP_RCL,
    OP_RCR,
    OP_SHL,
    OP_SHR,
    OP_SHL1, /* undocumented */
    OP_SAR = 7,
};

enum {
    JCC_O,
    JCC_B,
    JCC_Z,
    JCC_BE,
    JCC_S,
    JCC_P,
    JCC_L,
    JCC_LE,
};

enum {
    USES_CC_DST  = 1,
    USES_CC_SRC  = 2,
    USES_CC_SRC2 = 4,
    USES_CC_SRCT = 8,
};

/* Bit set if the global variable is live after setting CC_OP to X.  */
static const uint8_t cc_op_live_[] = {
    [CC_OP_DYNAMIC] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_EFLAGS] = USES_CC_SRC,
    [CC_OP_MULB ... CC_OP_MULQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_ADDB ... CC_OP_ADDQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_ADCB ... CC_OP_ADCQ] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_SUBB ... CC_OP_SUBQ] = USES_CC_DST | USES_CC_SRC | USES_CC_SRCT,
    [CC_OP_SBBB ... CC_OP_SBBQ] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_LOGICB ... CC_OP_LOGICQ] = USES_CC_DST,
    [CC_OP_INCB ... CC_OP_INCQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_DECB ... CC_OP_DECQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_SHLB ... CC_OP_SHLQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_SARB ... CC_OP_SARQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_BMILGB ... CC_OP_BMILGQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_BLSIB ... CC_OP_BLSIQ] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_ADCX] = USES_CC_DST | USES_CC_SRC,
    [CC_OP_ADOX] = USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_ADCOX] = USES_CC_DST | USES_CC_SRC | USES_CC_SRC2,
    [CC_OP_POPCNT] = USES_CC_DST,
};

static uint8_t cc_op_live(CCOp op)
{
    uint8_t result;
    assert(op >= 0 && op < ARRAY_SIZE(cc_op_live_));

    /*
     * Check that the array is fully populated.  A zero entry would correspond
     * to a fixed value of EFLAGS, which can be obtained with CC_OP_EFLAGS
     * as well.
     */
    result = cc_op_live_[op];
    assert(result);
    return result;
}

static void set_cc_op_1(DisasContext *s, CCOp op, bool dirty)
{
    int dead;

    if (s->cc_op == op) {
        return;
    }

    /* Discard CC computation that will no longer be used.  */
    dead = cc_op_live(s->cc_op) & ~cc_op_live(op);
    if (dead & USES_CC_DST) {
        tcg_gen_discard_tl(cpu_cc_dst);
    }
    if (dead & USES_CC_SRC) {
        tcg_gen_discard_tl(cpu_cc_src);
    }
    if (dead & USES_CC_SRC2) {
        tcg_gen_discard_tl(cpu_cc_src2);
    }
    if (dead & USES_CC_SRCT) {
        tcg_gen_discard_tl(s->cc_srcT);
    }

    if (dirty && s->cc_op == CC_OP_DYNAMIC) {
        tcg_gen_discard_i32(cpu_cc_op);
    }
    s->cc_op_dirty = dirty;
    s->cc_op = op;
}

static void set_cc_op(DisasContext *s, CCOp op)
{
    /*
     * The DYNAMIC setting is translator only, everything else
     * will be spilled later.
     */
    set_cc_op_1(s, op, op != CC_OP_DYNAMIC);
}

static void assume_cc_op(DisasContext *s, CCOp op)
{
    set_cc_op_1(s, op, false);
}

static void gen_update_cc_op(DisasContext *s)
{
    if (s->cc_op_dirty) {
        tcg_gen_movi_i32(cpu_cc_op, s->cc_op);
        s->cc_op_dirty = false;
    }
}

#ifdef TARGET_X86_64

#define NB_OP_SIZES 4

#else /* !TARGET_X86_64 */

#define NB_OP_SIZES 3

#endif /* !TARGET_X86_64 */

#if HOST_BIG_ENDIAN
#define REG_B_OFFSET (sizeof(target_ulong) - 1)
#define REG_H_OFFSET (sizeof(target_ulong) - 2)
#define REG_W_OFFSET (sizeof(target_ulong) - 2)
#define REG_L_OFFSET (sizeof(target_ulong) - 4)
#define REG_LH_OFFSET (sizeof(target_ulong) - 8)
#else
#define REG_B_OFFSET 0
#define REG_H_OFFSET 1
#define REG_W_OFFSET 0
#define REG_L_OFFSET 0
#define REG_LH_OFFSET 4
#endif

/* In instruction encodings for byte register accesses the
 * register number usually indicates "low 8 bits of register N";
 * however there are some special cases where N 4..7 indicates
 * [AH, CH, DH, BH], ie "bits 15..8 of register N-4". Return
 * true for this special case, false otherwise.
 */
static inline bool byte_reg_is_xH(DisasContext *s, int reg)
{
    /* Any time the REX prefix is present, byte registers are uniform */
    if (reg < 4 || REX_PREFIX(s)) {
        return false;
    }
    return true;
}

/*
 * The decode statements (ChampSim Tracer, P1).
 *
 * PLAN 04 §2.1: "every register the instruction may read and may write, from
 * the decode rule — the register fields of the encoding (decodetree arguments
 * on AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on x86) plus the
 * class's implicit operands from a per-target table"
 *
 * A fact is stated where the emulator's own code has decided it, and nothing
 * here tests a field of the encoding a second time.  The row the decode
 * ended on is the site: its word and implicit operands come from
 * target/i386/insn-facts-words.tsv and insn-facts-implicit.tsv through the
 * generated x86_site_cells() and x86_site_word(), and the operands it decoded
 * give the register fields (x86_facts_end).  The function that forms an
 * address states the registers it forms it from (gen_lea_modrm_1,
 * gen_lea_v_seg_dest).  Where the emulator decides further inside a site, the
 * branch that decides says so: it raises an outcome the tables name
 * (x86_facts_outcome), or notes what it does (its branch kind, the accesses
 * its helper makes).  A register is named by the C expression
 * INSN_FACTS_REG_<name>, its number within its role.
 * PLAN 02a §1: "the emulator states, from its own decode rule, the facts
 * that do not change between executions"
 * PLAN 03 §P1: "RegRef { arch reg id, role, width, extent }"
 */

/* The system registers, numbered within their role. */
typedef enum X86SysReg {
    X86_SYS_SEG = 0,            /* + R_ES .. R_GS: a segment */
    X86_SYS_CR = 0x10,          /* + n */
    X86_SYS_DR = 0x20,          /* + n */
    X86_SYS_BND = 0x30,         /* + n */
    X86_SYS_DF = 0x40,
    X86_SYS_XCR0,
    X86_SYS_PKRU,
    X86_SYS_GDTR,
    X86_SYS_IDTR,
    X86_SYS_LDTR,
    X86_SYS_TR,
    X86_SYS_MSR,                /* the model-specific registers, as one */
    X86_SYS_KERNELGSBASE,
    X86_SYS_TSC,
    X86_SYS_FPUS,               /* the x87 status word and the tags, as one */
    X86_SYS_BNDCS,              /* BNDCFGU and BNDSTATUS, as one */
    X86_SYS_MSRS,               /* several of MSR at once: no one value */
} X86SysReg;

/*
 * The bytes of a segment register, as of the local descriptor table's and
 * the task's: the base first, which alone enters an address and alone moves
 * by itself, then the limit, the selector and the attributes
 * (x86_read_segment()).
 */
#define X86_SEG_BYTES           16

/*
 * The floating-point control registers, numbered within their role: what FP
 * arithmetic rounds by.  The x87 status word is none of them: every x87
 * instruction moves the stack top or a condition code, and under one id with
 * the control each would seem to rewrite what its neighbours round by.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
enum {
    X86_FPCTRL_MXCSR,
    X86_FPCTRL_FPUC,
};

/*
 * Names the tables use for more than one register, or for one the decoded
 * instruction picks (x86_facts_cell).
 */
enum {
    X86_FACTS_STACK = 0x1000,   /* the eight x87 registers */
    X86_FACTS_TOP,              /* the x87 status word, for the stack top */
    X86_FACTS_XMMALL,           /* every XMM/YMM register */
    X86_FACTS_BNDALL,           /* the four bound registers */
    X86_FACTS_GPRALL,           /* every general register */
    X86_FACTS_SEGALL,           /* the six segment registers */
    X86_FACTS_OP0,             /* the register operand 0, 1 or 2 */
    X86_FACTS_OP1,
    X86_FACTS_OP2,
    X86_FACTS_ST,               /* + i: the x87 register i below the top */
};
#define X86_FACTS_OSIZE         (-1)    /* extent: the operand size's */

/*
 * The registers the tables name.
 * PLAN 02a §1: "every architectural register the instruction may read and
 * every one it may write"
 */
#define INSN_FACTS_REG_rax      R_EAX
#define INSN_FACTS_REG_rcx      R_ECX
#define INSN_FACTS_REG_rdx      R_EDX
#define INSN_FACTS_REG_rbx      R_EBX
#define INSN_FACTS_REG_rsp      R_ESP
#define INSN_FACTS_REG_rbp      R_EBP
#define INSN_FACTS_REG_rsi      R_ESI
#define INSN_FACTS_REG_rdi      R_EDI
#define INSN_FACTS_REG_r11      11
#define INSN_FACTS_REG_gprall   X86_FACTS_GPRALL
#define INSN_FACTS_REG_rm       ((s->modrm & 7) | REX_B(s))
#define INSN_FACTS_REG_vvvv     (s->vex_v)
#define INSN_FACTS_REG_op0      X86_FACTS_OP0
#define INSN_FACTS_REG_op1      X86_FACTS_OP1
#define INSN_FACTS_REG_op2      X86_FACTS_OP2
#define INSN_FACTS_REG_pc       0
#define INSN_FACTS_REG_eflags   0
#define INSN_FACTS_REG_stack    X86_FACTS_STACK
#define INSN_FACTS_REG_st0      X86_FACTS_ST
#define INSN_FACTS_REG_st1      (X86_FACTS_ST + 1)
#define INSN_FACTS_REG_sti      (X86_FACTS_ST + (s->modrm & 7))
#define INSN_FACTS_REG_pushed   (X86_FACTS_ST + 7)
#define INSN_FACTS_REG_result   (X86_FACTS_ST + (decode->b & 4 ? \
                                                 s->modrm & 7 : 0))
#define INSN_FACTS_REG_top      X86_FACTS_TOP
#define INSN_FACTS_REG_xmm0     0
#define INSN_FACTS_REG_xmmall   X86_FACTS_XMMALL
#define INSN_FACTS_REG_is4      ((decode->immediate >> 4) & 15)
#define INSN_FACTS_REG_mxcsr    X86_FPCTRL_MXCSR
#define INSN_FACTS_REG_fpus     X86_SYS_FPUS
#define INSN_FACTS_REG_fpuc     X86_FPCTRL_FPUC
#define INSN_FACTS_REG_es       (X86_SYS_SEG + R_ES)
#define INSN_FACTS_REG_cs       (X86_SYS_SEG + R_CS)
#define INSN_FACTS_REG_ss       (X86_SYS_SEG + R_SS)
#define INSN_FACTS_REG_ds       (X86_SYS_SEG + R_DS)
#define INSN_FACTS_REG_fs       (X86_SYS_SEG + R_FS)
#define INSN_FACTS_REG_gs       (X86_SYS_SEG + R_GS)
#define INSN_FACTS_REG_segreg   (X86_SYS_SEG + (s->modrm & 8 ? R_GS : R_FS))
#define INSN_FACTS_REG_segall   X86_FACTS_SEGALL
#define INSN_FACTS_REG_cr0      X86_SYS_CR
#define INSN_FACTS_REG_cr2      (X86_SYS_CR + 2)
#define INSN_FACTS_REG_cr3      (X86_SYS_CR + 3)
#define INSN_FACTS_REG_cr4      (X86_SYS_CR + 4)
#define INSN_FACTS_REG_dr6      (X86_SYS_DR + 6)
#define INSN_FACTS_REG_dr7      (X86_SYS_DR + 7)
#define INSN_FACTS_REG_bndreg   (X86_SYS_BND + ((s->modrm >> 3) & 7))
#define INSN_FACTS_REG_bndrm    (X86_SYS_BND + (s->modrm & 7))
#define INSN_FACTS_REG_bndall   X86_FACTS_BNDALL
#define INSN_FACTS_REG_bndcs    X86_SYS_BNDCS
#define INSN_FACTS_REG_df       X86_SYS_DF
#define INSN_FACTS_REG_xcr0     X86_SYS_XCR0
#define INSN_FACTS_REG_pkru     X86_SYS_PKRU
#define INSN_FACTS_REG_gdtr     X86_SYS_GDTR
#define INSN_FACTS_REG_idtr     X86_SYS_IDTR
#define INSN_FACTS_REG_ldtr     X86_SYS_LDTR
#define INSN_FACTS_REG_tr       X86_SYS_TR
#define INSN_FACTS_REG_msr      X86_SYS_MSR
#define INSN_FACTS_REG_msrs     X86_SYS_MSRS
#define INSN_FACTS_REG_kernelgsbase X86_SYS_KERNELGSBASE

/* The test `user` of a cell: the build is the user-mode emulator. */
#ifdef CONFIG_USER_ONLY
#define X86_FACTS_USER          1
#else
#define X86_FACTS_USER          0
#endif

/*
 * The outcomes the tables name (X86_OUT_<name>) and the site numbers,
 * generated from the two tables by
 * contrib/plugins/champsim_tracer/tools/x86_facts_gen.py; the statements of
 * the same fragment are included behind the code generators.
 * PLAN 04 §2.1: "Each target carries one table
 * `target/<isa>/insn-facts-words.tsv` (new): one row per decode site, naming
 * the generic word that site states."
 */
#define X86_FACTS_NAMES
#include "insn-facts-x86.c.inc"
#undef X86_FACTS_NAMES

static bool x86_site_cells(DisasContext *s, X86DecodedInsn *decode,
                           unsigned int site, uint64_t out);
static void x86_facts_begin(DisasContext *s, X86DecodedInsn *decode);

/* What the code generators note for x86_facts_end(). */
enum {
    X86_NOTE_EA = 1 << 0,       /* an address was formed from the ModRM parts */
    X86_NOTE_TARGET = 1 << 1,   /* gen_jmp_rel() computed a target */
    X86_NOTE_CARRY = 1 << 2,    /* the flags read reach every result */
    X86_NOTE_EVERY = 1 << 3,    /* every datum read reaches every result */
    X86_NOTE_UNREAD = 1 << 4,   /* operand 1 is not read */
    X86_NOTE_LEA = 1 << 5,      /* the address registers are the data */
    X86_NOTE_CALL = 1 << 6,     /* the operand is where control goes */
    X86_NOTE_NO_IMM = 1 << 7,   /* the trailing byte is no immediate */
    X86_NOTE_ENTER = 1 << 8,    /* the first of two immediates, to rSP */
    X86_NOTE_PUSH = 1 << 9,     /* an immediate is the datum stored */
    X86_NOTE_XCHG = 1 << 10,    /* what is stored is no function of the load */
    X86_NOTE_CMPXCHG = 1 << 11, /* flags from rAX and the destination */
    X86_NOTE_CMPXCHG_WIDE = 1 << 12,    /* ZF from rDX:rAX and it; rest kept */
    X86_NOTE_SCAN = 1 << 13,    /* ZF from the source of a bit scan */
    X86_NOTE_STORE = 1 << 14,   /* memory written through no ModRM operand */
    X86_NOTE_OWN = 1 << 15,     /* the row reads operand 0's own value before */
    X86_NOTE_TOP = 1 << 16,     /* of the x87 status only the stack moves */
    X86_NOTE_SEGMENT = 1 << 17, /* a segment register is loaded */
    X86_NOTE_PORT = 1 << 18,    /* the task state says if a port is open */
    X86_NOTE_PUSHES = 1 << 19,  /* two x87 results, the second pushed */
    X86_NOTE_RANGED = 1 << 20,  /* x87 results only of an operand in range */
};

/*
 * The operand size: that of the first operand the row gives, and the data
 * size where it gives none.
 */
static MemOp x86_facts_osize(DisasContext *s, X86DecodedInsn *decode)
{
    const X86OpEntry *e = &decode->e;

    if (e->op0 != X86_TYPE_None) {
        return s->facts_op[0].ot;
    }
    if (e->op1 != X86_TYPE_None) {
        return s->facts_op[1].ot;
    }
    return e->op2 != X86_TYPE_None ? s->facts_op[2].ot : s->dflag;
}

/* A 32-bit write of a general register zero-extends: all of it is written. */
static int x86_facts_extent(MemOp ot)
{
    return ot == MO_8 ? 1 : ot == MO_16 ? 2 : 8;
}

/*
 * One register read (a source of the instruction's data, or of the address
 * of its memory operand) or written.
 * PLAN 04 §2.1: "every register the instruction may read and may write, from
 * the decode rule"
 */
static void x86_facts_reg(DisasContext *s, bool write, RegRole role, int id,
                          int extent, bool address)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    RegRef r = { .arch_id = id, .role = role, .extent = extent };

    if (write) {
        insn_facts_operands(ctx, NULL, 0, &r, 1);
        return;
    }
    insn_facts_operands(ctx, &r, 1, NULL, 0);
    insn_facts_mask_set(address ? &s->facts_addr : &s->facts_data,
                        insn_facts_index(ctx, false, role, id));
}

/*
 * Add the stated source @id of @role to a set of sources.
 * PLAN 02a §1: "for each destination, which sources and which loads it depends
 * on"
 */
static void x86_facts_src(InsnFactsMask *set, RegRole role, int id)
{
    insn_facts_mask_set(set, insn_facts_index(tcg_ctx->insn_facts, false,
                                              role, id));
}

/*
 * The stated destination @id of @role, made of the @n stated sources @from
 * and of nothing else the instruction reads.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void x86_facts_made(RegRole role, int id, const RegRef *from,
                           unsigned int n)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    InsnFactsMask src = {};

    for (unsigned int i = 0; i < n; i++) {
        x86_facts_src(&src, from[i].role, from[i].arch_id);
    }
    insn_facts_only(ctx, insn_facts_index(ctx, true, role, id), &src, NULL);
}

/* A register an instruction changes a part of, whose value is its own alone. */
static void x86_facts_own(RegRole role, int id)
{
    RegRef own = { .role = role, .arch_id = id };

    x86_facts_made(role, id, &own, 1);
}

/*
 * A register an instruction writes a part of, whose rest stays and is read by
 * no operation: a segment whose base alone moves, the bases a model-specific
 * register stands for.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 */
static void x86_facts_keeps(RegRole role, int id)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    InsnFactsMask own = {};

    x86_facts_src(&own, role, id);
    insn_facts_dep(ctx, insn_facts_index(ctx, true, role, id), &own, NULL);
}

/*
 * CS and SS, and (@rsp) the stack pointer, as SYSCALL, SYSENTER, SYSRET and
 * SYSEXIT load them: from the model-specific registers that hold them for
 * the system call, which are the kernel's and no user program's.
 * PLAN 02 §1.1: "Every architectural write is a destination."
 */
static const RegRef x86_msr = {
    .role = REG_ROLE_SYS, .arch_id = X86_SYS_MSR, .extent = 8,
};
#define X86_FACTS_N_MSR     (X86_FACTS_USER ? 0 : 1)

static void x86_facts_call_segments(bool rsp)
{
    insn_facts_operands(tcg_ctx->insn_facts, &x86_msr, X86_FACTS_N_MSR,
                        NULL, 0);
    x86_facts_made(REG_ROLE_SYS, X86_SYS_SEG + R_CS, &x86_msr,
                   X86_FACTS_N_MSR);
    x86_facts_made(REG_ROLE_SYS, X86_SYS_SEG + R_SS, &x86_msr,
                   X86_FACTS_N_MSR);
    if (rsp) {
        x86_facts_made(REG_ROLE_GPR, R_ESP, &x86_msr, X86_FACTS_N_MSR);
    }
}

/* Whether an operand is AH, CH, DH or BH, the second byte of its register. */
static bool x86_op_is_xH(DisasContext *s, const X86DecodedOp *op)
{
    return op->unit == X86_OP_INT && op->ot == MO_8 && !op->has_ea &&
           byte_reg_is_xH(s, op->n);
}

/*
 * The bytes of a vector register an instruction writes: the VEX forms clear
 * what lies above their result, the legacy ones keep the register's bits
 * from 128 up.
 * PLAN 02 §1.1: "with the extent written recorded; the consumer applies its
 * own merge"
 */
static int x86_facts_vsize(DisasContext *s)
{
    return s->prefix & PREFIX_VEX ? 32 : 16;
}

/*
 * The register a decoded operand names.  The access to a second byte lies in
 * the low two of the register.
 * PLAN 02 §1.1: "A narrow write (`AL`, a `W` register, one lane) is the same
 * register as the wide one, with the extent written recorded"
 */
static bool x86_facts_op_reg(DisasContext *s, const X86DecodedOp *op,
                             RegRef *r)
{
    switch (op->unit) {
    case X86_OP_INT:
        if (x86_op_is_xH(s, op)) {
            *r = (RegRef) { .role = REG_ROLE_GPR, .arch_id = op->n - 4,
                            .extent = 2 };
        } else {
            *r = (RegRef) { .role = REG_ROLE_GPR, .arch_id = op->n,
                            .extent = x86_facts_extent(op->ot) };
        }
        return true;
    case X86_OP_SSE:
        *r = (RegRef) { .role = REG_ROLE_VEC, .arch_id = op->n,
                        .extent = x86_facts_vsize(s) };
        return true;
    case X86_OP_MMX:
        *r = (RegRef) { .role = REG_ROLE_FPR, .arch_id = op->n, .extent = 8 };
        return true;
    case X86_OP_SEG:
        *r = (RegRef) { .role = REG_ROLE_SYS, .arch_id = X86_SYS_SEG + op->n,
                        .extent = X86_SEG_BYTES };
        return true;
    case X86_OP_CR:
        *r = (RegRef) { .role = REG_ROLE_SYS, .arch_id = X86_SYS_CR + op->n,
                        .extent = 8 };
        return true;
    case X86_OP_DR:
        /* DR4 and DR5, where they are no undefined encodings: DR6 and DR7 */
        *r = (RegRef) { .role = REG_ROLE_SYS, .extent = 8, .arch_id =
                        X86_SYS_DR + (op->n & 4 ? op->n | 2 : op->n) };
        return true;
    default:
        return false;
    }
}

/* A written register whose new value is no function of the operands. */
static void x86_facts_const(RegRole role, int id)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;

    insn_facts_dep(ctx, insn_facts_index(ctx, true, role, id), NULL, NULL);
}

/*
 * A register the instruction reads only to form an address, to step a
 * pointer or to find its operands is no datum of its results.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much
 * as a missing one"
 */
static void x86_facts_not_data(DisasContext *s, RegRole role, int id)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;

    if (insn_facts_stated(ctx, false, role, id)) {
        unsigned int i = insn_facts_index(ctx, false, role, id);

        s->facts_data.limb[i / 64] &= ~(1ull << (i % 64));
    }
}

/*
 * The register an operand names, written.  One whose second byte is written
 * keeps its lowest, which lies in the extent written, and reads it.  An MMX
 * register written is the whole x87 register, whose sign and exponent the
 * write sets.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 */
static void x86_facts_op_written(DisasContext *s, const X86DecodedOp *op,
                                 const RegRef *r)
{
    x86_facts_reg(s, true, r->role, r->arch_id,
                  op->unit == X86_OP_MMX ? 10 : r->extent, false);
    if (x86_op_is_xH(s, op)) {
        x86_facts_reg(s, false, r->role, r->arch_id, 1, false);
    }
}

/* One cell of the implicit table (x86_site_cells). */
static void x86_facts_cell(DisasContext *s, X86DecodedInsn *decode, bool write,
                           RegRole role, int id, int extent, bool is_const)
{
    bool top = false;
    int last = id;
    RegRef r;

    if (extent == X86_FACTS_OSIZE) {
        extent = role == REG_ROLE_VEC ? x86_facts_vsize(s)
                 : x86_facts_extent(x86_facts_osize(s, decode));
    }
    switch (id) {
    case X86_FACTS_ST ... X86_FACTS_ST + 7:
        s->facts_stack[write] |= 1 << (id - X86_FACTS_ST);
        /* fall through: which of the eight is the execution's to say */
    case X86_FACTS_STACK:
        id = 0;
        last = 7;
        break;
    case X86_FACTS_TOP:
        id = last = X86_SYS_FPUS;
        s->facts_note |= write ? X86_NOTE_TOP : 0;
        top = !write;
        break;
    case X86_FACTS_XMMALL:
        id = 0;
        last = CPU_NB_REGS - 1;
        break;
    case X86_FACTS_BNDALL:
        id = X86_SYS_BND;
        last = X86_SYS_BND + 3;
        break;
    case X86_FACTS_GPRALL:
        id = 0;
        last = CPU_NB_REGS - 1;
        break;
    case X86_FACTS_SEGALL:
        id = X86_SYS_SEG + R_ES;
        last = X86_SYS_SEG + R_GS;
        break;
    case X86_FACTS_OP0 ... X86_FACTS_OP2:
        if (s->facts_op[id - X86_FACTS_OP0].has_ea ||
            !x86_facts_op_reg(s, &s->facts_op[id - X86_FACTS_OP0], &r) ||
            r.role != role) {
            return;
        }
        /*
         * The row reads the destination's own value before: the lanes of it
         * that take part are stated by that (x86_lanes_form).
         * PLAN 02a §1: "A read-modify-write that keeps part of a register (a
         * merge) names the old value"
         */
        if (id == X86_FACTS_OP0 && !write &&
            (role == REG_ROLE_VEC || role == REG_ROLE_FPR)) {
            s->facts_note |= X86_NOTE_OWN;
        }
        if (write) {
            x86_facts_op_written(s, &s->facts_op[id - X86_FACTS_OP0], &r);
        }
        id = last = r.arch_id;
        extent = r.extent;
        break;
    }
    for (; id <= last; id++) {
        x86_facts_reg(s, write, role, id, extent, false);
        if (is_const) {
            x86_facts_const(role, id);
        }
    }
    if (top) {
        x86_facts_not_data(s, REG_ROLE_SYS, X86_SYS_FPUS);
    }
}

/*
 * A branch of the emulator's own code took the outcome @out, one the tables
 * name: the cells the site has under it are the instruction's from here on,
 * and the site's word is chosen by it at the end (x86_site_word).  A decode
 * function raises before the site is known; its outcome waits for the site
 * (x86_facts_state).
 * PLAN 02a §1: "the emulator states, from its own decode rule, the facts
 * that do not change between executions"
 */
static void x86_facts_outcome(DisasContext *s, uint64_t out)
{
    if (s->facts_out & out) {
        return;
    }
    s->facts_out |= out;
    if (s->facts_stated) {
        x86_site_cells(s, s->facts_decode, s->facts_site, out);
    }
}

/*
 * The results of an instruction that loads them from a block of the
 * processor's own, which the general register @reg addresses, are that
 * register's to find; nothing else it reads, to save it, reaches them.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much
 * as a missing one"
 */
static void x86_facts_data_from(DisasContext *s, int reg)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;

    s->facts_data = (InsnFactsMask) {};
    insn_facts_mask_set(&s->facts_data,
                        insn_facts_index(ctx, false, REG_ROLE_GPR, reg));
}

/*
 * The registers of an address the emulator forms from the parts the ModRM
 * decode gave (gen_lea_modrm_1): the base and the index, a vector register
 * under VSIB.  A RIP-relative operand reads the PC, which the decode folded
 * into the displacement.  The segment whose base is added is stated where it
 * is added (gen_lea_v_seg_dest).
 * PLAN 02a §1: "for each load, which registers its address depends on"
 */
static void x86_facts_address(DisasContext *s, const AddressParts *a,
                              bool is_vsib)
{
    s->facts_note |= X86_NOTE_EA;
    if (a->base >= 0) {
        x86_facts_reg(s, false, REG_ROLE_GPR, a->base, 0, true);
    } else if (a->base == -2) {
        x86_facts_reg(s, false, REG_ROLE_PC, INSN_FACTS_REG_pc, 0, true);
        s->facts_ea_ext |= INSN_FACTS_EA_FOLDED_PC;
    }
    if (a->index >= 0) {
        x86_facts_reg(s, false, is_vsib ? REG_ROLE_VEC : REG_ROLE_GPR,
                      a->index, 0, true);
    }
}

/*
 * An access of @bytes at the ModRM operand's address that a helper makes
 * whole: a state area, an 80-bit value; and, of no bytes, the address an
 * operation by address names.  It is delivered when the instruction's code
 * is in (x86_plugin_delivery).
 * PLAN 04 §2.1: "one load or store position the instruction performs inside a
 * helper, invisible to the op-walk"
 * PLAN 02a §2: "an access the emulator performs in pieces is reported as the
 * one access the architecture performs"
 */
static void x86_facts_area(DisasContext *s, AccessDir dir, unsigned int bytes)
{
    insn_facts_helper_access(tcg_ctx->insn_facts, dir, bytes, &s->facts_addr,
                             NULL, s->facts_ea_ext);
    assert(s->facts_n_area < ARRAY_SIZE(s->facts_area));
    s->facts_area[s->facts_n_area].store = dir == ACCESS_STORE;
    s->facts_area[s->facts_n_area].bytes = bytes;
    s->facts_n_area++;
}

/*
 * @n accesses of @bytes there, the most a helper makes one by one: an
 * element a mask selects, a bound.  Each is delivered as the helper makes
 * it, and is no area.
 * PLAN 02a §2: "**Each memory access as it happens**: address, size,
 * direction, and the value moved"
 */
static void x86_facts_areas(DisasContext *s, AccessDir dir,
                            unsigned int bytes, unsigned int n)
{
    while (n--) {
        insn_facts_helper_access(tcg_ctx->insn_facts, dir, bytes,
                                 &s->facts_addr, NULL, s->facts_ea_ext);
    }
}

/*
 * @n accesses of @bytes a helper makes at an address the @n_reg registers
 * @reg form, storing what @data names.
 * PLAN 04 §2.1: "the registers its address depends on (`src_terms`, a bitset
 * over the instruction's sources"
 */
static void x86_facts_at(const RegRef *reg, unsigned int n_reg, AccessDir dir,
                         unsigned int bytes, unsigned int n,
                         const InsnFactsMask *data)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    InsnFactsMask address = {};

    insn_facts_operands(ctx, reg, n_reg, NULL, 0);
    for (unsigned int i = 0; i < n_reg; i++) {
        insn_facts_mask_set(&address,
                            insn_facts_index(ctx, false, reg[i].role,
                                             reg[i].arch_id));
    }
    while (n--) {
        insn_facts_helper_access(ctx, dir, bytes, &address, data, 0);
    }
}

/*
 * Those at the address one general register holds: the stack words of a far
 * transfer, the bytes MASKMOV selects.
 * PLAN 04 §2.1: "the registers its address depends on (`src_terms`, a bitset
 * over the instruction's sources"
 */
static void x86_facts_at_reg(AccessDir dir, unsigned int bytes,
                             unsigned int n, int reg)
{
    RegRef r = { .arch_id = reg, .role = REG_ROLE_GPR };

    x86_facts_at(&r, 1, dir, bytes, n, NULL);
}

/*
 * The global descriptor table, the local one, which a selector's table bit
 * picks from, and the task state segment: the registers that say where each
 * is.
 */
static const RegRef x86_gdtr = {
    .role = REG_ROLE_SYS, .arch_id = X86_SYS_GDTR, .extent = 10,
};
static const RegRef x86_ldtr = {
    .role = REG_ROLE_SYS, .arch_id = X86_SYS_LDTR, .extent = X86_SEG_BYTES,
};
static const RegRef x86_tr = {
    .role = REG_ROLE_SYS, .arch_id = X86_SYS_TR, .extent = X86_SEG_BYTES,
};

/*
 * The @n descriptors, of eight bytes each, a helper reads for selectors that
 * are words the instruction read or its immediate.
 * PLAN 04 §2.1: "one load or store position the instruction performs inside
 * a helper, invisible to the op-walk"
 */
static void x86_facts_descriptors(unsigned int n)
{
    const RegRef table[] = { x86_gdtr, x86_ldtr };

    x86_facts_at(table, ARRAY_SIZE(table), ACCESS_LOAD, 8, n, NULL);
}

/*
 * BNDLDX and BNDSTX: a bound and the pointer it is of, in the table memory
 * holds for the linear address of the base register (@a); the directory
 * BNDCFGU names, or BNDCFGS where the supervisor runs, has that table's
 * address, and is read first.  The index register holds the pointer: what
 * it is compared with, or stored.  BNDSTX stores the two halves of bound
 * register @stored (BNDLDX: -1) and then the pointer, zero where there is no
 * index register.
 * PLAN 02a §2: "**Each memory access as it happens**: address, size,
 * direction, and the value moved"
 * PLAN 04 §2.1: "for a store, the registers and loads its data depends on"
 */
static void x86_facts_bound_table(DisasContext *s, const AddressParts *a,
                                  int stored)
{
    unsigned int bytes = CODE64(s) ? 8 : 4;
    InsnFactsMask word[3] = {};

    if (a->base >= 0) {
        x86_facts_reg(s, false, REG_ROLE_GPR, a->base, 0, true);
    }
    x86_facts_reg(s, false, REG_ROLE_SYS,
                  CPL(s) == 3 ? X86_SYS_BNDCS : X86_SYS_MSR, 8, true);
    if (a->index >= 0) {
        x86_facts_reg(s, false, REG_ROLE_GPR, a->index, 0, false);
        x86_facts_src(&word[2], REG_ROLE_GPR, a->index);
    }
    x86_facts_areas(s, ACCESS_LOAD, bytes, 1);
    if (stored < 0) {
        x86_facts_areas(s, ACCESS_LOAD, bytes, 3);
        return;
    }
    x86_facts_src(&word[0], REG_ROLE_SYS, X86_SYS_BND + stored);
    word[1] = word[0];
    for (unsigned int i = 0; i < ARRAY_SIZE(word); i++) {
        insn_facts_helper_access(tcg_ctx->insn_facts, ACCESS_STORE, bytes,
                                 &s->facts_addr, &word[i], s->facts_ea_ext);
    }
}

/*
 * The branch kind of the instruction, noted by its code generator; a direct
 * branch's target is the one gen_jmp_rel() computes.  A generator that hands
 * on to another (a call pushes and then is the jump) has said what it knows,
 * and the one it hands on to adds to that: the flags gather.
 * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the target the
 * translator computed for its own block chaining (03 P1)"
 */
static void x86_facts_branch(DisasContext *s, Kind kind, Flags flags)
{
    s->facts_kind = kind;
    s->facts_flags |= flags;
}

/*
 * The instruction turned out to be none the CPU executes: what its site
 * stated is taken back, and the collector gives it the word of an undefined
 * encoding.
 * PLAN 04 §2.1: "An instruction whose decode produced no ops but an exception
 * raise (an undefined encoding) gets `word = UNDEFINED` with its length and no
 * operands."
 */
static void x86_facts_illegal(DisasContext *s)
{
    if (s->facts_name) {
        insn_facts_site(tcg_ctx->insn_facts, s->facts_name);
        s->facts_stated = false;
    }
}

/*
 * PLAN 02a §5: "A write to such a register still updates the value younger
 * session reads see."
 * Control register @reg, read into @v, in the translation of a wrong-path
 * session: @v is what the session wrote beside the register, where it wrote
 * (x86_spec_read()).  The read is the register's own on either path, and no
 * other translation has these operations.
 * PLAN 02a §0: "QEMU's own translation is otherwise unchanged"
 */
static void gen_spec_cr(DisasContext *s, TCGv v, int reg)
{
    static const int8_t which[] = {
        X86_SPEC_CR0, -1, -1, X86_SPEC_CR3, X86_SPEC_CR4,
    };
    TCGv written, beside;
    TCGv_i64 wide;

    if (!(tb_cflags(s->base.tb) & CF_FORCE_SLOW) || which[reg] < 0) {
        return;
    }
    written = tcg_temp_new();
    beside = tcg_temp_new();
    wide = tcg_temp_new_i64();
    tcg_gen_ld8u_tl(written, tcg_env, offsetof(CPUX86State, spec_written));
    tcg_gen_andi_tl(written, written, 1 << which[reg]);
    tcg_gen_ld_i64(wide, tcg_env,
                   offsetof(CPUX86State, spec_reg[which[reg]]));
    tcg_gen_trunc_i64_tl(beside, wide);
    tcg_gen_movcond_tl(TCG_COND_NE, v, written, tcg_constant_tl(0), beside, v);
}

/*
 * One access of the instruction, of @bytes at the address A0 holds less
 * @back, stated where the emulator has made it: whatever pieces it moved it
 * in, and whether or not its own operations report them, it is delivered
 * once and whole.  @held: memory still holds the datum.
 * PLAN 02a §2: "an access the emulator performs in pieces is reported as the
 * one access the architecture performs"
 */
static void gen_plugin_access(DisasContext *s, int back, TCGv_i32 bytes,
                              bool store, bool held)
{
    TCGv_i64 addr;

    if (!s->base.plugin_enabled) {
        return;
    }
    addr = tcg_temp_new_i64();
    tcg_gen_extu_tl_i64(addr, s->A0);
    tcg_gen_subi_i64(addr, addr, back);
    plugin_gen_access(addr, bytes, s->mem_index, store, held);
}

/*
 * The instruction operates by address, at the address A0 holds, and moves
 * no datum.
 * PLAN 04 §2.2: "Address-only operations fire one callback with `size = 0`
 * at the synthesized address"
 */
static void gen_plugin_address_only(DisasContext *s)
{
    TCGv_i64 addr;

    if (!s->base.plugin_enabled) {
        return;
    }
    addr = tcg_temp_new_i64();
    tcg_gen_extu_tl_i64(addr, s->A0);
    plugin_gen_address_only(addr, s->mem_index, false);
}

/* Select the size of a push/pop operation.  */
static inline MemOp mo_pushpop(DisasContext *s, MemOp ot)
{
    if (CODE64(s)) {
        return ot == MO_16 ? MO_16 : MO_64;
    } else {
        return ot;
    }
}

/* Select the size of the stack pointer.  */
static inline MemOp mo_stacksize(DisasContext *s)
{
    return CODE64(s) ? MO_64 : SS32(s) ? MO_32 : MO_16;
}

/* Compute the result of writing t0 to the OT-sized register REG.
 *
 * If DEST is NULL, store the result into the register and return the
 * register's TCGv.
 *
 * If DEST is not NULL, store the result into DEST and return the
 * register's TCGv.
 */
static TCGv gen_op_deposit_reg_v(DisasContext *s, MemOp ot, int reg, TCGv dest, TCGv t0)
{
    switch(ot) {
    case MO_8:
        if (byte_reg_is_xH(s, reg)) {
            dest = dest ? dest : cpu_regs[reg - 4];
            tcg_gen_deposit_tl(dest, cpu_regs[reg - 4], t0, 8, 8);
            return cpu_regs[reg - 4];
        }
        dest = dest ? dest : cpu_regs[reg];
        tcg_gen_deposit_tl(dest, cpu_regs[reg], t0, 0, 8);
        break;
    case MO_16:
        dest = dest ? dest : cpu_regs[reg];
        tcg_gen_deposit_tl(dest, cpu_regs[reg], t0, 0, 16);
        break;
    case MO_32:
        /* For x86_64, this sets the higher half of register to zero.
           For i386, this is equivalent to a mov. */
        dest = dest ? dest : cpu_regs[reg];
        tcg_gen_ext32u_tl(dest, t0);
        break;
#ifdef TARGET_X86_64
    case MO_64:
        dest = dest ? dest : cpu_regs[reg];
        tcg_gen_mov_tl(dest, t0);
        break;
#endif
    default:
        g_assert_not_reached();
    }
    return cpu_regs[reg];
}

static void gen_op_mov_reg_v(DisasContext *s, MemOp ot, int reg, TCGv t0)
{
    gen_op_deposit_reg_v(s, ot, reg, NULL, t0);
}

static inline
void gen_op_mov_v_reg(DisasContext *s, MemOp ot, TCGv t0, int reg)
{
    if (ot == MO_8 && byte_reg_is_xH(s, reg)) {
        tcg_gen_shri_tl(t0, cpu_regs[reg - 4], 8);
    } else {
        tcg_gen_mov_tl(t0, cpu_regs[reg]);
    }
}

static void gen_add_A0_im(DisasContext *s, int val)
{
    tcg_gen_addi_tl(s->A0, s->A0, val);
    if (!CODE64(s)) {
        tcg_gen_ext32u_tl(s->A0, s->A0);
    }
}

static inline void gen_op_jmp_v(DisasContext *s, TCGv dest)
{
    tcg_gen_mov_tl(cpu_eip, dest);
    s->pc_save = -1;
}

static inline void gen_op_add_reg(DisasContext *s, MemOp size, int reg, TCGv val)
{
    /* Using cpu_regs[reg] does not work for xH registers.  */
    assert(size >= MO_16);
    if (size == MO_16) {
        TCGv temp = tcg_temp_new();
        tcg_gen_add_tl(temp, cpu_regs[reg], val);
        gen_op_mov_reg_v(s, size, reg, temp);
    } else {
        tcg_gen_add_tl(cpu_regs[reg], cpu_regs[reg], val);
        tcg_gen_ext_tl(cpu_regs[reg], cpu_regs[reg], size);
    }
}

static inline
void gen_op_add_reg_im(DisasContext *s, MemOp size, int reg, int32_t val)
{
    gen_op_add_reg(s, size, reg, tcg_constant_tl(val));
}

static inline void gen_op_ld_v(DisasContext *s, int idx, TCGv t0, TCGv a0)
{
    tcg_gen_qemu_ld_tl(t0, a0, s->mem_index, idx | MO_LE);
}

static inline void gen_op_st_v(DisasContext *s, int idx, TCGv t0, TCGv a0)
{
    tcg_gen_qemu_st_tl(t0, a0, s->mem_index, idx | MO_LE);
}

static void gen_update_eip_next(DisasContext *s)
{
    assert(s->pc_save != -1);
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        tcg_gen_addi_tl(cpu_eip, cpu_eip, s->pc - s->pc_save);
    } else if (CODE64(s)) {
        tcg_gen_movi_tl(cpu_eip, s->pc);
    } else {
        tcg_gen_movi_tl(cpu_eip, (uint32_t)(s->pc - s->cs_base));
    }
    s->pc_save = s->pc;
}

static void gen_update_eip_cur(DisasContext *s)
{
    assert(s->pc_save != -1);
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        tcg_gen_addi_tl(cpu_eip, cpu_eip, s->base.pc_next - s->pc_save);
    } else if (CODE64(s)) {
        tcg_gen_movi_tl(cpu_eip, s->base.pc_next);
    } else {
        tcg_gen_movi_tl(cpu_eip, (uint32_t)(s->base.pc_next - s->cs_base));
    }
    s->pc_save = s->base.pc_next;
}

static int cur_insn_len(DisasContext *s)
{
    return s->pc - s->base.pc_next;
}

static TCGv_i32 cur_insn_len_i32(DisasContext *s)
{
    return tcg_constant_i32(cur_insn_len(s));
}

static TCGv_i32 eip_next_i32(DisasContext *s)
{
    assert(s->pc_save != -1);
    /*
     * This function has two users: lcall_real (always 16-bit mode), and
     * iret_protected (16, 32, or 64-bit mode).  IRET only uses the value
     * when EFLAGS.NT is set, which is illegal in 64-bit mode, which is
     * why passing a 32-bit value isn't broken.  To avoid using this where
     * we shouldn't, return -1 in 64-bit mode so that execution goes into
     * the weeds quickly.
     */
    if (CODE64(s)) {
        return tcg_constant_i32(-1);
    }
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        TCGv_i32 ret = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(ret, cpu_eip);
        tcg_gen_addi_i32(ret, ret, s->pc - s->pc_save);
        return ret;
    } else {
        return tcg_constant_i32(s->pc - s->cs_base);
    }
}

static TCGv eip_next_tl(DisasContext *s)
{
    assert(s->pc_save != -1);
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        TCGv ret = tcg_temp_new();
        tcg_gen_addi_tl(ret, cpu_eip, s->pc - s->pc_save);
        return ret;
    } else if (CODE64(s)) {
        return tcg_constant_tl(s->pc);
    } else {
        return tcg_constant_tl((uint32_t)(s->pc - s->cs_base));
    }
}

static TCGv eip_cur_tl(DisasContext *s)
{
    assert(s->pc_save != -1);
    if (tb_cflags(s->base.tb) & CF_PCREL) {
        TCGv ret = tcg_temp_new();
        tcg_gen_addi_tl(ret, cpu_eip, s->base.pc_next - s->pc_save);
        return ret;
    } else if (CODE64(s)) {
        return tcg_constant_tl(s->base.pc_next);
    } else {
        return tcg_constant_tl((uint32_t)(s->base.pc_next - s->cs_base));
    }
}

/* Compute SEG:REG into DEST.  SEG is selected from the override segment
   (OVR_SEG) and the default segment (DEF_SEG).  OVR_SEG may be -1 to
   indicate no override.  */
static void gen_lea_v_seg_dest(DisasContext *s, MemOp aflag, TCGv dest, TCGv a0,
                               int def_seg, int ovr_seg)
{
    switch (aflag) {
#ifdef TARGET_X86_64
    case MO_64:
        if (ovr_seg < 0) {
            tcg_gen_mov_tl(dest, a0);
            return;
        }
        break;
#endif
    case MO_32:
        /* 32 bit address */
        if (ovr_seg < 0 && ADDSEG(s)) {
            ovr_seg = def_seg;
        }
        if (ovr_seg < 0) {
            tcg_gen_ext32u_tl(dest, a0);
            return;
        }
        break;
    case MO_16:
        /* 16 bit address */
        tcg_gen_ext16u_tl(dest, a0);
        a0 = dest;
        if (ovr_seg < 0) {
            if (ADDSEG(s)) {
                ovr_seg = def_seg;
            } else {
                return;
            }
        }
        break;
    default:
        g_assert_not_reached();
    }

    if (ovr_seg >= 0) {
        TCGv seg = cpu_seg_base[ovr_seg];

        /*
         * The segment whose base enters the address is a source of it.
         * PLAN 02a §1: "for each load, which registers its address depends on"
         */
        x86_facts_reg(s, false, REG_ROLE_SYS, X86_SYS_SEG + ovr_seg, 0, true);
        if (aflag == MO_64) {
            tcg_gen_add_tl(dest, a0, seg);
        } else if (CODE64(s)) {
            tcg_gen_ext32u_tl(dest, a0);
            tcg_gen_add_tl(dest, dest, seg);
        } else {
            tcg_gen_add_tl(dest, a0, seg);
            tcg_gen_ext32u_tl(dest, dest);
        }
    }
}

static void gen_lea_v_seg(DisasContext *s, TCGv a0,
                          int def_seg, int ovr_seg)
{
    gen_lea_v_seg_dest(s, s->aflag, s->A0, a0, def_seg, ovr_seg);
}

static inline void gen_string_movl_A0_ESI(DisasContext *s)
{
    gen_lea_v_seg(s, cpu_regs[R_ESI], R_DS, s->override);
    /*
     * The source pointer of a string instruction.
     * PLAN 01 §3.4: "a false dependency edge costs a consumer as much
     * as a missing one"
     */
    x86_facts_not_data(s, REG_ROLE_GPR, R_ESI);
}

static inline void gen_string_movl_A0_EDI(DisasContext *s)
{
    gen_lea_v_seg(s, cpu_regs[R_EDI], R_ES, -1);
    /*
     * The destination pointer of a string instruction.
     * PLAN 01 §3.4: "a false dependency edge costs a consumer as much
     * as a missing one"
     */
    x86_facts_not_data(s, REG_ROLE_GPR, R_EDI);
}

static TCGv gen_ext_tl(TCGv dst, TCGv src, MemOp size, bool sign)
{
    if (size == MO_TL) {
        return src;
    }
    if (!dst) {
        dst = tcg_temp_new();
    }
    tcg_gen_ext_tl(dst, src, size | (sign ? MO_SIGN : 0));
    return dst;
}

static void gen_op_j_ecx(DisasContext *s, TCGCond cond, TCGLabel *label1)
{
    TCGv tmp = gen_ext_tl(NULL, cpu_regs[R_ECX], s->aflag, false);

    tcg_gen_brcondi_tl(cond, tmp, 0, label1);
}

static inline void gen_op_jz_ecx(DisasContext *s, TCGLabel *label1)
{
    gen_op_j_ecx(s, TCG_COND_EQ, label1);
}

static inline void gen_op_jnz_ecx(DisasContext *s, TCGLabel *label1)
{
    gen_op_j_ecx(s, TCG_COND_NE, label1);
}

static void gen_set_hflag(DisasContext *s, uint32_t mask)
{
    if ((s->flags & mask) == 0) {
        TCGv_i32 t = tcg_temp_new_i32();
        tcg_gen_ld_i32(t, tcg_env, offsetof(CPUX86State, hflags));
        tcg_gen_ori_i32(t, t, mask);
        tcg_gen_st_i32(t, tcg_env, offsetof(CPUX86State, hflags));
        s->flags |= mask;
    }
}

static void gen_reset_hflag(DisasContext *s, uint32_t mask)
{
    if (s->flags & mask) {
        TCGv_i32 t = tcg_temp_new_i32();
        tcg_gen_ld_i32(t, tcg_env, offsetof(CPUX86State, hflags));
        tcg_gen_andi_i32(t, t, ~mask);
        tcg_gen_st_i32(t, tcg_env, offsetof(CPUX86State, hflags));
        s->flags &= ~mask;
    }
}

static void gen_set_eflags(DisasContext *s, target_ulong mask)
{
    TCGv t = tcg_temp_new();

    tcg_gen_ld_tl(t, tcg_env, offsetof(CPUX86State, eflags));
    tcg_gen_ori_tl(t, t, mask);
    tcg_gen_st_tl(t, tcg_env, offsetof(CPUX86State, eflags));
}

static void gen_reset_eflags(DisasContext *s, target_ulong mask)
{
    TCGv t = tcg_temp_new();

    tcg_gen_ld_tl(t, tcg_env, offsetof(CPUX86State, eflags));
    tcg_gen_andi_tl(t, t, ~mask);
    tcg_gen_st_tl(t, tcg_env, offsetof(CPUX86State, eflags));
}

static void gen_helper_in_func(MemOp ot, TCGv v, TCGv_i32 n)
{
    switch (ot) {
    case MO_8:
        gen_helper_inb(v, tcg_env, n);
        break;
    case MO_16:
        gen_helper_inw(v, tcg_env, n);
        break;
    case MO_32:
        gen_helper_inl(v, tcg_env, n);
        break;
    default:
        g_assert_not_reached();
    }
}

static void gen_helper_out_func(MemOp ot, TCGv_i32 v, TCGv_i32 n)
{
    switch (ot) {
    case MO_8:
        gen_helper_outb(tcg_env, v, n);
        break;
    case MO_16:
        gen_helper_outw(tcg_env, v, n);
        break;
    case MO_32:
        gen_helper_outl(tcg_env, v, n);
        break;
    default:
        g_assert_not_reached();
    }
}

/*
 * Validate that access to [port, port + 1<<ot) is allowed.
 * Raise #GP, or VMM exit if not.
 */
static bool gen_check_io(DisasContext *s, MemOp ot, TCGv_i32 port,
                         uint32_t svm_flags)
{
#ifdef CONFIG_USER_ONLY
    /*
     * We do not implement the ioperm(2) syscall, so the TSS check
     * will always fail.
     */
    gen_exception_gpf(s);
    return false;
#else
    if (PE(s) && (CPL(s) > IOPL(s) || VM86(s))) {
        gen_helper_check_io(tcg_env, port, tcg_constant_i32(1 << ot));
        /*
         * PLAN 02a §2: "**Each memory access as it happens**: address, size,
         * direction, and the value moved"
         */
        s->facts_note |= X86_NOTE_PORT;
    }
    if (GUEST(s)) {
        gen_update_cc_op(s);
        gen_update_eip_cur(s);
        if (s->prefix & (PREFIX_REPZ | PREFIX_REPNZ)) {
            svm_flags |= SVM_IOIO_REP_MASK;
        }
        svm_flags |= 1 << (SVM_IOIO_SIZE_SHIFT + ot);
        gen_helper_svm_check_io(tcg_env, port,
                                tcg_constant_i32(svm_flags),
                                cur_insn_len_i32(s));
    }
    return true;
#endif
}

static void gen_movs(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_ESI(s);
    gen_op_ld_v(s, ot, s->T0, s->A0);
    gen_string_movl_A0_EDI(s);
    gen_op_st_v(s, ot, s->T0, s->A0);

    gen_op_add_reg(s, s->aflag, R_ESI, dshift);
    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
}

/* compute all eflags to reg */
static void gen_mov_eflags(DisasContext *s, TCGv reg)
{
    TCGv dst, src1, src2;
    TCGv_i32 cc_op;
    int live, dead;

    if (s->cc_op == CC_OP_EFLAGS) {
        tcg_gen_mov_tl(reg, cpu_cc_src);
        return;
    }

    dst = cpu_cc_dst;
    src1 = cpu_cc_src;
    src2 = cpu_cc_src2;

    /* Take care to not read values that are not live.  */
    live = cc_op_live(s->cc_op) & ~USES_CC_SRCT;
    dead = live ^ (USES_CC_DST | USES_CC_SRC | USES_CC_SRC2);
    if (dead) {
        TCGv zero = tcg_constant_tl(0);
        if (dead & USES_CC_DST) {
            dst = zero;
        }
        if (dead & USES_CC_SRC) {
            src1 = zero;
        }
        if (dead & USES_CC_SRC2) {
            src2 = zero;
        }
    }

    if (s->cc_op != CC_OP_DYNAMIC) {
        cc_op = tcg_constant_i32(s->cc_op);
    } else {
        cc_op = cpu_cc_op;
    }
    gen_helper_cc_compute_all(reg, dst, src1, src2, cc_op);
}

/* compute all eflags to cc_src */
static void gen_compute_eflags(DisasContext *s)
{
    gen_mov_eflags(s, cpu_cc_src);
    set_cc_op(s, CC_OP_EFLAGS);
}

typedef struct CCPrepare {
    TCGCond cond;
    TCGv reg;
    TCGv reg2;
    target_ulong imm;
    bool use_reg2;
    bool no_setcond;
} CCPrepare;

static CCPrepare gen_prepare_sign_nz(TCGv src, MemOp size)
{
    if (size == MO_TL) {
        return (CCPrepare) { .cond = TCG_COND_LT, .reg = src };
    } else {
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = src,
                             .imm = 1ull << ((8 << size) - 1) };
    }
}

static CCPrepare gen_prepare_val_nz(TCGv src, MemOp size, bool eqz)
{
    if (size == MO_TL) {
        return (CCPrepare) { .cond = eqz ? TCG_COND_EQ : TCG_COND_NE,
                             .reg = src };
    } else {
        return (CCPrepare) { .cond = eqz ? TCG_COND_TSTEQ : TCG_COND_TSTNE,
                             .imm = MAKE_64BIT_MASK(0, 8 << size),
                             .reg = src };
    }
}

/* compute eflags.C, trying to store it in reg if not NULL */
static CCPrepare gen_prepare_eflags_c(DisasContext *s, TCGv reg)
{
    MemOp size;

    switch (s->cc_op) {
    case CC_OP_SUBB ... CC_OP_SUBQ:
        /* (DATA_TYPE)CC_SRCT < (DATA_TYPE)CC_SRC */
        size = s->cc_op - CC_OP_SUBB;
        tcg_gen_ext_tl(s->cc_srcT, s->cc_srcT, size);
        tcg_gen_ext_tl(cpu_cc_src, cpu_cc_src, size);
        return (CCPrepare) { .cond = TCG_COND_LTU, .reg = s->cc_srcT,
                             .reg2 = cpu_cc_src, .use_reg2 = true };

    case CC_OP_ADDB ... CC_OP_ADDQ:
        /* (DATA_TYPE)CC_DST < (DATA_TYPE)CC_SRC */
        size = cc_op_size(s->cc_op);
        tcg_gen_ext_tl(cpu_cc_dst, cpu_cc_dst, size);
        tcg_gen_ext_tl(cpu_cc_src, cpu_cc_src, size);
        return (CCPrepare) { .cond = TCG_COND_LTU, .reg = cpu_cc_dst,
                             .reg2 = cpu_cc_src, .use_reg2 = true };

    case CC_OP_LOGICB ... CC_OP_LOGICQ:
    case CC_OP_POPCNT:
        return (CCPrepare) { .cond = TCG_COND_NEVER };

    case CC_OP_INCB ... CC_OP_INCQ:
    case CC_OP_DECB ... CC_OP_DECQ:
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = cpu_cc_src,
                             .no_setcond = true };

    case CC_OP_SHLB ... CC_OP_SHLQ:
        /* (CC_SRC >> (DATA_BITS - 1)) & 1 */
        size = cc_op_size(s->cc_op);
        return gen_prepare_sign_nz(cpu_cc_src, size);

    case CC_OP_MULB ... CC_OP_MULQ:
        return (CCPrepare) { .cond = TCG_COND_NE,
                             .reg = cpu_cc_src };

    case CC_OP_BMILGB ... CC_OP_BMILGQ:
        size = cc_op_size(s->cc_op);
        return gen_prepare_val_nz(cpu_cc_src, size, true);

    case CC_OP_BLSIB ... CC_OP_BLSIQ:
        size = cc_op_size(s->cc_op);
        return gen_prepare_val_nz(cpu_cc_src, size, false);

    case CC_OP_ADCX:
    case CC_OP_ADCOX:
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = cpu_cc_dst,
                             .no_setcond = true };

    case CC_OP_EFLAGS:
    case CC_OP_SARB ... CC_OP_SARQ:
        /* CC_SRC & 1 */
        return (CCPrepare) { .cond = TCG_COND_TSTNE,
                             .reg = cpu_cc_src, .imm = CC_C };

    default:
       /* The need to compute only C from CC_OP_DYNAMIC is important
          in efficiently implementing e.g. INC at the start of a TB.  */
       gen_update_cc_op(s);
       if (!reg) {
           reg = tcg_temp_new();
       }
       gen_helper_cc_compute_c(reg, cpu_cc_dst, cpu_cc_src,
                               cpu_cc_src2, cpu_cc_op);
       return (CCPrepare) { .cond = TCG_COND_NE, .reg = reg,
                            .no_setcond = true };
    }
}

/* compute eflags.P, trying to store it in reg if not NULL */
static CCPrepare gen_prepare_eflags_p(DisasContext *s, TCGv reg)
{
    gen_compute_eflags(s);
    return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = cpu_cc_src,
                         .imm = CC_P };
}

/* compute eflags.S, trying to store it in reg if not NULL */
static CCPrepare gen_prepare_eflags_s(DisasContext *s, TCGv reg)
{
    switch (s->cc_op) {
    case CC_OP_DYNAMIC:
        gen_compute_eflags(s);
        /* FALLTHRU */
    case CC_OP_EFLAGS:
    case CC_OP_ADCX:
    case CC_OP_ADOX:
    case CC_OP_ADCOX:
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = cpu_cc_src,
                             .imm = CC_S };
    case CC_OP_POPCNT:
        return (CCPrepare) { .cond = TCG_COND_NEVER };
    default:
        return gen_prepare_sign_nz(cpu_cc_dst, cc_op_size(s->cc_op));
    }
}

/* compute eflags.O, trying to store it in reg if not NULL */
static CCPrepare gen_prepare_eflags_o(DisasContext *s, TCGv reg)
{
    switch (s->cc_op) {
    case CC_OP_ADOX:
    case CC_OP_ADCOX:
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = cpu_cc_src2,
                             .no_setcond = true };
    case CC_OP_LOGICB ... CC_OP_LOGICQ:
    case CC_OP_POPCNT:
        return (CCPrepare) { .cond = TCG_COND_NEVER };
    case CC_OP_MULB ... CC_OP_MULQ:
        return (CCPrepare) { .cond = TCG_COND_NE, .reg = cpu_cc_src };
    default:
        gen_compute_eflags(s);
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = cpu_cc_src,
                             .imm = CC_O };
    }
}

/* compute eflags.Z, trying to store it in reg if not NULL */
static CCPrepare gen_prepare_eflags_z(DisasContext *s, TCGv reg)
{
    switch (s->cc_op) {
    case CC_OP_EFLAGS:
    case CC_OP_ADCX:
    case CC_OP_ADOX:
    case CC_OP_ADCOX:
        return (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = cpu_cc_src,
                             .imm = CC_Z };
    case CC_OP_DYNAMIC:
        gen_update_cc_op(s);
        if (!reg) {
            reg = tcg_temp_new();
        }
        gen_helper_cc_compute_nz(reg, cpu_cc_dst, cpu_cc_src, cpu_cc_op);
        return (CCPrepare) { .cond = TCG_COND_EQ, .reg = reg, .imm = 0 };
    case CC_OP_POPCNT:
        return (CCPrepare) { .cond = TCG_COND_EQ, .reg = cpu_cc_dst };
    default:
        {
            MemOp size = cc_op_size(s->cc_op);
            return gen_prepare_val_nz(cpu_cc_dst, size, true);
        }
    }
}

/* return how to compute jump opcode 'b'.  'reg' can be clobbered
 * if needed; it may be used for CCPrepare.reg if that will
 * provide more freedom in the translation of a subsequent setcond. */
static CCPrepare gen_prepare_cc(DisasContext *s, int b, TCGv reg)
{
    int inv, jcc_op, cond;
    MemOp size;
    CCPrepare cc;

    inv = b & 1;
    jcc_op = (b >> 1) & 7;

    switch (s->cc_op) {
    case CC_OP_SUBB ... CC_OP_SUBQ:
        /* We optimize relational operators for the cmp/jcc case.  */
        size = cc_op_size(s->cc_op);
        switch (jcc_op) {
        case JCC_BE:
            tcg_gen_ext_tl(s->cc_srcT, s->cc_srcT, size);
            tcg_gen_ext_tl(cpu_cc_src, cpu_cc_src, size);
            cc = (CCPrepare) { .cond = TCG_COND_LEU, .reg = s->cc_srcT,
                               .reg2 = cpu_cc_src, .use_reg2 = true };
            break;
        case JCC_L:
            cond = TCG_COND_LT;
            goto fast_jcc_l;
        case JCC_LE:
            cond = TCG_COND_LE;
        fast_jcc_l:
            tcg_gen_ext_tl(s->cc_srcT, s->cc_srcT, size | MO_SIGN);
            tcg_gen_ext_tl(cpu_cc_src, cpu_cc_src, size | MO_SIGN);
            cc = (CCPrepare) { .cond = cond, .reg = s->cc_srcT,
                               .reg2 = cpu_cc_src, .use_reg2 = true };
            break;

        default:
            goto slow_jcc;
        }
        break;

    case CC_OP_LOGICB ... CC_OP_LOGICQ:
        /* Mostly used for test+jump */
        size = s->cc_op - CC_OP_LOGICB;
        switch (jcc_op) {
        case JCC_BE:
            /* CF = 0, becomes jz/je */
            jcc_op = JCC_Z;
            goto slow_jcc;
        case JCC_L:
            /* OF = 0, becomes js/jns */
            jcc_op = JCC_S;
            goto slow_jcc;
        case JCC_LE:
            /* SF or ZF, becomes signed <= 0 */
            tcg_gen_ext_tl(cpu_cc_dst, cpu_cc_dst, size | MO_SIGN);
            cc = (CCPrepare) { .cond = TCG_COND_LE, .reg = cpu_cc_dst };
            break;
        default:
            goto slow_jcc;
        }
        break;

    default:
    slow_jcc:
        /* This actually generates good code for JC, JZ and JS.  */
        switch (jcc_op) {
        case JCC_O:
            cc = gen_prepare_eflags_o(s, reg);
            break;
        case JCC_B:
            cc = gen_prepare_eflags_c(s, reg);
            break;
        case JCC_Z:
            cc = gen_prepare_eflags_z(s, reg);
            break;
        case JCC_BE:
            gen_compute_eflags(s);
            cc = (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = cpu_cc_src,
                               .imm = CC_Z | CC_C };
            break;
        case JCC_S:
            cc = gen_prepare_eflags_s(s, reg);
            break;
        case JCC_P:
            cc = gen_prepare_eflags_p(s, reg);
            break;
        case JCC_L:
            gen_compute_eflags(s);
            if (!reg || reg == cpu_cc_src) {
                reg = tcg_temp_new();
            }
            tcg_gen_addi_tl(reg, cpu_cc_src, CC_O - CC_S);
            cc = (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = reg,
                               .imm = CC_O };
            break;
        default:
        case JCC_LE:
            gen_compute_eflags(s);
            if (!reg || reg == cpu_cc_src) {
                reg = tcg_temp_new();
            }
            tcg_gen_addi_tl(reg, cpu_cc_src, CC_O - CC_S);
            cc = (CCPrepare) { .cond = TCG_COND_TSTNE, .reg = reg,
                               .imm = CC_O | CC_Z };
            break;
        }
        break;
    }

    if (inv) {
        cc.cond = tcg_invert_cond(cc.cond);
    }
    return cc;
}

static void gen_setcc(DisasContext *s, int b, TCGv reg)
{
    CCPrepare cc = gen_prepare_cc(s, b, reg);

    if (cc.no_setcond) {
        if (cc.cond == TCG_COND_EQ) {
            tcg_gen_xori_tl(reg, cc.reg, 1);
        } else {
            tcg_gen_mov_tl(reg, cc.reg);
        }
        return;
    }

    if (cc.use_reg2) {
        tcg_gen_setcond_tl(cc.cond, reg, cc.reg, cc.reg2);
    } else {
        tcg_gen_setcondi_tl(cc.cond, reg, cc.reg, cc.imm);
    }
}

static inline void gen_compute_eflags_c(DisasContext *s, TCGv reg)
{
    gen_setcc(s, JCC_B << 1, reg);
}

/* generate a conditional jump to label 'l1' according to jump opcode
   value 'b'. In the fast case, T0 is guaranteed not to be used. */
static inline void gen_jcc_noeob(DisasContext *s, int b, TCGLabel *l1)
{
    CCPrepare cc = gen_prepare_cc(s, b, NULL);

    if (cc.use_reg2) {
        tcg_gen_brcond_tl(cc.cond, cc.reg, cc.reg2, l1);
    } else {
        tcg_gen_brcondi_tl(cc.cond, cc.reg, cc.imm, l1);
    }
}

/* Generate a conditional jump to label 'l1' according to jump opcode
   value 'b'. In the fast case, T0 is guaranteed not to be used.
   One or both of the branches will call gen_jmp_rel, so ensure
   cc_op is clean.  */
static inline void gen_jcc(DisasContext *s, int b, TCGLabel *l1)
{
    CCPrepare cc = gen_prepare_cc(s, b, NULL);

    /*
     * Note that this must be _after_ gen_prepare_cc, because it can change
     * the cc_op to CC_OP_EFLAGS (because it's CC_OP_DYNAMIC or because
     * it's cheaper to just compute the flags)!
     */
    gen_update_cc_op(s);
    if (cc.use_reg2) {
        tcg_gen_brcond_tl(cc.cond, cc.reg, cc.reg2, l1);
    } else {
        tcg_gen_brcondi_tl(cc.cond, cc.reg, cc.imm, l1);
    }
}

static void gen_stos(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_EDI(s);
    gen_op_st_v(s, ot, s->T0, s->A0);
    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
}

static void gen_lods(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_ESI(s);
    gen_op_ld_v(s, ot, s->T0, s->A0);
    gen_op_mov_reg_v(s, ot, R_EAX, s->T0);
    gen_op_add_reg(s, s->aflag, R_ESI, dshift);
}

static void gen_scas(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_EDI(s);
    gen_op_ld_v(s, ot, s->T1, s->A0);
    tcg_gen_mov_tl(cpu_cc_src, s->T1);
    tcg_gen_mov_tl(s->cc_srcT, s->T0);
    tcg_gen_sub_tl(cpu_cc_dst, s->T0, s->T1);
    set_cc_op(s, CC_OP_SUBB + ot);

    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
}

static void gen_cmps(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_EDI(s);
    gen_op_ld_v(s, ot, s->T1, s->A0);
    gen_string_movl_A0_ESI(s);
    gen_op_ld_v(s, ot, s->T0, s->A0);
    tcg_gen_mov_tl(cpu_cc_src, s->T1);
    tcg_gen_mov_tl(s->cc_srcT, s->T0);
    tcg_gen_sub_tl(cpu_cc_dst, s->T0, s->T1);
    set_cc_op(s, CC_OP_SUBB + ot);

    gen_op_add_reg(s, s->aflag, R_ESI, dshift);
    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
}

static void gen_bpt_io(DisasContext *s, TCGv_i32 t_port, int ot)
{
    if (s->flags & HF_IOBPT_MASK) {
#ifdef CONFIG_USER_ONLY
        /* user-mode cpu should not be in IOBPT mode */
        g_assert_not_reached();
#else
        TCGv_i32 t_size = tcg_constant_i32(1 << ot);
        TCGv t_next = eip_next_tl(s);
        gen_helper_bpt_io(tcg_env, t_port, t_size, t_next);
#endif /* CONFIG_USER_ONLY */
    }
}

static void gen_ins(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_EDI(s);
    /* Note: we must do this dummy write first to be restartable in
       case of page fault. */
    tcg_gen_movi_tl(s->T0, 0);
    /*
     * The emulator's probe of the page, before the store INS makes.
     * PLAN 02a §2: "Nothing an instruction's implementation does beyond the
     * architecture is reported: no merge reads, no temporaries"
     */
    insn_facts_own_mem(tcg_ctx->insn_facts, true);
    gen_op_st_v(s, ot, s->T0, s->A0);
    insn_facts_own_mem(tcg_ctx->insn_facts, false);
    tcg_gen_trunc_tl_i32(s->tmp2_i32, cpu_regs[R_EDX]);
    tcg_gen_andi_i32(s->tmp2_i32, s->tmp2_i32, 0xffff);
    gen_helper_in_func(ot, s->T0, s->tmp2_i32);
    gen_op_st_v(s, ot, s->T0, s->A0);
    /* the store INS makes, and not the probe before it */
    gen_plugin_access(s, 0, tcg_constant_i32(1 << ot), true, true);
    gen_op_add_reg(s, s->aflag, R_EDI, dshift);
    gen_bpt_io(s, s->tmp2_i32, ot);
}

static void gen_outs(DisasContext *s, MemOp ot, TCGv dshift)
{
    gen_string_movl_A0_ESI(s);
    gen_op_ld_v(s, ot, s->T0, s->A0);

    tcg_gen_trunc_tl_i32(s->tmp2_i32, cpu_regs[R_EDX]);
    tcg_gen_andi_i32(s->tmp2_i32, s->tmp2_i32, 0xffff);
    tcg_gen_trunc_tl_i32(s->tmp3_i32, s->T0);
    gen_helper_out_func(ot, s->tmp2_i32, s->tmp3_i32);
    gen_op_add_reg(s, s->aflag, R_ESI, dshift);
    gen_bpt_io(s, s->tmp2_i32, ot);
}

#define REP_MAX 65535

/*
 * The jump an iteration that is not the last leaves by, to the instruction's
 * own PC.  The iteration has set EFLAGS.RF, and a block translated with the
 * flag set chains no jump (jmp_opt): its end is where the flag is cleared
 * (gen_eob), back in the vCPU's loop.  A repetition keeps the flag from its
 * first iteration to its last and clears it itself, so the end of an
 * iteration's block owes the flag nothing.  Under a plugin every iteration
 * is a block of its own, and the jump chains as any other does where the
 * flag is all that bars it: an interrupt is taken at the block's entry,
 * between two iterations, as it is between the passes of the loop the
 * emulator makes of them with no plugin.
 * PLAN 04 §2.2: "A `REP`/MOPS instruction is translated under a plugin as
 * one iteration ending in an exit to its own PC"
 * PLAN 02 §7.2: "shifts guest-visible time as little as possible"
 */
static void gen_rep_again(DisasContext *s)
{
    bool jmp_opt = s->jmp_opt;

    s->jmp_opt |= s->base.plugin_enabled &&
                  !(tb_cflags(s->base.tb) & CF_NO_GOTO_TB) &&
                  !(s->flags & (HF_TF_MASK | HF_INHIBIT_IRQ_MASK));
    gen_jmp_rel_csize(s, -cur_insn_len(s), 0);
    s->jmp_opt = jmp_opt;
}

static void do_gen_rep(DisasContext *s, MemOp ot, TCGv dshift,
                       void (*fn)(DisasContext *s, MemOp ot, TCGv dshift),
                       bool is_repz_nz)
{
    TCGLabel *last = gen_new_label();
    TCGLabel *loop = gen_new_label();
    TCGLabel *done = gen_new_label();

    target_ulong cx_mask = MAKE_64BIT_MASK(0, 8 << s->aflag);
    TCGv cx_next = tcg_temp_new();

    /*
     * Check if we must translate a single iteration only.  Normally, HF_RF_MASK
     * would also limit translation blocks to one instruction, so that gen_eob
     * can reset the flag; here however RF is set throughout the repetition, so
     * we can plow through until CX/ECX/RCX is zero.
     */
    bool can_loop =
        (!(tb_cflags(s->base.tb) & (CF_USE_ICOUNT | CF_SINGLE_STEP))
         && !(s->flags & (HF_TF_MASK | HF_INHIBIT_IRQ_MASK))
         /*
          * PLAN 04 §2.2: "A `REP`/MOPS instruction is translated under a
          * plugin as one iteration ending in an exit to its own PC"
          */
         && !s->base.plugin_enabled);
    bool had_rf = s->flags & HF_RF_MASK;

    /*
     * Even if EFLAGS.RF was set on entry (such as if we're on the second or
     * later iteration and an exception or interrupt happened), force gen_eob()
     * not to clear the flag.  We do that ourselves after the last iteration.
     */
    s->flags &= ~HF_RF_MASK;
    /*
     * A repeated string instruction is its own block, one iteration each
     * time it runs.
     * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the target the
     * translator computed for its own block chaining (03 P1)"
     */
    x86_facts_outcome(s, X86_OUT_rep);
    x86_facts_branch(s, KIND_SELFLOOP, 0);
    /* the count is no datum of the iteration */
    x86_facts_not_data(s, REG_ROLE_GPR, R_ECX);

    /*
     * For CMPS/SCAS, the CC_OP after a memory fault could come from either
     * the previous instruction or the string instruction; but because we
     * arrange to keep CC_OP up to date all the time, just mark the whole
     * insn as CC_OP_DYNAMIC.
     *
     * It's not a problem to do this even for instructions that do not
     * modify the flags, so do it unconditionally.
     */
    gen_update_cc_op(s);
    tcg_set_insn_start_param(s->base.insn_start, 1, CC_OP_DYNAMIC);

    /* Any iteration at all?  */
    tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cpu_regs[R_ECX], cx_mask, done);

    /*
     * From now on we operate on the value of CX/ECX/RCX that will be written
     * back, which is stored in cx_next.  There can be no carry, so we can zero
     * extend here if needed and not do any expensive deposit operations later.
     */
    tcg_gen_subi_tl(cx_next, cpu_regs[R_ECX], 1);
#ifdef TARGET_X86_64
    if (s->aflag == MO_32) {
        tcg_gen_ext32u_tl(cx_next, cx_next);
        cx_mask = ~0;
    }
#endif

    /*
     * The last iteration is handled outside the loop, so that cx_next
     * can never underflow.
     */
    if (can_loop) {
        tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cx_next, cx_mask, last);
    }

    gen_set_label(loop);
    fn(s, ot, dshift);
    tcg_gen_mov_tl(cpu_regs[R_ECX], cx_next);
    gen_update_cc_op(s);

    /* Leave if REP condition fails.  */
    if (is_repz_nz) {
        int nz = (s->prefix & PREFIX_REPNZ) ? 1 : 0;
        gen_jcc_noeob(s, (JCC_Z << 1) | (nz ^ 1), done);
        /* gen_prepare_eflags_z never changes cc_op.  */
	assert(!s->cc_op_dirty);
    }

    /*
     * One iteration is one execution, and the last leaves as any
     * instruction does: it does not come round again to find the count
     * spent.
     * PLAN 02 §1.4: "One body entry per iteration, everywhere: correct path
     * and wrong path alike"
     */
    if (s->base.plugin_enabled) {
        tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cx_next, cx_mask, done);
    }

    if (can_loop) {
        tcg_gen_subi_tl(cx_next, cx_next, 1);
        tcg_gen_brcondi_tl(TCG_COND_TSTNE, cx_next, REP_MAX, loop);
        tcg_gen_brcondi_tl(TCG_COND_TSTEQ, cx_next, cx_mask, last);
    }

    /*
     * Traps or interrupts set RF_MASK if they happen after any iteration
     * but the last.  Set it here before giving the main loop a chance to
     * execute.  (For faults, seg_helper.c sets the flag as usual).
     */
    if (!had_rf) {
        gen_set_eflags(s, RF_MASK);
    }

    /* Go to the main loop but reenter the same instruction.  */
    gen_rep_again(s);

    if (can_loop) {
        /*
         * The last iteration needs no conditional jump, even if is_repz_nz,
         * because the repeats are ending anyway.
         */
        gen_set_label(last);
        set_cc_op(s, CC_OP_DYNAMIC);
        fn(s, ot, dshift);
        tcg_gen_mov_tl(cpu_regs[R_ECX], cx_next);
        gen_update_cc_op(s);
    }

    /* CX/ECX/RCX is zero, or REPZ/REPNZ broke the repetition.  */
    gen_set_label(done);
    set_cc_op(s, CC_OP_DYNAMIC);
    if (had_rf) {
        gen_reset_eflags(s, RF_MASK);
    }
    gen_jmp_rel_csize(s, 0, 1);
}

static void do_gen_string(DisasContext *s, MemOp ot,
                          void (*fn)(DisasContext *s, MemOp ot, TCGv dshift),
                          bool is_repz_nz)
{
    TCGv dshift = tcg_temp_new();
    tcg_gen_ld32s_tl(dshift, tcg_env, offsetof(CPUX86State, df));
    tcg_gen_shli_tl(dshift, dshift, ot);
    /*
     * The direction flag steps the pointers and no more.
     * PLAN 01 §3.4: "a false dependency edge costs a consumer as much
     * as a missing one"
     */
    x86_facts_not_data(s, REG_ROLE_SYS, X86_SYS_DF);

    if (s->prefix & (PREFIX_REPZ | PREFIX_REPNZ)) {
        do_gen_rep(s, ot, dshift, fn, is_repz_nz);
    } else {
        fn(s, ot, dshift);
    }
}

static void gen_repz(DisasContext *s, MemOp ot,
                     void (*fn)(DisasContext *s, MemOp ot, TCGv dshift))
{
    do_gen_string(s, ot, fn, false);
}

static void gen_repz_nz(DisasContext *s, MemOp ot,
                        void (*fn)(DisasContext *s, MemOp ot, TCGv dshift))
{
    do_gen_string(s, ot, fn, true);
}

/*
 * The x87 arithmetic of one opcode byte: the case taken says which of them
 * the instruction is, for its site's word and what it writes.
 * PLAN 02a §1: "the emulator states, from its own decode rule, the facts
 * that do not change between executions"
 */
static void gen_helper_fp_arith_ST0_FT0(DisasContext *s, int op)
{
    switch (op) {
    case 0:
        x86_facts_outcome(s, X86_OUT_fadd);
        gen_helper_fadd_ST0_FT0(tcg_env);
        break;
    case 1:
        x86_facts_outcome(s, X86_OUT_fmul);
        gen_helper_fmul_ST0_FT0(tcg_env);
        break;
    case 2:
        x86_facts_outcome(s, X86_OUT_fcom);
        gen_helper_fcom_ST0_FT0(tcg_env);
        break;
    case 3:
        x86_facts_outcome(s, X86_OUT_fcom);
        gen_helper_fcom_ST0_FT0(tcg_env);
        break;
    case 4:
        x86_facts_outcome(s, X86_OUT_fsub);
        gen_helper_fsub_ST0_FT0(tcg_env);
        break;
    case 5:
        x86_facts_outcome(s, X86_OUT_fsub);
        gen_helper_fsubr_ST0_FT0(tcg_env);
        break;
    case 6:
        x86_facts_outcome(s, X86_OUT_fdiv);
        gen_helper_fdiv_ST0_FT0(tcg_env);
        break;
    case 7:
        x86_facts_outcome(s, X86_OUT_fdiv);
        gen_helper_fdivr_ST0_FT0(tcg_env);
        break;
    }
}

/*
 * The same for the forms that work on ST(i): the case taken says which.
 * PLAN 02a §1: "the emulator states, from its own decode rule, the facts
 * that do not change between executions"
 */
/* NOTE the exception in "r" op ordering */
static void gen_helper_fp_arith_STN_ST0(DisasContext *s, int op, int opreg)
{
    TCGv_i32 tmp = tcg_constant_i32(opreg);
    switch (op) {
    case 0:
        x86_facts_outcome(s, X86_OUT_fadd);
        gen_helper_fadd_STN_ST0(tcg_env, tmp);
        break;
    case 1:
        x86_facts_outcome(s, X86_OUT_fmul);
        gen_helper_fmul_STN_ST0(tcg_env, tmp);
        break;
    case 4:
        x86_facts_outcome(s, X86_OUT_fsub);
        gen_helper_fsubr_STN_ST0(tcg_env, tmp);
        break;
    case 5:
        x86_facts_outcome(s, X86_OUT_fsub);
        gen_helper_fsub_STN_ST0(tcg_env, tmp);
        break;
    case 6:
        x86_facts_outcome(s, X86_OUT_fdiv);
        gen_helper_fdivr_STN_ST0(tcg_env, tmp);
        break;
    case 7:
        x86_facts_outcome(s, X86_OUT_fdiv);
        gen_helper_fdiv_STN_ST0(tcg_env, tmp);
        break;
    }
}

static void gen_exception(DisasContext *s, int trapno)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    gen_helper_raise_exception(tcg_env, tcg_constant_i32(trapno));
    s->base.is_jmp = DISAS_NORETURN;
}

/* Generate #UD for the current instruction.  The assumption here is that
   the instruction is known, but it isn't allowed in the current cpu mode.  */
static void gen_illegal_opcode(DisasContext *s)
{
    gen_exception(s, EXCP06_ILLOP);
    /*
     * PLAN 04 §2.1: "An instruction whose decode produced no ops but an
     * exception raise (an undefined encoding) gets `word = UNDEFINED`"
     */
    x86_facts_illegal(s);
}

/* Generate #GP for the current instruction. */
static void gen_exception_gpf(DisasContext *s)
{
    gen_exception(s, EXCP0D_GPF);
}

/*
 * Check for cpl == 0; if not, raise #GP and return false.  Under a plugin
 * return true: the rest is translated behind the raise, where nothing of it
 * runs, for the operands the instruction is stated with, which its privilege
 * has no part in.  A call user mode has no helper for is left to cpl == 0.
 * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode cases still in
 * `translate.c`"
 */
static bool check_cpl0(DisasContext *s)
{
    if (CPL(s) == 0) {
        return true;
    }
    gen_exception_gpf(s);
    return s->base.plugin_enabled;
}

/* XXX: add faster immediate case */
static void gen_shiftd_rm_T1(DisasContext *s, MemOp ot,
                             bool is_right, TCGv count)
{
    target_ulong mask = (ot == MO_64 ? 63 : 31);

    switch (ot) {
    case MO_16:
        /* Note: we implement the Intel behaviour for shift count > 16.
           This means "shrdw C, B, A" shifts A:B:A >> C.  Build the B:A
           portion by constructing it as a 32-bit value.  */
        if (is_right) {
            tcg_gen_deposit_tl(s->tmp0, s->T0, s->T1, 16, 16);
            tcg_gen_mov_tl(s->T1, s->T0);
            tcg_gen_mov_tl(s->T0, s->tmp0);
        } else {
            tcg_gen_deposit_tl(s->T1, s->T0, s->T1, 16, 16);
        }
        /*
         * If TARGET_X86_64 defined then fall through into MO_32 case,
         * otherwise fall through default case.
         */
    case MO_32:
#ifdef TARGET_X86_64
        /* Concatenate the two 32-bit values and use a 64-bit shift.  */
        tcg_gen_subi_tl(s->tmp0, count, 1);
        if (is_right) {
            tcg_gen_concat_tl_i64(s->T0, s->T0, s->T1);
            tcg_gen_shr_i64(s->tmp0, s->T0, s->tmp0);
            tcg_gen_shr_i64(s->T0, s->T0, count);
        } else {
            tcg_gen_concat_tl_i64(s->T0, s->T1, s->T0);
            tcg_gen_shl_i64(s->tmp0, s->T0, s->tmp0);
            tcg_gen_shl_i64(s->T0, s->T0, count);
            tcg_gen_shri_i64(s->tmp0, s->tmp0, 32);
            tcg_gen_shri_i64(s->T0, s->T0, 32);
        }
        break;
#endif
    default:
        tcg_gen_subi_tl(s->tmp0, count, 1);
        if (is_right) {
            tcg_gen_shr_tl(s->tmp0, s->T0, s->tmp0);

            tcg_gen_subfi_tl(s->tmp4, mask + 1, count);
            tcg_gen_shr_tl(s->T0, s->T0, count);
            tcg_gen_shl_tl(s->T1, s->T1, s->tmp4);
        } else {
            tcg_gen_shl_tl(s->tmp0, s->T0, s->tmp0);
            if (ot == MO_16) {
                /* Only needed if count > 16, for Intel behaviour.  */
                tcg_gen_subfi_tl(s->tmp4, 33, count);
                tcg_gen_shr_tl(s->tmp4, s->T1, s->tmp4);
                tcg_gen_or_tl(s->tmp0, s->tmp0, s->tmp4);
            }

            tcg_gen_subfi_tl(s->tmp4, mask + 1, count);
            tcg_gen_shl_tl(s->T0, s->T0, count);
            tcg_gen_shr_tl(s->T1, s->T1, s->tmp4);
        }
        tcg_gen_movi_tl(s->tmp4, 0);
        tcg_gen_movcond_tl(TCG_COND_EQ, s->T1, count, s->tmp4,
                           s->tmp4, s->T1);
        tcg_gen_or_tl(s->T0, s->T0, s->T1);
        break;
    }
}

#define X86_MAX_INSN_LENGTH 15

static uint64_t advance_pc(CPUX86State *env, DisasContext *s, int num_bytes)
{
    uint64_t pc = s->pc;

    /*
     * This is a subsequent insn that crosses a page boundary, unless
     * PLAN 04 §2.7: "checks whether the block's final bytes are a proper
     * prefix of a pattern and continues through it": the block continues
     * through a never-split sequence, and the insn lies within it.
     */
    if (s->base.num_insns > 1 &&
        !translator_is_same_page(&s->base, s->pc + num_bytes - 1) &&
        s->pc + num_bytes - 1 > s->base.nosplit_end) {
        siglongjmp(s->jmpbuf, 2);
    }

    s->pc += num_bytes;
    if (unlikely(cur_insn_len(s) > X86_MAX_INSN_LENGTH)) {
        /* If the instruction's 16th byte is on a different page than the 1st, a
         * page fault on the second page wins over the general protection fault
         * caused by the instruction being too long.
         * This can happen even if the operand is only one byte long!
         */
        if (((s->pc - 1) ^ (pc - 1)) & TARGET_PAGE_MASK) {
            (void)translator_ldub(env, &s->base,
                                  (s->pc - 1) & TARGET_PAGE_MASK);
        }
        siglongjmp(s->jmpbuf, 1);
    }

    return pc;
}

static inline uint8_t x86_ldub_code(CPUX86State *env, DisasContext *s)
{
    return translator_ldub(env, &s->base, advance_pc(env, s, 1));
}

static inline uint16_t x86_lduw_code(CPUX86State *env, DisasContext *s)
{
    return translator_lduw(env, &s->base, advance_pc(env, s, 2));
}

static inline uint32_t x86_ldl_code(CPUX86State *env, DisasContext *s)
{
    return translator_ldl(env, &s->base, advance_pc(env, s, 4));
}

#ifdef TARGET_X86_64
static inline uint64_t x86_ldq_code(CPUX86State *env, DisasContext *s)
{
    return translator_ldq(env, &s->base, advance_pc(env, s, 8));
}
#endif

/* Decompose an address.  */

static AddressParts gen_lea_modrm_0(CPUX86State *env, DisasContext *s,
                                    int modrm, bool is_vsib)
{
    int def_seg, base, index, scale, mod, rm;
    target_long disp;
    bool havesib;

    def_seg = R_DS;
    index = -1;
    scale = 0;
    disp = 0;

    mod = (modrm >> 6) & 3;
    rm = modrm & 7;
    base = rm | REX_B(s);

    if (mod == 3) {
        /* Normally filtered out earlier, but including this path
           simplifies multi-byte nop, as well as bndcl, bndcu, bndcn.  */
        goto done;
    }

    switch (s->aflag) {
    case MO_64:
    case MO_32:
        havesib = 0;
        if (rm == 4) {
            int code = x86_ldub_code(env, s);
            scale = (code >> 6) & 3;
            index = ((code >> 3) & 7) | REX_X(s);
            if (index == 4 && !is_vsib) {
                index = -1;  /* no index */
            }
            base = (code & 7) | REX_B(s);
            havesib = 1;
        }

        switch (mod) {
        case 0:
            if ((base & 7) == 5) {
                base = -1;
                disp = (int32_t)x86_ldl_code(env, s);
                if (CODE64(s) && !havesib) {
                    base = -2;
                    disp += s->pc + s->rip_offset;
                }
            }
            break;
        case 1:
            disp = (int8_t)x86_ldub_code(env, s);
            break;
        default:
        case 2:
            disp = (int32_t)x86_ldl_code(env, s);
            break;
        }

        /* For correct popl handling with esp.  */
        if (base == R_ESP && s->popl_esp_hack) {
            disp += s->popl_esp_hack;
        }
        if (base == R_EBP || base == R_ESP) {
            def_seg = R_SS;
        }
        break;

    case MO_16:
        if (mod == 0) {
            if (rm == 6) {
                base = -1;
                disp = x86_lduw_code(env, s);
                break;
            }
        } else if (mod == 1) {
            disp = (int8_t)x86_ldub_code(env, s);
        } else {
            disp = (int16_t)x86_lduw_code(env, s);
        }

        switch (rm) {
        case 0:
            base = R_EBX;
            index = R_ESI;
            break;
        case 1:
            base = R_EBX;
            index = R_EDI;
            break;
        case 2:
            base = R_EBP;
            index = R_ESI;
            def_seg = R_SS;
            break;
        case 3:
            base = R_EBP;
            index = R_EDI;
            def_seg = R_SS;
            break;
        case 4:
            base = R_ESI;
            break;
        case 5:
            base = R_EDI;
            break;
        case 6:
            base = R_EBP;
            def_seg = R_SS;
            break;
        default:
        case 7:
            base = R_EBX;
            break;
        }
        break;

    default:
        g_assert_not_reached();
    }

 done:
    return (AddressParts){ def_seg, base, index, scale, disp };
}

/* Compute the address, with a minimum number of TCG ops.  */
static TCGv gen_lea_modrm_1(DisasContext *s, AddressParts a, bool is_vsib)
{
    TCGv ea = NULL;

    /*
     * The registers the address is formed from, stated where it is formed.
     * PLAN 02a §1: "for each load, which registers its address depends on"
     */
    x86_facts_address(s, &a, is_vsib);
    if (a.index >= 0 && !is_vsib) {
        if (a.scale == 0) {
            ea = cpu_regs[a.index];
        } else {
            tcg_gen_shli_tl(s->A0, cpu_regs[a.index], a.scale);
            ea = s->A0;
        }
        if (a.base >= 0) {
            tcg_gen_add_tl(s->A0, ea, cpu_regs[a.base]);
            ea = s->A0;
        }
    } else if (a.base >= 0) {
        ea = cpu_regs[a.base];
    }
    if (!ea) {
        if (tb_cflags(s->base.tb) & CF_PCREL && a.base == -2) {
            /* With cpu_eip ~= pc_save, the expression is pc-relative. */
            tcg_gen_addi_tl(s->A0, cpu_eip, a.disp - s->pc_save);
        } else {
            tcg_gen_movi_tl(s->A0, a.disp);
        }
        ea = s->A0;
    } else if (a.disp != 0) {
        tcg_gen_addi_tl(s->A0, ea, a.disp);
        ea = s->A0;
    }

    return ea;
}

/* Used for BNDCL, BNDCU, BNDCN.  */
static void gen_bndck(DisasContext *s, X86DecodedInsn *decode,
                      TCGCond cond, TCGv_i64 bndv)
{
    TCGv ea;

    /*
     * The register form has no address parts: the decode fills them for a
     * memory operand alone, and the bound was checked against what a cleared
     * AddressParts names, rAX + rAX.  The register is the operand, and a
     * datum of the check.
     * PLAN 02a §1: "every architectural register the instruction may read and
     * every one it may write"
     */
    if ((s->modrm >> 6) == 3) {
        int rm = (s->modrm & 7) | REX_B(s);

        ea = cpu_regs[rm];
        x86_facts_reg(s, false, REG_ROLE_GPR, rm, 0, false);
    } else {
        ea = gen_lea_modrm_1(s, decode->mem, false);
    }

    tcg_gen_extu_tl_i64(s->tmp1_i64, ea);
    if (!CODE64(s)) {
        tcg_gen_ext32u_i64(s->tmp1_i64, s->tmp1_i64);
    }
    tcg_gen_setcond_i64(cond, s->tmp1_i64, s->tmp1_i64, bndv);
    tcg_gen_extrl_i64_i32(s->tmp2_i32, s->tmp1_i64);
    gen_helper_bndck(tcg_env, s->tmp2_i32);
}

/* generate modrm load of memory or register. */
static void gen_ld_modrm(DisasContext *s, X86DecodedInsn *decode, MemOp ot)
{
    int modrm = s->modrm;
    int mod, rm;

    mod = (modrm >> 6) & 3;
    rm = (modrm & 7) | REX_B(s);
    if (mod == 3) {
        /*
         * The register form of a legacy arm's operand, read.
         * PLAN 04 §2.1: "the register fields of the encoding (decodetree
         * arguments on AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on
         * x86)"
         */
        x86_facts_reg(s, false, REG_ROLE_GPR, rm, 0, false);
        gen_op_mov_v_reg(s, ot, s->T0, rm);
    } else {
        gen_lea_modrm(s, decode);
        gen_op_ld_v(s, ot, s->T0, s->A0);
    }
}

/* generate modrm store of memory or register. */
static void gen_st_modrm(DisasContext *s, X86DecodedInsn *decode, MemOp ot)
{
    int modrm = s->modrm;
    int mod, rm;

    mod = (modrm >> 6) & 3;
    rm = (modrm & 7) | REX_B(s);
    if (mod == 3) {
        /*
         * The register form of a legacy arm's operand, written.
         * PLAN 04 §2.1: "the register fields of the encoding (decodetree
         * arguments on AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on
         * x86)"
         */
        x86_facts_reg(s, true, REG_ROLE_GPR, rm, x86_facts_extent(ot), false);
        gen_op_mov_reg_v(s, ot, rm, s->T0);
    } else {
        gen_lea_modrm(s, decode);
        gen_op_st_v(s, ot, s->T0, s->A0);
    }
}

static target_ulong insn_get_addr(CPUX86State *env, DisasContext *s, MemOp ot)
{
    target_ulong ret;

    switch (ot) {
    case MO_8:
        ret = x86_ldub_code(env, s);
        break;
    case MO_16:
        ret = x86_lduw_code(env, s);
        break;
    case MO_32:
        ret = x86_ldl_code(env, s);
        break;
#ifdef TARGET_X86_64
    case MO_64:
        ret = x86_ldq_code(env, s);
        break;
#endif
    default:
        g_assert_not_reached();
    }
    return ret;
}

static inline uint32_t insn_get(CPUX86State *env, DisasContext *s, MemOp ot)
{
    uint32_t ret;

    switch (ot) {
    case MO_8:
        ret = x86_ldub_code(env, s);
        break;
    case MO_16:
        ret = x86_lduw_code(env, s);
        break;
    case MO_32:
#ifdef TARGET_X86_64
    case MO_64:
#endif
        ret = x86_ldl_code(env, s);
        break;
    default:
        g_assert_not_reached();
    }
    return ret;
}

static target_long insn_get_signed(CPUX86State *env, DisasContext *s, MemOp ot)
{
    target_long ret;

    switch (ot) {
    case MO_8:
        ret = (int8_t) x86_ldub_code(env, s);
        break;
    case MO_16:
        ret = (int16_t) x86_lduw_code(env, s);
        break;
    case MO_32:
        ret = (int32_t) x86_ldl_code(env, s);
        break;
#ifdef TARGET_X86_64
    case MO_64:
        ret = x86_ldq_code(env, s);
        break;
#endif
    default:
        g_assert_not_reached();
    }
    return ret;
}

static void gen_conditional_jump_labels(DisasContext *s, target_long diff,
                                        TCGLabel *not_taken, TCGLabel *taken)
{
    if (not_taken) {
        gen_set_label(not_taken);
    }
    gen_jmp_rel_csize(s, 0, 1);

    gen_set_label(taken);
    /*
     * PLAN 02 §2: "a branch whose target is its own fall-through still has a
     * direction"
     */
    plugin_gen_taken_side();
    gen_jmp_rel(s, s->dflag, diff, 0);
}

static void gen_cmovcc(DisasContext *s, int b, TCGv dest, TCGv src)
{
    CCPrepare cc = gen_prepare_cc(s, b, NULL);

    if (!cc.use_reg2) {
        cc.reg2 = tcg_constant_tl(cc.imm);
    }

    tcg_gen_movcond_tl(cc.cond, dest, cc.reg, cc.reg2, src, dest);
}

static void gen_op_movl_seg_real(DisasContext *s, X86Seg seg_reg, TCGv seg)
{
    TCGv selector = tcg_temp_new();
    tcg_gen_ext16u_tl(selector, seg);
    tcg_gen_st32_tl(selector, tcg_env,
                    offsetof(CPUX86State,segs[seg_reg].selector));
    tcg_gen_shli_tl(cpu_seg_base[seg_reg], selector, 4);
}

/* move SRC to seg_reg and compute if the CPU state may change. Never
   call this function with seg_reg == R_CS */
static void gen_movl_seg(DisasContext *s, X86Seg seg_reg, TCGv src, bool inhibit_irq)
{
    /*
     * PLAN 02a §1: "for each destination, which sources and which loads it
     * depends on"
     */
    s->facts_note |= X86_NOTE_SEGMENT;
    if (PE(s) && !VM86(s)) {
        TCGv_i32 sel = tcg_temp_new_i32();

        tcg_gen_trunc_tl_i32(sel, src);
        gen_helper_load_seg(tcg_env, tcg_constant_i32(seg_reg), sel);

        /*
         * For moves to SS, the SS32 flag may change. For CODE32 only, changes
         * to SS, DS and ES may change the ADDSEG flags.
         */
        if (seg_reg == R_SS || (CODE32(s) && seg_reg < R_FS)) {
            s->base.is_jmp = DISAS_EOB_NEXT;
        }
    } else {
        gen_op_movl_seg_real(s, seg_reg, src);
    }

    /*
     * For MOV or POP to SS (but not LSS) translation must always
     * stop as a special handling must be done to disable hardware
     * interrupts for the next instruction.
     *
     * This is the last instruction, so it's okay to overwrite
     * HF_TF_MASK; the next TB will start with the flag set.
     *
     * DISAS_EOB_INHIBIT_IRQ is a superset of DISAS_EOB_NEXT which
     * might have been set above.
     */
    if (inhibit_irq) {
        s->base.is_jmp = DISAS_EOB_INHIBIT_IRQ;
        s->flags &= ~HF_TF_MASK;
    }
}

static void gen_far_call(DisasContext *s)
{
    TCGv_i32 new_cs = tcg_temp_new_i32();
    tcg_gen_trunc_tl_i32(new_cs, s->T1);
    if (PE(s) && !VM86(s)) {
        /*
         * PLAN 02a §1: "the emulator states, from its own decode rule, the
         * facts that do not change between executions"
         */
        x86_facts_outcome(s, X86_OUT_protected);
        gen_helper_lcall_protected(tcg_env, new_cs, s->T0,
                                   tcg_constant_i32(s->dflag - 1),
                                   eip_next_tl(s));
    } else {
        TCGv_i32 new_eip = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(new_eip, s->T0);
        gen_helper_lcall_real(tcg_env, new_cs, new_eip,
                              tcg_constant_i32(s->dflag - 1),
                              eip_next_i32(s));
    }
    s->base.is_jmp = DISAS_JUMP;
}

static void gen_far_jmp(DisasContext *s)
{
    if (PE(s) && !VM86(s)) {
        /*
         * PLAN 02a §1: "the emulator states, from its own decode rule, the
         * facts that do not change between executions"
         */
        x86_facts_outcome(s, X86_OUT_protected);
        TCGv_i32 new_cs = tcg_temp_new_i32();
        tcg_gen_trunc_tl_i32(new_cs, s->T1);
        gen_helper_ljmp_protected(tcg_env, new_cs, s->T0,
                                  eip_next_tl(s));
    } else {
        gen_op_movl_seg_real(s, R_CS, s->T1);
        gen_op_jmp_v(s, s->T0);
    }
    s->base.is_jmp = DISAS_JUMP;
}

static void gen_svm_check_intercept(DisasContext *s, uint32_t type)
{
    /* no SVM activated; fast case */
    if (likely(!GUEST(s))) {
        return;
    }
    gen_helper_svm_check_intercept(tcg_env, tcg_constant_i32(type));
}

static inline void gen_stack_update(DisasContext *s, int addend)
{
    gen_op_add_reg_im(s, mo_stacksize(s), R_ESP, addend);
}

static void gen_lea_ss_ofs(DisasContext *s, TCGv dest, TCGv src, target_ulong offset)
{
    if (offset) {
        tcg_gen_addi_tl(dest, src, offset);
        src = dest;
    }
    gen_lea_v_seg_dest(s, mo_stacksize(s), dest, src, R_SS, -1);
}

/* Generate a push. It depends on ss32, addseg and dflag.  */
static void gen_push_v(DisasContext *s, TCGv val)
{
    MemOp d_ot = mo_pushpop(s, s->dflag);
    MemOp a_ot = mo_stacksize(s);
    int size = 1 << d_ot;
    TCGv new_esp = tcg_temp_new();

    tcg_gen_subi_tl(new_esp, cpu_regs[R_ESP], size);
    /*
     * The stack pointer is the address of the push.
     * PLAN 01 §3.4: "a false dependency edge costs a consumer as much
     * as a missing one"
     */
    x86_facts_not_data(s, REG_ROLE_GPR, R_ESP);

    /* Now reduce the value to the address size and apply SS base.  */
    gen_lea_ss_ofs(s, s->A0, new_esp, 0);
    gen_op_st_v(s, d_ot, val, s->A0);
    gen_op_mov_reg_v(s, a_ot, R_ESP, new_esp);
}

/* two step pop is necessary for precise exceptions */
static MemOp gen_pop_T0(DisasContext *s)
{
    MemOp d_ot = mo_pushpop(s, s->dflag);

    /*
     * The stack pointer is the address of the pop.
     * PLAN 01 §3.4: "a false dependency edge costs a consumer as much
     * as a missing one"
     */
    x86_facts_not_data(s, REG_ROLE_GPR, R_ESP);
    gen_lea_ss_ofs(s, s->T0, cpu_regs[R_ESP], 0);
    gen_op_ld_v(s, d_ot, s->T0, s->T0);

    return d_ot;
}

static inline void gen_pop_update(DisasContext *s, MemOp ot)
{
    gen_stack_update(s, 1 << ot);
}

static void gen_pusha(DisasContext *s)
{
    MemOp d_ot = s->dflag;
    int size = 1 << d_ot;
    int i;

    for (i = 0; i < 8; i++) {
        gen_lea_ss_ofs(s, s->A0, cpu_regs[R_ESP], (i - 8) * size);
        gen_op_st_v(s, d_ot, cpu_regs[7 - i], s->A0);
    }

    gen_stack_update(s, -8 * size);
}

static void gen_popa(DisasContext *s)
{
    MemOp d_ot = s->dflag;
    int size = 1 << d_ot;
    int i;

    for (i = 0; i < 8; i++) {
        /* ESP is not reloaded */
        if (7 - i == R_ESP) {
            continue;
        }
        gen_lea_ss_ofs(s, s->A0, cpu_regs[R_ESP], i * size);
        gen_op_ld_v(s, d_ot, s->T0, s->A0);
        gen_op_mov_reg_v(s, d_ot, 7 - i, s->T0);
    }

    gen_stack_update(s, 8 * size);
}

static void gen_enter(DisasContext *s, int esp_addend, int level)
{
    MemOp d_ot = mo_pushpop(s, s->dflag);
    MemOp a_ot = mo_stacksize(s);
    int size = 1 << d_ot;

    /* Push BP; compute FrameTemp into T1.  */
    tcg_gen_subi_tl(s->T1, cpu_regs[R_ESP], size);
    gen_lea_ss_ofs(s, s->A0, s->T1, 0);
    gen_op_st_v(s, d_ot, cpu_regs[R_EBP], s->A0);

    level &= 31;
    if (level != 0) {
        int i;

        /* Copy level-1 pointers from the previous frame.  */
        for (i = 1; i < level; ++i) {
            gen_lea_ss_ofs(s, s->A0, cpu_regs[R_EBP], -size * i);
            gen_op_ld_v(s, d_ot, s->tmp0, s->A0);

            gen_lea_ss_ofs(s, s->A0, s->T1, -size * i);
            gen_op_st_v(s, d_ot, s->tmp0, s->A0);
        }

        /* Push the current FrameTemp as the last level.  */
        gen_lea_ss_ofs(s, s->A0, s->T1, -size * level);
        gen_op_st_v(s, d_ot, s->T1, s->A0);
    }

    /* Copy the FrameTemp value to EBP.  */
    gen_op_mov_reg_v(s, d_ot, R_EBP, s->T1);

    /* Compute the final value of ESP.  */
    tcg_gen_subi_tl(s->T1, s->T1, esp_addend + size * level);
    gen_op_mov_reg_v(s, a_ot, R_ESP, s->T1);
}

static void gen_leave(DisasContext *s)
{
    MemOp d_ot = mo_pushpop(s, s->dflag);
    MemOp a_ot = mo_stacksize(s);

    gen_lea_ss_ofs(s, s->A0, cpu_regs[R_EBP], 0);
    gen_op_ld_v(s, d_ot, s->T0, s->A0);

    tcg_gen_addi_tl(s->T1, cpu_regs[R_EBP], 1 << d_ot);

    gen_op_mov_reg_v(s, d_ot, R_EBP, s->T0);
    gen_op_mov_reg_v(s, a_ot, R_ESP, s->T1);
}

/* Similarly, except that the assumption here is that we don't decode
   the instruction at all -- either a missing opcode, an unimplemented
   feature, or just a bogus instruction stream.  */
static void gen_unknown_opcode(CPUX86State *env, DisasContext *s)
{
    gen_illegal_opcode(s);

    if (qemu_loglevel_mask(LOG_UNIMP)) {
        FILE *logfile = qemu_log_trylock();
        if (logfile) {
            target_ulong pc = s->base.pc_next, end = s->pc;

            fprintf(logfile, "ILLOPC: " TARGET_FMT_lx ":", pc);
            for (; pc < end; ++pc) {
                fprintf(logfile, " %02x", translator_ldub(env, &s->base, pc));
            }
            fprintf(logfile, "\n");
            qemu_log_unlock(logfile);
        }
    }
}

/* an interrupt is different from an exception because of the
   privilege checks */
static void gen_interrupt(DisasContext *s, uint8_t intno)
{
    gen_update_cc_op(s);
    gen_update_eip_cur(s);
    gen_helper_raise_interrupt(tcg_env, tcg_constant_i32(intno),
                               cur_insn_len_i32(s));
    s->base.is_jmp = DISAS_NORETURN;
}

/* Clear BND registers during legacy branches.  */
static void gen_bnd_jmp(DisasContext *s)
{
    /* Clear the registers only if BND prefix is missing, MPX is enabled,
       and if the BNDREGs are known to be in use (non-zero) already.
       The helper itself will check BNDPRESERVE at runtime.  */
    if ((s->prefix & PREFIX_REPNZ) == 0
        && (s->flags & HF_MPX_EN_MASK) != 0
        && (s->flags & HF_MPX_IU_MASK) != 0) {
        gen_helper_bnd_jmp(tcg_env);
        /*
         * The helper clears the four bound registers.
         * PLAN 04 §2.1: "every register the instruction may read and may
         * write"
         */
        for (int i = 0; i < 4; i++) {
            x86_facts_reg(s, true, REG_ROLE_SYS, X86_SYS_BND + i, 0, false);
            x86_facts_const(REG_ROLE_SYS, X86_SYS_BND + i);
        }
    }
}

/*
 * Generate an end of block, including common tasks such as generating
 * single step traps, resetting the RF flag, and handling the interrupt
 * shadow.
 */
static void
gen_eob(DisasContext *s, int mode)
{
    bool inhibit_reset;

    gen_update_cc_op(s);

    /* If several instructions disable interrupts, only the first does it.  */
    inhibit_reset = false;
    if (s->flags & HF_INHIBIT_IRQ_MASK) {
        gen_reset_hflag(s, HF_INHIBIT_IRQ_MASK);
        inhibit_reset = true;
    } else if (mode == DISAS_EOB_INHIBIT_IRQ) {
        gen_set_hflag(s, HF_INHIBIT_IRQ_MASK);
    }

    if (s->flags & HF_RF_MASK) {
        gen_reset_eflags(s, RF_MASK);
    }
    /*
     * PLAN 04 §2.2: "the instruction whose translation ends the block"
     * A single-step trap is taken after its instruction: the instruction
     * has retired where the helper raises the trap, and is delivered before
     * it, with where it went.
     */
    if (mode == DISAS_EOB_RECHECK_TF) {
        plugin_gen_before_exit();
        gen_helper_rechecking_single_step(tcg_env);
        tcg_gen_exit_tb(NULL, 0);
    } else if (s->flags & HF_TF_MASK) {
        plugin_gen_before_exit();
        gen_helper_single_step(tcg_env);
    } else if (mode == DISAS_JUMP &&
               /* give irqs a chance to happen */
               !inhibit_reset) {
        tcg_gen_lookup_and_goto_ptr();
    } else {
        tcg_gen_exit_tb(NULL, 0);
    }

    s->base.is_jmp = DISAS_NORETURN;
}

/* Jump to eip+diff, truncating the result to OT. */
static void gen_jmp_rel(DisasContext *s, MemOp ot, int diff, int tb_num)
{
    bool use_goto_tb = s->jmp_opt;
    target_ulong mask = -1;
    target_ulong new_pc = s->pc + diff;
    target_ulong new_eip = new_pc - s->cs_base;

    assert(!s->cc_op_dirty);

    /* In 64-bit mode, operand size is fixed at 64 bits. */
    if (!CODE64(s)) {
        if (ot == MO_16) {
            mask = 0xffff;
            if (tb_cflags(s->base.tb) & CF_PCREL && CODE32(s)) {
                use_goto_tb = false;
            }
        } else {
            mask = 0xffffffff;
        }
    }
    new_eip &= mask;

    if (tb_cflags(s->base.tb) & CF_PCREL) {
        tcg_gen_addi_tl(cpu_eip, cpu_eip, new_pc - s->pc_save);
        /*
         * If we can prove the branch does not leave the page and we have
         * no extra masking to apply (data16 branch in code32, see above),
         * then we have also proven that the addition does not wrap.
         */
        if (!use_goto_tb || !translator_is_same_page(&s->base, new_pc)) {
            tcg_gen_andi_tl(cpu_eip, cpu_eip, mask);
            use_goto_tb = false;
        }
    } else if (!CODE64(s)) {
        new_pc = (uint32_t)(new_eip + s->cs_base);
    }

    /*
     * PLAN 04 §2.1: "the target the translator computed for its own
     * block chaining (03 P1)"
     */
    s->facts_target = new_pc;
    s->facts_note |= X86_NOTE_TARGET;
    if (use_goto_tb && translator_use_goto_tb(&s->base, new_pc)) {
        /* jump to same page: we can use a direct jump */
        if (s->base.plugin_enabled && !(tb_cflags(s->base.tb) & CF_PCREL)) {
            /*
             * PLAN 04 §2.2: "`target` = the PC now in `env` (every exit
             * emitter is reached after the target wrote the PC)"
             * The PC is the code segment's base and EIP together, which no
             * constant among the ops is: under a plugin EIP is written
             * before the chained exit, so its delivery reads the PC as the
             * delivery of any other exit does.
             */
            tcg_gen_movi_tl(cpu_eip, new_eip);
            tcg_gen_goto_tb(tb_num);
        } else {
            tcg_gen_goto_tb(tb_num);
            if (!(tb_cflags(s->base.tb) & CF_PCREL)) {
                tcg_gen_movi_tl(cpu_eip, new_eip);
            }
        }
        tcg_gen_exit_tb(s->base.tb, tb_num);
        s->base.is_jmp = DISAS_NORETURN;
    } else {
        if (!(tb_cflags(s->base.tb) & CF_PCREL)) {
            tcg_gen_movi_tl(cpu_eip, new_eip);
        }
        if (s->jmp_opt) {
            gen_eob(s, DISAS_JUMP);   /* jump to another page */
        } else {
            gen_eob(s, DISAS_EOB_ONLY);  /* exit to main loop */
        }
    }
}

/* Jump to eip+diff, truncating to the current code size. */
static void gen_jmp_rel_csize(DisasContext *s, int diff, int tb_num)
{
    /* CODE64 ignores the OT argument, so we need not consider it. */
    gen_jmp_rel(s, CODE32(s) ? MO_32 : MO_16, diff, tb_num);
}

static inline void gen_ldq_env_A0(DisasContext *s, int offset)
{
    tcg_gen_qemu_ld_i64(s->tmp1_i64, s->A0, s->mem_index, MO_LEUQ);
    tcg_gen_st_i64(s->tmp1_i64, tcg_env, offset);
}

static inline void gen_stq_env_A0(DisasContext *s, int offset)
{
    tcg_gen_ld_i64(s->tmp1_i64, tcg_env, offset);
    tcg_gen_qemu_st_i64(s->tmp1_i64, s->A0, s->mem_index, MO_LEUQ);
}

static inline void gen_ldo_env_A0(DisasContext *s, int offset, bool align)
{
    MemOp atom = (s->cpuid_ext_features & CPUID_EXT_AVX
                  ? MO_ATOM_IFALIGN : MO_ATOM_IFALIGN_PAIR);
    MemOp mop = MO_128 | MO_LE | atom | (align ? MO_ALIGN_16 : 0);
    int mem_index = s->mem_index;
    TCGv_i128 t = tcg_temp_new_i128();

    tcg_gen_qemu_ld_i128(t, s->A0, mem_index, mop);
    tcg_gen_st_i128(t, tcg_env, offset);
}

static inline void gen_sto_env_A0(DisasContext *s, int offset, bool align)
{
    MemOp atom = (s->cpuid_ext_features & CPUID_EXT_AVX
                  ? MO_ATOM_IFALIGN : MO_ATOM_IFALIGN_PAIR);
    MemOp mop = MO_128 | MO_LE | atom | (align ? MO_ALIGN_16 : 0);
    int mem_index = s->mem_index;
    TCGv_i128 t = tcg_temp_new_i128();

    tcg_gen_ld_i128(t, tcg_env, offset);
    tcg_gen_qemu_st_i128(t, s->A0, mem_index, mop);
}

static void gen_ldy_env_A0(DisasContext *s, int offset, bool align)
{
    MemOp mop = MO_128 | MO_LE | MO_ATOM_IFALIGN_PAIR;
    int mem_index = s->mem_index;
    TCGv_i128 t0 = tcg_temp_new_i128();
    TCGv_i128 t1 = tcg_temp_new_i128();

    tcg_gen_qemu_ld_i128(t0, s->A0, mem_index, mop | (align ? MO_ALIGN_32 : 0));
    tcg_gen_addi_tl(s->tmp0, s->A0, 16);
    /*
     * The second piece of one 32-byte operand.
     * PLAN 02a §2: "an access the emulator performs in
     * pieces is reported as the one access the architecture
     * performs"
     */
    insn_facts_own_mem(tcg_ctx->insn_facts, true);
    tcg_gen_qemu_ld_i128(t1, s->tmp0, mem_index, mop);
    insn_facts_own_mem(tcg_ctx->insn_facts, false);
    gen_plugin_access(s, 0, tcg_constant_i32(32), false, true);

    tcg_gen_st_i128(t0, tcg_env, offset + offsetof(YMMReg, YMM_X(0)));
    tcg_gen_st_i128(t1, tcg_env, offset + offsetof(YMMReg, YMM_X(1)));
}

static void gen_sty_env_A0(DisasContext *s, int offset, bool align)
{
    MemOp mop = MO_128 | MO_LE | MO_ATOM_IFALIGN_PAIR;
    int mem_index = s->mem_index;
    TCGv_i128 t = tcg_temp_new_i128();

    tcg_gen_ld_i128(t, tcg_env, offset + offsetof(YMMReg, YMM_X(0)));
    tcg_gen_qemu_st_i128(t, s->A0, mem_index, mop | (align ? MO_ALIGN_32 : 0));
    tcg_gen_addi_tl(s->tmp0, s->A0, 16);
    tcg_gen_ld_i128(t, tcg_env, offset + offsetof(YMMReg, YMM_X(1)));
    /*
     * The second piece of one 32-byte operand.
     * PLAN 02a §2: "an access the emulator performs in
     * pieces is reported as the one access the architecture
     * performs"
     */
    insn_facts_own_mem(tcg_ctx->insn_facts, true);
    tcg_gen_qemu_st_i128(t, s->tmp0, mem_index, mop);
    insn_facts_own_mem(tcg_ctx->insn_facts, false);
    gen_plugin_access(s, 0, tcg_constant_i32(32), true, true);
}

#include "emit.c.inc"

/*
 * The statements of the fragment whose names stand before the code
 * generators: the sites' names, x86_site_cells() and x86_site_word().
 * PLAN 04 §2.1: "the rows a site needs live in two tables per target:
 * `insn-facts-words.tsv` (site → word) and `insn-facts-implicit.tsv`"
 */
#include "insn-facts-x86.c.inc"

/*
 * The site @site states: its cells that stand under no outcome, then those of
 * every outcome raised before the site was known (a decode function's).  A
 * row or arm that only hands the encoding on states nothing.
 * PLAN 04 §2.1: "A decode site is the unit that states facts"
 */
static void x86_facts_state(DisasContext *s, X86DecodedInsn *decode,
                            unsigned int site)
{
    s->facts_site = site;
    s->facts_name = x86_site_name[site];
    s->facts_stated = x86_site_cells(s, decode, site, 0);
    for (uint64_t left = s->facts_out; s->facts_stated && left;
         left &= left - 1) {
        x86_site_cells(s, decode, site, left & -left);
    }
}

/*
 * The row the decode ended on is the instruction's site, named before the
 * checks that fault an instruction the CPU does have.  What the emulator's
 * code decides from here on it states as it decides (the address it forms,
 * the outcomes its branches raise, what its code generator notes), and
 * x86_facts_end() states the rest, from the operands as they are here: the
 * code generators and the writeback mark those of the decoded instruction
 * as they consume them.
 * PLAN 04 §2.1: "A decode site is the unit that states facts"
 */
static void x86_facts_begin(DisasContext *s, X86DecodedInsn *decode)
{
    static const InsnFactsMask none;

    s->facts_decode = decode;
    s->facts_data = s->facts_addr = s->facts_every = none;
    s->facts_ea_ext = s->facts_note = 0;
    s->facts_kind = KIND_NONE;
    s->facts_flags = s->facts_gather = 0;
    s->facts_stack[0] = s->facts_stack[1] = 0;
    s->facts_locked = false;
    s->facts_n_area = 0;
    memcpy(s->facts_op, decode->op, sizeof(s->facts_op));
    insn_facts_site(tcg_ctx->insn_facts, x86_site_name[decode->e.site]);
    x86_facts_state(s, decode, decode->e.site);
}

/*
 * An instruction with an MMX register leaves the x87 stack top at zero and
 * every tag valid, and keeps the rest of the status word: that is made of
 * itself alone, and nothing else of it.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 */
static void x86_facts_mmx_status(DisasContext *s)
{
    bool mmx = false;

    for (int i = 0; i < 3; i++) {
        mmx |= s->facts_op[i].unit == X86_OP_MMX && !s->facts_op[i].has_ea;
    }
    if (!mmx) {
        return;
    }
    x86_facts_reg(s, false, REG_ROLE_SYS, X86_SYS_FPUS, 4, false);
    x86_facts_not_data(s, REG_ROLE_SYS, X86_SYS_FPUS);
    x86_facts_reg(s, true, REG_ROLE_SYS, X86_SYS_FPUS, 4, false);
    x86_facts_own(REG_ROLE_SYS, X86_SYS_FPUS);
}

/*
 * The operands the decode table gives: operand 0 is written, operands 1 and
 * 2 are read; a memory operand has its address registers instead, stated
 * where the address is formed.  An operand 1 the code generator does not
 * read (it said so) is none: a conversion the table declares two-operand,
 * the VEX.vvvv slot of a scalar load.
 * PLAN 04 §2.1: "the register fields of the encoding (decodetree arguments on
 * AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on x86)"
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void x86_facts_operands(DisasContext *s, X86DecodedInsn *decode)
{
    const X86OpType type[3] = { decode->e.op0, decode->e.op1, decode->e.op2 };

    for (int i = 0; i < 3; i++) {
        const X86DecodedOp *op = &s->facts_op[i];
        RegRef r;

        if (type[i] == X86_TYPE_None ||
            (i == 1 && (s->facts_note & X86_NOTE_UNREAD))) {
            continue;
        }
        if (op->has_ea || !x86_facts_op_reg(s, op, &r)) {
            continue;
        }
        if (i == 0) {
            x86_facts_op_written(s, op, &r);
        } else {
            x86_facts_reg(s, false, r.role, r.arch_id, r.extent, false);
        }
    }
}

/*
 * The immediate, and what it feeds.  It is an operand of the operation and
 * every result is computed with it: the register operand 0 names and those
 * the row names, the flags, the datum stored to a memory operand 0 (the x87
 * status an MMX instruction resets is no result of it, and is stated after
 * the immediate).  Some are no operand of an operation.  Where control goes
 * (the offset of a relative branch, a far pointer, the vector of INT n)
 * feeds nothing.  The datum a push stores is that datum, and rSP moves by
 * its size.  The bytes a return releases move rSP, and the CS a far one
 * loads comes off the stack.  ENTER has two: the one stated is the first,
 * the size of the frame it takes from the stack pointer.  The byte that ends
 * a 3DNow! instruction is its opcode, that of a blend by a fourth register
 * names the register, and none is one.
 * PLAN 03 §P1: "bits index src[], then load positions, then imm"
 */
static void x86_facts_imm(DisasContext *s, X86DecodedInsn *decode)
{
    const X86OpEntry *e = &decode->e;
    const X86OpType type[4] = { e->op0, e->op1, e->op2, e->op3 };
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    bool has = false, where = s->facts_kind != KIND_NONE, to_mem;
    bool push = s->facts_note & X86_NOTE_PUSH;
    RegRef rsp = { .role = REG_ROLE_GPR, .arch_id = R_ESP };

    for (int i = 0; i < 4; i++) {
        has |= type[i] == X86_TYPE_I || type[i] == X86_TYPE_J ||
               type[i] == X86_TYPE_I_unsigned;
        where |= type[i] == X86_TYPE_J;
    }
    if (!has || (s->facts_note & X86_NOTE_NO_IMM)) {
        return;
    }
    if ((s->facts_note & X86_NOTE_ENTER) || (s->facts_flags & FLAG_RETURN)) {
        insn_facts_imm(ctx, s->facts_note & X86_NOTE_ENTER ?
                       s->facts_op[1].imm : decode->immediate, &rsp, false,
                       false);
        return;
    }
    to_mem = push || (e->op0 != X86_TYPE_None && s->facts_op[0].has_ea);
    insn_facts_imm(ctx, decode->immediate, NULL, false, to_mem);
    if (!where && !push) {
        insn_facts_imm_feeds_all(ctx);
    }
}

/*
 * A LOCKed instruction is one atomic read-modify-write of its memory operand,
 * however the emulator performs it: one load and one store.  The bit offset
 * of a bit test enters the address.
 * PLAN 02 §1.5: "an atomic read-modify-write is its arithmetic operation, an
 * exchange or compare-and-swap is an exchange"
 */
static void x86_facts_locked(DisasContext *s, X86DecodedInsn *decode)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    InsnFactsMask addr = s->facts_addr, data = s->facts_data, load = {};
    unsigned int bytes = 1 << s->facts_op[0].ot, ext = s->facts_ea_ext;
    bool cas = s->facts_note & (X86_NOTE_CMPXCHG | X86_NOTE_CMPXCHG_WIDE);
    RegRef r;

    insn_facts_own_mem(ctx, false);
    if (decode->e.special == X86_SPECIAL_BitTest &&
        x86_facts_op_reg(s, &s->facts_op[2], &r)) {
        x86_facts_src(&addr, r.role, r.arch_id);
        ext |= INSN_FACTS_EA_BIT_OFFSET;
    }
    insn_facts_helper_access(ctx, ACCESS_LOAD, bytes, &addr, NULL, ext);
    /*
     * A general register the instruction writes takes the datum read; only a
     * compare-and-exchange may leave it as it was, and the others take
     * nothing of what they store.
     */
    insn_facts_mask_set(&load, 0);
    for (int n = 0; n < CPU_NB_REGS; n++) {
        if (insn_facts_stated(ctx, true, REG_ROLE_GPR, n)) {
            (cas ? insn_facts_dep : insn_facts_only)
                (ctx, insn_facts_index(ctx, true, REG_ROLE_GPR, n), NULL,
                 &load);
        }
    }
    if (!(s->facts_note & X86_NOTE_XCHG)) {
        /* all but an exchange store a function of the datum read */
        insn_facts_mask_set(&data, INSN_FACTS_DATA_LOADS);
    }
    /*
     * The flags an instruction keeps (INC, DEC, the bit tests, CMPXCHG8B) are
     * a datum of the flags it writes and none of what it stores; a carry in
     * is one, and comes back with facts_every.
     * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
     * missing one"
     */
    if (insn_facts_stated(ctx, false, REG_ROLE_FLAGS, 0)) {
        unsigned int i = insn_facts_index(ctx, false, REG_ROLE_FLAGS, 0);

        data.limb[i / 64] &= ~(1ull << (i % 64));
    }
    for (int i = 0; i < INSN_FACTS_MASK_LIMBS; i++) {
        data.limb[i] |= s->facts_every.limb[i];
    }
    insn_facts_helper_access(ctx, ACCESS_STORE, bytes, &addr, &data, ext);
}

/*
 * The element of a generator that chooses among layouts is the one it chose:
 * the branch that picks the single or the double helper, the 32-bit or the
 * 64-bit form, raises X86_OUT_e32 or X86_OUT_e64.
 * PLAN 02a §1: "the element width and lane count of each vector operand"
 */
enum {
    X86_EL_CHOSEN = 0x40,
};

/*
 * The lanes of the generators of one class: the element of their sources,
 * the element of their destination, and whether lane k of the destination
 * depends on lane k of every source and on no other lane.  The element is
 * the finest in which that holds: the 128-bit lane for the shuffles, packs
 * and horizontal forms that stay inside it, the sum's element for a
 * multiply-add or a sum of differences.  A form that crosses lanes at every
 * width short of the register has the architecture's element and is not
 * lane-parallel.  Operands of two layouts count lanes each in its own
 * elements, and a general register or memory has no lane to cross.  Where an
 * immediate decides whether a lane keeps its place the class is
 * lane-parallel, and the selection says when it is not (x86_lanes_selected).
 * PLAN 02a §1: "the element width and lane count of each vector operand"
 * PLAN 02a §1: "the accesses that occur (02 §1.3); whether the operation
 * is lane-parallel"
 */
typedef struct X86FactsLanes {
    const X86GenFunc *gens;
    uint8_t src, dst;
    bool parallel;
} X86FactsLanes;

#define X86_GENS(...) ((const X86GenFunc[]){ __VA_ARGS__, NULL })

static const X86FactsLanes x86_facts_lanes[] = {
    /* element by element */
    { X86_GENS(gen_PADDB, gen_PSUBB, gen_PADDSB, gen_PSUBSB, gen_PADDUSB,
               gen_PSUBUSB, gen_PCMPEQB, gen_PCMPGTB, gen_PMINUB, gen_PMAXUB,
               gen_PMINSB, gen_PMAXSB, gen_PAVGB, gen_PABSB, gen_PSIGNB,
               gen_PBLENDVB, gen_VPBLENDVB, gen_PINSRB), 1, 1, true },
    { X86_GENS(gen_PADDW, gen_PSUBW, gen_PADDSW, gen_PSUBSW, gen_PADDUSW,
               gen_PSUBUSW, gen_PCMPEQW, gen_PCMPGTW, gen_PMINSW, gen_PMAXSW,
               gen_PMINUW, gen_PMAXUW, gen_PAVGW, gen_PABSW, gen_PSIGNW,
               gen_PMULLW, gen_PMULHW, gen_PMULHUW, gen_PMULHRSW,
               gen_PMADDUBSW, gen_PSLLW_i, gen_PSRLW_i, gen_PSRAW_i,
               gen_VPBLENDW, gen_PINSRW), 2, 2, true },
    { X86_GENS(gen_PADDD, gen_PSUBD, gen_PCMPEQD, gen_PCMPGTD, gen_PMINSD,
               gen_PMAXSD, gen_PMINUD, gen_PMAXUD, gen_PABSD, gen_PSIGND,
               gen_PMULLD, gen_PMADDWD, gen_PSLLD_i, gen_PSRLD_i, gen_PSRAD_i,
               gen_VBLENDPS, gen_BLENDVPS, gen_VBLENDVPS, gen_VCVTDQ2PS,
               gen_VCVTPS2DQ, gen_VCVTTPS2DQ, gen_VROUNDPS, gen_VROUNDSS,
               gen_VMOVSS, gen_VMOVSS_ld, gen_VMOVSS_st, gen_VMASKMOVPS,
               gen_VMASKMOVPS_st, gen_VINSERTPS_r, gen_VINSERTPS_m),
      4, 4, true },
    { X86_GENS(gen_PADDQ, gen_PSUBQ, gen_PCMPEQQ, gen_PCMPGTQ, gen_PMULUDQ,
               gen_PMULDQ, gen_PSADBW, gen_PSLLQ_i, gen_PSRLQ_i, gen_PAND,
               gen_PANDN, gen_POR, gen_PXOR, gen_VBLENDPD, gen_BLENDVPD,
               gen_VBLENDVPD, gen_VROUNDPD, gen_VROUNDSD, gen_MOVQ,
               gen_VMOVLPx, gen_VMOVLPx_ld, gen_VMOVLPx_st, gen_VMOVSD_ld,
               gen_VMOVHPx_ld, gen_VMOVHPx_st, gen_MOVq_dq,
               gen_VMASKMOVPD, gen_VMASKMOVPD_st), 8, 8, true },
    { X86_GENS(gen_VADD, gen_VSUB, gen_VMUL, gen_VDIV, gen_VMIN, gen_VMAX,
               gen_VCMP, gen_VSQRT, gen_VRSQRT, gen_VRCP),
      X86_EL_CHOSEN, X86_EL_CHOSEN, true },
    { X86_GENS(gen_VADDSUB), X86_EL_CHOSEN, X86_EL_CHOSEN, true },
    { X86_GENS(gen_VPSLLV, gen_VPSRLV, gen_VPSRAV, gen_VPMASKMOV,
               gen_VPMASKMOV_st, gen_VFMADD132Px, gen_VFMADD213Px,
               gen_VFMADD231Px, gen_VFMADD132Sx, gen_VFMADD213Sx,
               gen_VFMADD231Sx, gen_VFMSUB132Px, gen_VFMSUB213Px,
               gen_VFMSUB231Px, gen_VFMSUB132Sx, gen_VFMSUB213Sx,
               gen_VFMSUB231Sx, gen_VFNMADD132Px, gen_VFNMADD213Px,
               gen_VFNMADD231Px, gen_VFNMADD132Sx, gen_VFNMADD213Sx,
               gen_VFNMADD231Sx, gen_VFNMSUB132Px, gen_VFNMSUB213Px,
               gen_VFNMSUB231Px, gen_VFNMSUB132Sx, gen_VFNMSUB213Sx,
               gen_VFNMSUB231Sx, gen_VFMADDSUB132Px, gen_VFMADDSUB213Px,
               gen_VFMADDSUB231Px, gen_VFMSUBADD132Px, gen_VFMSUBADD213Px,
               gen_VFMSUBADD231Px), X86_EL_CHOSEN, X86_EL_CHOSEN, true },
    /*
     * whole registers, what stays inside the 128-bit lane, and what moves a
     * 128-bit lane where its immediate says
     * PLAN 02a §1: "the element width and lane count of each vector operand"
     */
    { X86_GENS(gen_MOVDQ, gen_PSHUFB, gen_PSHUFD, gen_PSHUFHW, gen_PSHUFLW,
               gen_PUNPCKLBW, gen_PUNPCKLWD, gen_PUNPCKLDQ, gen_PUNPCKLQDQ,
               gen_PUNPCKHBW, gen_PUNPCKHWD, gen_PUNPCKHDQ, gen_PUNPCKHQDQ,
               gen_PACKSSWB, gen_PACKUSWB, gen_PACKSSDW, gen_VPACKUSDW,
               gen_PALIGNR, gen_PHADDW, gen_PHADDD, gen_PHADDSW, gen_PHSUBW,
               gen_PHSUBD, gen_PHSUBSW, gen_VHADD, gen_VHSUB, gen_VSHUF,
               gen_VUNPCKLPx, gen_VUNPCKHPx, gen_VPERMILPS, gen_VPERMILPD,
               gen_VPERMILPS_i, gen_VPERMILPD_i, gen_VMPSADBW, gen_VDDPS,
               gen_VDDPD, gen_PCLMULQDQ, gen_VAESENC, gen_VAESENCLAST,
               gen_VAESDEC, gen_VAESDECLAST, gen_VAESIMC, gen_VAESKEYGEN,
               gen_SHA1NEXTE, gen_SHA1MSG1, gen_SHA1MSG2, gen_SHA1RNDS4,
               gen_SHA256MSG1, gen_SHA256MSG2, gen_SHA256RNDS2, gen_PSLLDQ_i,
               gen_PSRLDQ_i, gen_VPHMINPOSUW, gen_VMOVSLDUP, gen_VMOVSHDUP,
               gen_VMOVDDUP, gen_VPERM2x128, gen_VINSERTx128,
               gen_VEXTRACTx128, gen_PSHUFW), 16, 16, true },
    { X86_GENS(gen_3dnow), X86_EL_CHOSEN, X86_EL_CHOSEN, true },
    /*
     * to or from a general register, which has no lane
     * PLAN 02a §1: "the element width and lane count of each vector operand"
     */
    { X86_GENS(gen_VCVTSI2Sx, gen_VCVTSx2SI, gen_VCVTTSx2SI),
      X86_EL_CHOSEN, X86_EL_CHOSEN, true },
    { X86_GENS(gen_PEXTR, gen_PINSR, gen_MOVD_to, gen_MOVD_from),
      X86_EL_CHOSEN, X86_EL_CHOSEN, true },
    /* a gather's data; its index vector has the generator's element */
    { X86_GENS(gen_VPGATHERD, gen_VPGATHERQ), X86_EL_CHOSEN, X86_EL_CHOSEN,
      true },
    /*
     * sources and destination of two layouts, lane k of the one from lane k
     * of the other
     * PLAN 02a §1: "the element width and lane count of each vector operand"
     */
    { X86_GENS(gen_VPMOVSXBW, gen_VPMOVZXBW), 1, 2, true },
    { X86_GENS(gen_VPMOVSXBD, gen_VPMOVZXBD), 1, 4, true },
    { X86_GENS(gen_VPMOVSXBQ, gen_VPMOVZXBQ), 1, 8, true },
    { X86_GENS(gen_VPMOVSXWD, gen_VPMOVZXWD, gen_VCVTPH2PS), 2, 4, true },
    { X86_GENS(gen_VPMOVSXWQ, gen_VPMOVZXWQ), 2, 8, true },
    { X86_GENS(gen_VPMOVSXDQ, gen_VPMOVZXDQ, gen_VCVTDQ2PD, gen_VCVTPS2PD,
               gen_VCVTSS2SD), 4, 8, true },
    { X86_GENS(gen_VCVTPD2DQ, gen_VCVTTPD2DQ, gen_VCVTPD2PS, gen_VCVTSD2SS),
      8, 4, true },
    { X86_GENS(gen_VCVTPS2PH), 4, 2, true },
    { X86_GENS(gen_CVTPI2Px), 4, X86_EL_CHOSEN, true },
    { X86_GENS(gen_CVTPx2PI, gen_CVTTPx2PI), X86_EL_CHOSEN, 4, true },
    /*
     * across lanes: the shifts by one count, the moves between halves, the
     * permutes, the broadcasts, the bit fields; and what writes no vector
     * register
     * PLAN 02a §1: "the accesses that occur (02 §1.3); whether the operation
     * is lane-parallel"
     */
    { X86_GENS(gen_PEXTRB, gen_PMOVMSKB, gen_MASKMOV, gen_VPBROADCASTB),
      1, 1, false },
    { X86_GENS(gen_PSLLW_r, gen_PSRLW_r, gen_PSRAW_r, gen_PEXTRW,
               gen_VPBROADCASTW), 2, 2, false },
    { X86_GENS(gen_PSLLD_r, gen_PSRLD_r, gen_PSRAD_r, gen_VPERMD,
               gen_VEXTRACTPS, gen_VTESTPS, gen_VPBROADCASTD), 4, 4, false },
    { X86_GENS(gen_PSLLQ_r, gen_PSRLQ_r, gen_VPERMQ, gen_VMOVLHPS,
               gen_VMOVHLPS, gen_EXTRQ_i, gen_EXTRQ_r, gen_INSERTQ_i,
               gen_INSERTQ_r, gen_VTESTPD, gen_VPTEST, gen_VPBROADCASTQ),
      8, 8, false },
    { X86_GENS(gen_VBROADCASTx128, gen_PCMPESTRI, gen_PCMPESTRM,
               gen_PCMPISTRI, gen_PCMPISTRM), 16, 16, false },
    { X86_GENS(gen_VCOMI, gen_VUCOMI, gen_MOVMSK),
      X86_EL_CHOSEN, X86_EL_CHOSEN, false },
};

static const X86FactsLanes *x86_facts_lane_rule(X86GenFunc gen)
{
    for (int i = 0; i < ARRAY_SIZE(x86_facts_lanes); i++) {
        for (const X86GenFunc *g = x86_facts_lanes[i].gens; *g; g++) {
            if (*g == gen) {
                return &x86_facts_lanes[i];
            }
        }
    }
    return NULL;
}

/* Whether an operand is a vector register, or memory one is moved with. */
static bool x86_op_vector(const X86DecodedOp *op)
{
    return op->unit == X86_OP_SSE || op->unit == X86_OP_MMX;
}

/* What such a register is stated as: an MMX one is an x87 one. */
static RegRole x86_vector_role(const X86DecodedOp *op)
{
    return op->unit == X86_OP_MMX ? REG_ROLE_FPR : REG_ROLE_VEC;
}

/*
 * An element the table gives, the whole of an MMX register where that is
 * wider, or the one the generator chose; a generator of the chosen class
 * that raised no element's outcome is a statement gap.
 * PLAN 04 §2.1: "is a **statement gap**: the translation aborts naming the
 * decode site"
 */
static unsigned int x86_facts_el(DisasContext *s, uint8_t el)
{
    if (el == 16 && (s->facts_op[0].unit == X86_OP_MMX ||
                     s->facts_op[2].unit == X86_OP_MMX)) {
        return 8;
    }
    if (el != X86_EL_CHOSEN) {
        return el;
    }
    if (!(s->facts_out &
          (X86_OUT_e8 | X86_OUT_e16 | X86_OUT_e32 | X86_OUT_e64))) {
        error_report("insn-facts: statement gap (" TARGET_NAME ") at decode "
                     "site %s: its generator chose no element", s->facts_name);
        abort();
    }
    return s->facts_out & X86_OUT_e64 ? 8 : s->facts_out & X86_OUT_e32 ? 4 :
           s->facts_out & X86_OUT_e16 ? 2 : 1;
}

static bool x86_gen_among(X86GenFunc gen, const X86GenFunc *gens)
{
    for (; *gens; gens++) {
        if (*gens == gen) {
            return true;
        }
    }
    return false;
}

/* The first @n lanes of an operand, which has 64 at most. */
static uint64_t x86_first_lanes(unsigned int n)
{
    return n ? MAKE_64BIT_MASK(0, MIN(n, 64)) : 0;
}

/*
 * What an instruction does with the lanes of its vector operands.  Of its
 * destination's, those it makes (computes, loads, or moves from another lane
 * or another register), those of them a memory operand fills, and those it
 * ends with lane for lane as another value has them (@kept): the register
 * read beside the destination (VEX.vvvv), or the destination's own value
 * before (@own), which the two-operand form makes of that register and a
 * row that computes with its destination states; a lane it clears is none
 * of them.  Of a source's, those it reads: of the destination's own value
 * before, of operand 1 and of operand 2.  And whether its immediate takes a
 * lane of a register to another place (@crossed), where the generator's
 * class keeps every lane in its own.
 * PLAN 01 §3.4: "the actual mask is computed from the operand/memop layout"
 */
typedef struct X86Lanes {
    uint64_t made, filled, kept;
    uint64_t read[3];
    bool crossed, own;
} X86Lanes;

/*
 * How the vector operands of an instruction are laid out.  @lanes is the
 * lanes of each of the @n stated operands, and after them of the register a
 * load restates (x86_vec_restated); @at is where each operand of the decode
 * stands among the stated ones, @n where it is no vector register; @count
 * is the lanes each operand of the decode spans in its own layout, a memory
 * or a general operand too, and 0 where the instruction has no use of it.
 * PLAN 03 §P1: "pos_operand[]: load/store position → operand index"
 */
typedef struct X86VecLayout {
    unsigned int n, at[3], count[3];
    uint8_t lanes[512];
} X86VecLayout;

/*
 * The lanes of the form the decode gives, before what the encoding selects
 * (x86_lanes_selected).  @count is the lanes each operand spans in its own
 * layout, 0 where it is none.  With a register read @beside the destination
 * the instruction makes every lane from both sources; its scalar form, where
 * the generator chose it, makes lane 0 from lane 0 of its sources (a
 * one-input form from operand 2 alone) and takes the others from the
 * register beside, or keeps its own where it computes with the destination's
 * own value (X86_NOTE_OWN).  With none it moves or converts as many elements
 * as the narrower of its destination and its source holds, one in the scalar
 * form, and clears or leaves the rest of the destination; with no source
 * operand either, it makes its destination from the destination's own value.
 * 3DNow!'s approximations make both lanes of the lowest of their source.
 * PLAN 01 §3.4: "the actual mask is computed from the operand/memop layout"
 */
static void x86_lanes_form(DisasContext *s, X86GenFunc gen,
                           const unsigned int *count, bool beside,
                           X86Lanes *l)
{
    bool scalar = s->facts_out & X86_OUT_scalar;
    bool one = x86_gen_among(gen, X86_GENS(gen_VSQRT, gen_VRSQRT, gen_VRCP,
                                           gen_VROUNDSS, gen_VROUNDSD,
                                           gen_VCVTSS2SD, gen_VCVTSD2SS));
    int from = count[2] ? 2 : 1;
    uint64_t all = x86_first_lanes(count[0]);
    unsigned int in = count[from] ? count[from] : count[0];
    unsigned int moved = scalar ? 1 : count[0] ? MIN(count[0], in) : in;

    l->read[1] = x86_first_lanes(count[1]);
    l->read[2] = x86_first_lanes(count[2]);
    l->kept = 0;
    l->crossed = l->own = false;
    if (!beside) {
        l->made = all & x86_first_lanes(moved);
        l->read[from] = x86_first_lanes(moved);
    } else if (!scalar) {
        l->made = all;
    } else {
        l->made = 1;
        l->kept = all & ~1ull;
        l->own = s->facts_note & X86_NOTE_OWN;
        l->read[1] = one ? 0 : 1;
        l->read[2] = 1;
    }
    if (s->facts_out & (X86_OUT_d3div | X86_OUT_d3sqrt)) {
        l->read[from] = 1;
        l->crossed = true;
    }
}

/*
 * The destination gets the lanes @made, but those of them the instruction
 * clears, and takes its others, but those it clears, from the register
 * beside it, which the instruction reads for nothing else.
 */
static void x86_lanes_inserted(X86Lanes *l, uint64_t all, uint64_t made,
                               uint64_t cleared)
{
    l->made = made & ~cleared;
    l->kept = all & ~made & ~cleared;
    l->read[1] = 0;
}

/*
 * VPERM2F128 and VPERM2I128: each half of the destination is a half of
 * operand 1 or of operand 2, or is cleared, as its four bits of the
 * immediate say; one that is the other half of a register is a lane out of
 * its place (@mem: operand 2 is memory, which has none).  Returns the halves
 * made from operand 1.
 */
static uint64_t x86_lanes_perm2(unsigned int imm, bool mem, X86Lanes *l)
{
    uint64_t other = 0;

    l->made = l->kept = l->read[1] = l->read[2] = 0;
    for (unsigned int d = 0; d < 2; d++) {
        unsigned int ctl = imm >> (4 * d), half = ctl & 1;

        if (ctl & 8) {
            continue;
        }
        if (!(ctl & 2) && half == d) {
            l->kept |= 1ull << d;
            continue;
        }
        l->made |= 1ull << d;
        l->read[ctl & 2 ? 2 : 1] |= 1ull << half;
        l->crossed |= half != d && !(mem && (ctl & 2));
        other |= ctl & 2 ? 0 : 1ull << d;
    }
    return other;
}

/*
 * The lanes the encoding selects, where the form alone does not give them
 * (x86_lanes_form).  An insert makes the lane its immediate names and an
 * extract reads it, and INSERTPS clears the lanes its immediate names
 * besides; MOVHPS, MOVHPD and MOVLHPS make the high half, MOVHLPS the low
 * half from the high, and MOVSS, MOVSD, MOVLPS and MOVLPD lane 0, as a
 * conversion from a general register does: each takes its other lanes from
 * the register beside it.  A blend makes the lanes its immediate selects
 * from operand 2 and takes the others; VPERM2x128 makes, takes or clears a
 * half as its immediate says, and VPERMQ reads the lanes its immediate
 * names.  A broadcast makes every lane from the one it reads; a shift by a
 * register reads the low 64 bits of its count; a scalar compare reads lane
 * 0 of both its registers, and the store of MOVHPS and MOVHPD drains the
 * high half.  SSE4A's bit fields are of the low 64 bits, and the register
 * form of INSERTQ reads where its field goes in the high 64 of its source.
 * The destination's own value before, where the row states it, is read in
 * the lanes made, which are computed with it: but not by a conversion from
 * an MMX register nor by a gather, whose rows state it for the lanes they
 * keep, the conversion's those it does not make and the gather's those its
 * mask leaves (x86_lanes_masked).  An extract that takes another lane than
 * lane 0 to lane 0, an insert of a register's lane at another place than its
 * own, and a permute of halves that takes one from the other half of a
 * register have a lane out of its place, which the other immediates of each
 * do not.  @count is the lanes each operand spans, @el the bytes of an
 * element of the sources, and @mem whether operand 2 is memory, which has no
 * lane to keep a place in.
 * PLAN 01 §3.4: "the actual mask is computed from the operand/memop layout"
 */
static void x86_lanes_selected(X86DecodedInsn *decode,
                               const unsigned int *count, unsigned int el,
                               bool mem, X86Lanes *l)
{
    X86GenFunc gen = decode->e.gen;
    unsigned int imm = decode->immediate;
    uint64_t all = x86_first_lanes(count[0]), other = 0;

    if (gen == gen_PINSRB || gen == gen_PINSRW || gen == gen_PINSR) {
        x86_lanes_inserted(l, all, 1ull << (imm & (count[0] - 1)), 0);
    } else if (gen == gen_PEXTRB || gen == gen_PEXTRW || gen == gen_PEXTR ||
               gen == gen_VEXTRACTPS || gen == gen_VEXTRACTx128) {
        l->read[1] = 1ull << (imm & (count[1] - 1));
        l->crossed = l->read[1] != 1;
    } else if (gen == gen_VINSERTPS_r || gen == gen_VINSERTPS_m) {
        x86_lanes_inserted(l, all, 1ull << ((imm >> 4) & 3), imm & 0xf);
        l->read[2] = l->made ? 1ull << ((imm >> 6) & 3) : 0;
        l->crossed = !mem && l->read[2] != l->made;
    } else if (gen == gen_VINSERTx128) {
        x86_lanes_inserted(l, all, 1ull << (imm & 1), 0);
        l->crossed = !mem && (imm & 1);
    } else if (gen == gen_VMOVHPx_ld || gen == gen_VMOVLHPS) {
        x86_lanes_inserted(l, all, 2, 0);
    } else if (gen == gen_VMOVHLPS) {
        x86_lanes_inserted(l, all, 1, 0);
        l->read[2] = 2;
    } else if (gen == gen_VMOVSS || gen == gen_VMOVLPx ||
               gen == gen_VMOVLPx_ld || gen == gen_VCVTSI2Sx) {
        x86_lanes_inserted(l, all, 1, 0);
        l->read[2] = 1;
    } else if (gen == gen_VBLENDPS || gen == gen_VBLENDPD ||
               gen == gen_VPBLENDW) {
        /* PBLENDW's eight bits select in each 128-bit half alike */
        uint64_t sel = gen == gen_VPBLENDW ? (imm & 0xff) * 0x101 : imm;

        x86_lanes_inserted(l, all, sel & all, 0);
        l->read[2] = sel & all;
    } else if (gen == gen_VPERM2x128) {
        other = x86_lanes_perm2(imm, mem, l);
    } else if (gen == gen_VPERMQ) {
        l->read[1] = 0;
        for (int d = 0; d < 4; d++) {
            l->read[1] |= 1ull << ((imm >> (2 * d)) & 3);
        }
    } else if (x86_gen_among(gen, X86_GENS(gen_VPBROADCASTB, gen_VPBROADCASTW,
                                           gen_VPBROADCASTD, gen_VPBROADCASTQ,
                                           gen_VBROADCASTx128))) {
        l->made = all;
    } else if (x86_gen_among(gen, X86_GENS(gen_PSLLW_r, gen_PSRLW_r,
                                           gen_PSRAW_r, gen_PSLLD_r,
                                           gen_PSRLD_r, gen_PSRAD_r,
                                           gen_PSLLQ_r, gen_PSRLQ_r))) {
        l->read[2] &= x86_first_lanes(MAX(1, 8 / el));
    } else if (gen == gen_VCOMI || gen == gen_VUCOMI) {
        l->read[1] = l->read[2] = 1;
    } else if (gen == gen_VMOVHPx_st) {
        l->read[2] = 2;
    } else if (x86_gen_among(gen, X86_GENS(gen_EXTRQ_i, gen_EXTRQ_r,
                                           gen_INSERTQ_i, gen_INSERTQ_r))) {
        l->made = l->read[1] = 1;
        l->read[2] = gen == gen_INSERTQ_r ? 3 : 1;
    } else if (gen == gen_CVTPI2Px) {
        l->kept = all & ~l->made;
        l->own = true;
    }
    l->read[0] = x86_gen_among(gen, X86_GENS(gen_CVTPI2Px, gen_VPGATHERD,
                                             gen_VPGATHERQ)) ? 0 : l->made;
    l->filled = l->made & ~other;
}

/*
 * The lanes a mask register selects as the instruction executes, which
 * x86_active_lanes() reads by the rule stated here (helper-tcg.h): a masked
 * move moves, and a gather loads, the elements whose element of the mask
 * register has its top bit set.  A gather loads as many elements as the
 * narrower of its destination and its index vector holds and reads the
 * index of each; of those elements the ones it does not load stay the
 * destination's own, which its value before passes on (X86_LANES_SPARED),
 * the ones past them it clears, and the mask register it reads and writes
 * whole.  @log is the element of the mask.
 * format.rst: "an element insert writes one dst lane while reading the rest
 * as pass-through"
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 */
static void x86_lanes_masked(DisasContext *s, X86DecodedInsn *decode,
                             const X86VecLayout *v, unsigned int log,
                             uint64_t *fixed, uint16_t *rule)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    const X86DecodedOp *op = s->facts_op;
    X86GenFunc gen = decode->e.gen;

    if (gen == gen_VMASKMOVPS || gen == gen_VMASKMOVPD ||
        gen == gen_VPMASKMOV) {
        rule[v->at[0]] = X86_LANES_MASKED(op[1].n, log);
    } else if (gen == gen_VMASKMOVPS_st || gen == gen_VMASKMOVPD_st ||
               gen == gen_VPMASKMOV_st || gen == gen_MASKMOV) {
        rule[v->at[1]] = X86_LANES_MASKED(op[2].n, log) |
                         (op[2].unit == X86_OP_MMX ? X86_LANES_BY_MMX : 0);
    } else if (gen == gen_VPGATHERD || gen == gen_VPGATHERQ) {
        unsigned int index = insn_facts_index(ctx, false, REG_ROLE_VEC,
                                              decode->mem.index);
        unsigned int own = insn_facts_index(ctx, false, REG_ROLE_VEC, op[0].n);

        fixed[v->at[0]] = fixed[index] = fixed[own] =
            x86_first_lanes(MIN(v->lanes[v->at[0]], v->lanes[index]));
        rule[v->at[0]] = rule[index] = X86_LANES_MASKED(op[1].n, log);
        rule[own] = rule[index] | X86_LANES_SPARED;
    }
}

static void x86_lanes_add(uint64_t *fixed, bool *stated, unsigned int at,
                          unsigned int n, uint64_t lanes)
{
    if (at < n) {
        fixed[at] = (stated[at] ? fixed[at] : 0) | lanes;
        stated[at] = true;
    }
}

/*
 * The lanes of each of the @n stated operands that take part, into @fixed,
 * from what the instruction does with them (X86Lanes).  The destination has
 * the lanes it makes and those it takes from the register beside it.  Where
 * the lanes kept are the destination's own (X86Lanes.own) the instruction
 * makes none of them, and they are read of its value before as what passes
 * through: where every lane keeps its place (@placed), for a lane read
 * where one does not is a lane that feeds every lane made.  That value is
 * the source the row states (X86_NOTE_OWN), with the lanes read of it, and
 * the register beside otherwise.  A register read in two places has the
 * lanes of both, and all of them where the two are laid out apart (@alike
 * clear), which no one mask describes; an operand the decode gave no place
 * has those its size spans.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value"
 * format.rst: "an element insert writes one dst lane while reading the rest
 * as pass-through"
 */
static void x86_lanes_stated(DisasContext *s, const X86Lanes *l, bool placed,
                             bool alike, const X86VecLayout *v,
                             uint64_t *fixed)
{
    bool row = s->facts_note & X86_NOTE_OWN;
    uint64_t taken = l->own ? 0 : l->kept;
    uint64_t passed = l->own && placed ? l->kept : 0;
    bool stated[512] = {};

    for (unsigned int k = 0; k < v->n; k++) {
        fixed[k] = x86_first_lanes(v->lanes[k]);
    }
    if (row) {
        x86_lanes_add(fixed, stated,
                      insn_facts_index(tcg_ctx->insn_facts, false,
                                       x86_vector_role(&s->facts_op[0]),
                                       s->facts_op[0].n),
                      v->n, l->read[0] | passed);
    }
    x86_lanes_add(fixed, stated, v->at[0], v->n, l->made | taken);
    x86_lanes_add(fixed, stated, v->at[1], v->n,
                  l->read[1] | taken | (row ? 0 : passed));
    x86_lanes_add(fixed, stated, v->at[2], v->n, l->read[2]);
    if (v->at[1] < v->n && v->at[1] == v->at[2] && !alike) {
        fixed[v->at[1]] = x86_first_lanes(v->lanes[v->at[1]]);
    }
}

/*
 * Lays out the vector operands of an instruction whose elements are of @src
 * bytes in its sources and of @dst in its destination (X86VecLayout).  A
 * vector register has the destination's layout when it is the destination,
 * the register the encoding reads beside it (the two-operand form's own,
 * the VEX.vvvv one) or one the row states implicitly, and the sources'
 * layout otherwise; a gather's index vector has its own.  Returns whether
 * a vector register is written.
 * PLAN 03 §P1: "pos_operand[]: load/store position → operand index"
 */
static bool x86_vec_layout(DisasContext *s, X86DecodedInsn *decode,
                           unsigned int src, unsigned int dst,
                           X86VecLayout *v)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    const X86OpType type[3] = { decode->e.op0, decode->e.op1, decode->e.op2 };
    unsigned int n_src = insn_facts_count(ctx, false);
    unsigned int bytes = 16 << s->vex_l;
    bool written = false;

    *v = (X86VecLayout){ .n = n_src + insn_facts_count(ctx, true) };
    v->at[0] = v->at[1] = v->at[2] = v->n;
    for (unsigned int k = 0; k < v->n; k++) {
        bool write = k >= n_src;
        const RegRef *r = insn_facts_operand(ctx, write, k - write * n_src);

        if (r->role == REG_ROLE_VEC || r->role == REG_ROLE_FPR) {
            v->lanes[k] = (r->role == REG_ROLE_FPR ? 8 : bytes) / dst;
            written |= write;
        }
    }
    for (int i = 0; i < 3; i++) {
        const X86DecodedOp *op = &s->facts_op[i];
        bool like_dst = i == 0 || type[i] == X86_TYPE_2op ||
                        type[i] == X86_TYPE_H;
        bool unread = i == 1 && (s->facts_note & X86_NOTE_UNREAD);
        bool sized = op->has_ea || x86_op_vector(op) ||
                     (i && op->unit == X86_OP_INT);

        if (type[i] == X86_TYPE_None || !sized || unread) {
            continue;
        }
        v->count[i] = MAX(1, (1 << op->ot) / (like_dst ? dst : src));
        if (!x86_op_vector(op) || op->has_ea) {
            continue;
        }
        v->at[i] = (i == 0 ? n_src : 0) +
                   insn_facts_index(ctx, i == 0, x86_vector_role(op), op->n);
        /* a register read in both places has the layout of the first */
        if (i < 2 || v->at[2] != v->at[1]) {
            v->lanes[v->at[i]] = v->count[i];
        }
    }
    if (s->facts_gather) {
        v->lanes[insn_facts_index(ctx, false, REG_ROLE_VEC,
                                  decode->mem.index)] = bytes / s->facts_gather;
    }
    return written;
}

/*
 * The lanes of each stated operand that take part, into @fixed, and the
 * rule by which an execution selects among them, into @masked, for
 * x86_active_lanes().  @el is the bytes of an element of the sources and of
 * the destination, and @placed whether the generator's class keeps every
 * lane in its place and a vector register is written.  Returns what the
 * instruction does with its lanes.
 * PLAN 02a §2: "**The active lanes** of this execution (predicate, mask,
 * `vl`) at the instruction."
 */
static X86Lanes x86_vec_lanes(DisasContext *s, X86DecodedInsn *decode,
                              const X86VecLayout *v, const unsigned int *el,
                              bool placed, uint64_t *fixed, uint16_t *masked)
{
    const X86DecodedOp *op = s->facts_op;
    bool beside = v->count[1] && (decode->e.op1 == X86_TYPE_2op ||
                                  decode->e.op1 == X86_TYPE_H);
    X86Lanes l;

    x86_lanes_form(s, decode->e.gen, v->count, beside, &l);
    x86_lanes_selected(decode, v->count, el[0], op[2].has_ea, &l);
    /* the two-operand form's register beside is the destination's own */
    l.own |= beside && v->at[0] < v->n && op[1].n == op[0].n;
    x86_lanes_stated(s, &l, placed && !l.crossed, el[0] == el[1], v, fixed);
    x86_lanes_masked(s, decode, v, ctz32(el[1]), fixed, masked);
    return l;
}

/*
 * Whether a load fills its destination as the register is stated once more
 * (insn-facts.h), and that statement: memory fills the lanes @filled, and
 * holds as many to an access as the memory operand spans.  A load that
 * fills the lowest lanes its destination gets, an element each, fills it as
 * it stands, and so does one a mask register selects the lanes of.
 * PLAN 03 §P1: "pos_operand[]: load/store position → operand index"
 */
static bool x86_vec_restated(DisasContext *s, X86VecLayout *v,
                             uint64_t filled, uint64_t *fixed,
                             const uint16_t *masked)
{
    const X86DecodedOp *op = s->facts_op;
    int mem = op[2].has_ea ? 2 : op[1].has_ea ? 1 : 0;
    unsigned int fill = v->at[0];
    uint64_t rest;

    if (!mem || fill == v->n || masked[fill]) {
        return false;
    }
    /* the lanes the destination gets otherwise, and those below them all */
    rest = fixed[fill] & ~filled;
    if (filled && !(filled & ~((rest & -rest) - 1)) &&
        ctpop64(filled) <= v->count[mem]) {
        return false;
    }
    v->lanes[v->n] = v->count[mem];
    fixed[v->n] = filled;
    return true;
}

/*
 * The vector geometry of an instruction with an XMM, YMM or MMX operand, and
 * the lanes of its operands that take part.  A load fills operand 0, as it is
 * stated or once more (x86_vec_restated); a store drains the first vector
 * source that is not VEX.vvvv; and where there is no such register the
 * position has no operand.  An access spans its size in elements of the
 * memory operand: the sources' for a load, the destination's for a store.
 * The instruction is lane-parallel where its class is, its immediate takes
 * no lane out of its place, and it writes a vector register.
 * A generator with no rule is a statement gap.
 * PLAN 03 §P1: "pos_operand[]: load/store position → operand index"
 * PLAN 04 §2.1: "is a **statement gap**: the translation aborts naming the
 * decode site"
 */
static void x86_facts_vec(DisasContext *s, X86DecodedInsn *decode)
{
    const X86DecodedOp *op = s->facts_op;
    bool store = op[0].has_ea || (s->facts_note & X86_NOTE_STORE);
    bool written, again;
    unsigned int el[2], named;
    uint16_t pos[512], masked[512] = {};
    uint64_t fixed[512];
    const X86FactsLanes *rule;
    X86VecLayout v;
    X86Lanes l;

    if (!x86_op_vector(&op[0]) && !x86_op_vector(&op[2]) &&
        (!x86_op_vector(&op[1]) || (s->facts_note & X86_NOTE_UNREAD))) {
        return;
    }
    rule = x86_facts_lane_rule(decode->e.gen);
    if (!rule) {
        error_report("insn-facts: statement gap (" TARGET_NAME ") at decode "
                     "site %s: its generator has no lane rule", s->facts_name);
        abort();
    }
    el[0] = x86_facts_el(s, rule->src);
    el[1] = x86_facts_el(s, rule->dst);
    written = x86_vec_layout(s, decode, el[0], el[1], &v);
    l = x86_vec_lanes(s, decode, &v, el, rule->parallel && written, fixed,
                      masked);
    again = !store && x86_vec_restated(s, &v, l.filled, fixed, masked);
    named = !store ? v.at[0] :
            v.at[1] < v.n && decode->e.op1 != X86_TYPE_H ? v.at[1] :
            decode->e.op2 != X86_TYPE_H ? v.at[2] : v.n;
    for (int p = 0; p < ARRAY_SIZE(pos); p++) {
        pos[p] = again ? v.n : named == v.n ? INSN_FACTS_NO_OPERAND : named;
    }
    insn_facts_vec(tcg_ctx->insn_facts, el[store], v.lanes, pos,
                   rule->parallel && !l.crossed && written);
    if (s->base.plugin_enabled) {
        plugin_gen_lanes(fixed, masked, v.n + again);
    }
}

/*
 * The x87 registers of an instruction that names them by their distance from
 * the stack top.  The top is the execution's to say, so the eight are stated,
 * each of one lane, and an execution's active lanes are the registers it
 * reads and writes (X86_LANES_STACK).
 * PLAN 02 §1.3: "computed from the active-lane state at this execution
 * (predicate, mask, `vl`); the opcode kind only says where to read them"
 */
static void x86_facts_stack(DisasContext *s)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    unsigned int n_src = insn_facts_count(ctx, false);
    unsigned int n = n_src + insn_facts_count(ctx, true);
    uint8_t lanes[32] = {};
    uint64_t fixed[32] = {};
    uint16_t pos[512], rule[32] = {};

    assert(n <= ARRAY_SIZE(lanes));
    for (unsigned int i = 0; i < n; i++) {
        bool write = i >= n_src;
        const RegRef *r = insn_facts_operand(ctx, write, i - write * n_src);

        if (r->role == REG_ROLE_FPR) {
            lanes[i] = fixed[i] = 1;
            rule[i] = X86_LANES_STACK(r->arch_id, s->facts_stack[write]);
            if (write && (s->facts_note & X86_NOTE_RANGED)) {
                rule[i] |= X86_LANES_RANGED;
            }
        }
    }
    for (int p = 0; p < ARRAY_SIZE(pos); p++) {
        pos[p] = INSN_FACTS_NO_OPERAND;
    }
    insn_facts_vec(ctx, 10, lanes, pos, false);
    plugin_gen_lanes(fixed, rule, n);
}

/*
 * The vector registers of VZEROUPPER, which clears every one's bits from 128
 * up and keeps the half below, and of VZEROALL, which clears them whole: two
 * lanes a register.  A register is made of its own value alone, whose half
 * kept passes through to it.
 * PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
 * names the old value as a read"
 * format.rst: "an element insert writes one dst lane while reading the rest
 * as pass-through"
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void x86_facts_zeroed(DisasContext *s, X86DecodedInsn *decode)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    unsigned int n_src = insn_facts_count(ctx, false);
    unsigned int n = n_src + insn_facts_count(ctx, true);
    bool upper = decode->e.gen == gen_VZEROUPPER;
    uint8_t lanes[2 * CPU_NB_REGS];
    uint64_t fixed[2 * CPU_NB_REGS];
    uint16_t rule[2 * CPU_NB_REGS] = {}, no_memory = INSN_FACTS_NO_OPERAND;

    if (!upper && decode->e.gen != gen_VZEROALL) {
        return;
    }
    assert(n <= ARRAY_SIZE(lanes));
    for (unsigned int i = 0; i < n; i++) {
        lanes[i] = 2;
        fixed[i] = i < n_src ? 1 : upper ? 2 : 3;
        if (upper && i < n_src) {
            x86_facts_own(REG_ROLE_VEC,
                          insn_facts_operand(ctx, false, i)->arch_id);
        }
    }
    insn_facts_vec(ctx, 16, lanes, &no_memory, true);
    plugin_gen_lanes(fixed, rule, n);
}

/*
 * XRSTOR loads the components of the state that rDX:rAX and XCR0 select and
 * keeps the others: a register of it is of the area, of what selects, and of
 * its own value before.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void x86_facts_restored(DisasContext *s)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    InsnFactsMask area = {};

    insn_facts_mask_set(&area, 0);
    for (unsigned int i = 0; i < insn_facts_count(ctx, true); i++) {
        const RegRef *r = insn_facts_operand(ctx, true, i);
        InsnFactsMask from = {};

        x86_facts_src(&from, REG_ROLE_GPR, R_EAX);
        x86_facts_src(&from, REG_ROLE_GPR, R_EDX);
        x86_facts_src(&from, REG_ROLE_SYS, X86_SYS_XCR0);
        x86_facts_src(&from, r->role, r->arch_id);
        insn_facts_only(ctx, i, &from, &area);
    }
}

/*
 * What the status word is a function of, where an instruction finds its x87
 * registers by the top in it: itself, and the operands where the conditions
 * an instruction leaves in it are of them.  An exchange gives each of its
 * two registers the other's value, whichever two they are, and none its own.
 * FPTAN and FSINCOS push a second result of the stack top's value: either
 * result is of the old top, which is its own register or the next.
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void x86_facts_stack_deps(DisasContext *s, X86DecodedInsn *decode)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    bool moves = s->facts_note & X86_NOTE_TOP;
    InsnFactsMask from = {}, loads = {};

    if (insn_facts_stated(ctx, true, REG_ROLE_SYS, X86_SYS_FPUS)) {
        if (!moves) {
            from = s->facts_data;
            /* an arithmetic instruction's memory operand */
            if ((s->modrm >> 6) != 3 && !(decode->b & 1)) {
                insn_facts_mask_set(&loads, 0);
            }
        }
        insn_facts_mask_set(&from, insn_facts_index(ctx, false, REG_ROLE_SYS,
                                                    X86_SYS_FPUS));
        insn_facts_only(ctx, insn_facts_index(ctx, true, REG_ROLE_SYS,
                                              X86_SYS_FPUS), &from, &loads);
    }
    for (int i = 0; (s->facts_note & X86_NOTE_XCHG) && i < 8; i++) {
        unsigned int own = insn_facts_index(ctx, false, REG_ROLE_FPR, i);

        from = s->facts_data;
        from.limb[own / 64] &= ~(1ull << (own % 64));
        insn_facts_only(ctx, insn_facts_index(ctx, true, REG_ROLE_FPR, i),
                        &from, NULL);
    }
    for (int i = 0; (s->facts_note & X86_NOTE_PUSHES) && i < 8; i++) {
        const RegRef of[] = {
            { .role = REG_ROLE_FPR, .arch_id = i },
            { .role = REG_ROLE_FPR, .arch_id = (i + 1) & 7 },
            { .role = REG_ROLE_FPCTRL, .arch_id = X86_FPCTRL_FPUC },
        };

        x86_facts_made(REG_ROLE_FPR, i, of, ARRAY_SIZE(of));
    }
}

/*
 * An instruction that loads a segment register by a selector, or asks what
 * one names (LAR and LSL).  The selector is the register or the word operand
 * 1 is, the word POP takes off the stack, or the second of the two words of
 * a far pointer, and in protected mode the descriptor it names is looked up,
 * whose word with the accessed bit a segment load writes back where the bit
 * was clear.  The segment register is of the selector and the descriptor.
 * LAR and LSL set ZF by them and write their destination where they set it:
 * each of the two is of its own value before as well, and neither is of the
 * other.
 * PLAN 04 §2.1: "one load or store position the instruction performs inside
 * a helper, invisible to the op-walk"
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void x86_facts_selected(DisasContext *s)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    const X86DecodedOp *op = s->facts_op;
    bool load = s->facts_note & X86_NOTE_SEGMENT;
    unsigned int words = 1, n_from = 2;
    RegRef from[3] = { x86_gdtr, x86_ldtr };
    InsnFactsMask src = {}, loads = {}, descriptor = {};

    if (load && op[0].unit != X86_OP_SEG) {
        words = 2;
    } else if (!op[1].has_ea && x86_facts_op_reg(s, &op[1], &from[2])) {
        words = 0;
        n_from = 3;
        x86_facts_src(&src, from[2].role, from[2].arch_id);
    }
    if (words) {
        insn_facts_mask_set(&loads, words - 1);
    }
    if (PE(s) && !VM86(s)) {
        insn_facts_mask_set(&loads, words);
        insn_facts_mask_set(&descriptor, INSN_FACTS_DATA_LOADS + words);
        x86_facts_at(from, n_from, ACCESS_LOAD, 8, 1, NULL);
        x86_facts_at(from, n_from, ACCESS_STORE, 4, load, &descriptor);
    }
    for (unsigned int i = 0; i < insn_facts_count(ctx, true); i++) {
        const RegRef *r = insn_facts_operand(ctx, true, i);
        InsnFactsMask of = src;

        if (load && r->role != REG_ROLE_SYS) {
            continue;   /* the far pointer's offset, POP's stack pointer */
        }
        if (!load) {
            x86_facts_src(&of, r->role, r->arch_id);
        }
        insn_facts_only(ctx, i, &of, &loads);
    }
}

/*
 * LLDT, LTR, VERR and VERW, whose selector is the operand gen_ld_modrm() has
 * stated: the descriptor each looks up.  The first two look in the global
 * table alone, for one that takes two reads in long mode, and LTR writes the
 * word of it with the busy bit back.
 * PLAN 04 §2.1: "one load or store position the instruction performs inside
 * a helper, invisible to the op-walk"
 */
static void x86_facts_system_selector(DisasContext *s)
{
    int op = (s->modrm >> 3) & 7;
    bool system = op == 2 || op == 3, reg = (s->modrm >> 6) == 3;
    RegRef from[3] = { x86_gdtr };
    unsigned int n_from = 1;
    InsnFactsMask descriptor = {};

    if (!system) {
        from[n_from++] = x86_ldtr;
    }
    if (reg) {
        from[n_from++] = (RegRef) {
            .role = REG_ROLE_GPR, .arch_id = (s->modrm & 7) | REX_B(s),
        };
    }
    x86_facts_at(from, n_from, ACCESS_LOAD, 8, system && LMA(s) ? 2 : 1, NULL);
    insn_facts_mask_set(&descriptor, INSN_FACTS_DATA_LOADS + !reg);
    x86_facts_at(from, n_from, ACCESS_STORE, 4, op == 3, &descriptor);
}

/*
 * The two words of the task state segment a helper reads to see whether a
 * port is open to the program (X86_NOTE_PORT): where its bitmap is, and the
 * port's bits in it.  They permit the transfer, and no result is of them.
 * OUTS's own load, which the ops make, comes after them, and the positions
 * of helpers after those of the ops: each of its three is stated of the
 * registers of all.
 * PLAN 04 §2.1: "Add the helper-stated positions after the op-walk's
 * positions (statement order)"
 */
static void x86_facts_port(DisasContext *s, X86DecodedInsn *decode)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    RegRef from[3] = { x86_tr };
    unsigned int n_from = 1;

    if (insn_facts_stated(ctx, false, REG_ROLE_GPR, R_EDX)) {
        from[n_from++] = (RegRef) { .role = REG_ROLE_GPR, .arch_id = R_EDX };
    }
    if (decode->e.gen == gen_OUTS) {
        from[n_from++] = (RegRef) { .role = REG_ROLE_GPR, .arch_id = R_ESI };
        for (unsigned int i = 0; i < n_from; i++) {
            x86_facts_reg(s, false, from[i].role, from[i].arch_id,
                          from[i].extent, true);
        }
        x86_facts_at(from, n_from, ACCESS_LOAD, 2, 2, NULL);
        return;
    }
    x86_facts_at(from, 1, ACCESS_LOAD, 2, 1, NULL);
    x86_facts_at(from, n_from, ACCESS_LOAD, 2, 1, NULL);
}

/*
 * What is stated of an instruction whose code is in: the lanes of its vector
 * and x87 registers, and what each register it writes by no operand of its
 * encoding is made of.
 * PLAN 02a §1: "the element width and lane count of each vector operand"
 */
static void x86_facts_whole(DisasContext *s, X86DecodedInsn *decode)
{
    x86_facts_vec(s, decode);
    x86_facts_zeroed(s, decode);
    if (decode->e.gen == gen_XRSTOR) {
        x86_facts_restored(s);
    }
    if ((s->facts_note & X86_NOTE_SEGMENT) || decode->e.gen == gen_LAR ||
        decode->e.gen == gen_LSL) {
        x86_facts_selected(s);
    }
    if (s->facts_note & X86_NOTE_PORT) {
        x86_facts_port(s, decode);
    }
    if (s->facts_stack[0] | s->facts_stack[1]) {
        x86_facts_stack(s);
        x86_facts_stack_deps(s, decode);
    }
}

/*
 * The flags of an instruction that compares, as its code generator noted:
 * CMPXCHG sets them from rAX and its destination, CMPXCHG8B and CMPXCHG16B
 * set ZF from rDX:rAX and theirs and keep the rest, CMPccXADD sets them from
 * the datum read and operand 1, a bit scan sets ZF from its source.  The
 * value an exchange or an addition would store and the destination a bit
 * scan may keep are no datum of them.  Operand 1 is what
 * is compared in every one of their rows: the source of a scan, the
 * destination as a compare-and-exchange read it (operand 0 is the write,
 * which the register form does itself).
 * PLAN 01 §3.4: "a false dependency edge costs a consumer as much as a
 * missing one"
 */
static void x86_facts_compared(DisasContext *s, X86DecodedInsn *decode)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    bool wide = s->facts_note & X86_NOTE_CMPXCHG_WIDE;
    bool narrow = s->facts_note & X86_NOTE_CMPXCHG;
    bool add = decode->e.gen == gen_CMPccXADD;
    bool scan = s->facts_note & X86_NOTE_SCAN;
    const X86DecodedOp *op = &s->facts_op[1];
    InsnFactsMask src = {}, load = {};
    RegRef r;

    if (!(wide || narrow || add || scan) ||
        !insn_facts_stated(ctx, true, REG_ROLE_FLAGS, 0)) {
        return;
    }
    if (wide || narrow) {
        x86_facts_src(&src, REG_ROLE_GPR, R_EAX);
    }
    if (add) {
        insn_facts_mask_set(&load, 0);
    }
    if (wide) {
        x86_facts_src(&src, REG_ROLE_GPR, R_EDX);
        x86_facts_src(&src, REG_ROLE_FLAGS, 0);
    }
    if (op->has_ea) {
        insn_facts_mask_set(&load, 0);
    } else if (x86_facts_op_reg(s, op, &r)) {
        x86_facts_src(&src, r.role, r.arch_id);
    }
    insn_facts_dep(ctx, insn_facts_index(ctx, true, REG_ROLE_FLAGS, 0), &src,
                   &load);
}

/*
 * What the statements left for the delivery, now that the instruction's code
 * is in: each access a helper made whole, at the ModRM operand's address,
 * which A0 holds; one of no bytes is the address of an operation by address,
 * which the emulator formed and made no access at.  XSAVE reads the 8 bytes
 * of XSTATE_BV, which the area it then stores holds no longer, and its area
 * is as long as the components it saves; XRSTOR's as those it restores.
 * PLAN 02a §2: "an access the emulator performs in pieces is reported as the
 * one access the architecture performs"
 * PLAN 04 §2.2: "Address-only operations fire one callback with `size = 0`
 * at the synthesized address"
 */
static void x86_plugin_delivery(DisasContext *s, X86DecodedInsn *decode)
{
    X86GenFunc gen = decode->e.gen;
    bool restore = gen == gen_XRSTOR;
    bool save = gen == gen_XSAVE || gen == gen_XSAVEOPT;

    for (unsigned int i = 0; i < s->facts_n_area; i++) {
        TCGv_i32 bytes = tcg_constant_i32(s->facts_area[i].bytes);
        bool store = s->facts_area[i].store;

        if (!s->facts_area[i].bytes) {
            gen_plugin_address_only(s);
            continue;
        }
        if (save && !store) {
            gen_plugin_access(s, -512, tcg_constant_i32(8), false, false);
            continue;
        }
        if (save || restore) {
            TCGv_i64 rfbm = tcg_temp_new_i64();

            bytes = tcg_temp_new_i32();
            tcg_gen_concat_tl_i64(rfbm, cpu_regs[R_EAX], cpu_regs[R_EDX]);
            gen_helper_xsave_area(bytes, tcg_env, s->A0, rfbm,
                                  tcg_constant_i32(restore));
        }
        gen_plugin_access(s, 0, bytes, store, true);
    }
}

/*
 * After the instruction's code, or where a check stopped it short of its
 * code: the word its site has under the outcomes raised, the operands, the
 * immediate, its branch kind, and the dependencies its ops do not show.  A
 * result computed in a helper depends on the data sources and the loads
 * (the flags an instruction reads are among the sources, so the flags it
 * writes carry the part it keeps); LEA's address registers are its data; the
 * address of a RIP-relative operand depends on the PC; the operand a call
 * goes to is no datum of the return address it pushes.  A word that names
 * an operation by address has the address formed as its one position.  The
 * lanes are those of the code generator that ran (@emitted): an instruction
 * a check raised for before its code has none stated.
 * PLAN 04 §2.1: "an architectural dependency the implementation does not
 * exhibit"
 * PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB
 * maintenance operation by address carry a synthesized effective address"
 */
static void x86_facts_end(DisasContext *s, X86DecodedInsn *decode,
                          bool emitted)
{
    InsnFactsCtx *ctx = tcg_ctx->insn_facts;
    const InsnFactsMask *address = NULL;
    bool call = s->facts_note & X86_NOTE_CALL, address_only = false;
    bool port = s->facts_note & X86_NOTE_PORT;
    InsnFactsMask loaded = {};
    RegRef r;

    if (!s->facts_stated || !s->base.plugin_enabled) {
        return;
    }
    s->facts_stated = false;
    insn_facts_word(ctx, x86_site_word(s, decode, s->facts_site,
                                       &address_only));
    x86_facts_operands(s, decode);
    x86_facts_imm(s, decode);
    x86_facts_mmx_status(s);
    if (address_only && (s->facts_note & X86_NOTE_EA)) {
        x86_facts_area(s, ACCESS_LOAD, 0);
    }
    /*
     * A result the flags feed: under a dynamic cc_op they reach it through a
     * helper, which no op shows.  (A rotate through carry by a count that
     * masks to zero reads none.)
     */
    if ((s->facts_note & X86_NOTE_CARRY) &&
        insn_facts_stated(ctx, false, REG_ROLE_FLAGS, 0)) {
        x86_facts_src(&s->facts_every, REG_ROLE_FLAGS, 0);
    }
    if (s->facts_note & X86_NOTE_EVERY) {
        s->facts_every = s->facts_data;
        if (s->facts_op[2].has_ea &&
            x86_facts_op_reg(s, &s->facts_op[0], &r)) {
            insn_facts_mask_set(&loaded, 0);
            insn_facts_dep(ctx, insn_facts_index(ctx, true, r.role, r.arch_id),
                           NULL, &loaded);
        }
    }
    if (s->facts_locked) {
        x86_facts_locked(s, decode);
    }
    if (call && !s->facts_op[1].has_ea &&
        x86_facts_op_reg(s, &s->facts_op[1], &r)) {
        x86_facts_not_data(s, r.role, r.arch_id);
    }
    x86_facts_compared(s, decode);
    if (s->facts_kind != KIND_NONE) {
        insn_facts_branch(ctx, s->facts_kind, s->facts_flags, s->facts_target,
                          s->facts_kind == KIND_DIRECT &&
                          (s->facts_note & X86_NOTE_TARGET));
    }
    if (emitted) {
        x86_facts_whole(s, decode);
    }
    if (s->facts_note & X86_NOTE_LEA) {
        for (int i = 0; i < INSN_FACTS_MASK_LIMBS; i++) {
            s->facts_data.limb[i] |= s->facts_addr.limb[i];
        }
    }
    /*
     * PLAN 02a §1: "for each load, which registers its address depends on"
     * A RIP-relative operand's address is formed from the PC, which the
     * decode folded into the displacement, and from the segment whose base
     * an override adds to it: the registers stated for the address, as they
     * are where the port check has named its own (x86_facts_port()).
     */
    if ((s->facts_ea_ext & INSN_FACTS_EA_FOLDED_PC) || port) {
        address = &s->facts_addr;
    }
    insn_facts_rest(ctx, &s->facts_every, &s->facts_data, !call && !port,
                    address);
    x86_plugin_delivery(s, decode);
}

/*
 * The site of an arm of the legacy opcode switches, stated first in the arm:
 * the row that led here handed the encoding on, and the arm is the site from
 * here.  What the emulator stated on the way stands (the address of an x87
 * memory operand is formed before the arms).
 * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode cases still in
 * `translate.c`"
 */
static void x86_facts_arm(DisasContext *s, X86DecodedInsn *decode,
                          unsigned int site)
{
    insn_facts_site_is(tcg_ctx->insn_facts, x86_site_name[site]);
    x86_facts_state(s, decode, site);
}
#define X86_FACTS_ARM() \
    x86_facts_arm(s, decode, glue(X86_ARM_AT_, __LINE__))

/* INVLPGA names its page by rAX: one position with an address and no datum. */
static void x86_facts_invlpga(void)
{
    InsnFactsMask address = {};

    x86_facts_src(&address, REG_ROLE_GPR, R_EAX);
    insn_facts_helper_access(tcg_ctx->insn_facts, ACCESS_LOAD, 0, &address,
                             NULL, 0);
}

static void gen_x87(DisasContext *s, X86DecodedInsn *decode)
{
    bool update_fip = true;
    int b = decode->b;
    int modrm = s->modrm;
    int mod, rm, op;

    if ((s->flags & (HF_EM_MASK | HF_TS_MASK)) && !gen_NM_exception(s)) {
        /* if CR0.EM or CR0.TS are set, generate an FPU exception */
        /* XXX: what to do if illegal op ? */
        return;
    }
    mod = (modrm >> 6) & 3;
    rm = modrm & 7;
    op = ((b & 7) << 3) | ((modrm >> 3) & 7);
    if (mod != 3) {
        /* memory op */
        TCGv ea = gen_lea_modrm_1(s, decode->mem, false);
        TCGv last_addr = tcg_temp_new();
        bool update_fdp = true;

        tcg_gen_mov_tl(last_addr, ea);
        gen_lea_v_seg(s, ea, decode->mem.def_seg, s->override);

        switch (op) {
        case 0x00 ... 0x07: /* fxxxs */
        case 0x10 ... 0x17: /* fixxxl */
        case 0x20 ... 0x27: /* fxxxl */
        case 0x30 ... 0x37: /* fixxx */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            {
                int op1;
                op1 = op & 7;

                switch (op >> 4) {
                case 0:
                    X86_FACTS_ARM();
                    tcg_gen_qemu_ld_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LEUL);
                    gen_helper_flds_FT0(tcg_env, s->tmp2_i32);
                    break;
                case 1:
                    X86_FACTS_ARM();
                    tcg_gen_qemu_ld_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LEUL);
                    gen_helper_fildl_FT0(tcg_env, s->tmp2_i32);
                    break;
                case 2:
                    X86_FACTS_ARM();
                    tcg_gen_qemu_ld_i64(s->tmp1_i64, s->A0,
                                        s->mem_index, MO_LEUQ);
                    gen_helper_fldl_FT0(tcg_env, s->tmp1_i64);
                    break;
                case 3:
                default:
                    X86_FACTS_ARM();
                    tcg_gen_qemu_ld_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LESW);
                    gen_helper_fildl_FT0(tcg_env, s->tmp2_i32);
                    break;
                }

                gen_helper_fp_arith_ST0_FT0(s, op1);
                if (op1 == 3) {
                    /* fcomp needs pop */
                    gen_helper_fpop(tcg_env);
                }
            }
            break;
        case 0x08: /* flds */
        case 0x0a: /* fsts */
        case 0x0b: /* fstps */
        case 0x18 ... 0x1b: /* fildl, fisttpl, fistl, fistpl */
        case 0x28 ... 0x2b: /* fldl, fisttpll, fstl, fstpl */
        case 0x38 ... 0x3b: /* filds, fisttps, fists, fistps */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            switch (op & 7) {
            case 0:
                X86_FACTS_ARM();
                switch (op >> 4) {
                case 0:
                    X86_FACTS_ARM();
                    tcg_gen_qemu_ld_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LEUL);
                    gen_helper_flds_ST0(tcg_env, s->tmp2_i32);
                    break;
                case 1:
                    X86_FACTS_ARM();
                    tcg_gen_qemu_ld_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LEUL);
                    gen_helper_fildl_ST0(tcg_env, s->tmp2_i32);
                    break;
                case 2:
                    X86_FACTS_ARM();
                    tcg_gen_qemu_ld_i64(s->tmp1_i64, s->A0,
                                        s->mem_index, MO_LEUQ);
                    gen_helper_fldl_ST0(tcg_env, s->tmp1_i64);
                    break;
                case 3:
                default:
                    X86_FACTS_ARM();
                    tcg_gen_qemu_ld_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LESW);
                    gen_helper_fildl_ST0(tcg_env, s->tmp2_i32);
                    break;
                }
                break;
            case 1:
                X86_FACTS_ARM();
                /* XXX: the corresponding CPUID bit must be tested ! */
                switch (op >> 4) {
                case 1:
                    X86_FACTS_ARM();
                    gen_helper_fisttl_ST0(s->tmp2_i32, tcg_env);
                    tcg_gen_qemu_st_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LEUL);
                    break;
                case 2:
                    X86_FACTS_ARM();
                    gen_helper_fisttll_ST0(s->tmp1_i64, tcg_env);
                    tcg_gen_qemu_st_i64(s->tmp1_i64, s->A0,
                                        s->mem_index, MO_LEUQ);
                    break;
                case 3:
                default:
                    /*
                     * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
                     * cases still in `translate.c`"
                     */
                    X86_FACTS_ARM();
                    gen_helper_fistt_ST0(s->tmp2_i32, tcg_env);
                    tcg_gen_qemu_st_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LEUW);
                    break;
                }
                gen_helper_fpop(tcg_env);
                break;
            default:
                switch (op >> 4) {
                case 0:
                    X86_FACTS_ARM();
                    gen_helper_fsts_ST0(s->tmp2_i32, tcg_env);
                    tcg_gen_qemu_st_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LEUL);
                    break;
                case 1:
                    X86_FACTS_ARM();
                    gen_helper_fistl_ST0(s->tmp2_i32, tcg_env);
                    tcg_gen_qemu_st_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LEUL);
                    break;
                case 2:
                    X86_FACTS_ARM();
                    gen_helper_fstl_ST0(s->tmp1_i64, tcg_env);
                    tcg_gen_qemu_st_i64(s->tmp1_i64, s->A0,
                                        s->mem_index, MO_LEUQ);
                    break;
                case 3:
                default:
                    X86_FACTS_ARM();
                    gen_helper_fist_ST0(s->tmp2_i32, tcg_env);
                    tcg_gen_qemu_st_i32(s->tmp2_i32, s->A0,
                                        s->mem_index, MO_LEUW);
                    break;
                }
                if ((op & 7) == 3) {
                    gen_helper_fpop(tcg_env);
                }
                break;
            }
            break;
        case 0x0c: /* fldenv mem */
            X86_FACTS_ARM();
            x86_facts_area(s, ACCESS_LOAD, s->dflag == MO_16 ? 14 : 28);
            gen_helper_fldenv(tcg_env, s->A0,
                              tcg_constant_i32(s->dflag - 1));
            update_fip = update_fdp = false;
            break;
        case 0x0d: /* fldcw mem */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            tcg_gen_qemu_ld_i32(s->tmp2_i32, s->A0,
                                s->mem_index, MO_LEUW);
            gen_helper_fldcw(tcg_env, s->tmp2_i32);
            update_fip = update_fdp = false;
            break;
        case 0x0e: /* fnstenv mem */
            X86_FACTS_ARM();
            x86_facts_area(s, ACCESS_STORE, s->dflag == MO_16 ? 14 : 28);
            /* it masks every exception and keeps the control word's rest */
            x86_facts_own(REG_ROLE_FPCTRL, X86_FPCTRL_FPUC);
            gen_helper_fstenv(tcg_env, s->A0,
                              tcg_constant_i32(s->dflag - 1));
            update_fip = update_fdp = false;
            break;
        case 0x0f: /* fnstcw mem */
            X86_FACTS_ARM();
            gen_helper_fnstcw(s->tmp2_i32, tcg_env);
            tcg_gen_qemu_st_i32(s->tmp2_i32, s->A0,
                                s->mem_index, MO_LEUW);
            update_fip = update_fdp = false;
            break;
        case 0x1d: /* fldt mem */
            X86_FACTS_ARM();
            x86_facts_area(s, ACCESS_LOAD, 10);
            gen_helper_fldt_ST0(tcg_env, s->A0);
            break;
        case 0x1f: /* fstpt mem */
            X86_FACTS_ARM();
            x86_facts_area(s, ACCESS_STORE, 10);
            gen_helper_fstt_ST0(tcg_env, s->A0);
            gen_helper_fpop(tcg_env);
            break;
        case 0x2c: /* frstor mem */
            X86_FACTS_ARM();
            x86_facts_area(s, ACCESS_LOAD, s->dflag == MO_16 ? 94 : 108);
            gen_helper_frstor(tcg_env, s->A0,
                              tcg_constant_i32(s->dflag - 1));
            update_fip = update_fdp = false;
            break;
        case 0x2e: /* fnsave mem */
            X86_FACTS_ARM();
            x86_facts_area(s, ACCESS_STORE, s->dflag == MO_16 ? 94 : 108);
            gen_helper_fsave(tcg_env, s->A0,
                             tcg_constant_i32(s->dflag - 1));
            update_fip = update_fdp = false;
            break;
        case 0x2f: /* fnstsw mem */
            X86_FACTS_ARM();
            gen_helper_fnstsw(s->tmp2_i32, tcg_env);
            tcg_gen_qemu_st_i32(s->tmp2_i32, s->A0,
                                s->mem_index, MO_LEUW);
            update_fip = update_fdp = false;
            break;
        case 0x3c: /* fbld */
            X86_FACTS_ARM();
            x86_facts_area(s, ACCESS_LOAD, 10);
            gen_helper_fbld_ST0(tcg_env, s->A0);
            break;
        case 0x3e: /* fbstp */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            x86_facts_area(s, ACCESS_STORE, 10);
            gen_helper_fbst_ST0(tcg_env, s->A0);
            gen_helper_fpop(tcg_env);
            break;
        case 0x3d: /* fildll */
            X86_FACTS_ARM();
            tcg_gen_qemu_ld_i64(s->tmp1_i64, s->A0,
                                s->mem_index, MO_LEUQ);
            gen_helper_fildll_ST0(tcg_env, s->tmp1_i64);
            break;
        case 0x3f: /* fistpll */
            X86_FACTS_ARM();
            gen_helper_fistll_ST0(s->tmp1_i64, tcg_env);
            tcg_gen_qemu_st_i64(s->tmp1_i64, s->A0,
                                s->mem_index, MO_LEUQ);
            gen_helper_fpop(tcg_env);
            break;
        default:
            goto illegal_op;
        }

        if (update_fdp) {
            int last_seg = s->override >= 0 ? s->override : decode->mem.def_seg;

            tcg_gen_ld_i32(s->tmp2_i32, tcg_env,
                           offsetof(CPUX86State,
                                    segs[last_seg].selector));
            tcg_gen_st16_i32(s->tmp2_i32, tcg_env,
                             offsetof(CPUX86State, fpds));
            tcg_gen_st_tl(last_addr, tcg_env,
                          offsetof(CPUX86State, fpdp));
        }
    } else {
        /* register float ops */
        int opreg = rm;

        switch (op) {
        case 0x08: /* fld sti */
            X86_FACTS_ARM();
            gen_helper_fpush(tcg_env);
            gen_helper_fmov_ST0_STN(tcg_env,
                                    tcg_constant_i32((opreg + 1) & 7));
            break;
        case 0x09: /* fxchg sti */
        case 0x29: /* fxchg4 sti, undocumented op */
        case 0x39: /* fxchg7 sti, undocumented op */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            s->facts_note |= opreg ? X86_NOTE_XCHG : 0;
            gen_helper_fxchg_ST0_STN(tcg_env, tcg_constant_i32(opreg));
            break;
        case 0x0a: /* grp d9/2 */
            X86_FACTS_ARM();
            switch (rm) {
            case 0: /* fnop */
                X86_FACTS_ARM();
                /*
                 * check exceptions (FreeBSD FPU probe)
                 * needs to be treated as I/O because of ferr_irq
                 */
                translator_io_start(&s->base);
                gen_helper_fwait(tcg_env);
                update_fip = false;
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x0c: /* grp d9/4 */
            X86_FACTS_ARM();
            switch (rm) {
            case 0: /* fchs */
                X86_FACTS_ARM();
                gen_helper_fchs_ST0(tcg_env);
                break;
            case 1: /* fabs */
                X86_FACTS_ARM();
                gen_helper_fabs_ST0(tcg_env);
                break;
            case 4: /* ftst */
                X86_FACTS_ARM();
                gen_helper_fldz_FT0(tcg_env);
                gen_helper_fcom_ST0_FT0(tcg_env);
                break;
            case 5: /* fxam */
                X86_FACTS_ARM();
                gen_helper_fxam_ST0(tcg_env);
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x0d: /* grp d9/5 */
            X86_FACTS_ARM();
            {
                switch (rm) {
                case 0:
                    X86_FACTS_ARM();
                    gen_helper_fpush(tcg_env);
                    gen_helper_fld1_ST0(tcg_env);
                    break;
                case 1:
                    /*
                     * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
                     * cases still in `translate.c`"
                     */
                    X86_FACTS_ARM();
                    gen_helper_fpush(tcg_env);
                    gen_helper_fldl2t_ST0(tcg_env);
                    break;
                case 2:
                    X86_FACTS_ARM();
                    gen_helper_fpush(tcg_env);
                    gen_helper_fldl2e_ST0(tcg_env);
                    break;
                case 3:
                    X86_FACTS_ARM();
                    gen_helper_fpush(tcg_env);
                    gen_helper_fldpi_ST0(tcg_env);
                    break;
                case 4:
                    X86_FACTS_ARM();
                    gen_helper_fpush(tcg_env);
                    gen_helper_fldlg2_ST0(tcg_env);
                    break;
                case 5:
                    X86_FACTS_ARM();
                    gen_helper_fpush(tcg_env);
                    gen_helper_fldln2_ST0(tcg_env);
                    break;
                case 6:
                    X86_FACTS_ARM();
                    gen_helper_fpush(tcg_env);
                    gen_helper_fldz_ST0(tcg_env);
                    break;
                default:
                    goto illegal_op;
                }
            }
            break;
        case 0x0e: /* grp d9/6 */
            X86_FACTS_ARM();
            switch (rm) {
            case 0: /* f2xm1 */
                X86_FACTS_ARM();
                gen_helper_f2xm1(tcg_env);
                break;
            case 1: /* fyl2x */
                X86_FACTS_ARM();
                gen_helper_fyl2x(tcg_env);
                break;
            case 2: /* fptan */
                X86_FACTS_ARM();
                s->facts_note |= X86_NOTE_PUSHES | X86_NOTE_RANGED;
                gen_helper_fptan(tcg_env);
                break;
            case 3: /* fpatan */
                X86_FACTS_ARM();
                gen_helper_fpatan(tcg_env);
                break;
            case 4: /* fxtract */
                /*
                 * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
                 * cases still in `translate.c`"
                 */
                X86_FACTS_ARM();
                gen_helper_fxtract(tcg_env);
                break;
            case 5: /* fprem1 */
                X86_FACTS_ARM();
                gen_helper_fprem1(tcg_env);
                break;
            case 6: /* fdecstp */
                X86_FACTS_ARM();
                gen_helper_fdecstp(tcg_env);
                break;
            default:
            case 7: /* fincstp */
                X86_FACTS_ARM();
                gen_helper_fincstp(tcg_env);
                break;
            }
            break;
        case 0x0f: /* grp d9/7 */
            X86_FACTS_ARM();
            switch (rm) {
            case 0: /* fprem */
                X86_FACTS_ARM();
                gen_helper_fprem(tcg_env);
                break;
            case 1: /* fyl2xp1 */
                X86_FACTS_ARM();
                gen_helper_fyl2xp1(tcg_env);
                break;
            case 2: /* fsqrt */
                X86_FACTS_ARM();
                gen_helper_fsqrt(tcg_env);
                break;
            case 3: /* fsincos */
                X86_FACTS_ARM();
                s->facts_note |= X86_NOTE_PUSHES | X86_NOTE_RANGED;
                gen_helper_fsincos(tcg_env);
                break;
            case 5: /* fscale */
                X86_FACTS_ARM();
                gen_helper_fscale(tcg_env);
                break;
            case 4: /* frndint */
                X86_FACTS_ARM();
                gen_helper_frndint(tcg_env);
                break;
            case 6: /* fsin */
                X86_FACTS_ARM();
                s->facts_note |= X86_NOTE_RANGED;
                gen_helper_fsin(tcg_env);
                break;
            default:
            case 7: /* fcos */
                X86_FACTS_ARM();
                s->facts_note |= X86_NOTE_RANGED;
                gen_helper_fcos(tcg_env);
                break;
            }
            break;
        case 0x00: case 0x01: case 0x04 ... 0x07: /* fxxx st, sti */
        case 0x20: case 0x21: case 0x24 ... 0x27: /* fxxx sti, st */
        case 0x30: case 0x31: case 0x34 ... 0x37: /* fxxxp sti, st */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            {
                int op1;

                op1 = op & 7;
                if (op >= 0x20) {
                    gen_helper_fp_arith_STN_ST0(s, op1, opreg);
                    if (op >= 0x30) {
                        gen_helper_fpop(tcg_env);
                    }
                } else {
                    gen_helper_fmov_FT0_STN(tcg_env,
                                            tcg_constant_i32(opreg));
                    gen_helper_fp_arith_ST0_FT0(s, op1);
                }
            }
            break;
        case 0x02: /* fcom */
        case 0x22: /* fcom2, undocumented op */
            X86_FACTS_ARM();
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fcom_ST0_FT0(tcg_env);
            break;
        case 0x03: /* fcomp */
        case 0x23: /* fcomp3, undocumented op */
        case 0x32: /* fcomp5, undocumented op */
            X86_FACTS_ARM();
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fcom_ST0_FT0(tcg_env);
            gen_helper_fpop(tcg_env);
            break;
        case 0x15: /* da/5 */
            X86_FACTS_ARM();
            switch (rm) {
            case 1: /* fucompp */
                X86_FACTS_ARM();
                gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(1));
                gen_helper_fucom_ST0_FT0(tcg_env);
                gen_helper_fpop(tcg_env);
                gen_helper_fpop(tcg_env);
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x1c:
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            switch (rm) {
            case 0: /* feni (287 only, just do nop here) */
                X86_FACTS_ARM();
                break;
            case 1: /* fdisi (287 only, just do nop here) */
                X86_FACTS_ARM();
                break;
            case 2: /* fclex */
                X86_FACTS_ARM();
                gen_helper_fclex(tcg_env);
                update_fip = false;
                break;
            case 3: /* fninit */
                X86_FACTS_ARM();
                gen_helper_fninit(tcg_env);
                update_fip = false;
                break;
            case 4: /* fsetpm (287 only, just do nop here) */
                X86_FACTS_ARM();
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x1d: /* fucomi */
            X86_FACTS_ARM();
            if (!(s->cpuid_features & CPUID_CMOV)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fucomi_ST0_FT0(tcg_env);
            assume_cc_op(s, CC_OP_EFLAGS);
            break;
        case 0x1e: /* fcomi */
            X86_FACTS_ARM();
            if (!(s->cpuid_features & CPUID_CMOV)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fcomi_ST0_FT0(tcg_env);
            assume_cc_op(s, CC_OP_EFLAGS);
            break;
        case 0x28: /* ffree sti */
            X86_FACTS_ARM();
            gen_helper_ffree_STN(tcg_env, tcg_constant_i32(opreg));
            break;
        case 0x2a: /* fst sti */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            gen_helper_fmov_STN_ST0(tcg_env, tcg_constant_i32(opreg));
            break;
        case 0x2b: /* fstp sti */
        case 0x0b: /* fstp1 sti, undocumented op */
        case 0x3a: /* fstp8 sti, undocumented op */
        case 0x3b: /* fstp9 sti, undocumented op */
            X86_FACTS_ARM();
            gen_helper_fmov_STN_ST0(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fpop(tcg_env);
            break;
        case 0x2c: /* fucom st(i) */
            X86_FACTS_ARM();
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fucom_ST0_FT0(tcg_env);
            break;
        case 0x2d: /* fucomp st(i) */
            X86_FACTS_ARM();
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fucom_ST0_FT0(tcg_env);
            gen_helper_fpop(tcg_env);
            break;
        case 0x33: /* de/3 */
            X86_FACTS_ARM();
            switch (rm) {
            case 1: /* fcompp */
                X86_FACTS_ARM();
                gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(1));
                gen_helper_fcom_ST0_FT0(tcg_env);
                gen_helper_fpop(tcg_env);
                gen_helper_fpop(tcg_env);
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x38: /* ffreep sti, undocumented op */
            X86_FACTS_ARM();
            gen_helper_ffree_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fpop(tcg_env);
            break;
        case 0x3c: /* df/4 */
            X86_FACTS_ARM();
            switch (rm) {
            case 0:
                X86_FACTS_ARM();
                gen_helper_fnstsw(s->tmp2_i32, tcg_env);
                tcg_gen_extu_i32_tl(s->T0, s->tmp2_i32);
                gen_op_mov_reg_v(s, MO_16, R_EAX, s->T0);
                break;
            default:
                goto illegal_op;
            }
            break;
        case 0x3d: /* fucomip */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            if (!(s->cpuid_features & CPUID_CMOV)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fucomi_ST0_FT0(tcg_env);
            gen_helper_fpop(tcg_env);
            assume_cc_op(s, CC_OP_EFLAGS);
            break;
        case 0x3e: /* fcomip */
            X86_FACTS_ARM();
            if (!(s->cpuid_features & CPUID_CMOV)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_helper_fmov_FT0_STN(tcg_env, tcg_constant_i32(opreg));
            gen_helper_fcomi_ST0_FT0(tcg_env);
            gen_helper_fpop(tcg_env);
            assume_cc_op(s, CC_OP_EFLAGS);
            break;
        case 0x10 ... 0x13: /* fcmovxx */
        case 0x18 ... 0x1b:
            X86_FACTS_ARM();
            {
                int op1;
                TCGLabel *l1;
                static const uint8_t fcmov_cc[8] = {
                    (JCC_B << 1),
                    (JCC_Z << 1),
                    (JCC_BE << 1),
                    (JCC_P << 1),
                };

                if (!(s->cpuid_features & CPUID_CMOV)) {
                    goto illegal_op;
                }
                op1 = fcmov_cc[op & 3] | (((op >> 3) & 1) ^ 1);
                l1 = gen_new_label();
                gen_jcc_noeob(s, op1, l1);
                gen_helper_fmov_ST0_STN(tcg_env,
                                        tcg_constant_i32(opreg));
                gen_set_label(l1);
            }
            break;
        default:
            goto illegal_op;
        }
    }

    if (update_fip) {
        tcg_gen_ld_i32(s->tmp2_i32, tcg_env,
                       offsetof(CPUX86State, segs[R_CS].selector));
        tcg_gen_st16_i32(s->tmp2_i32, tcg_env,
                         offsetof(CPUX86State, fpcs));
        tcg_gen_st_tl(eip_cur_tl(s),
                      tcg_env, offsetof(CPUX86State, fpip));
    }
    return;

 illegal_op:
    gen_illegal_opcode(s);
}

static void gen_multi0F(DisasContext *s, X86DecodedInsn *decode)
{
    int prefixes = s->prefix;
    MemOp dflag = s->dflag;
    int b = decode->b + 0x100;
    int modrm = s->modrm;
    MemOp ot;
    int reg, rm, mod, op;

    /* now check op code */
    switch (b) {
    case 0x1c7: /* RDSEED, RDPID with f3 prefix */
        /*
         * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
         * cases still in `translate.c`"
         */
        X86_FACTS_ARM();
        mod = (modrm >> 6) & 3;
        switch ((modrm >> 3) & 7) {
        case 7:
            X86_FACTS_ARM();
            if (mod != 3 ||
                (s->prefix & PREFIX_REPNZ)) {
                goto illegal_op;
            }
            if (s->prefix & PREFIX_REPZ) {
                if (!(s->cpuid_7_0_ecx_features & CPUID_7_0_ECX_RDPID)) {
                    goto illegal_op;
                }
                /*
                 * RDPID.
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_rdpid);
                gen_helper_rdpid(s->T0, tcg_env);
                rm = (modrm & 7) | REX_B(s);
                gen_op_mov_reg_v(s, dflag, rm, s->T0);
                break;
            } else {
                if (!(s->cpuid_7_0_ebx_features & CPUID_7_0_EBX_RDSEED)) {
                    goto illegal_op;
                }
                /*
                 * RDSEED.
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_rdseed);
                goto do_rdrand;
            }

        case 6: /* RDRAND */
            X86_FACTS_ARM();
            if (mod != 3 ||
                (s->prefix & (PREFIX_REPZ | PREFIX_REPNZ)) ||
                !(s->cpuid_ext_features & CPUID_EXT_RDRAND)) {
                goto illegal_op;
            }
        do_rdrand:
            translator_io_start(&s->base);
            gen_helper_rdrand(s->T0, tcg_env);
            rm = (modrm & 7) | REX_B(s);
            gen_op_mov_reg_v(s, dflag, rm, s->T0);
            assume_cc_op(s, CC_OP_EFLAGS);
            break;

        default:
            goto illegal_op;
        }
        break;

    case 0x100:
        /*
         * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
         * cases still in `translate.c`"
         */
        X86_FACTS_ARM();
        mod = (modrm >> 6) & 3;
        op = (modrm >> 3) & 7;
        switch(op) {
        case 0: /* sldt */
            X86_FACTS_ARM();
            if (!PE(s) || VM86(s))
                goto illegal_op;
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_LDTR_READ);
            tcg_gen_ld32u_tl(s->T0, tcg_env,
                             offsetof(CPUX86State, ldt.selector));
            ot = mod == 3 ? dflag : MO_16;
            gen_st_modrm(s, decode, ot);
            break;
        case 2: /* lldt */
            X86_FACTS_ARM();
            if (!PE(s) || VM86(s))
                goto illegal_op;
            if (check_cpl0(s)) {
                gen_svm_check_intercept(s, SVM_EXIT_LDTR_WRITE);
                gen_ld_modrm(s, decode, MO_16);
                /*
                 * PLAN 02a §2: "**Each memory access as it happens**:
                 * address, size, direction, and the value moved"
                 */
                x86_facts_system_selector(s);
                tcg_gen_trunc_tl_i32(s->tmp2_i32, s->T0);
                gen_helper_lldt(tcg_env, s->tmp2_i32);
            }
            break;
        case 1: /* str */
            X86_FACTS_ARM();
            if (!PE(s) || VM86(s))
                goto illegal_op;
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_TR_READ);
            tcg_gen_ld32u_tl(s->T0, tcg_env,
                             offsetof(CPUX86State, tr.selector));
            ot = mod == 3 ? dflag : MO_16;
            gen_st_modrm(s, decode, ot);
            break;
        case 3: /* ltr */
            X86_FACTS_ARM();
            if (!PE(s) || VM86(s))
                goto illegal_op;
            if (check_cpl0(s)) {
                gen_svm_check_intercept(s, SVM_EXIT_TR_WRITE);
                gen_ld_modrm(s, decode, MO_16);
                /*
                 * PLAN 02a §2: "**Each memory access as it happens**:
                 * address, size, direction, and the value moved"
                 */
                x86_facts_system_selector(s);
                tcg_gen_trunc_tl_i32(s->tmp2_i32, s->T0);
                gen_helper_ltr(tcg_env, s->tmp2_i32);
            }
            break;
        case 4: /* verr */
        case 5: /* verw */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            if (!PE(s) || VM86(s))
                goto illegal_op;
            gen_ld_modrm(s, decode, MO_16);
            /*
             * PLAN 02a §2: "**Each memory access as it happens**: address,
             * size, direction, and the value moved"
             */
            x86_facts_system_selector(s);
            gen_update_cc_op(s);
            if (op == 4) {
                gen_helper_verr(tcg_env, s->T0);
            } else {
                gen_helper_verw(tcg_env, s->T0);
            }
            assume_cc_op(s, CC_OP_EFLAGS);
            break;
        default:
            goto illegal_op;
        }
        break;

    case 0x101:
        X86_FACTS_ARM();
        switch (modrm) {
        CASE_MODRM_MEM_OP(0): /* sgdt */
            X86_FACTS_ARM();
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_GDTR_READ);
            gen_lea_modrm(s, decode);
            tcg_gen_ld32u_tl(s->T0,
                             tcg_env, offsetof(CPUX86State, gdt.limit));
            gen_op_st_v(s, MO_16, s->T0, s->A0);
            gen_add_A0_im(s, 2);
            tcg_gen_ld_tl(s->T0, tcg_env, offsetof(CPUX86State, gdt.base));
            /*
             * NB: Despite a confusing description in Intel CPU documentation,
             *     all 32-bits are written regardless of operand size.
             */
            /*
             * The second piece of one 10-byte operand.
             * PLAN 02a §2: "an access the emulator performs in
             * pieces is reported as the one access the architecture
             * performs"
             */
            insn_facts_own_mem(tcg_ctx->insn_facts, true);
            gen_op_st_v(s, CODE64(s) + MO_32, s->T0, s->A0);
            insn_facts_own_mem(tcg_ctx->insn_facts, false);
            gen_plugin_access(s, 2, tcg_constant_i32(CODE64(s) ? 10 : 6),
                              true, true);
            break;

        case 0xc8: /* monitor */
            X86_FACTS_ARM();
            if (!(s->cpuid_ext_features & CPUID_EXT_MONITOR) || CPL(s) != 0) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_lea_v_seg(s, cpu_regs[R_EAX], R_DS, s->override);
            gen_helper_monitor(tcg_env, s->A0);
            break;

        case 0xc9: /* mwait */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            if (!(s->cpuid_ext_features & CPUID_EXT_MONITOR) || CPL(s) != 0) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_mwait(tcg_env, cur_insn_len_i32(s));
            s->base.is_jmp = DISAS_NORETURN;
            break;

        case 0xca: /* clac */
            X86_FACTS_ARM();
            if (!(s->cpuid_7_0_ebx_features & CPUID_7_0_EBX_SMAP)
                || CPL(s) != 0) {
                goto illegal_op;
            }
            gen_reset_eflags(s, AC_MASK);
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        case 0xcb: /* stac */
            X86_FACTS_ARM();
            if (!(s->cpuid_7_0_ebx_features & CPUID_7_0_EBX_SMAP)
                || CPL(s) != 0) {
                goto illegal_op;
            }
            gen_set_eflags(s, AC_MASK);
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        CASE_MODRM_MEM_OP(1): /* sidt */
            X86_FACTS_ARM();
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_IDTR_READ);
            gen_lea_modrm(s, decode);
            tcg_gen_ld32u_tl(s->T0, tcg_env, offsetof(CPUX86State, idt.limit));
            gen_op_st_v(s, MO_16, s->T0, s->A0);
            gen_add_A0_im(s, 2);
            tcg_gen_ld_tl(s->T0, tcg_env, offsetof(CPUX86State, idt.base));
            /*
             * NB: Despite a confusing description in Intel CPU documentation,
             *     all 32-bits are written regardless of operand size.
             */
            /*
             * The second piece of one 10-byte operand.
             * PLAN 02a §2: "an access the emulator performs in
             * pieces is reported as the one access the architecture
             * performs"
             */
            insn_facts_own_mem(tcg_ctx->insn_facts, true);
            gen_op_st_v(s, CODE64(s) + MO_32, s->T0, s->A0);
            insn_facts_own_mem(tcg_ctx->insn_facts, false);
            gen_plugin_access(s, 2, tcg_constant_i32(CODE64(s) ? 10 : 6),
                              true, true);
            break;

        case 0xd0: /* xgetbv */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            if ((s->cpuid_ext_features & CPUID_EXT_XSAVE) == 0
                || (s->prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ))) {
                goto illegal_op;
            }
            tcg_gen_trunc_tl_i32(s->tmp2_i32, cpu_regs[R_ECX]);
            gen_helper_xgetbv(s->tmp1_i64, tcg_env, s->tmp2_i32);
            tcg_gen_extr_i64_tl(cpu_regs[R_EAX], cpu_regs[R_EDX], s->tmp1_i64);
            break;

        case 0xd1: /* xsetbv */
            X86_FACTS_ARM();
            if ((s->cpuid_ext_features & CPUID_EXT_XSAVE) == 0
                || (s->prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ))) {
                goto illegal_op;
            }
            gen_svm_check_intercept(s, SVM_EXIT_XSETBV);
            if (!check_cpl0(s)) {
                break;
            }
            tcg_gen_concat_tl_i64(s->tmp1_i64, cpu_regs[R_EAX],
                                  cpu_regs[R_EDX]);
            tcg_gen_trunc_tl_i32(s->tmp2_i32, cpu_regs[R_ECX]);
            gen_helper_xsetbv(tcg_env, s->tmp2_i32, s->tmp1_i64);
            /* End TB because translation flags may change.  */
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        case 0xd8: /* VMRUN */
            X86_FACTS_ARM();
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            /*
             * VMRUN saves the host's registers and loads the guest's from
             * the control block rAX addresses: the return to the guest from
             * the level its #VMEXIT entered, as RSM is from SMM.
             * PLAN 02 §5.6: "is that thread's work one level deeper. Work
             * entered asynchronously"
             * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the
             * target the translator computed for its own block chaining
             * (03 P1)"
             */
            x86_facts_data_from(s, R_EAX);
            x86_facts_branch(s, KIND_ERET, 0);
            /*
             * Reloads INHIBIT_IRQ mask as well as TF and RF with guest state.
             * The usual gen_eob() handling is performed on vmexit after
             * host state is reloaded.
             */
            gen_helper_vmrun(tcg_env, tcg_constant_i32(s->aflag - 1),
                             cur_insn_len_i32(s));
            tcg_gen_exit_tb(NULL, 0);
            s->base.is_jmp = DISAS_NORETURN;
            break;

        case 0xd9: /* VMMCALL */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            if (!SVME(s)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            /*
             * PLAN 02 §2: "(`int3`, `brk`, `ebreak`, MIPS `syscall`/`break`,
             * `hvc`, `smc`, `vmcall`)"
             */
            x86_facts_branch(s, KIND_SYSCALL, 0);
            gen_helper_vmmcall(tcg_env);
            break;

        case 0xda: /* VMLOAD */
            X86_FACTS_ARM();
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_vmload(tcg_env, tcg_constant_i32(s->aflag - 1));
            break;

        case 0xdb: /* VMSAVE */
            X86_FACTS_ARM();
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_vmsave(tcg_env, tcg_constant_i32(s->aflag - 1));
            break;

        case 0xdc: /* STGI */
            X86_FACTS_ARM();
            if ((!SVME(s) && !(s->cpuid_ext3_features & CPUID_EXT3_SKINIT))
                || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            if (CPL(s) == 0) {
                gen_update_cc_op(s);
                gen_helper_stgi(tcg_env);
                s->base.is_jmp = DISAS_EOB_NEXT;
            }
            break;

        case 0xdd: /* CLGI */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            gen_helper_clgi(tcg_env);
            break;

        case 0xde: /* SKINIT */
            X86_FACTS_ARM();
            if ((!SVME(s) && !(s->cpuid_ext3_features & CPUID_EXT3_SKINIT))
                || !PE(s)) {
                goto illegal_op;
            }
            gen_svm_check_intercept(s, SVM_EXIT_SKINIT);
            /* If not intercepted, not implemented -- raise #UD. */
            goto illegal_op;

        case 0xdf: /* INVLPGA */
            X86_FACTS_ARM();
            x86_facts_invlpga();
            if (!SVME(s) || !PE(s)) {
                goto illegal_op;
            }
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_INVLPGA);
            if (s->aflag == MO_64) {
                tcg_gen_mov_tl(s->A0, cpu_regs[R_EAX]);
            } else {
                tcg_gen_ext32u_tl(s->A0, cpu_regs[R_EAX]);
            }
            gen_helper_flush_page(tcg_env, s->A0);
            /*
             * PLAN 04 §2.2: "Address-only operations fire one callback with
             * `size = 0` at the synthesized address"
             */
            gen_plugin_address_only(s);
            s->base.is_jmp = DISAS_EOB_NEXT;
            break;

        CASE_MODRM_MEM_OP(2): /* lgdt */
            X86_FACTS_ARM();
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_GDTR_WRITE);
            gen_lea_modrm(s, decode);
            gen_op_ld_v(s, MO_16, s->T1, s->A0);
            gen_add_A0_im(s, 2);
            /*
             * The second piece of one 10-byte operand.
             * PLAN 02a §2: "an access the emulator performs in
             * pieces is reported as the one access the architecture
             * performs"
             */
            insn_facts_own_mem(tcg_ctx->insn_facts, true);
            gen_op_ld_v(s, CODE64(s) + MO_32, s->T0, s->A0);
            insn_facts_own_mem(tcg_ctx->insn_facts, false);
            gen_plugin_access(s, 2, tcg_constant_i32(CODE64(s) ? 10 : 6),
                              false, true);
            if (dflag == MO_16) {
                tcg_gen_andi_tl(s->T0, s->T0, 0xffffff);
            }
            tcg_gen_st_tl(s->T0, tcg_env, offsetof(CPUX86State, gdt.base));
            tcg_gen_st32_tl(s->T1, tcg_env, offsetof(CPUX86State, gdt.limit));
            break;

        CASE_MODRM_MEM_OP(3): /* lidt */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_IDTR_WRITE);
            gen_lea_modrm(s, decode);
            gen_op_ld_v(s, MO_16, s->T1, s->A0);
            gen_add_A0_im(s, 2);
            /*
             * The second piece of one 10-byte operand.
             * PLAN 02a §2: "an access the emulator performs in
             * pieces is reported as the one access the architecture
             * performs"
             */
            insn_facts_own_mem(tcg_ctx->insn_facts, true);
            gen_op_ld_v(s, CODE64(s) + MO_32, s->T0, s->A0);
            insn_facts_own_mem(tcg_ctx->insn_facts, false);
            gen_plugin_access(s, 2, tcg_constant_i32(CODE64(s) ? 10 : 6),
                              false, true);
            if (dflag == MO_16) {
                tcg_gen_andi_tl(s->T0, s->T0, 0xffffff);
            }
            tcg_gen_st_tl(s->T0, tcg_env, offsetof(CPUX86State, idt.base));
            tcg_gen_st32_tl(s->T1, tcg_env, offsetof(CPUX86State, idt.limit));
            break;

        CASE_MODRM_OP(4): /* smsw */
            X86_FACTS_ARM();
            if (s->flags & HF_UMIP_MASK && !check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_READ_CR0);
            tcg_gen_ld_tl(s->T0, tcg_env, offsetof(CPUX86State, cr[0]));
            /*
             * PLAN 02a §5: "A write to such a register still updates the
             * value younger session reads see."
             */
            gen_spec_cr(s, s->T0, 0);
            /*
             * In 32-bit mode, the higher 16 bits of the destination
             * register are undefined.  In practice CR0[31:0] is stored
             * just like in 64-bit mode.
             */
            mod = (modrm >> 6) & 3;
            ot = (mod != 3 ? MO_16 : s->dflag);
            gen_st_modrm(s, decode, ot);
            break;
        case 0xee: /* rdpkru */
            X86_FACTS_ARM();
            if (s->prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ)) {
                goto illegal_op;
            }
            tcg_gen_trunc_tl_i32(s->tmp2_i32, cpu_regs[R_ECX]);
            gen_helper_rdpkru(s->tmp1_i64, tcg_env, s->tmp2_i32);
            tcg_gen_extr_i64_tl(cpu_regs[R_EAX], cpu_regs[R_EDX], s->tmp1_i64);
            break;
        case 0xef: /* wrpkru */
            X86_FACTS_ARM();
            if (s->prefix & (PREFIX_DATA | PREFIX_REPZ | PREFIX_REPNZ)) {
                goto illegal_op;
            }
            tcg_gen_concat_tl_i64(s->tmp1_i64, cpu_regs[R_EAX],
                                  cpu_regs[R_EDX]);
            tcg_gen_trunc_tl_i32(s->tmp2_i32, cpu_regs[R_ECX]);
            gen_helper_wrpkru(tcg_env, s->tmp2_i32, s->tmp1_i64);
            break;

        CASE_MODRM_OP(6): /* lmsw */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_WRITE_CR0);
            gen_ld_modrm(s, decode, MO_16);
            /*
             * Only the 4 lower bits of CR0 are modified.
             * PE cannot be set to zero if already set to one.
             */
            tcg_gen_ld_tl(s->T1, tcg_env, offsetof(CPUX86State, cr[0]));
            /*
             * PLAN 02a §5: "A write to such a register still updates the
             * value younger session reads see."
             */
            gen_spec_cr(s, s->T1, 0);
            tcg_gen_andi_tl(s->T0, s->T0, 0xf);
            tcg_gen_andi_tl(s->T1, s->T1, ~0xe);
            tcg_gen_or_tl(s->T0, s->T0, s->T1);
            if (CPL(s) == 0) {
                gen_helper_write_crN(tcg_env, tcg_constant_i32(0), s->T0);
                s->base.is_jmp = DISAS_EOB_NEXT;
            }
            break;

        CASE_MODRM_MEM_OP(7): /* invlpg */
            X86_FACTS_ARM();
            if (!check_cpl0(s)) {
                break;
            }
            gen_svm_check_intercept(s, SVM_EXIT_INVLPG);
            gen_lea_modrm(s, decode);
            if (CPL(s) == 0) {
                gen_helper_flush_page(tcg_env, s->A0);
                s->base.is_jmp = DISAS_EOB_NEXT;
            }
            break;

        case 0xf8: /* swapgs */
            X86_FACTS_ARM();
#ifdef TARGET_X86_64
            if (CODE64(s)) {
                if (check_cpl0(s)) {
                    tcg_gen_mov_tl(s->T0, cpu_seg_base[R_GS]);
                    tcg_gen_ld_tl(cpu_seg_base[R_GS], tcg_env,
                                  offsetof(CPUX86State, kernelgsbase));
                    tcg_gen_st_tl(s->T0, tcg_env,
                                  offsetof(CPUX86State, kernelgsbase));
                }
                break;
            }
#endif
            goto illegal_op;

        case 0xf9: /* rdtscp */
            /*
             * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
             * cases still in `translate.c`"
             */
            X86_FACTS_ARM();
            if (!(s->cpuid_ext2_features & CPUID_EXT2_RDTSCP)) {
                goto illegal_op;
            }
            gen_update_cc_op(s);
            gen_update_eip_cur(s);
            translator_io_start(&s->base);
            gen_helper_rdtsc(tcg_env);
            gen_helper_rdpid(s->T0, tcg_env);
            gen_op_mov_reg_v(s, dflag, R_ECX, s->T0);
            break;

        default:
            goto illegal_op;
        }
        break;

    case 0x11a:
        X86_FACTS_ARM();
        if (s->flags & HF_MPX_EN_MASK) {
            mod = (modrm >> 6) & 3;
            reg = ((modrm >> 3) & 7) | REX_R(s);
            if (prefixes & PREFIX_REPZ) {
                /* bndcl */
                /*
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_bndcl);
                if (reg >= 4
                    || s->aflag == MO_16) {
                    goto illegal_op;
                }
                gen_bndck(s, decode, TCG_COND_LTU, cpu_bndl[reg]);
            } else if (prefixes & PREFIX_REPNZ) {
                /* bndcu */
                /*
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_bndcu);
                if (reg >= 4
                    || s->aflag == MO_16) {
                    goto illegal_op;
                }
                TCGv_i64 notu = tcg_temp_new_i64();
                tcg_gen_not_i64(notu, cpu_bndu[reg]);
                gen_bndck(s, decode, TCG_COND_GTU, notu);
            } else if (prefixes & PREFIX_DATA) {
                /* bndmov -- from reg/mem */
                /*
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_bndmov);
                if (reg >= 4 || s->aflag == MO_16) {
                    goto illegal_op;
                }
                if (mod == 3) {
                    int reg2 = (modrm & 7) | REX_B(s);

                    /*
                     * The register form: the other bound register.
                     * PLAN 02a §1: "the emulator states, from its own decode
                     * rule, the facts that do not change between executions"
                     */
                    x86_facts_outcome(s, X86_OUT_bndmovr);
                    if (reg2 >= 4) {
                        goto illegal_op;
                    }
                    if (s->flags & HF_MPX_IU_MASK) {
                        tcg_gen_mov_i64(cpu_bndl[reg], cpu_bndl[reg2]);
                        tcg_gen_mov_i64(cpu_bndu[reg], cpu_bndu[reg2]);
                    }
                } else {
                    gen_lea_modrm(s, decode);
                    if (CODE64(s)) {
                        tcg_gen_qemu_ld_i64(cpu_bndl[reg], s->A0,
                                            s->mem_index, MO_LEUQ);
                        tcg_gen_addi_tl(s->A0, s->A0, 8);
                        tcg_gen_qemu_ld_i64(cpu_bndu[reg], s->A0,
                                            s->mem_index, MO_LEUQ);
                    } else {
                        tcg_gen_qemu_ld_i64(cpu_bndl[reg], s->A0,
                                            s->mem_index, MO_LEUL);
                        tcg_gen_addi_tl(s->A0, s->A0, 4);
                        tcg_gen_qemu_ld_i64(cpu_bndu[reg], s->A0,
                                            s->mem_index, MO_LEUL);
                    }
                    /* bnd registers are now in-use */
                    gen_set_hflag(s, HF_MPX_IU_MASK);
                }
            } else if (mod != 3) {
                /* bndldx */
                /*
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_bndldx);
                AddressParts a = decode->mem;
                if (reg >= 4
                    || s->aflag == MO_16
                    || a.base < -1) {
                    goto illegal_op;
                }
                if (a.base >= 0) {
                    tcg_gen_addi_tl(s->A0, cpu_regs[a.base], a.disp);
                } else {
                    tcg_gen_movi_tl(s->A0, 0);
                }
                gen_lea_v_seg(s, s->A0, a.def_seg, s->override);
                x86_facts_bound_table(s, &a, -1);
                if (a.index >= 0) {
                    tcg_gen_mov_tl(s->T0, cpu_regs[a.index]);
                } else {
                    tcg_gen_movi_tl(s->T0, 0);
                }
                if (CODE64(s)) {
                    gen_helper_bndldx64(cpu_bndl[reg], tcg_env, s->A0, s->T0);
                    tcg_gen_ld_i64(cpu_bndu[reg], tcg_env,
                                   offsetof(CPUX86State, mmx_t0.MMX_Q(0)));
                } else {
                    gen_helper_bndldx32(cpu_bndu[reg], tcg_env, s->A0, s->T0);
                    tcg_gen_ext32u_i64(cpu_bndl[reg], cpu_bndu[reg]);
                    tcg_gen_shri_i64(cpu_bndu[reg], cpu_bndu[reg], 32);
                }
                gen_set_hflag(s, HF_MPX_IU_MASK);
            }
        }
        break;
    case 0x11b:
        /*
         * PLAN 04 §2.1: "plus the legacy `disas_insn` opcode
         * cases still in `translate.c`"
         */
        X86_FACTS_ARM();
        if (s->flags & HF_MPX_EN_MASK) {
            mod = (modrm >> 6) & 3;
            reg = ((modrm >> 3) & 7) | REX_R(s);
            if (mod != 3 && (prefixes & PREFIX_REPZ)) {
                /* bndmk */
                /*
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_bndmk);
                if (reg >= 4
                    || s->aflag == MO_16) {
                    goto illegal_op;
                }
                AddressParts a = decode->mem;
                if (a.base >= 0) {
                    tcg_gen_extu_tl_i64(cpu_bndl[reg], cpu_regs[a.base]);
                    if (!CODE64(s)) {
                        tcg_gen_ext32u_i64(cpu_bndl[reg], cpu_bndl[reg]);
                    }
                } else if (a.base == -1) {
                    /* no base register has lower bound of 0 */
                    tcg_gen_movi_i64(cpu_bndl[reg], 0);
                } else {
                    /* rip-relative generates #ud */
                    goto illegal_op;
                }
                tcg_gen_not_tl(s->A0, gen_lea_modrm_1(s, decode->mem, false));
                if (!CODE64(s)) {
                    tcg_gen_ext32u_tl(s->A0, s->A0);
                }
                tcg_gen_extu_tl_i64(cpu_bndu[reg], s->A0);
                /* bnd registers are now in-use */
                gen_set_hflag(s, HF_MPX_IU_MASK);
                break;
            } else if (prefixes & PREFIX_REPNZ) {
                /* bndcn */
                /*
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_bndcn);
                if (reg >= 4
                    || s->aflag == MO_16) {
                    goto illegal_op;
                }
                gen_bndck(s, decode, TCG_COND_GTU, cpu_bndu[reg]);
            } else if (prefixes & PREFIX_DATA) {
                /* bndmov -- to reg/mem */
                /*
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_bndmov);
                if (reg >= 4 || s->aflag == MO_16) {
                    goto illegal_op;
                }
                if (mod == 3) {
                    int reg2 = (modrm & 7) | REX_B(s);

                    /*
                     * The register form: the other bound register.
                     * PLAN 02a §1: "the emulator states, from its own decode
                     * rule, the facts that do not change between executions"
                     */
                    x86_facts_outcome(s, X86_OUT_bndmovr);
                    if (reg2 >= 4) {
                        goto illegal_op;
                    }
                    if (s->flags & HF_MPX_IU_MASK) {
                        tcg_gen_mov_i64(cpu_bndl[reg2], cpu_bndl[reg]);
                        tcg_gen_mov_i64(cpu_bndu[reg2], cpu_bndu[reg]);
                    }
                } else {
                    gen_lea_modrm(s, decode);
                    if (CODE64(s)) {
                        tcg_gen_qemu_st_i64(cpu_bndl[reg], s->A0,
                                            s->mem_index, MO_LEUQ);
                        tcg_gen_addi_tl(s->A0, s->A0, 8);
                        tcg_gen_qemu_st_i64(cpu_bndu[reg], s->A0,
                                            s->mem_index, MO_LEUQ);
                    } else {
                        tcg_gen_qemu_st_i64(cpu_bndl[reg], s->A0,
                                            s->mem_index, MO_LEUL);
                        tcg_gen_addi_tl(s->A0, s->A0, 4);
                        tcg_gen_qemu_st_i64(cpu_bndu[reg], s->A0,
                                            s->mem_index, MO_LEUL);
                    }
                }
            } else if (mod != 3) {
                /* bndstx */
                /*
                 * PLAN 02a §1: "the emulator states, from its own decode rule,
                 * the facts that do not change between executions"
                 */
                x86_facts_outcome(s, X86_OUT_bndstx);
                AddressParts a = decode->mem;
                if (reg >= 4
                    || s->aflag == MO_16
                    || a.base < -1) {
                    goto illegal_op;
                }
                if (a.base >= 0) {
                    tcg_gen_addi_tl(s->A0, cpu_regs[a.base], a.disp);
                } else {
                    tcg_gen_movi_tl(s->A0, 0);
                }
                gen_lea_v_seg(s, s->A0, a.def_seg, s->override);
                x86_facts_bound_table(s, &a, reg);
                if (a.index >= 0) {
                    tcg_gen_mov_tl(s->T0, cpu_regs[a.index]);
                } else {
                    tcg_gen_movi_tl(s->T0, 0);
                }
                if (CODE64(s)) {
                    gen_helper_bndstx64(tcg_env, s->A0, s->T0,
                                        cpu_bndl[reg], cpu_bndu[reg]);
                } else {
                    gen_helper_bndstx32(tcg_env, s->A0, s->T0,
                                        cpu_bndl[reg], cpu_bndu[reg]);
                }
            }
        }
        break;
    default:
        g_assert_not_reached();
    }
    return;
 illegal_op:
    gen_illegal_opcode(s);
    return;
}

#include "decode-new.c.inc"

/*
 * The readers of the registers env keeps at no one place: the flags, which
 * the emulator keeps lazily; the x87 control word; and by its number the x87
 * status word, which has the stack top in it, and above it the tag word as
 * FXSAVE stores it, a bit to a register; a descriptor-table register, its
 * limit and then its base, and the two bound-configuration registers.
 * And of the one it keeps in a form of its own: the direction flag, which
 * env holds as a string instruction's step, 1 or -1, and whose value is the
 * architecture's bit.
 * PLAN 04 §2.2: "the read goes through `cpu_compute_eflags`"
 * PLAN 03 §0: "No interface mentions a translation block, a TLB, a cflag or
 * a host address; it answers in the architecture's terms."
 * The resume flag is none of the flags' value.  The completion of any
 * instruction clears it, which no instruction states; and the emulator sets
 * it between the iterations of a repeated string instruction, where a
 * machine sets it only in the image an interrupt taken there saves.
 * PLAN 02 §9.4: "wherever its registers change with no instruction to show
 * it"
 */
static void x86_read_flags(CPUX86State *env, uint16_t id, uint8_t *buf)
{
    stq_le_p(buf, cpu_compute_eflags(env) & ~(uint64_t)RF_MASK);
}

static void x86_read_fpuc(CPUX86State *env, uint16_t id, uint8_t *buf)
{
    stw_le_p(buf, env->fpuc);
}

/*
 * A segment register whole, the part a program sees and the part it does
 * not: the base, the limit, the selector, and the attributes as VMX and LAR
 * lay them out.
 * PLAN 04 §2.2: "`dst_values[i]` = the current value of `facts->dst[i]`"
 */
static void x86_read_segment(const SegmentCache *seg, uint8_t *buf)
{
    stq_le_p(buf, seg->base);
    stl_le_p(buf + 8, seg->limit);
    stw_le_p(buf + 12, seg->selector);
    stw_le_p(buf + 14, (seg->flags >> 8) & 0xf0ff);
}

static void x86_read_seg(CPUX86State *env, uint16_t id, uint8_t *buf)
{
    x86_read_segment(&env->segs[id - X86_SYS_SEG], buf);
}

/*
 * PLAN 02a §5: "A write to such a register still updates the value younger
 * session reads see."
 * CR0, CR3 or CR4: the register, or what a wrong-path session wrote beside
 * it, which is the value its instruction left.
 */
static void x86_read_cr(CPUX86State *env, uint16_t id, uint8_t *buf)
{
    int reg = id - X86_SYS_CR;
    int which = reg == 0 ? X86_SPEC_CR0 : reg == 3 ? X86_SPEC_CR3
                                                   : X86_SPEC_CR4;

    stn_le_p(buf, sizeof(target_ulong),
             x86_spec_read(env, which, env->cr[reg]));
}

static void x86_read_sys(CPUX86State *env, uint16_t id, uint8_t *buf)
{
    const SegmentCache *table = id == X86_SYS_GDTR ? &env->gdt : &env->idt;

    switch (id) {
    case X86_SYS_DF:
        stl_le_p(buf, env->df < 0);
        break;
    case X86_SYS_FPUS:
        stl_le_p(buf, (env->fpus & ~0x3800) | (env->fpstt & 7) << 11);
        for (int i = 0; i < 8; i++) {
            buf[2] |= !env->fptags[i] << i;
        }
        break;
    case X86_SYS_BNDCS:
        stq_le_p(buf, env->bndcs_regs.cfgu);
        stq_le_p(buf + 8, env->bndcs_regs.sts);
        break;
    default:
        stw_le_p(buf, table->limit);
        stq_le_p(buf + 2, table->base);
        break;
    }
}

/*
 * The processor's registers that no thread's file has: the debug registers,
 * the task priority (CR8), XCR0, the local descriptor table's and the
 * task's, the kernel's GS base, and the model-specific register WRMSR
 * wrote, which holds what EDX:EAX gave it.  Those a world switch loads
 * several of have no one value.
 * PLAN 04 §2.2: "`dst_values[i]` = the current value of `facts->dst[i]`"
 */
static void x86_read_numbered(CPUX86State *env, uint16_t id, uint8_t *buf)
{
    uint64_t value;

    switch (id) {
    case X86_SYS_LDTR:
        x86_read_segment(&env->ldt, buf);
        return;
    case X86_SYS_TR:
        x86_read_segment(&env->tr, buf);
        return;
#ifndef CONFIG_USER_ONLY
    case X86_SYS_CR + 8:
        value = helper_read_cr8(env);
        break;
#endif
#ifdef TARGET_X86_64
    case X86_SYS_KERNELGSBASE:
        value = env->kernelgsbase;
        break;
#endif
    case X86_SYS_XCR0:
        value = env->xcr0;
        break;
    case X86_SYS_MSR:
        value = deposit64((uint32_t)env->regs[R_EAX], 32, 32,
                          env->regs[R_EDX]);
        break;
    default:
        value = env->dr[id - X86_SYS_DR];
        break;
    }
    stq_le_p(buf, value);
}

static bool x86_has_numbered(CPUX86State *env, uint16_t id)
{
    return id != X86_SYS_MSRS;
}

/*
 * The registers an extension brings, which a processor without it has not:
 * the register of the protection keys, and MPX's bound registers with their
 * configuration and status.  A vector register is thirty-two bytes with AVX
 * and the sixteen of an XMM register without.
 * PLAN 02a §10: "Report a value it did not observe as if it had (01
 * §4.7): an absent value is reported absent."
 */
static uint16_t x86_bytes_sys(CPUX86State *env, uint16_t id)
{
    bool has = id == X86_SYS_PKRU
               ? env->features[FEAT_7_0_ECX] & CPUID_7_0_ECX_PKU
               : env->features[FEAT_7_0_EBX] & CPUID_7_0_EBX_MPX;

    return has ? INSN_FACTS_REG_WHOLE : 0;
}

static uint16_t x86_bytes_vec(CPUX86State *env, uint16_t id)
{
    return env->features[FEAT_1_ECX] & CPUID_EXT_AVX ? 32 : 16;
}

/*
 * The declared register file: the registers the ops show at a place in env.
 * The x87 registers are declared by their 80 bits, the vector registers by
 * their 256, a segment register from its base on, where env has the limit
 * and the attributes follow; the flags, which the emulator keeps lazily,
 * have no place here, and the registers only helpers touch are stated with
 * their size and read by number.
 * PLAN 04 §2.1: "called once at target init for every architectural register
 * the target keeps in `env`"
 */
static void x86_insn_facts_regfile(void)
{
    for (int i = 0; i < CPU_NB_REGS; i++) {
        insn_facts_regfile_role(offsetof(CPUX86State, regs[i]), REG_ROLE_GPR,
                                i, sizeof(target_ulong));
        insn_facts_regfile_role(ZMM_OFFSET(i), REG_ROLE_VEC, i, 32);
        insn_facts_regfile_model(REG_ROLE_VEC, i, x86_bytes_vec);
    }
    for (int i = 0; i < 8; i++) {
        insn_facts_regfile_role(offsetof(CPUX86State, fpregs[i]), REG_ROLE_FPR,
                                i, 10);
    }
    for (int i = 0; i < ARRAY_SIZE(((CPUX86State *)0)->cr); i++) {
        /* no processor has a CR1: env keeps a place for the number */
        if (i != 1) {
            insn_facts_regfile_role(offsetof(CPUX86State, cr[i]),
                                    REG_ROLE_SYS, X86_SYS_CR + i,
                                    sizeof(target_ulong));
        }
        /*
         * PLAN 02a §5: "A write to such a register still updates the value
         * younger session reads see."
         */
        if (i == 0 || i == 3 || i == 4) {
            insn_facts_regfile_reader(REG_ROLE_SYS, X86_SYS_CR + i,
                                      sizeof(target_ulong), x86_read_cr);
        }
    }
    for (int i = 0; i < 6; i++) {
        insn_facts_regfile_role(offsetof(CPUX86State, segs[i].base),
                                REG_ROLE_SYS, X86_SYS_SEG + i,
                                X86_SEG_BYTES);
        insn_facts_regfile_reader(REG_ROLE_SYS, X86_SYS_SEG + i,
                                  X86_SEG_BYTES, x86_read_seg);
    }
    for (int i = 0; i < 4; i++) {
        insn_facts_regfile_role(offsetof(CPUX86State, bnd_regs[i]),
                                REG_ROLE_SYS, X86_SYS_BND + i, 16);
        insn_facts_regfile_model(REG_ROLE_SYS, X86_SYS_BND + i,
                                 x86_bytes_sys);
    }
    insn_facts_regfile_role(offsetof(CPUX86State, eip), REG_ROLE_PC,
                            INSN_FACTS_REG_pc, sizeof(target_ulong));
    insn_facts_regfile_role(offsetof(CPUX86State, df), REG_ROLE_SYS,
                            X86_SYS_DF, 4);
    insn_facts_regfile_role(offsetof(CPUX86State, mxcsr), REG_ROLE_FPCTRL,
                            X86_FPCTRL_MXCSR, 4);
    /* each with the width its statements give it */
    insn_facts_regfile_reader(REG_ROLE_FLAGS, INSN_FACTS_REG_eflags, 8,
                              x86_read_flags);
    insn_facts_regfile_reader(REG_ROLE_FPCTRL, X86_FPCTRL_FPUC, 2,
                              x86_read_fpuc);
    insn_facts_regfile_reader(REG_ROLE_SYS, X86_SYS_FPUS, 4, x86_read_sys);
    insn_facts_regfile_reader(REG_ROLE_SYS, X86_SYS_BNDCS, 16, x86_read_sys);
    insn_facts_regfile_model(REG_ROLE_SYS, X86_SYS_BNDCS, x86_bytes_sys);
    insn_facts_regfile_reader(REG_ROLE_SYS, X86_SYS_GDTR, 10, x86_read_sys);
    insn_facts_regfile_reader(REG_ROLE_SYS, X86_SYS_IDTR, 10, x86_read_sys);
    /* at its place above, where the ops meet it; its value is the bit */
    insn_facts_regfile_reader(REG_ROLE_SYS, X86_SYS_DF, 4, x86_read_sys);
    insn_facts_regfile_role(offsetof(CPUX86State, pkru), REG_ROLE_SYS,
                            X86_SYS_PKRU, 4);
    insn_facts_regfile_model(REG_ROLE_SYS, X86_SYS_PKRU, x86_bytes_sys);
    insn_facts_regfile_numbered(REG_ROLE_SYS, x86_read_numbered,
                                x86_has_numbered);
}

void tcg_x86_init(void)
{
    static const char reg_names[CPU_NB_REGS][4] = {
#ifdef TARGET_X86_64
        [R_EAX] = "rax",
        [R_EBX] = "rbx",
        [R_ECX] = "rcx",
        [R_EDX] = "rdx",
        [R_ESI] = "rsi",
        [R_EDI] = "rdi",
        [R_EBP] = "rbp",
        [R_ESP] = "rsp",
        [8]  = "r8",
        [9]  = "r9",
        [10] = "r10",
        [11] = "r11",
        [12] = "r12",
        [13] = "r13",
        [14] = "r14",
        [15] = "r15",
#else
        [R_EAX] = "eax",
        [R_EBX] = "ebx",
        [R_ECX] = "ecx",
        [R_EDX] = "edx",
        [R_ESI] = "esi",
        [R_EDI] = "edi",
        [R_EBP] = "ebp",
        [R_ESP] = "esp",
#endif
    };
    static const char eip_name[] = {
#ifdef TARGET_X86_64
        "rip"
#else
        "eip"
#endif
    };
    static const char seg_base_names[6][8] = {
        [R_CS] = "cs_base",
        [R_DS] = "ds_base",
        [R_ES] = "es_base",
        [R_FS] = "fs_base",
        [R_GS] = "gs_base",
        [R_SS] = "ss_base",
    };
    static const char bnd_regl_names[4][8] = {
        "bnd0_lb", "bnd1_lb", "bnd2_lb", "bnd3_lb"
    };
    static const char bnd_regu_names[4][8] = {
        "bnd0_ub", "bnd1_ub", "bnd2_ub", "bnd3_ub"
    };
    int i;

    cpu_cc_op = tcg_global_mem_new_i32(tcg_env,
                                       offsetof(CPUX86State, cc_op), "cc_op");
    cpu_cc_dst = tcg_global_mem_new(tcg_env, offsetof(CPUX86State, cc_dst),
                                    "cc_dst");
    cpu_cc_src = tcg_global_mem_new(tcg_env, offsetof(CPUX86State, cc_src),
                                    "cc_src");
    cpu_cc_src2 = tcg_global_mem_new(tcg_env, offsetof(CPUX86State, cc_src2),
                                     "cc_src2");
    cpu_eip = tcg_global_mem_new(tcg_env, offsetof(CPUX86State, eip), eip_name);

    for (i = 0; i < CPU_NB_REGS; ++i) {
        cpu_regs[i] = tcg_global_mem_new(tcg_env,
                                         offsetof(CPUX86State, regs[i]),
                                         reg_names[i]);
    }

    for (i = 0; i < 6; ++i) {
        cpu_seg_base[i]
            = tcg_global_mem_new(tcg_env,
                                 offsetof(CPUX86State, segs[i].base),
                                 seg_base_names[i]);
    }

    for (i = 0; i < 4; ++i) {
        cpu_bndl[i]
            = tcg_global_mem_new_i64(tcg_env,
                                     offsetof(CPUX86State, bnd_regs[i].lb),
                                     bnd_regl_names[i]);
        cpu_bndu[i]
            = tcg_global_mem_new_i64(tcg_env,
                                     offsetof(CPUX86State, bnd_regs[i].ub),
                                     bnd_regu_names[i]);
    }
    /*
     * PLAN 04 §2.1: "called once at target init for every architectural
     * register the target keeps in `env`"
     */
    x86_insn_facts_regfile();
}

static void i386_tr_init_disas_context(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *dc = container_of(dcbase, DisasContext, base);
    CPUX86State *env = cpu_env(cpu);
    uint32_t flags = dc->base.tb->flags;
    uint32_t cflags = tb_cflags(dc->base.tb);
    int cpl = (flags >> HF_CPL_SHIFT) & 3;
    int iopl = (flags >> IOPL_SHIFT) & 3;

    dc->cs_base = dc->base.tb->cs_base;
    dc->pc_save = dc->base.pc_next;
    dc->flags = flags;
#ifndef CONFIG_USER_ONLY
    dc->cpl = cpl;
    dc->iopl = iopl;
#endif

    /* We make some simplifying assumptions; validate they're correct. */
    g_assert(PE(dc) == ((flags & HF_PE_MASK) != 0));
    g_assert(CPL(dc) == cpl);
    g_assert(IOPL(dc) == iopl);
    g_assert(VM86(dc) == ((flags & HF_VM_MASK) != 0));
    g_assert(CODE32(dc) == ((flags & HF_CS32_MASK) != 0));
    g_assert(CODE64(dc) == ((flags & HF_CS64_MASK) != 0));
    g_assert(SS32(dc) == ((flags & HF_SS32_MASK) != 0));
    g_assert(LMA(dc) == ((flags & HF_LMA_MASK) != 0));
    g_assert(ADDSEG(dc) == ((flags & HF_ADDSEG_MASK) != 0));
    g_assert(SVME(dc) == ((flags & HF_SVME_MASK) != 0));
    g_assert(GUEST(dc) == ((flags & HF_GUEST_MASK) != 0));

    dc->cc_op = CC_OP_DYNAMIC;
    dc->cc_op_dirty = false;
    /* select memory access functions */
    dc->mem_index = cpu_mmu_index(cpu, false);
    dc->cpuid_features = env->features[FEAT_1_EDX];
    dc->cpuid_ext_features = env->features[FEAT_1_ECX];
    dc->cpuid_ext2_features = env->features[FEAT_8000_0001_EDX];
    dc->cpuid_ext3_features = env->features[FEAT_8000_0001_ECX];
    dc->cpuid_7_0_ebx_features = env->features[FEAT_7_0_EBX];
    dc->cpuid_7_0_ecx_features = env->features[FEAT_7_0_ECX];
    dc->cpuid_7_1_eax_features = env->features[FEAT_7_1_EAX];
    dc->cpuid_xsave_features = env->features[FEAT_XSAVE];
    dc->jmp_opt = !((cflags & CF_NO_GOTO_TB) ||
                    (flags & (HF_RF_MASK | HF_TF_MASK | HF_INHIBIT_IRQ_MASK)));

    dc->T0 = tcg_temp_new();
    dc->T1 = tcg_temp_new();
    dc->A0 = tcg_temp_new();

    dc->tmp0 = tcg_temp_new();
    dc->tmp1_i64 = tcg_temp_new_i64();
    dc->tmp2_i32 = tcg_temp_new_i32();
    dc->tmp3_i32 = tcg_temp_new_i32();
    dc->tmp4 = tcg_temp_new();
    dc->cc_srcT = tcg_temp_new();
}

static void i386_tr_tb_start(DisasContextBase *db, CPUState *cpu)
{
}

static void i386_tr_insn_start(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *dc = container_of(dcbase, DisasContext, base);
    target_ulong pc_arg = dc->base.pc_next;

    dc->prev_insn_start = dc->base.insn_start;
    dc->prev_insn_end = tcg_last_op();
    if (tb_cflags(dcbase->tb) & CF_PCREL) {
        pc_arg &= ~TARGET_PAGE_MASK;
    }
    tcg_gen_insn_start(pc_arg, dc->cc_op);
}

/*
 * PLAN 04 §2.2: "the instruction whose translation ends the block"
 * Under a plugin its exit is emitted with it, before the instruction ends.
 */
static void i386_tr_tb_stop(DisasContextBase *dcbase, CPUState *cpu);

static void i386_tr_translate_insn(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *dc = container_of(dcbase, DisasContext, base);
    bool orig_cc_op_dirty = dc->cc_op_dirty;
    CCOp orig_cc_op = dc->cc_op;
    target_ulong orig_pc_save = dc->pc_save;

#ifdef TARGET_VSYSCALL_PAGE
    /*
     * Detect entry into the vsyscall page and invoke the syscall.
     */
    if ((dc->base.pc_next & TARGET_PAGE_MASK) == TARGET_VSYSCALL_PAGE) {
        /*
         * PLAN 02 §3.1: "An **instruction-fetch fault** inside a block has
         * no instruction"
         * The page has no memory behind it, and nothing is fetched from
         * it: the OS answers the fetch.  Under a plugin there is therefore
         * no instruction here to state, whose bytes would be read where
         * there are none, and the exception leaves the translation as a
         * fetch fault does.  The page is entered by a branch alone, so
         * this is a block's first instruction and nothing before it is
         * owed its execution.
         */
        insn_facts_no_fetch(dc->base.num_insns - 1);
        if (dc->base.plugin_enabled) {
            assert(dc->base.num_insns == 1);
            raise_exception(cpu_env(cpu), EXCP_VSYSCALL);
        }
        gen_exception(dc, EXCP_VSYSCALL);
        dc->base.pc_next = dc->pc + 1;
        return;
    }
#endif

    switch (sigsetjmp(dc->jmpbuf, 0)) {
    case 0:
        disas_insn(dc, cpu);
        break;
    case 1:
        gen_exception_gpf(dc);
        break;
    case 2:
        /* Restore state that may affect the next instruction. */
        dc->pc = dc->base.pc_next;
        assert(dc->cc_op_dirty == orig_cc_op_dirty);
        assert(dc->cc_op == orig_cc_op);
        assert(dc->pc_save == orig_pc_save);
        dc->base.num_insns--;
        tcg_remove_ops_after(dc->prev_insn_end);
        dc->base.insn_start = dc->prev_insn_start;
        dc->base.is_jmp = DISAS_TOO_MANY;
        return;
    default:
        g_assert_not_reached();
    }

    /*
     * Instruction decoding completed (possibly with #GP if the
     * 15-byte boundary was exceeded).
     */
    dc->base.pc_next = dc->pc;
    if (dc->base.is_jmp == DISAS_NEXT) {
        /*
         * PLAN 04 §2.2: "is materialised first: the translator emits
         * `gen_update_cc_op` at every instruction boundary while a plugin is
         * loaded"
         * An instruction that ends its block does it at its exit.
         */
        if (dc->base.plugin_enabled) {
            gen_update_cc_op(dc);
        }
        if (dc->flags & (HF_TF_MASK | HF_INHIBIT_IRQ_MASK)) {
            /*
             * If single step mode, we generate only one instruction and
             * generate an exception.
             * If irq were inhibited with HF_INHIBIT_IRQ_MASK, we clear
             * the flag and abort the translation to give the irqs a
             * chance to happen.
             */
            dc->base.is_jmp = DISAS_EOB_NEXT;
        } else if (!translator_is_same_page(&dc->base, dc->base.pc_next)) {
            dc->base.is_jmp = DISAS_TOO_MANY;
        }
    } else if (dc->base.plugin_enabled && dc->base.is_jmp != DISAS_NORETURN) {
        /*
         * PLAN 04 §2.2: "the instruction whose translation ends the block"
         * An instruction that leaves its exit to the end of the translation
         * (an indirect jump, call or return, a far transfer, an exception
         * return) has it emitted here, inside the instruction: the delivery
         * made at the exit is then this instruction's, with where it went,
         * and the one at its end finds nothing left to deliver.
         */
        i386_tr_tb_stop(dcbase, cpu);
        dc->base.is_jmp = DISAS_NORETURN;
    }
}

static void i386_tr_tb_stop(DisasContextBase *dcbase, CPUState *cpu)
{
    DisasContext *dc = container_of(dcbase, DisasContext, base);

    switch (dc->base.is_jmp) {
    case DISAS_NORETURN:
        /*
         * Most instructions should not use DISAS_NORETURN, as that suppresses
         * the handling of hflags normally done by gen_eob().  We can
         * get here:
         * - for exception and interrupts
         * - for jump optimization (which is disabled by INHIBIT_IRQ/RF/TF)
         * - for VMRUN because RF/TF handling for the host is done after vmexit,
         *   and INHIBIT_IRQ is loaded from the VMCB
         * - for HLT/PAUSE/MWAIT to exit the main loop with specific EXCP_* values;
         *   the helpers handle themselves the tasks normally done by gen_eob().
         */
        break;
    case DISAS_TOO_MANY:
        gen_update_cc_op(dc);
        gen_jmp_rel_csize(dc, 0, 0);
        break;
    case DISAS_EOB_NEXT:
    case DISAS_EOB_INHIBIT_IRQ:
        assert(dc->base.pc_next == dc->pc);
        gen_update_eip_cur(dc);
        /* fall through */
    case DISAS_EOB_ONLY:
    case DISAS_EOB_RECHECK_TF:
    case DISAS_JUMP:
        gen_eob(dc, dc->base.is_jmp);
        break;
    default:
        g_assert_not_reached();
    }
}

static const TranslatorOps i386_tr_ops = {
    .init_disas_context = i386_tr_init_disas_context,
    .tb_start           = i386_tr_tb_start,
    .insn_start         = i386_tr_insn_start,
    .translate_insn     = i386_tr_translate_insn,
    .tb_stop            = i386_tr_tb_stop,
};

void x86_translate_code(CPUState *cpu, TranslationBlock *tb,
                        int *max_insns, vaddr pc, void *host_pc)
{
    DisasContext dc;

    translator_loop(cpu, tb, max_insns, pc, host_pc, &i386_tr_ops, &dc.base);
}
