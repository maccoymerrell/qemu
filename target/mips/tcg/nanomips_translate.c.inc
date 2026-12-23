/*
 *  MIPS emulation for QEMU - nanoMIPS translation routines
 *
 *  Copyright (c) 2004-2005 Jocelyn Mayer
 *  Copyright (c) 2006 Marius Groeger (FPU operations)
 *  Copyright (c) 2006 Thiemo Seufer (MIPS32R2 support)
 *  Copyright (c) 2009 CodeSourcery (MIPS16 and microMIPS support)
 *  Copyright (c) 2012 Jia Liu & Dongxue Zhang (MIPS ASE DSP support)
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

/* MAJOR, P16, and P32 pools opcodes */
enum {
    NM_P_ADDIU      = 0x00,
    NM_ADDIUPC      = 0x01,
    NM_MOVE_BALC    = 0x02,
    NM_P16_MV       = 0x04,
    NM_LW16         = 0x05,
    NM_BC16         = 0x06,
    NM_P16_SR       = 0x07,

    NM_POOL32A      = 0x08,
    NM_P_BAL        = 0x0a,
    NM_P16_SHIFT    = 0x0c,
    NM_LWSP16       = 0x0d,
    NM_BALC16       = 0x0e,
    NM_P16_4X4      = 0x0f,

    NM_P_GP_W       = 0x10,
    NM_P_GP_BH      = 0x11,
    NM_P_J          = 0x12,
    NM_P16C         = 0x14,
    NM_LWGP16       = 0x15,
    NM_P16_LB       = 0x17,

    NM_P48I         = 0x18,
    NM_P16_A1       = 0x1c,
    NM_LW4X4        = 0x1d,
    NM_P16_LH       = 0x1f,

    NM_P_U12        = 0x20,
    NM_P_LS_U12     = 0x21,
    NM_P_BR1        = 0x22,
    NM_P16_A2       = 0x24,
    NM_SW16         = 0x25,
    NM_BEQZC16      = 0x26,

    NM_POOL32F      = 0x28,
    NM_P_LS_S9      = 0x29,
    NM_P_BR2        = 0x2a,

    NM_P16_ADDU     = 0x2c,
    NM_SWSP16       = 0x2d,
    NM_BNEZC16      = 0x2e,
    NM_MOVEP        = 0x2f,

    NM_POOL32S      = 0x30,
    NM_P_BRI        = 0x32,
    NM_LI16         = 0x34,
    NM_SWGP16       = 0x35,
    NM_P16_BR       = 0x36,

    NM_P_LUI        = 0x38,
    NM_ANDI16       = 0x3c,
    NM_SW4X4        = 0x3d,
    NM_MOVEPREV     = 0x3f,
};

/* POOL32A instruction pool */
enum {
    NM_POOL32A0    = 0x00,
    NM_SPECIAL2    = 0x01,
    NM_COP2_1      = 0x02,
    NM_UDI         = 0x03,
    NM_POOL32A5    = 0x05,
    NM_POOL32A7    = 0x07,
};

/* P.GP.W instruction pool */
enum {
    NM_ADDIUGP_W = 0x00,
    NM_LWGP      = 0x02,
    NM_SWGP      = 0x03,
};

/* P48I instruction pool */
enum {
    NM_LI48        = 0x00,
    NM_ADDIU48     = 0x01,
    NM_ADDIUGP48   = 0x02,
    NM_ADDIUPC48   = 0x03,
    NM_LWPC48      = 0x0b,
    NM_SWPC48      = 0x0f,
};

/* P.U12 instruction pool */
enum {
    NM_ORI      = 0x00,
    NM_XORI     = 0x01,
    NM_ANDI     = 0x02,
    NM_P_SR     = 0x03,
    NM_SLTI     = 0x04,
    NM_SLTIU    = 0x05,
    NM_SEQI     = 0x06,
    NM_ADDIUNEG = 0x08,
    NM_P_SHIFT  = 0x0c,
    NM_P_ROTX   = 0x0d,
    NM_P_INS    = 0x0e,
    NM_P_EXT    = 0x0f,
};

/* POOL32F instruction pool */
enum {
    NM_POOL32F_0   = 0x00,
    NM_POOL32F_3   = 0x03,
    NM_POOL32F_5   = 0x05,
};

/* POOL32S instruction pool */
enum {
    NM_POOL32S_0   = 0x00,
    NM_POOL32S_4   = 0x04,
};

/* P.LUI instruction pool */
enum {
    NM_LUI      = 0x00,
    NM_ALUIPC   = 0x01,
};

/* P.GP.BH instruction pool */
enum {
    NM_LBGP      = 0x00,
    NM_SBGP      = 0x01,
    NM_LBUGP     = 0x02,
    NM_ADDIUGP_B = 0x03,
    NM_P_GP_LH   = 0x04,
    NM_P_GP_SH   = 0x05,
    NM_P_GP_CP1  = 0x06,
};

/* P.LS.U12 instruction pool */
enum {
    NM_LB        = 0x00,
    NM_SB        = 0x01,
    NM_LBU       = 0x02,
    NM_P_PREFU12 = 0x03,
    NM_LH        = 0x04,
    NM_SH        = 0x05,
    NM_LHU       = 0x06,
    NM_LWU       = 0x07,
    NM_LW        = 0x08,
    NM_SW        = 0x09,
    NM_LWC1      = 0x0a,
    NM_SWC1      = 0x0b,
    NM_LDC1      = 0x0e,
    NM_SDC1      = 0x0f,
};

/* P.LS.S9 instruction pool */
enum {
    NM_P_LS_S0         = 0x00,
    NM_P_LS_S1         = 0x01,
    NM_P_LS_E0         = 0x02,
    NM_P_LS_WM         = 0x04,
    NM_P_LS_UAWM       = 0x05,
};

/* P.BAL instruction pool */
enum {
    NM_BC       = 0x00,
    NM_BALC     = 0x01,
};

/* P.J instruction pool */
enum {
    NM_JALRC    = 0x00,
    NM_JALRC_HB = 0x01,
    NM_P_BALRSC = 0x08,
};

/* P.BR1 instruction pool */
enum {
    NM_BEQC     = 0x00,
    NM_P_BR3A   = 0x01,
    NM_BGEC     = 0x02,
    NM_BGEUC    = 0x03,
};

/* P.BR2 instruction pool */
enum {
    NM_BNEC     = 0x00,
    NM_BLTC     = 0x02,
    NM_BLTUC    = 0x03,
};

/* P.BRI instruction pool */
enum {
    NM_BEQIC    = 0x00,
    NM_BBEQZC   = 0x01,
    NM_BGEIC    = 0x02,
    NM_BGEIUC   = 0x03,
    NM_BNEIC    = 0x04,
    NM_BBNEZC   = 0x05,
    NM_BLTIC    = 0x06,
    NM_BLTIUC   = 0x07,
};

/* P16.SHIFT instruction pool */
enum {
    NM_SLL16    = 0x00,
    NM_SRL16    = 0x01,
};

/* POOL16C instruction pool */
enum {
    NM_POOL16C_0  = 0x00,
    NM_LWXS16     = 0x01,
};

/* P16.A1 instruction pool */
enum {
    NM_ADDIUR1SP = 0x01,
};

/* P16.A2 instruction pool */
enum {
    NM_ADDIUR2  = 0x00,
    NM_P_ADDIURS5  = 0x01,
};

/* P16.ADDU instruction pool */
enum {
    NM_ADDU16     = 0x00,
    NM_SUBU16     = 0x01,
};

/* P16.SR instruction pool */
enum {
    NM_SAVE16        = 0x00,
    NM_RESTORE_JRC16 = 0x01,
};

/* P16.4X4 instruction pool */
enum {
    NM_ADDU4X4      = 0x00,
    NM_MUL4X4       = 0x01,
};

/* P16.LB instruction pool */
enum {
    NM_LB16       = 0x00,
    NM_SB16       = 0x01,
    NM_LBU16      = 0x02,
};

/* P16.LH  instruction pool */
enum {
    NM_LH16     = 0x00,
    NM_SH16     = 0x01,
    NM_LHU16    = 0x02,
};

/* P.RI instruction pool */
enum {
    NM_SIGRIE       = 0x00,
    NM_P_SYSCALL    = 0x01,
    NM_BREAK        = 0x02,
    NM_SDBBP        = 0x03,
};

/* POOL32A0 instruction pool */
enum {
    NM_P_TRAP   = 0x00,
    NM_SEB      = 0x01,
    NM_SLLV     = 0x02,
    NM_MUL      = 0x03,
    NM_MFC0     = 0x06,
    NM_MFHC0    = 0x07,
    NM_SEH      = 0x09,
    NM_SRLV     = 0x0a,
    NM_MUH      = 0x0b,
    NM_MTC0     = 0x0e,
    NM_MTHC0    = 0x0f,
    NM_SRAV     = 0x12,
    NM_MULU     = 0x13,
    NM_ROTRV    = 0x1a,
    NM_MUHU     = 0x1b,
    NM_ADD      = 0x22,
    NM_DIV      = 0x23,
    NM_ADDU     = 0x2a,
    NM_MOD      = 0x2b,
    NM_SUB      = 0x32,
    NM_DIVU     = 0x33,
    NM_RDHWR    = 0x38,
    NM_SUBU     = 0x3a,
    NM_MODU     = 0x3b,
    NM_P_CMOVE  = 0x42,
    NM_FORK     = 0x45,
    NM_MFTR     = 0x46,
    NM_MFHTR    = 0x47,
    NM_AND      = 0x4a,
    NM_YIELD    = 0x4d,
    NM_MTTR     = 0x4e,
    NM_MTHTR    = 0x4f,
    NM_OR       = 0x52,
    NM_D_E_MT_VPE = 0x56,
    NM_NOR      = 0x5a,
    NM_XOR      = 0x62,
    NM_SLT      = 0x6a,
    NM_P_SLTU   = 0x72,
    NM_SOV      = 0x7a,
};

/* CRC32 instruction pool */
enum {
    NM_CRC32B   = 0x00,
    NM_CRC32H   = 0x01,
    NM_CRC32W   = 0x02,
    NM_CRC32CB  = 0x04,
    NM_CRC32CH  = 0x05,
    NM_CRC32CW  = 0x06,
};

/* POOL32A5 instruction pool */
enum {
    NM_CMP_EQ_PH        = 0x00,
    NM_CMP_LT_PH        = 0x08,
    NM_CMP_LE_PH        = 0x10,
    NM_CMPGU_EQ_QB      = 0x18,
    NM_CMPGU_LT_QB      = 0x20,
    NM_CMPGU_LE_QB      = 0x28,
    NM_CMPGDU_EQ_QB     = 0x30,
    NM_CMPGDU_LT_QB     = 0x38,
    NM_CMPGDU_LE_QB     = 0x40,
    NM_CMPU_EQ_QB       = 0x48,
    NM_CMPU_LT_QB       = 0x50,
    NM_CMPU_LE_QB       = 0x58,
    NM_ADDQ_S_W         = 0x60,
    NM_SUBQ_S_W         = 0x68,
    NM_ADDSC            = 0x70,
    NM_ADDWC            = 0x78,

    NM_ADDQ_S_PH   = 0x01,
    NM_ADDQH_R_PH  = 0x09,
    NM_ADDQH_R_W   = 0x11,
    NM_ADDU_S_QB   = 0x19,
    NM_ADDU_S_PH   = 0x21,
    NM_ADDUH_R_QB  = 0x29,
    NM_SHRAV_R_PH  = 0x31,
    NM_SHRAV_R_QB  = 0x39,
    NM_SUBQ_S_PH   = 0x41,
    NM_SUBQH_R_PH  = 0x49,
    NM_SUBQH_R_W   = 0x51,
    NM_SUBU_S_QB   = 0x59,
    NM_SUBU_S_PH   = 0x61,
    NM_SUBUH_R_QB  = 0x69,
    NM_SHLLV_S_PH  = 0x71,
    NM_PRECR_SRA_R_PH_W = 0x79,

    NM_MULEU_S_PH_QBL   = 0x12,
    NM_MULEU_S_PH_QBR   = 0x1a,
    NM_MULQ_RS_PH       = 0x22,
    NM_MULQ_S_PH        = 0x2a,
    NM_MULQ_RS_W        = 0x32,
    NM_MULQ_S_W         = 0x3a,
    NM_APPEND           = 0x42,
    NM_MODSUB           = 0x52,
    NM_SHRAV_R_W        = 0x5a,
    NM_SHRLV_PH         = 0x62,
    NM_SHRLV_QB         = 0x6a,
    NM_SHLLV_QB         = 0x72,
    NM_SHLLV_S_W        = 0x7a,

    NM_SHILO            = 0x03,

    NM_MULEQ_S_W_PHL    = 0x04,
    NM_MULEQ_S_W_PHR    = 0x0c,

    NM_MUL_S_PH         = 0x05,
    NM_PRECR_QB_PH      = 0x0d,
    NM_PRECRQ_QB_PH     = 0x15,
    NM_PRECRQ_PH_W      = 0x1d,
    NM_PRECRQ_RS_PH_W   = 0x25,
    NM_PRECRQU_S_QB_PH  = 0x2d,
    NM_PACKRL_PH        = 0x35,
    NM_PICK_QB          = 0x3d,
    NM_PICK_PH          = 0x45,

    NM_SHRA_R_W         = 0x5e,
    NM_SHRA_R_PH        = 0x66,
    NM_SHLL_S_PH        = 0x76,
    NM_SHLL_S_W         = 0x7e,

    NM_REPL_PH          = 0x07
};

/* POOL32A7 instruction pool */
enum {
    NM_P_LSX        = 0x00,
    NM_LSA          = 0x01,
    NM_EXTW         = 0x03,
    NM_POOL32AXF    = 0x07,
};

/* P.SR instruction pool */
enum {
    NM_PP_SR           = 0x00,
    NM_P_SR_F          = 0x01,
};

/* P.SHIFT instruction pool */
enum {
    NM_P_SLL        = 0x00,
    NM_SRL          = 0x02,
    NM_SRA          = 0x04,
    NM_ROTR         = 0x06,
};

/* P.ROTX instruction pool */
enum {
    NM_ROTX         = 0x00,
};

/* P.INS instruction pool */
enum {
    NM_INS          = 0x00,
};

/* P.EXT instruction pool */
enum {
    NM_EXT          = 0x00,
};

/* POOL32F_0 (fmt) instruction pool */
enum {
    NM_RINT_S              = 0x04,
    NM_RINT_D              = 0x44,
    NM_ADD_S               = 0x06,
    NM_SELEQZ_S            = 0x07,
    NM_SELEQZ_D            = 0x47,
    NM_CLASS_S             = 0x0c,
    NM_CLASS_D             = 0x4c,
    NM_SUB_S               = 0x0e,
    NM_SELNEZ_S            = 0x0f,
    NM_SELNEZ_D            = 0x4f,
    NM_MUL_S               = 0x16,
    NM_SEL_S               = 0x17,
    NM_SEL_D               = 0x57,
    NM_DIV_S               = 0x1e,
    NM_ADD_D               = 0x26,
    NM_SUB_D               = 0x2e,
    NM_MUL_D               = 0x36,
    NM_MADDF_S             = 0x37,
    NM_MADDF_D             = 0x77,
    NM_DIV_D               = 0x3e,
    NM_MSUBF_S             = 0x3f,
    NM_MSUBF_D             = 0x7f,
};

/* POOL32F_3  instruction pool */
enum {
    NM_MIN_FMT         = 0x00,
    NM_MAX_FMT         = 0x01,
    NM_MINA_FMT        = 0x04,
    NM_MAXA_FMT        = 0x05,
    NM_POOL32FXF       = 0x07,
};

/* POOL32F_5  instruction pool */
enum {
    NM_CMP_CONDN_S     = 0x00,
    NM_CMP_CONDN_D     = 0x02,
};

/* P.GP.LH instruction pool */
enum {
    NM_LHGP    = 0x00,
    NM_LHUGP   = 0x01,
};

/* P.GP.SH instruction pool */
enum {
    NM_SHGP    = 0x00,
};

/* P.GP.CP1 instruction pool */
enum {
    NM_LWC1GP       = 0x00,
    NM_SWC1GP       = 0x01,
    NM_LDC1GP       = 0x02,
    NM_SDC1GP       = 0x03,
};

/* P.LS.S0 instruction pool */
enum {
    NM_LBS9     = 0x00,
    NM_LHS9     = 0x04,
    NM_LWS9     = 0x08,
    NM_LDS9     = 0x0c,

    NM_SBS9     = 0x01,
    NM_SHS9     = 0x05,
    NM_SWS9     = 0x09,
    NM_SDS9     = 0x0d,

    NM_LBUS9    = 0x02,
    NM_LHUS9    = 0x06,
    NM_LWC1S9   = 0x0a,
    NM_LDC1S9   = 0x0e,

    NM_P_PREFS9 = 0x03,
    NM_LWUS9    = 0x07,
    NM_SWC1S9   = 0x0b,
    NM_SDC1S9   = 0x0f,
};

/* P.LS.S1 instruction pool */
enum {
    NM_ASET_ACLR = 0x02,
    NM_UALH      = 0x04,
    NM_UASH      = 0x05,
    NM_CACHE     = 0x07,
    NM_P_LL      = 0x0a,
    NM_P_SC      = 0x0b,
};

/* P.LS.E0 instruction pool */
enum {
    NM_LBE      = 0x00,
    NM_SBE      = 0x01,
    NM_LBUE     = 0x02,
    NM_P_PREFE  = 0x03,
    NM_LHE      = 0x04,
    NM_SHE      = 0x05,
    NM_LHUE     = 0x06,
    NM_CACHEE   = 0x07,
    NM_LWE      = 0x08,
    NM_SWE      = 0x09,
    NM_P_LLE    = 0x0a,
    NM_P_SCE    = 0x0b,
};

/* P.PREFE instruction pool */
enum {
    NM_SYNCIE   = 0x00,
    NM_PREFE    = 0x01,
};

/* P.LLE instruction pool */
enum {
    NM_LLE      = 0x00,
    NM_LLWPE    = 0x01,
};

/* P.SCE instruction pool */
enum {
    NM_SCE      = 0x00,
    NM_SCWPE    = 0x01,
};

/* P.LS.WM instruction pool */
enum {
    NM_LWM       = 0x00,
    NM_SWM       = 0x01,
};

/* P.LS.UAWM instruction pool */
enum {
    NM_UALWM       = 0x00,
    NM_UASWM       = 0x01,
};

/* P.BR3A instruction pool */
enum {
    NM_BC1EQZC          = 0x00,
    NM_BC1NEZC          = 0x01,
    NM_BC2EQZC          = 0x02,
    NM_BC2NEZC          = 0x03,
    NM_BPOSGE32C        = 0x04,
};

/* P16.RI instruction pool */
enum {
    NM_P16_SYSCALL  = 0x01,
    NM_BREAK16      = 0x02,
    NM_SDBBP16      = 0x03,
};

/* POOL16C_0 instruction pool */
enum {
    NM_POOL16C_00      = 0x00,
};

/* P16.JRC instruction pool */
enum {
    NM_JRC          = 0x00,
    NM_JALRC16      = 0x01,
};

/* P.SYSCALL instruction pool */
enum {
    NM_SYSCALL      = 0x00,
    NM_HYPCALL      = 0x01,
};

/* P.TRAP instruction pool */
enum {
    NM_TEQ          = 0x00,
    NM_TNE          = 0x01,
};

/* P.CMOVE instruction pool */
enum {
    NM_MOVZ            = 0x00,
    NM_MOVN            = 0x01,
};

/* POOL32Axf instruction pool */
enum {
    NM_POOL32AXF_1 = 0x01,
    NM_POOL32AXF_2 = 0x02,
    NM_POOL32AXF_4 = 0x04,
    NM_POOL32AXF_5 = 0x05,
    NM_POOL32AXF_7 = 0x07,
};

/* POOL32Axf_1 instruction pool */
enum {
    NM_POOL32AXF_1_0 = 0x00,
    NM_POOL32AXF_1_1 = 0x01,
    NM_POOL32AXF_1_3 = 0x03,
    NM_POOL32AXF_1_4 = 0x04,
    NM_POOL32AXF_1_5 = 0x05,
    NM_POOL32AXF_1_7 = 0x07,
};

/* POOL32Axf_2 instruction pool */
enum {
    NM_POOL32AXF_2_0_7     = 0x00,
    NM_POOL32AXF_2_8_15    = 0x01,
    NM_POOL32AXF_2_16_23   = 0x02,
    NM_POOL32AXF_2_24_31   = 0x03,
};

/* POOL32Axf_7 instruction pool */
enum {
    NM_SHRA_R_QB    = 0x0,
    NM_SHRL_PH      = 0x1,
    NM_REPL_QB      = 0x2,
};

/* POOL32Axf_1_0 instruction pool */
enum {
    NM_MFHI = 0x0,
    NM_MFLO = 0x1,
    NM_MTHI = 0x2,
    NM_MTLO = 0x3,
};

/* POOL32Axf_1_1 instruction pool */
enum {
    NM_MTHLIP = 0x0,
    NM_SHILOV = 0x1,
};

/* POOL32Axf_1_3 instruction pool */
enum {
    NM_RDDSP    = 0x0,
    NM_WRDSP    = 0x1,
    NM_EXTP     = 0x2,
    NM_EXTPDP   = 0x3,
};

/* POOL32Axf_1_4 instruction pool */
enum {
    NM_SHLL_QB  = 0x0,
    NM_SHRL_QB  = 0x1,
};

/* POOL32Axf_1_5 instruction pool */
enum {
    NM_MAQ_S_W_PHR   = 0x0,
    NM_MAQ_S_W_PHL   = 0x1,
    NM_MAQ_SA_W_PHR  = 0x2,
    NM_MAQ_SA_W_PHL  = 0x3,
};

/* POOL32Axf_1_7 instruction pool */
enum {
    NM_EXTR_W       = 0x0,
    NM_EXTR_R_W     = 0x1,
    NM_EXTR_RS_W    = 0x2,
    NM_EXTR_S_H     = 0x3,
};

/* POOL32Axf_2_0_7 instruction pool */
enum {
    NM_DPA_W_PH     = 0x0,
    NM_DPAQ_S_W_PH  = 0x1,
    NM_DPS_W_PH     = 0x2,
    NM_DPSQ_S_W_PH  = 0x3,
    NM_BALIGN       = 0x4,
    NM_MADD         = 0x5,
    NM_MULT         = 0x6,
    NM_EXTRV_W      = 0x7,
};

/* POOL32Axf_2_8_15 instruction pool */
enum {
    NM_DPAX_W_PH    = 0x0,
    NM_DPAQ_SA_L_W  = 0x1,
    NM_DPSX_W_PH    = 0x2,
    NM_DPSQ_SA_L_W  = 0x3,
    NM_MADDU        = 0x5,
    NM_MULTU        = 0x6,
    NM_EXTRV_R_W    = 0x7,
};

/* POOL32Axf_2_16_23 instruction pool */
enum {
    NM_DPAU_H_QBL       = 0x0,
    NM_DPAQX_S_W_PH     = 0x1,
    NM_DPSU_H_QBL       = 0x2,
    NM_DPSQX_S_W_PH     = 0x3,
    NM_EXTPV            = 0x4,
    NM_MSUB             = 0x5,
    NM_MULSA_W_PH       = 0x6,
    NM_EXTRV_RS_W       = 0x7,
};

/* POOL32Axf_2_24_31 instruction pool */
enum {
    NM_DPAU_H_QBR       = 0x0,
    NM_DPAQX_SA_W_PH    = 0x1,
    NM_DPSU_H_QBR       = 0x2,
    NM_DPSQX_SA_W_PH    = 0x3,
    NM_EXTPDPV          = 0x4,
    NM_MSUBU            = 0x5,
    NM_MULSAQ_S_W_PH    = 0x6,
    NM_EXTRV_S_H        = 0x7,
};

/* POOL32Axf_{4, 5} instruction pool */
enum {
    NM_CLO      = 0x25,
    NM_CLZ      = 0x2d,

    NM_TLBP     = 0x01,
    NM_TLBR     = 0x09,
    NM_TLBWI    = 0x11,
    NM_TLBWR    = 0x19,
    NM_TLBINV   = 0x03,
    NM_TLBINVF  = 0x0b,
    NM_DI       = 0x23,
    NM_EI       = 0x2b,
    NM_RDPGPR   = 0x70,
    NM_WRPGPR   = 0x78,
    NM_WAIT     = 0x61,
    NM_DERET    = 0x71,
    NM_ERETX    = 0x79,

    /* nanoMIPS DSP instructions */
    NM_ABSQ_S_QB        = 0x00,
    NM_ABSQ_S_PH        = 0x08,
    NM_ABSQ_S_W         = 0x10,
    NM_PRECEQ_W_PHL     = 0x28,
    NM_PRECEQ_W_PHR     = 0x30,
    NM_PRECEQU_PH_QBL   = 0x38,
    NM_PRECEQU_PH_QBR   = 0x48,
    NM_PRECEU_PH_QBL    = 0x58,
    NM_PRECEU_PH_QBR    = 0x68,
    NM_PRECEQU_PH_QBLA  = 0x39,
    NM_PRECEQU_PH_QBRA  = 0x49,
    NM_PRECEU_PH_QBLA   = 0x59,
    NM_PRECEU_PH_QBRA   = 0x69,
    NM_REPLV_PH         = 0x01,
    NM_REPLV_QB         = 0x09,
    NM_BITREV           = 0x18,
    NM_INSV             = 0x20,
    NM_RADDU_W_QB       = 0x78,

    NM_BITSWAP          = 0x05,
    NM_WSBH             = 0x3d,
};

/* PP.SR instruction pool */
enum {
    NM_SAVE         = 0x00,
    NM_RESTORE      = 0x02,
    NM_RESTORE_JRC  = 0x03,
};

/* P.SR.F instruction pool */
enum {
    NM_SAVEF        = 0x00,
    NM_RESTOREF     = 0x01,
};

/* P16.SYSCALL  instruction pool */
enum {
    NM_SYSCALL16     = 0x00,
    NM_HYPCALL16     = 0x01,
};

/* POOL16C_00 instruction pool */
enum {
    NM_NOT16           = 0x00,
    NM_XOR16           = 0x01,
    NM_AND16           = 0x02,
    NM_OR16            = 0x03,
};

/* PP.LSX and PP.LSXS instruction pool */
enum {
    NM_LBX      = 0x00,
    NM_LHX      = 0x04,
    NM_LWX      = 0x08,
    NM_LDX      = 0x0c,

    NM_SBX      = 0x01,
    NM_SHX      = 0x05,
    NM_SWX      = 0x09,
    NM_SDX      = 0x0d,

    NM_LBUX     = 0x02,
    NM_LHUX     = 0x06,
    NM_LWC1X    = 0x0a,
    NM_LDC1X    = 0x0e,

    NM_LWUX     = 0x07,
    NM_SWC1X    = 0x0b,
    NM_SDC1X    = 0x0f,

    NM_LHXS     = 0x04,
    NM_LWXS     = 0x08,
    NM_LDXS     = 0x0c,

    NM_SHXS     = 0x05,
    NM_SWXS     = 0x09,
    NM_SDXS     = 0x0d,

    NM_LHUXS    = 0x06,
    NM_LWC1XS   = 0x0a,
    NM_LDC1XS   = 0x0e,

    NM_LWUXS    = 0x07,
    NM_SWC1XS   = 0x0b,
    NM_SDC1XS   = 0x0f,
};

/* ERETx instruction pool */
enum {
    NM_ERET     = 0x00,
    NM_ERETNC   = 0x01,
};

/* POOL32FxF_{0, 1} insturction pool */
enum {
    NM_CFC1     = 0x40,
    NM_CTC1     = 0x60,
    NM_MFC1     = 0x80,
    NM_MTC1     = 0xa0,
    NM_MFHC1    = 0xc0,
    NM_MTHC1    = 0xe0,

    NM_CVT_S_PL = 0x84,
    NM_CVT_S_PU = 0xa4,

    NM_CVT_L_S     = 0x004,
    NM_CVT_L_D     = 0x104,
    NM_CVT_W_S     = 0x024,
    NM_CVT_W_D     = 0x124,

    NM_RSQRT_S     = 0x008,
    NM_RSQRT_D     = 0x108,

    NM_SQRT_S      = 0x028,
    NM_SQRT_D      = 0x128,

    NM_RECIP_S     = 0x048,
    NM_RECIP_D     = 0x148,

    NM_FLOOR_L_S   = 0x00c,
    NM_FLOOR_L_D   = 0x10c,

    NM_FLOOR_W_S   = 0x02c,
    NM_FLOOR_W_D   = 0x12c,

    NM_CEIL_L_S    = 0x04c,
    NM_CEIL_L_D    = 0x14c,
    NM_CEIL_W_S    = 0x06c,
    NM_CEIL_W_D    = 0x16c,
    NM_TRUNC_L_S   = 0x08c,
    NM_TRUNC_L_D   = 0x18c,
    NM_TRUNC_W_S   = 0x0ac,
    NM_TRUNC_W_D   = 0x1ac,
    NM_ROUND_L_S   = 0x0cc,
    NM_ROUND_L_D   = 0x1cc,
    NM_ROUND_W_S   = 0x0ec,
    NM_ROUND_W_D   = 0x1ec,

    NM_MOV_S       = 0x01,
    NM_MOV_D       = 0x81,
    NM_ABS_S       = 0x0d,
    NM_ABS_D       = 0x8d,
    NM_NEG_S       = 0x2d,
    NM_NEG_D       = 0xad,
    NM_CVT_D_S     = 0x04d,
    NM_CVT_D_W     = 0x0cd,
    NM_CVT_D_L     = 0x14d,
    NM_CVT_S_D     = 0x06d,
    NM_CVT_S_W     = 0x0ed,
    NM_CVT_S_L     = 0x16d,
};

/* P.LL instruction pool */
enum {
    NM_LL       = 0x00,
    NM_LLWP     = 0x01,
};

/* P.SC instruction pool */
enum {
    NM_SC       = 0x00,
    NM_SCWP     = 0x01,
};

/* P.DVP instruction pool */
enum {
    NM_DVP      = 0x00,
    NM_EVP      = 0x01,
};


/*
 *
 * nanoMIPS decoding engine
 *
 */


/* extraction utilities */

#define NANOMIPS_EXTRACT_RT3(op) ((op >> 7) & 0x7)
#define NANOMIPS_EXTRACT_RS3(op) ((op >> 4) & 0x7)
#define NANOMIPS_EXTRACT_RD3(op) ((op >> 1) & 0x7)
#define NANOMIPS_EXTRACT_RD5(op) ((op >> 5) & 0x1f)
#define NANOMIPS_EXTRACT_RS5(op) (op & 0x1f)

/* Implement nanoMIPS pseudocode decode_gpr(encoded_gpr, 'gpr3'). */
static inline int decode_gpr_gpr3(int r)
{
    static const int map[] = { 16, 17, 18, 19,  4,  5,  6,  7 };

    return map[r & 0x7];
}

/* Implement nanoMIPS pseudocode decode_gpr(encoded_gpr, 'gpr3.src.store'). */
static inline int decode_gpr_gpr3_src_store(int r)
{
    static const int map[] = {  0, 17, 18, 19,  4,  5,  6,  7 };

    return map[r & 0x7];
}

/* Implement nanoMIPS pseudocode decode_gpr(encoded_gpr, 'gpr4'). */
static inline int decode_gpr_gpr4(int r)
{
    static const int map[] = {  8,  9, 10, 11,  4,  5,  6,  7,
                               16, 17, 18, 19, 20, 21, 22, 23 };

    return map[r & 0xf];
}

/* Implement nanoMIPS pseudocode decode_gpr(encoded_gpr, 'gpr4.zero'). */
static inline int decode_gpr_gpr4_zero(int r)
{
    static const int map[] = {  8,  9, 10,  0,  4,  5,  6,  7,
                               16, 17, 18, 19, 20, 21, 22, 23 };

    return map[r & 0xf];
}

static void gen_ext(DisasContext *ctx, int wordsz, int rd, int rs, int rt,
                    int shift)
{
    gen_align_bits(ctx, wordsz, rd, rs, rt, wordsz - shift);
}

static void gen_llwp(DisasContext *ctx, uint32_t base, int16_t offset,
                    uint32_t reg1, uint32_t reg2)
{
    TCGv taddr = tcg_temp_new();
    TCGv_i64 tval = tcg_temp_new_i64();
    TCGv tmp1 = tcg_temp_new();
    TCGv tmp2 = tcg_temp_new();

    gen_base_offset_addr(ctx, taddr, base, offset);
    tcg_gen_qemu_ld_i64(tval, taddr, ctx->mem_idx,
                        mo_endian(ctx) | MO_UQ | MO_ALIGN);
    if (disas_is_bigendian(ctx)) {
        tcg_gen_extr_i64_tl(tmp2, tmp1, tval);
    } else {
        tcg_gen_extr_i64_tl(tmp1, tmp2, tval);
    }
    gen_store_gpr(tmp1, reg1);
    gen_store_gpr(tmp2, reg2);
    tcg_gen_st_i64(tval, tcg_env, offsetof(CPUMIPSState, llval_wp));
    tcg_gen_st_tl(taddr, tcg_env, offsetof(CPUMIPSState, lladdr));
}

static void gen_scwp(DisasContext *ctx, uint32_t base, int16_t offset,
                    uint32_t reg1, uint32_t reg2, bool eva)
{
    TCGv taddr = tcg_temp_new();
    TCGv lladdr = tcg_temp_new();
    TCGv_i64 tval = tcg_temp_new_i64();
    TCGv_i64 llval = tcg_temp_new_i64();
    TCGv_i64 val = tcg_temp_new_i64();
    TCGv tmp1 = tcg_temp_new();
    TCGv tmp2 = tcg_temp_new();
    TCGLabel *lab_fail = gen_new_label();
    TCGLabel *lab_done = gen_new_label();

    gen_base_offset_addr(ctx, taddr, base, offset);

    tcg_gen_ld_tl(lladdr, tcg_env, offsetof(CPUMIPSState, lladdr));
    tcg_gen_brcond_tl(TCG_COND_NE, taddr, lladdr, lab_fail);

    gen_load_gpr(tmp1, reg1);
    gen_load_gpr(tmp2, reg2);

    if (disas_is_bigendian(ctx)) {
        tcg_gen_concat_tl_i64(tval, tmp2, tmp1);
    } else {
        tcg_gen_concat_tl_i64(tval, tmp1, tmp2);
    }

    tcg_gen_ld_i64(llval, tcg_env, offsetof(CPUMIPSState, llval_wp));
    /*
     * As in gen_st_cond(): the compare-and-swap is how the emulator makes
     * the conditional store, and the instruction's access is the one store
     * of its pair of registers, which may be none.  The status it writes
     * says whether the link stands for the address: it depends on the
     * address and not on the data.
     * PLAN 02a §2: "Nothing an instruction's implementation does beyond the
     * architecture is reported: no merge reads, no temporaries"
     * PLAN 02 §1.5: "a load- or store-exclusive is a load or a store, each
     * flagged atomic"
     */
    if (mips_facts()) {
        InsnFactsCtx *facts = tcg_ctx->insn_facts;
        InsnFactsMask address = {}, datum = {};

        mips_facts_address_terms(&address);
        insn_facts_mask_set(&datum, insn_facts_index(facts, false,
                                                     REG_ROLE_GPR, reg1));
        insn_facts_mask_set(&datum, insn_facts_index(facts, false,
                                                     REG_ROLE_GPR, reg2));
        insn_facts_helper_access(facts, ACCESS_STORE, 8, &address, &datum, 0);
        insn_facts_dep(facts, insn_facts_index(facts, true, REG_ROLE_GPR,
                                               reg1), &address, NULL);
    }
    insn_facts_own_mem(tcg_ctx->insn_facts, true);
    tcg_gen_atomic_cmpxchg_i64(val, taddr, llval, tval,
                               eva ? MIPS_HFLAG_UM : ctx->mem_idx,
                               MO_64 | MO_ALIGN);
    insn_facts_own_mem(tcg_ctx->insn_facts, false);
    /*
     * PLAN 02 §1.5: "A store-exclusive that fails writes its status and
     * performs no store."
     */
    if (ctx->base.plugin_enabled) {
        TCGv_i64 failed = tcg_temp_new_i64();
        TCGv_i64 at = tcg_temp_new_i64();

        tcg_gen_setcond_i64(TCG_COND_NE, failed, val, llval);
        tcg_gen_extu_tl_i64(at, taddr);
        plugin_gen_store_unless(failed, at, tval,
                                make_memop_idx(mo_endian(ctx) | MO_UQ,
                                               eva ? MIPS_HFLAG_UM
                                                   : ctx->mem_idx));
    }
    if (reg1 != 0) {
        tcg_gen_movi_tl(cpu_gpr[reg1], 1);
    }
    tcg_gen_brcond_i64(TCG_COND_EQ, val, llval, lab_done);

    gen_set_label(lab_fail);

    if (reg1 != 0) {
        tcg_gen_movi_tl(cpu_gpr[reg1], 0);
    }
    gen_set_label(lab_done);
    tcg_gen_st_tl(tcg_constant_tl(-1), tcg_env, offsetof(CPUMIPSState, lladdr));
}

static void gen_adjust_sp(DisasContext *ctx, int u)
{
    gen_op_addr_addi(ctx, cpu_gpr[29], cpu_gpr[29], u);
}

static void gen_save(DisasContext *ctx, uint8_t rt, uint8_t count,
                     uint8_t gp, uint16_t u)
{
    int counter = 0;
    TCGv va = tcg_temp_new();
    TCGv t0 = tcg_temp_new();

    /*
     * SAVE stores the registers its fields name below the stack pointer and
     * lowers it by the frame size, which is its immediate.
     * PLAN 04 §2.1: "every register the instruction may read and may write,
     * from the decode rule"
     */
    mips_facts_reg(ctx, true, REG_ROLE_GPR, 29, 0, MIPS_FACTS_PLAIN);
    mips_facts_reg(ctx, false, REG_ROLE_GPR, 29, 0, MIPS_FACTS_ADDR);
    mips_facts_imm(ctx, u, MIPS_FACTS_DST);
    while (counter != count) {
        bool use_gp = gp && (counter == count - 1);
        int this_rt = use_gp ? 28 : (rt & 0x10) | ((rt + counter) & 0x1f);
        int this_offset = -((counter + 1) << 2);
        mips_facts_reg(ctx, false, REG_ROLE_GPR, this_rt, 0, MIPS_FACTS_PLAIN);
        gen_base_offset_addr(ctx, va, 29, this_offset);
        gen_load_gpr(t0, this_rt);
        tcg_gen_qemu_st_tl(t0, va, ctx->mem_idx,
                          mo_endian(ctx) | MO_UL | ctx->default_tcg_memop_mask);
        counter++;
    }

    /* adjust stack pointer */
    gen_adjust_sp(ctx, -u);
}

static void gen_restore(DisasContext *ctx, uint8_t rt, uint8_t count,
                        uint8_t gp, uint16_t u)
{
    int counter = 0;
    TCGv va = tcg_temp_new();
    TCGv t0 = tcg_temp_new();

    /*
     * RESTORE loads the registers its fields name from below the stack
     * pointer raised by the frame size, which is its immediate, and leaves
     * the stack pointer raised by it.
     * PLAN 04 §2.1: "every register the instruction may read and may write,
     * from the decode rule"
     */
    mips_facts_reg(ctx, true, REG_ROLE_GPR, 29, 0, MIPS_FACTS_PLAIN);
    mips_facts_reg(ctx, false, REG_ROLE_GPR, 29, 0, MIPS_FACTS_ADDR);
    insn_facts_imm(tcg_ctx->insn_facts, u,
                   insn_facts_operand(tcg_ctx->insn_facts, true, 0), true,
                   false);
    ctx->facts_imm = true;
    while (counter != count) {
        bool use_gp = gp && (counter == count - 1);
        int this_rt = use_gp ? 28 : (rt & 0x10) | ((rt + counter) & 0x1f);
        int this_offset = u - ((counter + 1) << 2);
        mips_facts_reg(ctx, true, REG_ROLE_GPR, this_rt, 0, MIPS_FACTS_PLAIN);
        gen_base_offset_addr(ctx, va, 29, this_offset);
        tcg_gen_qemu_ld_tl(t0, va, ctx->mem_idx,
                          mo_endian(ctx) | MO_SL | ctx->default_tcg_memop_mask);
        tcg_gen_ext32s_tl(t0, t0);
        gen_store_gpr(t0, this_rt);
        counter++;
    }

    /* adjust stack pointer */
    gen_adjust_sp(ctx, u);
}

/*
 * A nanoMIPS branch is stated by the arm of the decoder that comes to it:
 * the generators below are handed operands the arm has folded (a compare of
 * a register with itself, a jump as a compare of $zero), and the branch is
 * conditional or not by its encoding, whatever its operands make of it.
 * The branch to an offset: the offset is that of the translator's own
 * target from the end of the instruction of @insn_bytes, and it links
 * register @link where that is not negative.
 * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the target the
 * translator computed for its own block chaining (03 P1)"
 * PLAN 03 §P1: "`kind`/`flags` come from the decode rule: a conditional
 * branch is `DIRECT|CONDITIONAL`"
 */
static void nm_facts_direct(DisasContext *ctx, int insn_bytes,
                            bool conditional, int link)
{
    mips_facts_imm(ctx,
                   (int32_t)(ctx->btarget - (ctx->base.pc_next + insn_bytes)),
                   MIPS_FACTS_PLAIN);
    mips_facts_branch(ctx, conditional, link, -1);
}

/*
 * RESTORE.JRC returns through $ra: the one it loaded where it loaded one,
 * and otherwise the register as it finds it, which is a source.
 * PLAN 04 §2.1: "every register the instruction may read and may write,
 * from the decode rule"
 */
static void nm_facts_restore_jrc(DisasContext *ctx)
{
    InsnFactsCtx *facts = tcg_ctx->insn_facts;
    bool loaded = false;

    for (unsigned int i = 0; i < insn_facts_count(facts, true); i++) {
        const RegRef *r = insn_facts_operand(facts, true, i);

        loaded |= r->role == REG_ROLE_GPR && r->arch_id == 31;
    }
    if (!loaded) {
        mips_facts_reg(ctx, false, REG_ROLE_GPR, 31, 0, MIPS_FACTS_PLAIN);
    }
    mips_facts_branch(ctx, false, -1, 31);
}

static void gen_compute_branch_nm(DisasContext *ctx, uint32_t opc,
                                  int insn_bytes,
                                  int rs, int rt, int32_t offset)
{
    target_ulong btgt = -1;
    int bcond_compute = 0;
    TCGv t0 = tcg_temp_new();
    TCGv t1 = tcg_temp_new();

    /* Load needed operands */
    switch (opc) {
    case OPC_BEQ:
    case OPC_BNE:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        /* Compare two registers */
        if (rs != rt) {
            gen_load_gpr(t0, rs);
            gen_load_gpr(t1, rt);
            bcond_compute = 1;
        }
        btgt = ctx->base.pc_next + insn_bytes + offset;
        break;
    case OPC_BGEZAL:
        MIPS_FACTS_ARM();
        /* Compare to zero */
        if (rs != 0) {
            gen_load_gpr(t0, rs);
            bcond_compute = 1;
        }
        btgt = ctx->base.pc_next + insn_bytes + offset;
        break;
    case OPC_BPOSGE32:
        MIPS_FACTS_ARM();
        tcg_gen_andi_tl(t0, cpu_dspctrl, 0x3F);
        bcond_compute = 1;
        btgt = ctx->base.pc_next + insn_bytes + offset;
        break;
    case OPC_JR:
    case OPC_JALR:
        MIPS_FACTS_ARM();
        /* Jump to register */
        if (offset != 0 && offset != 16) {
            /*
             * Hint = 0 is JR/JALR, hint 16 is JR.HB/JALR.HB, the
             * others are reserved.
             */
            MIPS_INVAL("jump hint");
            gen_reserved_instruction(ctx);
            goto out;
        }
        gen_load_gpr(btarget, rs);
        break;
    default:
        MIPS_FACTS_ARM();
        MIPS_INVAL("branch/jump");
        gen_reserved_instruction(ctx);
        goto out;
    }
    if (bcond_compute == 0) {
        /* No condition to be computed */
        switch (opc) {
        case OPC_BEQ:     /* rx == rx        */
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            /* Always take */
            ctx->hflags |= MIPS_HFLAG_B;
            break;
        case OPC_BGEZAL:  /* 0 >= 0          */
            MIPS_FACTS_ARM();
            /* Always take and link */
            tcg_gen_movi_tl(cpu_gpr[31],
                            ctx->base.pc_next + insn_bytes);
            ctx->hflags |= MIPS_HFLAG_B;
            break;
        case OPC_BNE:     /* rx != rx        */
            MIPS_FACTS_ARM();
            /*
             * Never taken, and no more than that: nanoMIPS has no delay
             * slot to skip and BNEC links nothing, where the base wrote $ra
             * and skipped the four bytes after the branch (BNEC[16] of a
             * register and itself).  It ends the translation as the never
             * taken branches of the decoder do, and the target stays the
             * one the branch is stated with.
             * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the
             * target the translator computed for its own block chaining
             * (03 P1)"
             */
            ctx->btarget = btgt;
            ctx->hflags |= MIPS_HFLAG_FBNSLOT;
            goto out;
        case OPC_JR:
            MIPS_FACTS_ARM();
            ctx->hflags |= MIPS_HFLAG_BR;
            break;
        case OPC_JALR:
            MIPS_FACTS_ARM();
            if (rt > 0) {
                tcg_gen_movi_tl(cpu_gpr[rt],
                                ctx->base.pc_next + insn_bytes);
            }
            ctx->hflags |= MIPS_HFLAG_BR;
            break;
        default:
            MIPS_FACTS_ARM();
            MIPS_INVAL("branch/jump");
            gen_reserved_instruction(ctx);
            goto out;
        }
    } else {
        switch (opc) {
        case OPC_BEQ:
            MIPS_FACTS_ARM();
            tcg_gen_setcond_tl(TCG_COND_EQ, bcond, t0, t1);
            goto not_likely;
        case OPC_BNE:
            MIPS_FACTS_ARM();
            tcg_gen_setcond_tl(TCG_COND_NE, bcond, t0, t1);
            goto not_likely;
        case OPC_BGEZAL:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            tcg_gen_setcondi_tl(TCG_COND_GE, bcond, t0, 0);
            tcg_gen_movi_tl(cpu_gpr[31],
                            ctx->base.pc_next + insn_bytes);
            goto not_likely;
        case OPC_BPOSGE32:
            MIPS_FACTS_ARM();
            tcg_gen_setcondi_tl(TCG_COND_GE, bcond, t0, 32);
        not_likely:
            ctx->hflags |= MIPS_HFLAG_BC;
            break;
        default:
            MIPS_FACTS_ARM();
            MIPS_INVAL("conditional branch/jump");
            gen_reserved_instruction(ctx);
            goto out;
        }
    }

    ctx->btarget = btgt;

 out:
    if (insn_bytes == 2) {
        ctx->hflags |= MIPS_HFLAG_B16;
    }
}

static void gen_pool16c_nanomips_insn(DisasContext *ctx)
{
    int rt = decode_gpr_gpr3(NANOMIPS_EXTRACT_RT3(ctx->opcode));
    int rs = decode_gpr_gpr3(NANOMIPS_EXTRACT_RS3(ctx->opcode));

    switch (extract32(ctx->opcode, 2, 2)) {
    case NM_NOT16:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        gen_logic(ctx, OPC_NOR, rt, rs, 0);
        break;
    case NM_AND16:
        MIPS_FACTS_ARM();
        gen_logic(ctx, OPC_AND, rt, rt, rs);
        break;
    case NM_XOR16:
        MIPS_FACTS_ARM();
        gen_logic(ctx, OPC_XOR, rt, rt, rs);
        break;
    case NM_OR16:
        MIPS_FACTS_ARM();
        gen_logic(ctx, OPC_OR, rt, rt, rs);
        break;
    }
}

static void gen_pool32a0_nanomips_insn(CPUMIPSState *env, DisasContext *ctx)
{
    int rt = extract32(ctx->opcode, 21, 5);
    int rs = extract32(ctx->opcode, 16, 5);
    int rd = extract32(ctx->opcode, 11, 5);

    switch (extract32(ctx->opcode, 3, 7)) {
    case NM_P_TRAP:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 10, 1)) {
        case NM_TEQ:
            MIPS_FACTS_ARM();
            check_nms(ctx);
            gen_trap(ctx, OPC_TEQ, rs, rt, -1, rd);
            break;
        case NM_TNE:
            MIPS_FACTS_ARM();
            check_nms(ctx);
            gen_trap(ctx, OPC_TNE, rs, rt, -1, rd);
            break;
        }
        break;
    case NM_RDHWR:
        MIPS_FACTS_ARM();
        check_nms(ctx);
        gen_rdhwr(ctx, rt, rs, extract32(ctx->opcode, 11, 3));
        break;
    case NM_SEB:
        MIPS_FACTS_ARM();
        check_nms(ctx);
        gen_bshfl(ctx, OPC_SEB, rs, rt);
        break;
    case NM_SEH:
        MIPS_FACTS_ARM();
        gen_bshfl(ctx, OPC_SEH, rs, rt);
        break;
    case NM_SLLV:
        MIPS_FACTS_ARM();
        gen_shift(ctx, OPC_SLLV, rd, rt, rs);
        break;
    case NM_SRLV:
        MIPS_FACTS_ARM();
        gen_shift(ctx, OPC_SRLV, rd, rt, rs);
        break;
    case NM_SRAV:
        MIPS_FACTS_ARM();
        gen_shift(ctx, OPC_SRAV, rd, rt, rs);
        break;
    case NM_ROTRV:
        MIPS_FACTS_ARM();
        gen_shift(ctx, OPC_ROTRV, rd, rt, rs);
        break;
    case NM_ADD:
        MIPS_FACTS_ARM();
        gen_arith(ctx, OPC_ADD, rd, rs, rt);
        break;
    case NM_ADDU:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        gen_arith(ctx, OPC_ADDU, rd, rs, rt);
        break;
    case NM_SUB:
        MIPS_FACTS_ARM();
        check_nms(ctx);
        gen_arith(ctx, OPC_SUB, rd, rs, rt);
        break;
    case NM_SUBU:
        MIPS_FACTS_ARM();
        gen_arith(ctx, OPC_SUBU, rd, rs, rt);
        break;
    case NM_P_CMOVE:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 10, 1)) {
        case NM_MOVZ:
            MIPS_FACTS_ARM();
            gen_cond_move(ctx, OPC_MOVZ, rd, rs, rt);
            break;
        case NM_MOVN:
            MIPS_FACTS_ARM();
            gen_cond_move(ctx, OPC_MOVN, rd, rs, rt);
            break;
        }
        break;
    case NM_AND:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        gen_logic(ctx, OPC_AND, rd, rs, rt);
        break;
    case NM_OR:
        MIPS_FACTS_ARM();
        gen_logic(ctx, OPC_OR, rd, rs, rt);
        break;
    case NM_NOR:
        MIPS_FACTS_ARM();
        gen_logic(ctx, OPC_NOR, rd, rs, rt);
        break;
    case NM_XOR:
        MIPS_FACTS_ARM();
        gen_logic(ctx, OPC_XOR, rd, rs, rt);
        break;
    case NM_SLT:
        MIPS_FACTS_ARM();
        gen_slt(ctx, OPC_SLT, rd, rs, rt);
        break;
    case NM_P_SLTU:
        MIPS_FACTS_ARM();
        if (rd == 0) {
            /* P_DVP */
            /*
             * DVP and EVP are privileged whether or not the processor has
             * virtual processors, as the classic encoding's arm has them:
             * with coprocessor 0 unusable they raise, in the user emulator
             * as well, where the base translated them to nothing at all.
             * PLAN 04 §2.1: "At run time a translated instruction whose site
             * never stated a word is a statement gap and aborts the
             * translation naming the site"
             */
            check_cp0_enabled(ctx);
#ifndef CONFIG_USER_ONLY
            TCGv t0 = tcg_temp_new();
            switch (extract32(ctx->opcode, 10, 1)) {
            case NM_DVP:
                MIPS_FACTS_ARM();
                if (ctx->vp) {
                    check_cp0_enabled(ctx);
                    gen_helper_dvp(t0, tcg_env);
                    gen_store_gpr(t0, rt);
                }
                break;
            case NM_EVP:
                MIPS_FACTS_ARM();
                if (ctx->vp) {
                    check_cp0_enabled(ctx);
                    gen_helper_evp(t0, tcg_env);
                    gen_store_gpr(t0, rt);
                }
                break;
            }
#endif
        } else {
            gen_slt(ctx, OPC_SLTU, rd, rs, rt);
        }
        break;
    case NM_SOV:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        {
            TCGv t0 = tcg_temp_new();
            TCGv t1 = tcg_temp_new();
            TCGv t2 = tcg_temp_new();

            gen_load_gpr(t1, rs);
            gen_load_gpr(t2, rt);
            tcg_gen_add_tl(t0, t1, t2);
            tcg_gen_ext32s_tl(t0, t0);
            tcg_gen_xor_tl(t1, t1, t2);
            tcg_gen_xor_tl(t2, t0, t2);
            tcg_gen_andc_tl(t1, t2, t1);

            /* operands of same sign, result different sign */
            tcg_gen_setcondi_tl(TCG_COND_LT, t0, t1, 0);
            gen_store_gpr(t0, rd);
        }
        break;
    case NM_MUL:
        MIPS_FACTS_ARM();
        gen_r6_muldiv(ctx, R6_OPC_MUL, rd, rs, rt);
        break;
    case NM_MUH:
        MIPS_FACTS_ARM();
        gen_r6_muldiv(ctx, R6_OPC_MUH, rd, rs, rt);
        break;
    case NM_MULU:
        MIPS_FACTS_ARM();
        gen_r6_muldiv(ctx, R6_OPC_MULU, rd, rs, rt);
        break;
    case NM_MUHU:
        MIPS_FACTS_ARM();
        gen_r6_muldiv(ctx, R6_OPC_MUHU, rd, rs, rt);
        break;
    case NM_DIV:
        MIPS_FACTS_ARM();
        gen_r6_muldiv(ctx, R6_OPC_DIV, rd, rs, rt);
        break;
    case NM_MOD:
        MIPS_FACTS_ARM();
        gen_r6_muldiv(ctx, R6_OPC_MOD, rd, rs, rt);
        break;
    case NM_DIVU:
        MIPS_FACTS_ARM();
        gen_r6_muldiv(ctx, R6_OPC_DIVU, rd, rs, rt);
        break;
    case NM_MODU:
        MIPS_FACTS_ARM();
        gen_r6_muldiv(ctx, R6_OPC_MODU, rd, rs, rt);
        break;
#ifndef CONFIG_USER_ONLY
    case NM_MFC0:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_cp0_enabled(ctx);
        if (rt == 0) {
            /* Treat as NOP. */
            break;
        }
        gen_mfc0(ctx, cpu_gpr[rt], rs, extract32(ctx->opcode, 11, 3));
        break;
    case NM_MTC0:
        MIPS_FACTS_ARM();
        check_cp0_enabled(ctx);
        {
            TCGv t0 = tcg_temp_new();

            gen_load_gpr(t0, rt);
            gen_mtc0(ctx, t0, rs, extract32(ctx->opcode, 11, 3));
        }
        break;
    case NM_D_E_MT_VPE:
        MIPS_FACTS_ARM();
        {
            uint8_t sc = extract32(ctx->opcode, 10, 1);
            TCGv t0 = tcg_temp_new();

            switch (sc) {
            case 0:
                MIPS_FACTS_ARM();
                if (rs == 1) {
                    /* DMT */
                    check_cp0_mt(ctx);
                    gen_helper_dmt(t0);
                    gen_store_gpr(t0, rt);
                } else if (rs == 0) {
                    /* DVPE */
                    check_cp0_mt(ctx);
                    gen_helper_dvpe(t0, tcg_env);
                    gen_store_gpr(t0, rt);
                } else {
                    gen_reserved_instruction(ctx);
                }
                break;
            case 1:
                MIPS_FACTS_ARM();
                if (rs == 1) {
                    /* EMT */
                    check_cp0_mt(ctx);
                    gen_helper_emt(t0);
                    gen_store_gpr(t0, rt);
                } else if (rs == 0) {
                    /* EVPE */
                    check_cp0_mt(ctx);
                    gen_helper_evpe(t0, tcg_env);
                    gen_store_gpr(t0, rt);
                } else {
                    gen_reserved_instruction(ctx);
                }
                break;
            }
        }
        break;
    case NM_FORK:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_mt(ctx);
        {
            TCGv t0 = tcg_temp_new();
            TCGv t1 = tcg_temp_new();

            gen_load_gpr(t0, rt);
            gen_load_gpr(t1, rs);
            gen_helper_fork(t0, t1);
        }
        break;
    case NM_MFTR:
    case NM_MFHTR:
        MIPS_FACTS_ARM();
        check_cp0_mt(ctx);
        mips_facts_tr(ctx, false, rs, extract32(ctx->opcode, 10, 1),
                      extract32(ctx->opcode, 11, 5),
                      extract32(ctx->opcode, 3, 1));
        if (rt == 0) {
            /* Treat as NOP. */
            return;
        }
        gen_mftr(env, ctx, rs, rt, extract32(ctx->opcode, 10, 1),
                 extract32(ctx->opcode, 11, 5), extract32(ctx->opcode, 3, 1));
        break;
    case NM_MTTR:
    case NM_MTHTR:
        MIPS_FACTS_ARM();
        check_cp0_mt(ctx);
        mips_facts_tr(ctx, true, rs, extract32(ctx->opcode, 10, 1),
                      extract32(ctx->opcode, 11, 5),
                      extract32(ctx->opcode, 3, 1));
        gen_mttr(env, ctx, rs, rt, extract32(ctx->opcode, 10, 1),
                 extract32(ctx->opcode, 11, 5), extract32(ctx->opcode, 3, 1));
        break;
    case NM_YIELD:
        MIPS_FACTS_ARM();
        check_mt(ctx);
        {
            TCGv t0 = tcg_temp_new();

            gen_load_gpr(t0, rs);
            gen_helper_yield(t0, tcg_env, t0);
            gen_store_gpr(t0, rt);
        }
        break;
#endif
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}

/* dsp */
static void gen_pool32axf_1_5_nanomips_insn(DisasContext *ctx, uint32_t opc,
                                            int ret, int v1, int v2)
{
    TCGv_i32 t0;
    TCGv v0_t;
    TCGv v1_t;

    t0 = tcg_temp_new_i32();

    v0_t = tcg_temp_new();
    v1_t = tcg_temp_new();

    tcg_gen_movi_i32(t0, v2 >> 3);

    gen_load_gpr(v0_t, ret);
    gen_load_gpr(v1_t, v1);

    switch (opc) {
    case NM_MAQ_S_W_PHR:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_maq_s_w_phr(t0, v1_t, v0_t, tcg_env);
        break;
    case NM_MAQ_S_W_PHL:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_maq_s_w_phl(t0, v1_t, v0_t, tcg_env);
        break;
    case NM_MAQ_SA_W_PHR:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_maq_sa_w_phr(t0, v1_t, v0_t, tcg_env);
        break;
    case NM_MAQ_SA_W_PHL:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_maq_sa_w_phl(t0, v1_t, v0_t, tcg_env);
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}


static void gen_pool32axf_1_nanomips_insn(DisasContext *ctx, uint32_t opc,
                                    int ret, int v1, int v2)
{
    int16_t imm;
    TCGv t0 = tcg_temp_new();
    TCGv v0_t = tcg_temp_new();

    gen_load_gpr(v0_t, v1);

    switch (opc) {
    case NM_POOL32AXF_1_0:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 12, 2)) {
        case NM_MFHI:
            MIPS_FACTS_ARM();
            gen_HILO(ctx, OPC_MFHI, v2 >> 3, ret);
            break;
        case NM_MFLO:
            MIPS_FACTS_ARM();
            gen_HILO(ctx, OPC_MFLO, v2 >> 3, ret);
            break;
        case NM_MTHI:
            MIPS_FACTS_ARM();
            gen_HILO(ctx, OPC_MTHI, v2 >> 3, v1);
            break;
        case NM_MTLO:
            MIPS_FACTS_ARM();
            gen_HILO(ctx, OPC_MTLO, v2 >> 3, v1);
            break;
        }
        break;
    case NM_POOL32AXF_1_1:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 12, 2)) {
        case NM_MTHLIP:
            MIPS_FACTS_ARM();
            gen_helper_mthlip(tcg_constant_tl(v2 >> 3), v0_t, tcg_env);
            break;
        case NM_SHILOV:
            MIPS_FACTS_ARM();
            gen_helper_shilo(tcg_constant_tl(v2 >> 3), v0_t, tcg_env);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_POOL32AXF_1_3:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        imm = extract32(ctx->opcode, 14, 7);
        switch (extract32(ctx->opcode, 12, 2)) {
        case NM_RDDSP:
            MIPS_FACTS_ARM();
            gen_helper_rddsp(t0, tcg_constant_tl(imm), tcg_env);
            gen_store_gpr(t0, ret);
            break;
        case NM_WRDSP:
            MIPS_FACTS_ARM();
            gen_load_gpr(t0, ret);
            gen_helper_wrdsp(t0, tcg_constant_tl(imm), tcg_env);
            break;
        case NM_EXTP:
            MIPS_FACTS_ARM();
            gen_helper_extp(t0, tcg_constant_tl(v2 >> 3),
                            tcg_constant_tl(v1), tcg_env);
            gen_store_gpr(t0, ret);
            break;
        case NM_EXTPDP:
            MIPS_FACTS_ARM();
            gen_helper_extpdp(t0, tcg_constant_tl(v2 >> 3),
                              tcg_constant_tl(v1), tcg_env);
            gen_store_gpr(t0, ret);
            break;
        }
        break;
    case NM_POOL32AXF_1_4:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 12, 1)) {
        case NM_SHLL_QB:
            MIPS_FACTS_ARM();
            gen_helper_shll_qb(t0, tcg_constant_tl(v2 >> 2), v0_t, tcg_env);
            gen_store_gpr(t0, ret);
            break;
        case NM_SHRL_QB:
            MIPS_FACTS_ARM();
            gen_helper_shrl_qb(t0, tcg_constant_tl(v2 >> 2), v0_t);
            gen_store_gpr(t0, ret);
            break;
        }
        break;
    case NM_POOL32AXF_1_5:
        MIPS_FACTS_ARM();
        opc = extract32(ctx->opcode, 12, 2);
        gen_pool32axf_1_5_nanomips_insn(ctx, opc, ret, v1, v2);
        break;
    case NM_POOL32AXF_1_7:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 12, 2)) {
        case NM_EXTR_W:
            MIPS_FACTS_ARM();
            gen_helper_extr_w(t0, tcg_constant_tl(v2 >> 3),
                              tcg_constant_tl(v1), tcg_env);
            gen_store_gpr(t0, ret);
            break;
        case NM_EXTR_R_W:
            MIPS_FACTS_ARM();
            gen_helper_extr_r_w(t0, tcg_constant_tl(v2 >> 3),
                                tcg_constant_tl(v1), tcg_env);
            gen_store_gpr(t0, ret);
            break;
        case NM_EXTR_RS_W:
            MIPS_FACTS_ARM();
            gen_helper_extr_rs_w(t0, tcg_constant_tl(v2 >> 3),
                                 tcg_constant_tl(v1), tcg_env);
            gen_store_gpr(t0, ret);
            break;
        case NM_EXTR_S_H:
            MIPS_FACTS_ARM();
            gen_helper_extr_s_h(t0, tcg_constant_tl(v2 >> 3),
                                tcg_constant_tl(v1), tcg_env);
            gen_store_gpr(t0, ret);
            break;
        }
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}

static void gen_pool32axf_2_multiply(DisasContext *ctx, uint32_t opc,
                                    TCGv v0, TCGv v1, int rd)
{
    TCGv_i32 t0;

    t0 = tcg_temp_new_i32();

    tcg_gen_movi_i32(t0, rd >> 3);

    switch (opc) {
    case NM_POOL32AXF_2_0_7:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 9, 3)) {
        case NM_DPA_W_PH:
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            gen_helper_dpa_w_ph(t0, v1, v0, tcg_env);
            break;
        case NM_DPAQ_S_W_PH:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_dpaq_s_w_ph(t0, v1, v0, tcg_env);
            break;
        case NM_DPS_W_PH:
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            gen_helper_dps_w_ph(t0, v1, v0, tcg_env);
            break;
        case NM_DPSQ_S_W_PH:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_dpsq_s_w_ph(t0, v1, v0, tcg_env);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_POOL32AXF_2_8_15:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 9, 3)) {
        case NM_DPAX_W_PH:
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            gen_helper_dpax_w_ph(t0, v0, v1, tcg_env);
            break;
        case NM_DPAQ_SA_L_W:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_dpaq_sa_l_w(t0, v0, v1, tcg_env);
            break;
        case NM_DPSX_W_PH:
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            gen_helper_dpsx_w_ph(t0, v0, v1, tcg_env);
            break;
        case NM_DPSQ_SA_L_W:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_dpsq_sa_l_w(t0, v0, v1, tcg_env);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_POOL32AXF_2_16_23:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 9, 3)) {
        case NM_DPAU_H_QBL:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_dpau_h_qbl(t0, v0, v1, tcg_env);
            break;
        case NM_DPAQX_S_W_PH:
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            gen_helper_dpaqx_s_w_ph(t0, v0, v1, tcg_env);
            break;
        case NM_DPSU_H_QBL:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_dpsu_h_qbl(t0, v0, v1, tcg_env);
            break;
        case NM_DPSQX_S_W_PH:
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            gen_helper_dpsqx_s_w_ph(t0, v0, v1, tcg_env);
            break;
        case NM_MULSA_W_PH:
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            gen_helper_mulsa_w_ph(t0, v0, v1, tcg_env);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_POOL32AXF_2_24_31:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 9, 3)) {
        case NM_DPAU_H_QBR:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_dpau_h_qbr(t0, v1, v0, tcg_env);
            break;
        case NM_DPAQX_SA_W_PH:
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            gen_helper_dpaqx_sa_w_ph(t0, v1, v0, tcg_env);
            break;
        case NM_DPSU_H_QBR:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_dpsu_h_qbr(t0, v1, v0, tcg_env);
            break;
        case NM_DPSQX_SA_W_PH:
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            gen_helper_dpsqx_sa_w_ph(t0, v1, v0, tcg_env);
            break;
        case NM_MULSAQ_S_W_PH:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
             * the companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_mulsaq_s_w_ph(t0, v1, v0, tcg_env);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}

static void gen_pool32axf_2_nanomips_insn(DisasContext *ctx, uint32_t opc,
                                          int rt, int rs, int rd)
{
    int ret = rt;
    TCGv t0 = tcg_temp_new();
    TCGv t1 = tcg_temp_new();
    TCGv v0_t = tcg_temp_new();
    TCGv v1_t = tcg_temp_new();

    gen_load_gpr(v0_t, rt);
    gen_load_gpr(v1_t, rs);

    switch (opc) {
    case NM_POOL32AXF_2_0_7:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 9, 3)) {
        case NM_DPA_W_PH:
        case NM_DPAQ_S_W_PH:
        case NM_DPS_W_PH:
        case NM_DPSQ_S_W_PH:
            MIPS_FACTS_ARM();
            gen_pool32axf_2_multiply(ctx, opc, v0_t, v1_t, rd);
            break;
        case NM_BALIGN:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            check_dsp_r2(ctx);
            if (rt != 0) {
                gen_load_gpr(t0, rs);
                rd &= 3;
                if (rd != 0 && rd != 2) {
                    tcg_gen_shli_tl(cpu_gpr[ret], cpu_gpr[ret], 8 * rd);
                    tcg_gen_ext32u_tl(t0, t0);
                    tcg_gen_shri_tl(t0, t0, 8 * (4 - rd));
                    tcg_gen_or_tl(cpu_gpr[ret], cpu_gpr[ret], t0);
                }
                tcg_gen_ext32s_tl(cpu_gpr[ret], cpu_gpr[ret]);
            }
            break;
        case NM_MADD:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            {
                int acc = extract32(ctx->opcode, 14, 2);
                TCGv_i64 t2 = tcg_temp_new_i64();
                TCGv_i64 t3 = tcg_temp_new_i64();

                gen_load_gpr(t0, rt);
                gen_load_gpr(t1, rs);
                tcg_gen_ext_tl_i64(t2, t0);
                tcg_gen_ext_tl_i64(t3, t1);
                tcg_gen_mul_i64(t2, t2, t3);
                tcg_gen_concat_tl_i64(t3, cpu_LO[acc], cpu_HI[acc]);
                tcg_gen_add_i64(t2, t2, t3);
                gen_move_low32(cpu_LO[acc], t2);
                gen_move_high32(cpu_HI[acc], t2);
            }
            break;
        case NM_MULT:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            {
                int acc = extract32(ctx->opcode, 14, 2);
                TCGv_i32 t2 = tcg_temp_new_i32();
                TCGv_i32 t3 = tcg_temp_new_i32();

                if (acc || ctx->insn_flags & ISA_MIPS_R6) {
                    check_dsp_r2(ctx);
                }
                gen_load_gpr(t0, rs);
                gen_load_gpr(t1, rt);
                tcg_gen_trunc_tl_i32(t2, t0);
                tcg_gen_trunc_tl_i32(t3, t1);
                tcg_gen_muls2_i32(t2, t3, t2, t3);
                tcg_gen_ext_i32_tl(cpu_LO[acc], t2);
                tcg_gen_ext_i32_tl(cpu_HI[acc], t3);
            }
            break;
        case NM_EXTRV_W:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_load_gpr(v1_t, rs);
            gen_helper_extr_w(t0, tcg_constant_tl(rd >> 3), v1_t, tcg_env);
            gen_store_gpr(t0, ret);
            break;
        }
        break;
    case NM_POOL32AXF_2_8_15:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 9, 3)) {
        case NM_DPAX_W_PH:
        case NM_DPAQ_SA_L_W:
        case NM_DPSX_W_PH:
        case NM_DPSQ_SA_L_W:
            MIPS_FACTS_ARM();
            gen_pool32axf_2_multiply(ctx, opc, v0_t, v1_t, rd);
            break;
        case NM_MADDU:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            {
                int acc = extract32(ctx->opcode, 14, 2);
                TCGv_i64 t2 = tcg_temp_new_i64();
                TCGv_i64 t3 = tcg_temp_new_i64();

                gen_load_gpr(t0, rs);
                gen_load_gpr(t1, rt);
                tcg_gen_ext32u_tl(t0, t0);
                tcg_gen_ext32u_tl(t1, t1);
                tcg_gen_extu_tl_i64(t2, t0);
                tcg_gen_extu_tl_i64(t3, t1);
                tcg_gen_mul_i64(t2, t2, t3);
                tcg_gen_concat_tl_i64(t3, cpu_LO[acc], cpu_HI[acc]);
                tcg_gen_add_i64(t2, t2, t3);
                gen_move_low32(cpu_LO[acc], t2);
                gen_move_high32(cpu_HI[acc], t2);
            }
            break;
        case NM_MULTU:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            {
                int acc = extract32(ctx->opcode, 14, 2);
                TCGv_i32 t2 = tcg_temp_new_i32();
                TCGv_i32 t3 = tcg_temp_new_i32();

                if (acc || ctx->insn_flags & ISA_MIPS_R6) {
                    check_dsp_r2(ctx);
                }
                gen_load_gpr(t0, rs);
                gen_load_gpr(t1, rt);
                tcg_gen_trunc_tl_i32(t2, t0);
                tcg_gen_trunc_tl_i32(t3, t1);
                tcg_gen_mulu2_i32(t2, t3, t2, t3);
                tcg_gen_ext_i32_tl(cpu_LO[acc], t2);
                tcg_gen_ext_i32_tl(cpu_HI[acc], t3);
            }
            break;
        case NM_EXTRV_R_W:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_extr_r_w(t0, tcg_constant_tl(rd >> 3), v1_t, tcg_env);
            gen_store_gpr(t0, ret);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_POOL32AXF_2_16_23:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 9, 3)) {
        case NM_DPAU_H_QBL:
        case NM_DPAQX_S_W_PH:
        case NM_DPSU_H_QBL:
        case NM_DPSQX_S_W_PH:
        case NM_MULSA_W_PH:
            MIPS_FACTS_ARM();
            gen_pool32axf_2_multiply(ctx, opc, v0_t, v1_t, rd);
            break;
        case NM_EXTPV:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_extp(t0, tcg_constant_tl(rd >> 3), v1_t, tcg_env);
            gen_store_gpr(t0, ret);
            break;
        case NM_MSUB:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            {
                int acc = extract32(ctx->opcode, 14, 2);
                TCGv_i64 t2 = tcg_temp_new_i64();
                TCGv_i64 t3 = tcg_temp_new_i64();

                gen_load_gpr(t0, rs);
                gen_load_gpr(t1, rt);
                tcg_gen_ext_tl_i64(t2, t0);
                tcg_gen_ext_tl_i64(t3, t1);
                tcg_gen_mul_i64(t2, t2, t3);
                tcg_gen_concat_tl_i64(t3, cpu_LO[acc], cpu_HI[acc]);
                tcg_gen_sub_i64(t2, t3, t2);
                gen_move_low32(cpu_LO[acc], t2);
                gen_move_high32(cpu_HI[acc], t2);
            }
            break;
        case NM_EXTRV_RS_W:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_extr_rs_w(t0, tcg_constant_tl(rd >> 3), v1_t, tcg_env);
            gen_store_gpr(t0, ret);
            break;
        }
        break;
    case NM_POOL32AXF_2_24_31:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 9, 3)) {
        case NM_DPAU_H_QBR:
        case NM_DPAQX_SA_W_PH:
        case NM_DPSU_H_QBR:
        case NM_DPSQX_SA_W_PH:
        case NM_MULSAQ_S_W_PH:
            MIPS_FACTS_ARM();
            gen_pool32axf_2_multiply(ctx, opc, v0_t, v1_t, rd);
            break;
        case NM_EXTPDPV:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_extpdp(t0, tcg_constant_tl(rd >> 3), v1_t, tcg_env);
            gen_store_gpr(t0, ret);
            break;
        case NM_MSUBU:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            {
                int acc = extract32(ctx->opcode, 14, 2);
                TCGv_i64 t2 = tcg_temp_new_i64();
                TCGv_i64 t3 = tcg_temp_new_i64();

                gen_load_gpr(t0, rs);
                gen_load_gpr(t1, rt);
                tcg_gen_ext32u_tl(t0, t0);
                tcg_gen_ext32u_tl(t1, t1);
                tcg_gen_extu_tl_i64(t2, t0);
                tcg_gen_extu_tl_i64(t3, t1);
                tcg_gen_mul_i64(t2, t2, t3);
                tcg_gen_concat_tl_i64(t3, cpu_LO[acc], cpu_HI[acc]);
                tcg_gen_sub_i64(t2, t3, t2);
                gen_move_low32(cpu_LO[acc], t2);
                gen_move_high32(cpu_HI[acc], t2);
            }
            break;
        case NM_EXTRV_S_H:
            MIPS_FACTS_ARM();
            check_dsp(ctx);
            gen_helper_extr_s_h(t0, tcg_constant_tl(rd >> 3), v1_t, tcg_env);
            gen_store_gpr(t0, ret);
            break;
        }
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}

static void gen_pool32axf_4_nanomips_insn(DisasContext *ctx, uint32_t opc,
                                          int rt, int rs)
{
    int ret = rt;
    TCGv t0 = tcg_temp_new();
    TCGv v0_t = tcg_temp_new();

    gen_load_gpr(v0_t, rs);

    switch (opc) {
    case NM_ABSQ_S_QB:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_absq_s_qb(v0_t, v0_t, tcg_env);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_ABSQ_S_PH:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_absq_s_ph(v0_t, v0_t, tcg_env);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_ABSQ_S_W:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_absq_s_w(v0_t, v0_t, tcg_env);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEQ_W_PHL:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        tcg_gen_andi_tl(v0_t, v0_t, 0xFFFF0000);
        tcg_gen_ext32s_tl(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEQ_W_PHR:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        tcg_gen_andi_tl(v0_t, v0_t, 0x0000FFFF);
        tcg_gen_shli_tl(v0_t, v0_t, 16);
        tcg_gen_ext32s_tl(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEQU_PH_QBL:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_precequ_ph_qbl(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEQU_PH_QBR:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_precequ_ph_qbr(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEQU_PH_QBLA:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_precequ_ph_qbla(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEQU_PH_QBRA:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_precequ_ph_qbra(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEU_PH_QBL:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_preceu_ph_qbl(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEU_PH_QBR:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_preceu_ph_qbr(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEU_PH_QBLA:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_preceu_ph_qbla(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_PRECEU_PH_QBRA:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_preceu_ph_qbra(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_REPLV_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        tcg_gen_ext16u_tl(v0_t, v0_t);
        tcg_gen_shli_tl(t0, v0_t, 16);
        tcg_gen_or_tl(v0_t, v0_t, t0);
        tcg_gen_ext32s_tl(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_REPLV_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        tcg_gen_ext8u_tl(v0_t, v0_t);
        tcg_gen_shli_tl(t0, v0_t, 8);
        tcg_gen_or_tl(v0_t, v0_t, t0);
        tcg_gen_shli_tl(t0, v0_t, 16);
        tcg_gen_or_tl(v0_t, v0_t, t0);
        tcg_gen_ext32s_tl(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_BITREV:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_bitrev(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_INSV:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        {
            TCGv tv0 = tcg_temp_new();

            gen_load_gpr(tv0, rt);
            gen_helper_insv(v0_t, tcg_env, v0_t, tv0);
            gen_store_gpr(v0_t, ret);
        }
        break;
    case NM_RADDU_W_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_raddu_w_qb(v0_t, v0_t);
        gen_store_gpr(v0_t, ret);
        break;
    case NM_BITSWAP:
        MIPS_FACTS_ARM();
        gen_bitswap(ctx, OPC_BITSWAP, ret, rs);
        break;
    case NM_CLO:
        MIPS_FACTS_ARM();
        check_nms(ctx);
        gen_cl(ctx, OPC_CLO, ret, rs);
        break;
    case NM_CLZ:
        MIPS_FACTS_ARM();
        check_nms(ctx);
        gen_cl(ctx, OPC_CLZ, ret, rs);
        break;
    case NM_WSBH:
        MIPS_FACTS_ARM();
        gen_bshfl(ctx, OPC_WSBH, ret, rs);
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}

static void gen_pool32axf_7_nanomips_insn(DisasContext *ctx, uint32_t opc,
                                          int rt, int rs, int rd)
{
    TCGv t0 = tcg_temp_new();
    TCGv rs_t = tcg_temp_new();

    gen_load_gpr(rs_t, rs);

    switch (opc) {
    case NM_SHRA_R_QB:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 12, 1)) {
        case 0:
            /* NM_SHRA_QB */
            MIPS_FACTS_ARM();
            gen_helper_shra_qb(t0, tcg_constant_tl(rd >> 2), rs_t);
            gen_store_gpr(t0, rt);
            break;
        case 1:
            /* NM_SHRA_R_QB */
            MIPS_FACTS_ARM();
            gen_helper_shra_r_qb(t0, tcg_constant_tl(rd >> 2), rs_t);
            gen_store_gpr(t0, rt);
            break;
        }
        break;
    case NM_SHRL_PH:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_shrl_ph(t0, tcg_constant_tl(rd >> 1), rs_t);
        gen_store_gpr(t0, rt);
        break;
    case NM_REPL_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        {
            int16_t imm;
            target_long result;
            imm = extract32(ctx->opcode, 13, 8);
            result = (uint32_t)imm << 24 |
                     (uint32_t)imm << 16 |
                     (uint32_t)imm << 8  |
                     (uint32_t)imm;
            result = (int32_t)result;
            gen_store_gpr(tcg_constant_tl(result), rt);
        }
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}


static void gen_pool32axf_nanomips_insn(CPUMIPSState *env, DisasContext *ctx)
{
    int rt = extract32(ctx->opcode, 21, 5);
    int rs = extract32(ctx->opcode, 16, 5);
    int rd = extract32(ctx->opcode, 11, 5);

    switch (extract32(ctx->opcode, 6, 3)) {
    case NM_POOL32AXF_1:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        {
            int32_t op1 = extract32(ctx->opcode, 9, 3);
            gen_pool32axf_1_nanomips_insn(ctx, op1, rt, rs, rd);
        }
        break;
    case NM_POOL32AXF_2:
        MIPS_FACTS_ARM();
        {
            int32_t op1 = extract32(ctx->opcode, 12, 2);
            gen_pool32axf_2_nanomips_insn(ctx, op1, rt, rs, rd);
        }
        break;
    case NM_POOL32AXF_4:
        MIPS_FACTS_ARM();
        {
            int32_t op1 = extract32(ctx->opcode, 9, 7);
            gen_pool32axf_4_nanomips_insn(ctx, op1, rt, rs);
        }
        break;
    case NM_POOL32AXF_5:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 9, 7)) {
#ifndef CONFIG_USER_ONLY
        case NM_TLBP:
            MIPS_FACTS_ARM();
            gen_cp0(env, ctx, OPC_TLBP, 0, 0);
            break;
        case NM_TLBR:
            MIPS_FACTS_ARM();
            gen_cp0(env, ctx, OPC_TLBR, 0, 0);
            break;
        case NM_TLBWI:
            MIPS_FACTS_ARM();
            gen_cp0(env, ctx, OPC_TLBWI, 0, 0);
            break;
        case NM_TLBWR:
            MIPS_FACTS_ARM();
            gen_cp0(env, ctx, OPC_TLBWR, 0, 0);
            break;
        case NM_TLBINV:
            MIPS_FACTS_ARM();
            gen_cp0(env, ctx, OPC_TLBINV, 0, 0);
            break;
        case NM_TLBINVF:
            MIPS_FACTS_ARM();
            gen_cp0(env, ctx, OPC_TLBINVF, 0, 0);
            break;
        case NM_DI:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            check_cp0_enabled(ctx);
            {
                TCGv t0 = tcg_temp_new();

                save_cpu_state(ctx, 1);
                gen_helper_di(t0, tcg_env);
                gen_store_gpr(t0, rt);
            /* Stop translation as we may have switched the execution mode */
                ctx->base.is_jmp = DISAS_STOP;
            }
            break;
        case NM_EI:
            MIPS_FACTS_ARM();
            check_cp0_enabled(ctx);
            {
                TCGv t0 = tcg_temp_new();

                save_cpu_state(ctx, 1);
                gen_helper_ei(t0, tcg_env);
                gen_store_gpr(t0, rt);
            /* Stop translation as we may have switched the execution mode */
                ctx->base.is_jmp = DISAS_STOP;
            }
            break;
        case NM_RDPGPR:
            MIPS_FACTS_ARM();
            check_cp0_enabled(ctx);
            gen_load_srsgpr(rs, rt);
            break;
        case NM_WRPGPR:
            MIPS_FACTS_ARM();
            check_cp0_enabled(ctx);
            gen_store_srsgpr(rs, rt);
            break;
        case NM_WAIT:
            MIPS_FACTS_ARM();
            gen_cp0(env, ctx, OPC_WAIT, 0, 0);
            break;
        case NM_DERET:
            MIPS_FACTS_ARM();
            gen_cp0(env, ctx, OPC_DERET, 0, 0);
            break;
        case NM_ERETX:
            MIPS_FACTS_ARM();
            gen_cp0(env, ctx, OPC_ERET, 0, 0);
            break;
#endif
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_POOL32AXF_7:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        {
            int32_t op1 = extract32(ctx->opcode, 9, 3);
            gen_pool32axf_7_nanomips_insn(ctx, op1, rt, rs, rd);
        }
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}

/* Immediate Value Compact Branches */
static void gen_compute_imm_branch(DisasContext *ctx, uint32_t opc,
                                   int rt, int32_t imm, int32_t offset)
{
    TCGCond cond = TCG_COND_ALWAYS;
    TCGv t0 = tcg_temp_new();
    TCGv timm = tcg_constant_tl(imm);

    gen_load_gpr(t0, rt);
    ctx->btarget = addr_add(ctx, ctx->base.pc_next + 4, offset);

    /* Load needed operands and calculate btarget */
    switch (opc) {
    case NM_BEQIC:
        MIPS_FACTS_ARM();
        if (rt == 0 && imm == 0) {
            /* Unconditional branch */
        } else if (rt == 0 && imm != 0) {
            /* Treat as NOP */
            return;
        } else {
            cond = TCG_COND_EQ;
        }
        break;
    case NM_BBEQZC:
    case NM_BBNEZC:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_nms(ctx);
        if (imm >= 32 && !(ctx->hflags & MIPS_HFLAG_64)) {
            gen_reserved_instruction(ctx);
            return;
        } else if (rt == 0 && opc == NM_BBEQZC) {
            /* Unconditional branch */
        } else if (rt == 0 && opc == NM_BBNEZC) {
            /* Treat as NOP */
            return;
        } else {
            tcg_gen_shri_tl(t0, t0, imm);
            tcg_gen_andi_tl(t0, t0, 1);
            timm = tcg_constant_tl(0);
            if (opc == NM_BBEQZC) {
                cond = TCG_COND_EQ;
            } else {
                cond = TCG_COND_NE;
            }
        }
        break;
    case NM_BNEIC:
        MIPS_FACTS_ARM();
        if (rt == 0 && imm == 0) {
            /* Treat as NOP */
            return;
        } else if (rt == 0 && imm != 0) {
            /* Unconditional branch */
        } else {
            cond = TCG_COND_NE;
        }
        break;
    case NM_BGEIC:
        MIPS_FACTS_ARM();
        if (rt == 0 && imm == 0) {
            /* Unconditional branch */
        } else  {
            cond = TCG_COND_GE;
        }
        break;
    case NM_BLTIC:
        MIPS_FACTS_ARM();
        cond = TCG_COND_LT;
        break;
    case NM_BGEIUC:
        MIPS_FACTS_ARM();
        if (rt == 0 && imm == 0) {
            /* Unconditional branch */
        } else  {
            cond = TCG_COND_GEU;
        }
        break;
    case NM_BLTIUC:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        cond = TCG_COND_LTU;
        break;
    default:
        MIPS_FACTS_ARM();
        MIPS_INVAL("Immediate Value Compact branch");
        gen_reserved_instruction(ctx);
        return;
    }

    /* branch completion */
    clear_branch_hflags(ctx);
    ctx->base.is_jmp = DISAS_NORETURN;

    /*
     * The exits to the branch's target are its taken side, here and in the
     * two generators below, which end the block themselves: they come last,
     * the mark standing from where it is made to the instruction's end.
     * PLAN 02 §2: "a branch whose target is its own fall-through still has a
     * direction"
     */
    if (cond == TCG_COND_ALWAYS) {
        /* Uncoditional compact branch */
        plugin_gen_taken_side();
        gen_goto_tb(ctx, 0, ctx->btarget);
    } else {
        /* Conditional compact branch */
        TCGLabel *taken = gen_new_label();

        tcg_gen_brcond_tl(cond, t0, timm, taken);

        gen_goto_tb(ctx, 0, ctx->base.pc_next + 4);
        gen_set_label(taken);

        plugin_gen_taken_side();
        gen_goto_tb(ctx, 1, ctx->btarget);
    }
}

/* P.BALRSC type nanoMIPS R6 branches: BALRSC and BRSC */
static void gen_compute_nanomips_pbalrsc_branch(DisasContext *ctx, int rs,
                                                int rt)
{
    TCGv t0 = tcg_temp_new();

    /* load rs */
    gen_load_gpr(t0, rs);

    /* link */
    if (rt != 0) {
        tcg_gen_movi_tl(cpu_gpr[rt], ctx->base.pc_next + 4);
    }

    /* calculate btarget */
    tcg_gen_shli_tl(t0, t0, 1);
    gen_op_addr_add(ctx, btarget, tcg_constant_tl(ctx->base.pc_next + 4), t0);

    /* branch completion */
    clear_branch_hflags(ctx);
    ctx->base.is_jmp = DISAS_NORETURN;

    /* unconditional branch to register */
    /*
     * PLAN 02 §2: "a branch whose target is its own fall-through still has a
     * direction"
     */
    plugin_gen_taken_side();
    tcg_gen_mov_tl(cpu_PC, btarget);
    tcg_gen_lookup_and_goto_ptr();
}

/* nanoMIPS Branches */
static void gen_compute_compact_branch_nm(DisasContext *ctx, uint32_t opc,
                                       int rs, int rt, int32_t offset)
{
    int bcond_compute = 0;
    TCGv t0 = tcg_temp_new();
    TCGv t1 = tcg_temp_new();

    /* Load needed operands and calculate btarget */
    switch (opc) {
    /* compact branch */
    case OPC_BGEC:
    case OPC_BLTC:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        gen_load_gpr(t0, rs);
        gen_load_gpr(t1, rt);
        bcond_compute = 1;
        ctx->btarget = addr_add(ctx, ctx->base.pc_next + 4, offset);
        break;
    case OPC_BGEUC:
    case OPC_BLTUC:
        MIPS_FACTS_ARM();
        if (rs == 0 || rs == rt) {
            /* OPC_BLEZALC, OPC_BGEZALC */
            /* OPC_BGTZALC, OPC_BLTZALC */
            tcg_gen_movi_tl(cpu_gpr[31], ctx->base.pc_next + 4);
        }
        gen_load_gpr(t0, rs);
        gen_load_gpr(t1, rt);
        bcond_compute = 1;
        ctx->btarget = addr_add(ctx, ctx->base.pc_next + 4, offset);
        break;
    case OPC_BC:
        MIPS_FACTS_ARM();
        ctx->btarget = addr_add(ctx, ctx->base.pc_next + 4, offset);
        break;
    case OPC_BEQZC:
        MIPS_FACTS_ARM();
        if (rs != 0) {
            /* OPC_BEQZC, OPC_BNEZC */
            gen_load_gpr(t0, rs);
            bcond_compute = 1;
            ctx->btarget = addr_add(ctx, ctx->base.pc_next + 4, offset);
        } else {
            /* OPC_JIC, OPC_JIALC */
            TCGv tbase = tcg_temp_new();

            gen_load_gpr(tbase, rt);
            gen_op_addr_addi(ctx, btarget, tbase, offset);
        }
        break;
    default:
        MIPS_FACTS_ARM();
        MIPS_INVAL("Compact branch/jump");
        gen_reserved_instruction(ctx);
        return;
    }

    if (bcond_compute == 0) {
        /* Uncoditional compact branch */
        switch (opc) {
        case OPC_BC:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            /*
             * The branch ends the block, as the conditional ones below and
             * the immediate ones above say of theirs: the base went on to
             * translate what follows it into the same block, behind an
             * exit that is always taken.
             * PLAN 02 §2: "a branch whose target is its own fall-through
             * still has a direction"
             */
            clear_branch_hflags(ctx);
            ctx->base.is_jmp = DISAS_NORETURN;
            plugin_gen_taken_side();
            gen_goto_tb(ctx, 0, ctx->btarget);
            break;
        default:
            MIPS_FACTS_ARM();
            MIPS_INVAL("Compact branch/jump");
            gen_reserved_instruction(ctx);
            return;
        }
    } else {
        /* Conditional compact branch */
        TCGLabel *taken = gen_new_label();

        switch (opc) {
        case OPC_BGEUC:
            MIPS_FACTS_ARM();
            if (rs == 0 && rt != 0) {
                /* OPC_BLEZALC */
                tcg_gen_brcondi_tl(TCG_COND_LE, t1, 0, taken);
            } else if (rs != 0 && rt != 0 && rs == rt) {
                /* OPC_BGEZALC */
                tcg_gen_brcondi_tl(TCG_COND_GE, t1, 0, taken);
            } else {
                /* OPC_BGEUC */
                tcg_gen_brcond_tl(TCG_COND_GEU, t0, t1, taken);
            }
            break;
        case OPC_BLTUC:
            MIPS_FACTS_ARM();
            if (rs == 0 && rt != 0) {
                /* OPC_BGTZALC */
                tcg_gen_brcondi_tl(TCG_COND_GT, t1, 0, taken);
            } else if (rs != 0 && rt != 0 && rs == rt) {
                /* OPC_BLTZALC */
                tcg_gen_brcondi_tl(TCG_COND_LT, t1, 0, taken);
            } else {
                /* OPC_BLTUC */
                tcg_gen_brcond_tl(TCG_COND_LTU, t0, t1, taken);
            }
            break;
        case OPC_BGEC:
            MIPS_FACTS_ARM();
            if (rs == 0 && rt != 0) {
                /* OPC_BLEZC */
                tcg_gen_brcondi_tl(TCG_COND_LE, t1, 0, taken);
            } else if (rs != 0 && rt != 0 && rs == rt) {
                /* OPC_BGEZC */
                tcg_gen_brcondi_tl(TCG_COND_GE, t1, 0, taken);
            } else {
                /* OPC_BGEC */
                tcg_gen_brcond_tl(TCG_COND_GE, t0, t1, taken);
            }
            break;
        case OPC_BLTC:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            if (rs == 0 && rt != 0) {
                /* OPC_BGTZC */
                tcg_gen_brcondi_tl(TCG_COND_GT, t1, 0, taken);
            } else if (rs != 0 && rt != 0 && rs == rt) {
                /* OPC_BLTZC */
                tcg_gen_brcondi_tl(TCG_COND_LT, t1, 0, taken);
            } else {
                /* OPC_BLTC */
                tcg_gen_brcond_tl(TCG_COND_LT, t0, t1, taken);
            }
            break;
        case OPC_BEQZC:
            MIPS_FACTS_ARM();
            tcg_gen_brcondi_tl(TCG_COND_EQ, t0, 0, taken);
            break;
        default:
            MIPS_FACTS_ARM();
            MIPS_INVAL("Compact conditional branch/jump");
            gen_reserved_instruction(ctx);
            return;
        }

        /* branch completion */
        clear_branch_hflags(ctx);
        ctx->base.is_jmp = DISAS_NORETURN;

        /* Generating branch here as compact branches don't have delay slot */
        /*
         * PLAN 02 §2: "a branch whose target is its own fall-through still
         * has a direction"
         */
        gen_goto_tb(ctx, 0, ctx->base.pc_next + 4);
        gen_set_label(taken);

        plugin_gen_taken_side();
        gen_goto_tb(ctx, 1, ctx->btarget);
    }
}


/*
 * nanoMIPS CP1 Branches
 * PLAN 04 §2.1: "every register the instruction may read and may write, from
 * the decode rule"
 */
static void gen_compute_branch_cp1_nm(DisasContext *ctx, uint32_t op,
                                   int32_t ft, int32_t offset)
{
    target_ulong btarget;
    TCGv_i64 t0 = tcg_temp_new_i64();

    gen_load_fpr64(ctx, t0, ft);
    tcg_gen_andi_i64(t0, t0, 1);

    btarget = addr_add(ctx, ctx->base.pc_next + 4, offset);

    switch (op) {
    case NM_BC1EQZC:
        MIPS_FACTS_ARM();
        tcg_gen_xori_i64(t0, t0, 1);
        ctx->hflags |= MIPS_HFLAG_BC;
        break;
    case NM_BC1NEZC:
        /* t0 already set */
        MIPS_FACTS_ARM();
        ctx->hflags |= MIPS_HFLAG_BC;
        break;
    default:
        MIPS_FACTS_ARM();
        MIPS_INVAL("cp1 cond branch");
        gen_reserved_instruction(ctx);
        return;
    }

    tcg_gen_trunc_i64_tl(bcond, t0);

    ctx->btarget = btarget;
}


static void gen_p_lsx(DisasContext *ctx, int rd, int rs, int rt)
{
    TCGv t0, t1;
    t0 = tcg_temp_new();
    t1 = tcg_temp_new();

    gen_load_gpr(t0, rs);
    gen_load_gpr(t1, rt);

    if ((extract32(ctx->opcode, 6, 1)) == 1) {
        /* PP.LSXS instructions require shifting */
        switch (extract32(ctx->opcode, 7, 4)) {
        case NM_SHXS:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            check_nms(ctx);
            /* fall through */
        case NM_LHXS:
        case NM_LHUXS:
            MIPS_FACTS_ARM();
            tcg_gen_shli_tl(t0, t0, 1);
            break;
        case NM_SWXS:
            MIPS_FACTS_ARM();
            check_nms(ctx);
            /* fall through */
        case NM_LWXS:
        case NM_LWC1XS:
        case NM_SWC1XS:
            MIPS_FACTS_ARM();
            tcg_gen_shli_tl(t0, t0, 2);
            break;
        case NM_LDC1XS:
        case NM_SDC1XS:
            MIPS_FACTS_ARM();
            tcg_gen_shli_tl(t0, t0, 3);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            return;
        }
    }
    gen_op_addr_add(ctx, t0, t0, t1);

    switch (extract32(ctx->opcode, 7, 4)) {
    case NM_LBX:
        MIPS_FACTS_ARM();
        tcg_gen_qemu_ld_tl(t0, t0, ctx->mem_idx, MO_SB);
        gen_store_gpr(t0, rd);
        break;
    case NM_LHX:
    /*case NM_LHXS:*/
        MIPS_FACTS_ARM();
        tcg_gen_qemu_ld_tl(t0, t0, ctx->mem_idx,
                        mo_endian(ctx) | MO_SW | ctx->default_tcg_memop_mask);
        gen_store_gpr(t0, rd);
        break;
    case NM_LWX:
    /*case NM_LWXS:*/
        MIPS_FACTS_ARM();
        tcg_gen_qemu_ld_tl(t0, t0, ctx->mem_idx,
                        mo_endian(ctx) | MO_SL | ctx->default_tcg_memop_mask);
        gen_store_gpr(t0, rd);
        break;
    case NM_LBUX:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        tcg_gen_qemu_ld_tl(t0, t0, ctx->mem_idx, MO_UB);
        gen_store_gpr(t0, rd);
        break;
    case NM_LHUX:
    /*case NM_LHUXS:*/
        MIPS_FACTS_ARM();
        tcg_gen_qemu_ld_tl(t0, t0, ctx->mem_idx,
                        mo_endian(ctx) | MO_UW | ctx->default_tcg_memop_mask);
        gen_store_gpr(t0, rd);
        break;
    case NM_SBX:
        MIPS_FACTS_ARM();
        check_nms(ctx);
        gen_load_gpr(t1, rd);
        tcg_gen_qemu_st_tl(t1, t0, ctx->mem_idx, MO_8);
        break;
    case NM_SHX:
    /*case NM_SHXS:*/
        MIPS_FACTS_ARM();
        check_nms(ctx);
        gen_load_gpr(t1, rd);
        tcg_gen_qemu_st_tl(t1, t0, ctx->mem_idx,
                        mo_endian(ctx) | MO_UW | ctx->default_tcg_memop_mask);
        break;
    case NM_SWX:
    /*case NM_SWXS:*/
        MIPS_FACTS_ARM();
        check_nms(ctx);
        gen_load_gpr(t1, rd);
        tcg_gen_qemu_st_tl(t1, t0, ctx->mem_idx,
                        mo_endian(ctx) | MO_UL | ctx->default_tcg_memop_mask);
        break;
    case NM_LWC1X:
    /*case NM_LWC1XS:*/
    case NM_LDC1X:
    /*case NM_LDC1XS:*/
    case NM_SWC1X:
    /*case NM_SWC1XS:*/
    case NM_SDC1X:
    /*case NM_SDC1XS:*/
        MIPS_FACTS_ARM();
        if (ctx->CP0_Config1 & (1 << CP0C1_FP)) {
            check_cp1_enabled(ctx);
            switch (extract32(ctx->opcode, 7, 4)) {
            case NM_LWC1X:
            /*case NM_LWC1XS:*/
                /*
                 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
                 * the companion `*_translate.c*` files"
                 */
                MIPS_FACTS_ARM();
                gen_flt_ldst(ctx, OPC_LWC1, rd, t0);
                break;
            case NM_LDC1X:
            /*case NM_LDC1XS:*/
                MIPS_FACTS_ARM();
                gen_flt_ldst(ctx, OPC_LDC1, rd, t0);
                break;
            case NM_SWC1X:
            /*case NM_SWC1XS:*/
                MIPS_FACTS_ARM();
                gen_flt_ldst(ctx, OPC_SWC1, rd, t0);
                break;
            case NM_SDC1X:
            /*case NM_SDC1XS:*/
                MIPS_FACTS_ARM();
                gen_flt_ldst(ctx, OPC_SDC1, rd, t0);
                break;
            }
        } else {
            generate_exception_err(ctx, EXCP_CpU, 1);
        }
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}

static void gen_pool32f_nanomips_insn(DisasContext *ctx)
{
    int rt, rs, rd;

    rt = extract32(ctx->opcode, 21, 5);
    rs = extract32(ctx->opcode, 16, 5);
    rd = extract32(ctx->opcode, 11, 5);

    if (!(ctx->CP0_Config1 & (1 << CP0C1_FP))) {
        gen_reserved_instruction(ctx);
        return;
    }
    check_cp1_enabled(ctx);
    switch (extract32(ctx->opcode, 0, 3)) {
    case NM_POOL32F_0:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 3, 7)) {
        case NM_RINT_S:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_RINT_S, 0, rt, rs, 0);
            break;
        case NM_RINT_D:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_RINT_D, 0, rt, rs, 0);
            break;
        case NM_CLASS_S:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_CLASS_S, 0, rt, rs, 0);
            break;
        case NM_CLASS_D:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_CLASS_D, 0, rt, rs, 0);
            break;
        case NM_ADD_S:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_ADD_S, rt, rs, rd, 0);
            break;
        case NM_ADD_D:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_ADD_D, rt, rs, rd, 0);
            break;
        case NM_SUB_S:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_SUB_S, rt, rs, rd, 0);
            break;
        case NM_SUB_D:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_SUB_D, rt, rs, rd, 0);
            break;
        case NM_MUL_S:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_MUL_S, rt, rs, rd, 0);
            break;
        case NM_MUL_D:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_MUL_D, rt, rs, rd, 0);
            break;
        case NM_DIV_S:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_DIV_S, rt, rs, rd, 0);
            break;
        case NM_DIV_D:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_DIV_D, rt, rs, rd, 0);
            break;
        case NM_SELEQZ_S:
            MIPS_FACTS_ARM();
            gen_sel_s(ctx, OPC_SELEQZ_S, rd, rt, rs);
            break;
        case NM_SELEQZ_D:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            gen_sel_d(ctx, OPC_SELEQZ_D, rd, rt, rs);
            break;
        case NM_SELNEZ_S:
            MIPS_FACTS_ARM();
            gen_sel_s(ctx, OPC_SELNEZ_S, rd, rt, rs);
            break;
        case NM_SELNEZ_D:
            MIPS_FACTS_ARM();
            gen_sel_d(ctx, OPC_SELNEZ_D, rd, rt, rs);
            break;
        case NM_SEL_S:
            MIPS_FACTS_ARM();
            gen_sel_s(ctx, OPC_SEL_S, rd, rt, rs);
            break;
        case NM_SEL_D:
            MIPS_FACTS_ARM();
            gen_sel_d(ctx, OPC_SEL_D, rd, rt, rs);
            break;
        case NM_MADDF_S:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_MADDF_S, rt, rs, rd, 0);
            break;
        case NM_MADDF_D:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_MADDF_D, rt, rs, rd, 0);
            break;
        case NM_MSUBF_S:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_MSUBF_S, rt, rs, rd, 0);
            break;
        case NM_MSUBF_D:
            MIPS_FACTS_ARM();
            gen_farith(ctx, OPC_MSUBF_D, rt, rs, rd, 0);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_POOL32F_3:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 3, 3)) {
        case NM_MIN_FMT:
            MIPS_FACTS_ARM();
            switch (extract32(ctx->opcode, 9, 1)) {
            case FMT_SDPS_S:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_MIN_S, rt, rs, rd, 0);
                break;
            case FMT_SDPS_D:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_MIN_D, rt, rs, rd, 0);
                break;
            }
            break;
        case NM_MAX_FMT:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            switch (extract32(ctx->opcode, 9, 1)) {
            case FMT_SDPS_S:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_MAX_S, rt, rs, rd, 0);
                break;
            case FMT_SDPS_D:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_MAX_D, rt, rs, rd, 0);
                break;
            }
            break;
        case NM_MINA_FMT:
            MIPS_FACTS_ARM();
            switch (extract32(ctx->opcode, 9, 1)) {
            case FMT_SDPS_S:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_MINA_S, rt, rs, rd, 0);
                break;
            case FMT_SDPS_D:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_MINA_D, rt, rs, rd, 0);
                break;
            }
            break;
        case NM_MAXA_FMT:
            MIPS_FACTS_ARM();
            switch (extract32(ctx->opcode, 9, 1)) {
            case FMT_SDPS_S:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_MAXA_S, rt, rs, rd, 0);
                break;
            case FMT_SDPS_D:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_MAXA_D, rt, rs, rd, 0);
                break;
            }
            break;
        case NM_POOL32FXF:
            MIPS_FACTS_ARM();
            switch (extract32(ctx->opcode, 6, 8)) {
            case NM_CFC1:
                MIPS_FACTS_ARM();
                gen_cp1(ctx, OPC_CFC1, rt, rs);
                break;
            case NM_CTC1:
                MIPS_FACTS_ARM();
                gen_cp1(ctx, OPC_CTC1, rt, rs);
                break;
            case NM_MFC1:
                MIPS_FACTS_ARM();
                gen_cp1(ctx, OPC_MFC1, rt, rs);
                break;
            case NM_MTC1:
                /*
                 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
                 * the companion `*_translate.c*` files"
                 */
                MIPS_FACTS_ARM();
                gen_cp1(ctx, OPC_MTC1, rt, rs);
                break;
            case NM_MFHC1:
                MIPS_FACTS_ARM();
                gen_cp1(ctx, OPC_MFHC1, rt, rs);
                break;
            case NM_MTHC1:
                MIPS_FACTS_ARM();
                gen_cp1(ctx, OPC_MTHC1, rt, rs);
                break;
            case NM_CVT_S_PL:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_CVT_S_PL, -1, rs, rt, 0);
                break;
            case NM_CVT_S_PU:
                MIPS_FACTS_ARM();
                gen_farith(ctx, OPC_CVT_S_PU, -1, rs, rt, 0);
                break;
            default:
                MIPS_FACTS_ARM();
                switch (extract32(ctx->opcode, 6, 9)) {
                case NM_CVT_L_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_L_S, -1, rs, rt, 0);
                    break;
                case NM_CVT_L_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_L_D, -1, rs, rt, 0);
                    break;
                case NM_CVT_W_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_W_S, -1, rs, rt, 0);
                    break;
                case NM_CVT_W_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_W_D, -1, rs, rt, 0);
                    break;
                case NM_RSQRT_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_RSQRT_S, -1, rs, rt, 0);
                    break;
                case NM_RSQRT_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_RSQRT_D, -1, rs, rt, 0);
                    break;
                case NM_SQRT_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_SQRT_S, -1, rs, rt, 0);
                    break;
                case NM_SQRT_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_SQRT_D, -1, rs, rt, 0);
                    break;
                case NM_RECIP_S:
                    /*
                     * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c`
                     * and the companion `*_translate.c*` files"
                     */
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_RECIP_S, -1, rs, rt, 0);
                    break;
                case NM_RECIP_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_RECIP_D, -1, rs, rt, 0);
                    break;
                case NM_FLOOR_L_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_FLOOR_L_S, -1, rs, rt, 0);
                    break;
                case NM_FLOOR_L_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_FLOOR_L_D, -1, rs, rt, 0);
                    break;
                case NM_FLOOR_W_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_FLOOR_W_S, -1, rs, rt, 0);
                    break;
                case NM_FLOOR_W_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_FLOOR_W_D, -1, rs, rt, 0);
                    break;
                case NM_CEIL_L_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CEIL_L_S, -1, rs, rt, 0);
                    break;
                case NM_CEIL_L_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CEIL_L_D, -1, rs, rt, 0);
                    break;
                case NM_CEIL_W_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CEIL_W_S, -1, rs, rt, 0);
                    break;
                case NM_CEIL_W_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CEIL_W_D, -1, rs, rt, 0);
                    break;
                case NM_TRUNC_L_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_TRUNC_L_S, -1, rs, rt, 0);
                    break;
                case NM_TRUNC_L_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_TRUNC_L_D, -1, rs, rt, 0);
                    break;
                case NM_TRUNC_W_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_TRUNC_W_S, -1, rs, rt, 0);
                    break;
                case NM_TRUNC_W_D:
                    /*
                     * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c`
                     * and the companion `*_translate.c*` files"
                     */
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_TRUNC_W_D, -1, rs, rt, 0);
                    break;
                case NM_ROUND_L_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_ROUND_L_S, -1, rs, rt, 0);
                    break;
                case NM_ROUND_L_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_ROUND_L_D, -1, rs, rt, 0);
                    break;
                case NM_ROUND_W_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_ROUND_W_S, -1, rs, rt, 0);
                    break;
                case NM_ROUND_W_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_ROUND_W_D, -1, rs, rt, 0);
                    break;
                case NM_MOV_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_MOV_S, -1, rs, rt, 0);
                    break;
                case NM_MOV_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_MOV_D, -1, rs, rt, 0);
                    break;
                case NM_ABS_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_ABS_S, -1, rs, rt, 0);
                    break;
                case NM_ABS_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_ABS_D, -1, rs, rt, 0);
                    break;
                case NM_NEG_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_NEG_S, -1, rs, rt, 0);
                    break;
                case NM_NEG_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_NEG_D, -1, rs, rt, 0);
                    break;
                case NM_CVT_D_S:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_D_S, -1, rs, rt, 0);
                    break;
                case NM_CVT_D_W:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_D_W, -1, rs, rt, 0);
                    break;
                case NM_CVT_D_L:
                    /*
                     * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c`
                     * and the companion `*_translate.c*` files"
                     */
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_D_L, -1, rs, rt, 0);
                    break;
                case NM_CVT_S_D:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_S_D, -1, rs, rt, 0);
                    break;
                case NM_CVT_S_W:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_S_W, -1, rs, rt, 0);
                    break;
                case NM_CVT_S_L:
                    MIPS_FACTS_ARM();
                    gen_farith(ctx, OPC_CVT_S_L, -1, rs, rt, 0);
                    break;
                default:
                    MIPS_FACTS_ARM();
                    gen_reserved_instruction(ctx);
                    break;
                }
                break;
            }
            break;
        default:
            /* Reserved, where the base translated them to nothing. */
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_POOL32F_5:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 3, 3)) {
        case NM_CMP_CONDN_S:
            MIPS_FACTS_ARM();
            gen_r6_cmp_s(ctx, extract32(ctx->opcode, 6, 5), rt, rs, rd);
            break;
        case NM_CMP_CONDN_D:
            MIPS_FACTS_ARM();
            gen_r6_cmp_d(ctx, extract32(ctx->opcode, 6, 5), rt, rs, rd);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}

static void gen_pool32a5_nanomips_insn(DisasContext *ctx, int opc,
                                       int rd, int rs, int rt)
{
    int ret = rd;
    TCGv t0 = tcg_temp_new();
    TCGv v1_t = tcg_temp_new();
    TCGv v2_t = tcg_temp_new();

    gen_load_gpr(v1_t, rs);
    gen_load_gpr(v2_t, rt);

    switch (opc) {
    case NM_CMP_EQ_PH:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_cmp_eq_ph(v1_t, v2_t, tcg_env);
        break;
    case NM_CMP_LT_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_cmp_lt_ph(v1_t, v2_t, tcg_env);
        break;
    case NM_CMP_LE_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_cmp_le_ph(v1_t, v2_t, tcg_env);
        break;
    case NM_CMPU_EQ_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_cmpu_eq_qb(v1_t, v2_t, tcg_env);
        break;
    case NM_CMPU_LT_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_cmpu_lt_qb(v1_t, v2_t, tcg_env);
        break;
    case NM_CMPU_LE_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_cmpu_le_qb(v1_t, v2_t, tcg_env);
        break;
    case NM_CMPGU_EQ_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_cmpgu_eq_qb(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_CMPGU_LT_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_cmpgu_lt_qb(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_CMPGU_LE_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_cmpgu_le_qb(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_CMPGDU_EQ_QB:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_cmpgu_eq_qb(v1_t, v1_t, v2_t);
        tcg_gen_deposit_tl(cpu_dspctrl, cpu_dspctrl, v1_t, 24, 4);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_CMPGDU_LT_QB:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_cmpgu_lt_qb(v1_t, v1_t, v2_t);
        tcg_gen_deposit_tl(cpu_dspctrl, cpu_dspctrl, v1_t, 24, 4);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_CMPGDU_LE_QB:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_cmpgu_le_qb(v1_t, v1_t, v2_t);
        tcg_gen_deposit_tl(cpu_dspctrl, cpu_dspctrl, v1_t, 24, 4);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_PACKRL_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_packrl_ph(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_PICK_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_pick_qb(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_PICK_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_pick_ph(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_ADDQ_S_W:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_addq_s_w(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_SUBQ_S_W:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_subq_s_w(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_ADDSC:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_addsc(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_ADDWC:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_addwc(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_ADDQ_S_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* ADDQ_PH */
            MIPS_FACTS_ARM();
            gen_helper_addq_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* ADDQ_S_PH */
            MIPS_FACTS_ARM();
            gen_helper_addq_s_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_ADDQH_R_PH:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* ADDQH_PH */
            MIPS_FACTS_ARM();
            gen_helper_addqh_ph(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* ADDQH_R_PH */
            MIPS_FACTS_ARM();
            gen_helper_addqh_r_ph(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_ADDQH_R_W:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* ADDQH_W */
            MIPS_FACTS_ARM();
            gen_helper_addqh_w(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* ADDQH_R_W */
            MIPS_FACTS_ARM();
            gen_helper_addqh_r_w(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_ADDU_S_QB:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* ADDU_QB */
            MIPS_FACTS_ARM();
            gen_helper_addu_qb(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* ADDU_S_QB */
            MIPS_FACTS_ARM();
            gen_helper_addu_s_qb(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_ADDU_S_PH:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* ADDU_PH */
            MIPS_FACTS_ARM();
            gen_helper_addu_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* ADDU_S_PH */
            MIPS_FACTS_ARM();
            gen_helper_addu_s_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_ADDUH_R_QB:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* ADDUH_QB */
            MIPS_FACTS_ARM();
            gen_helper_adduh_qb(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* ADDUH_R_QB */
            MIPS_FACTS_ARM();
            gen_helper_adduh_r_qb(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_SHRAV_R_PH:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SHRAV_PH */
            MIPS_FACTS_ARM();
            gen_helper_shra_ph(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* SHRAV_R_PH */
            MIPS_FACTS_ARM();
            gen_helper_shra_r_ph(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_SHRAV_R_QB:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SHRAV_QB */
            MIPS_FACTS_ARM();
            gen_helper_shra_qb(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* SHRAV_R_QB */
            MIPS_FACTS_ARM();
            gen_helper_shra_r_qb(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_SUBQ_S_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SUBQ_PH */
            MIPS_FACTS_ARM();
            gen_helper_subq_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* SUBQ_S_PH */
            MIPS_FACTS_ARM();
            gen_helper_subq_s_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_SUBQH_R_PH:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SUBQH_PH */
            MIPS_FACTS_ARM();
            gen_helper_subqh_ph(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* SUBQH_R_PH */
            MIPS_FACTS_ARM();
            gen_helper_subqh_r_ph(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_SUBQH_R_W:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SUBQH_W */
            MIPS_FACTS_ARM();
            gen_helper_subqh_w(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* SUBQH_R_W */
            MIPS_FACTS_ARM();
            gen_helper_subqh_r_w(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_SUBU_S_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SUBU_QB */
            MIPS_FACTS_ARM();
            gen_helper_subu_qb(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* SUBU_S_QB */
            MIPS_FACTS_ARM();
            gen_helper_subu_s_qb(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_SUBU_S_PH:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SUBU_PH */
            MIPS_FACTS_ARM();
            gen_helper_subu_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* SUBU_S_PH */
            MIPS_FACTS_ARM();
            gen_helper_subu_s_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_SUBUH_R_QB:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SUBUH_QB */
            MIPS_FACTS_ARM();
            gen_helper_subuh_qb(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* SUBUH_R_QB */
            MIPS_FACTS_ARM();
            gen_helper_subuh_r_qb(v1_t, v1_t, v2_t);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_SHLLV_S_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SHLLV_PH */
            MIPS_FACTS_ARM();
            gen_helper_shll_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* SHLLV_S_PH */
            MIPS_FACTS_ARM();
            gen_helper_shll_s_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_PRECR_SRA_R_PH_W:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* PRECR_SRA_PH_W */
            MIPS_FACTS_ARM();
            {
                TCGv_i32 sa_t = tcg_constant_i32(rd);
                /* $zero has no variable, which the base passed here */
                gen_helper_precr_sra_ph_w(v1_t, sa_t, v1_t, v2_t);
                gen_store_gpr(v1_t, rt);
            }
            break;
        case 1:
            /* PRECR_SRA_R_PH_W */
            MIPS_FACTS_ARM();
            {
                TCGv_i32 sa_t = tcg_constant_i32(rd);
                gen_helper_precr_sra_r_ph_w(v1_t, sa_t, v1_t, v2_t);
                gen_store_gpr(v1_t, rt);
            }
            break;
       }
        break;
    case NM_MULEU_S_PH_QBL:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_muleu_s_ph_qbl(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_MULEU_S_PH_QBR:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_muleu_s_ph_qbr(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_MULQ_RS_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_mulq_rs_ph(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_MULQ_S_PH:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_mulq_s_ph(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_MULQ_RS_W:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_mulq_rs_w(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_MULQ_S_W:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_mulq_s_w(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_APPEND:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_load_gpr(t0, rs);
        /* $zero has no variable, which the base shifted into here */
        if (rd != 0) {
            tcg_gen_deposit_tl(v2_t, t0, v2_t, rd, 32 - rd);
        }
        tcg_gen_ext32s_tl(v2_t, v2_t);
        gen_store_gpr(v2_t, rt);
        break;
    case NM_MODSUB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_modsub(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_SHRAV_R_W:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_shra_r_w(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_SHRLV_PH:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_shrl_ph(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_SHRLV_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_shrl_qb(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_SHLLV_QB:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_shll_qb(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_SHLLV_S_W:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_shll_s_w(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_SHILO:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        mips_facts_shilo(rd >> 3, INSN_FACTS_FN_nmshilo(ctx));
        {
            int16_t imm = extract32(ctx->opcode, 16, 7);

            gen_helper_shilo(tcg_constant_tl(rd >> 3),
                             tcg_constant_tl(imm), tcg_env);
        }
        break;
    case NM_MULEQ_S_W_PHL:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_muleq_s_w_phl(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_MULEQ_S_W_PHR:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_muleq_s_w_phr(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_MUL_S_PH:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* MUL_PH */
            MIPS_FACTS_ARM();
            gen_helper_mul_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        case 1:
            /* MUL_S_PH */
            MIPS_FACTS_ARM();
            gen_helper_mul_s_ph(v1_t, v1_t, v2_t, tcg_env);
            gen_store_gpr(v1_t, ret);
            break;
        }
        break;
    case NM_PRECR_QB_PH:
        MIPS_FACTS_ARM();
        check_dsp_r2(ctx);
        gen_helper_precr_qb_ph(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_PRECRQ_QB_PH:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_precrq_qb_ph(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_PRECRQ_PH_W:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_precrq_ph_w(v1_t, v1_t, v2_t);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_PRECRQ_RS_PH_W:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_precrq_rs_ph_w(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_PRECRQU_S_QB_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_precrqu_s_qb_ph(v1_t, v1_t, v2_t, tcg_env);
        gen_store_gpr(v1_t, ret);
        break;
    case NM_SHRA_R_W:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_shra_r_w(v1_t, tcg_constant_tl(rd), v1_t);
        gen_store_gpr(v1_t, rt);
        break;
    case NM_SHRA_R_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        tcg_gen_movi_tl(t0, rd >> 1);
        switch (extract32(ctx->opcode, 10, 1)) {
        case 0:
            /* SHRA_PH */
            MIPS_FACTS_ARM();
            gen_helper_shra_ph(v1_t, t0, v1_t);
            gen_store_gpr(v1_t, rt);
            break;
        case 1:
            /* SHRA_R_PH */
            MIPS_FACTS_ARM();
            gen_helper_shra_r_ph(v1_t, t0, v1_t);
            gen_store_gpr(v1_t, rt);
            break;
        }
        break;
    case NM_SHLL_S_PH:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        tcg_gen_movi_tl(t0, rd >> 1);
        switch (extract32(ctx->opcode, 10, 2)) {
        case 0:
            /* SHLL_PH */
            MIPS_FACTS_ARM();
            gen_helper_shll_ph(v1_t, t0, v1_t, tcg_env);
            gen_store_gpr(v1_t, rt);
            break;
        case 2:
            /* SHLL_S_PH */
            MIPS_FACTS_ARM();
            gen_helper_shll_s_ph(v1_t, t0, v1_t, tcg_env);
            gen_store_gpr(v1_t, rt);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_SHLL_S_W:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        gen_helper_shll_s_w(v1_t, tcg_constant_tl(rd), v1_t, tcg_env);
        gen_store_gpr(v1_t, rt);
        break;
    case NM_REPL_PH:
        MIPS_FACTS_ARM();
        check_dsp(ctx);
        {
            int16_t imm;
            imm = sextract32(ctx->opcode, 11, 11);
            imm = (int16_t)(imm << 6) >> 6;
            if (rt != 0) {
                tcg_gen_movi_tl(cpu_gpr[rt], dup_const(MO_16, imm));
            }
        }
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
}

static int decode_nanomips_32_48_opc(CPUMIPSState *env, DisasContext *ctx)
{
    uint16_t insn;
    uint32_t op;
    int rt, rs, rd;
    int offset;
    int imm;

    insn = translator_lduw(env, &ctx->base, ctx->base.pc_next + 2);
    ctx->opcode = (ctx->opcode << 16) | insn;

    rt = extract32(ctx->opcode, 21, 5);
    rs = extract32(ctx->opcode, 16, 5);
    rd = extract32(ctx->opcode, 11, 5);

    op = extract32(ctx->opcode, 26, 6);
    switch (op) {
    case NM_P_ADDIU:
        if (rt == 0) {
            /* P.RI */
            switch (extract32(ctx->opcode, 19, 2)) {
            case NM_SIGRIE:
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            case NM_P_SYSCALL:
                /*
                 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
                 * the companion `*_translate.c*` files"
                 */
                MIPS_FACTS_ARM();
                if ((extract32(ctx->opcode, 18, 1)) == NM_SYSCALL) {
                    generate_exception_end(ctx, EXCP_SYSCALL);
                } else {
                    gen_reserved_instruction(ctx);
                }
                break;
            case NM_BREAK:
                MIPS_FACTS_ARM();
                generate_exception_end(ctx, EXCP_BREAK);
                break;
            case NM_SDBBP:
                MIPS_FACTS_ARM();
                if (is_uhi(ctx, extract32(ctx->opcode, 0, 19))) {
                    ctx->base.is_jmp = DISAS_SEMIHOST;
                } else {
                    if (ctx->hflags & MIPS_HFLAG_SBRI) {
                        gen_reserved_in_state(ctx);
                    } else {
                        generate_exception_end(ctx, EXCP_DBp);
                    }
                }
                break;
            }
        } else {
            /* NM_ADDIU */
            imm = extract32(ctx->opcode, 0, 16);
            /*
             * ADDIU is the arm's own instruction, with a destination; with
             * $zero for it the encoding is one of the pool above.
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_OUTER();
            if (rs != 0) {
                tcg_gen_addi_tl(cpu_gpr[rt], cpu_gpr[rs], imm);
            } else {
                tcg_gen_movi_tl(cpu_gpr[rt], imm);
            }
            tcg_gen_ext32s_tl(cpu_gpr[rt], cpu_gpr[rt]);
        }
        break;
    case NM_ADDIUPC:
        MIPS_FACTS_ARM();
        if (rt != 0) {
            offset = sextract32(ctx->opcode, 0, 1) << 21 |
                     extract32(ctx->opcode, 1, 20) << 1;
            target_long addr = addr_add(ctx, ctx->base.pc_next + 4, offset);
            tcg_gen_movi_tl(cpu_gpr[rt], addr);
        }
        break;
    case NM_POOL32A:
        MIPS_FACTS_ARM();
        switch (ctx->opcode & 0x07) {
        case NM_POOL32A0:
            MIPS_FACTS_ARM();
            gen_pool32a0_nanomips_insn(env, ctx);
            break;
        case NM_POOL32A5:
            MIPS_FACTS_ARM();
            {
                int32_t op1 = extract32(ctx->opcode, 3, 7);
                gen_pool32a5_nanomips_insn(ctx, op1, rd, rs, rt);
            }
            break;
        case NM_POOL32A7:
            MIPS_FACTS_ARM();
            switch (extract32(ctx->opcode, 3, 3)) {
            case NM_P_LSX:
                MIPS_FACTS_ARM();
                gen_p_lsx(ctx, rd, rs, rt);
                break;
            case NM_LSA:
                MIPS_FACTS_ARM();
                /*
                 * In nanoMIPS, the shift field directly encodes the shift
                 * amount, meaning that the supported shift values are in
                 * the range 0 to 3 (instead of 1 to 4 in MIPSR6).
                 */
                gen_lsa(ctx, rd, rt, rs, extract32(ctx->opcode, 9, 2) - 1);
                break;
            case NM_EXTW:
                /*
                 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
                 * the companion `*_translate.c*` files"
                 */
                MIPS_FACTS_ARM();
                gen_ext(ctx, 32, rd, rs, rt, extract32(ctx->opcode, 6, 5));
                break;
            case NM_POOL32AXF:
                MIPS_FACTS_ARM();
                gen_pool32axf_nanomips_insn(env, ctx);
                break;
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_P_GP_W:
        MIPS_FACTS_ARM();
        switch (ctx->opcode & 0x03) {
        case NM_ADDIUGP_W:
            MIPS_FACTS_ARM();
            if (rt != 0) {
                offset = extract32(ctx->opcode, 0, 21);
                gen_op_addr_addi(ctx, cpu_gpr[rt], cpu_gpr[28], offset);
            }
            break;
        case NM_LWGP:
            MIPS_FACTS_ARM();
            gen_ld(ctx, OPC_LW, rt, 28, extract32(ctx->opcode, 2, 19) << 2);
            break;
        case NM_SWGP:
            MIPS_FACTS_ARM();
            gen_st(ctx, OPC_SW, rt, 28, extract32(ctx->opcode, 2, 19) << 2);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_P48I:
        MIPS_FACTS_ARM();
        {
            insn = translator_lduw(env, &ctx->base, ctx->base.pc_next + 4);
            target_long addr_off = extract32(ctx->opcode, 0, 16) | insn << 16;
            switch (extract32(ctx->opcode, 16, 5)) {
            case NM_LI48:
                /*
                 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
                 * the companion `*_translate.c*` files"
                 */
                MIPS_FACTS_ARM();
                check_nms(ctx);
                if (rt != 0) {
                    tcg_gen_movi_tl(cpu_gpr[rt], addr_off);
                }
                break;
            case NM_ADDIU48:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                if (rt != 0) {
                    tcg_gen_addi_tl(cpu_gpr[rt], cpu_gpr[rt], addr_off);
                    tcg_gen_ext32s_tl(cpu_gpr[rt], cpu_gpr[rt]);
                }
                break;
            case NM_ADDIUGP48:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                if (rt != 0) {
                    gen_op_addr_addi(ctx, cpu_gpr[rt], cpu_gpr[28], addr_off);
                }
                break;
            case NM_ADDIUPC48:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                if (rt != 0) {
                    target_long addr = addr_add(ctx, ctx->base.pc_next + 6,
                                                addr_off);

                    tcg_gen_movi_tl(cpu_gpr[rt], addr);
                }
                break;
            case NM_LWPC48:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                /*
                 * The load is made whatever its destination, as gen_ld()
                 * makes those of the other loads: into $zero it still
                 * faults or does not, where the base made none.
                 * PLAN 02 §1.1: "a register leaves the set only for an
                 * architectural reason, never because the emulator's
                 * translation elided it"
                 */
                {
                    target_long addr = addr_add(ctx, ctx->base.pc_next + 6,
                                                addr_off);
                    TCGv t0 = tcg_temp_new();

                    tcg_gen_qemu_ld_tl(t0, tcg_constant_tl(addr),
                                       ctx->mem_idx,
                                       mo_endian(ctx) | MO_SL
                                            | ctx->default_tcg_memop_mask);
                    gen_store_gpr(t0, rt);
                }
                break;
            case NM_SWPC48:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                {
                    TCGv t1;
                    t1 = tcg_temp_new();

                    target_long addr = addr_add(ctx, ctx->base.pc_next + 6,
                                                addr_off);

                    gen_load_gpr(t1, rt);

                    tcg_gen_qemu_st_tl(t1, tcg_constant_tl(addr), ctx->mem_idx,
                                       mo_endian(ctx) | MO_UL
                                            | ctx->default_tcg_memop_mask);
                }
                break;
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
            return 6;
        }
    case NM_P_U12:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 12, 4)) {
        case NM_ORI:
            MIPS_FACTS_ARM();
            gen_logic_imm(ctx, OPC_ORI, rt, rs, extract32(ctx->opcode, 0, 12));
            break;
        case NM_XORI:
            MIPS_FACTS_ARM();
            gen_logic_imm(ctx, OPC_XORI, rt, rs, extract32(ctx->opcode, 0, 12));
            break;
        case NM_ANDI:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            gen_logic_imm(ctx, OPC_ANDI, rt, rs, extract32(ctx->opcode, 0, 12));
            break;
        case NM_P_SR:
            MIPS_FACTS_ARM();
            switch (extract32(ctx->opcode, 20, 1)) {
            case NM_PP_SR:
                MIPS_FACTS_ARM();
                switch (ctx->opcode & 3) {
                case NM_SAVE:
                    MIPS_FACTS_ARM();
                    gen_save(ctx, rt, extract32(ctx->opcode, 16, 4),
                             extract32(ctx->opcode, 2, 1),
                             extract32(ctx->opcode, 3, 9) << 3);
                    break;
                case NM_RESTORE:
                case NM_RESTORE_JRC:
                    MIPS_FACTS_ARM();
                    gen_restore(ctx, rt, extract32(ctx->opcode, 16, 4),
                                extract32(ctx->opcode, 2, 1),
                                extract32(ctx->opcode, 3, 9) << 3);
                    if ((ctx->opcode & 3) == NM_RESTORE_JRC) {
                        gen_compute_branch_nm(ctx, OPC_JR, 2, 31, 0, 0);
                        nm_facts_restore_jrc(ctx);
                    }
                    break;
                default:
                    MIPS_FACTS_ARM();
                    gen_reserved_instruction(ctx);
                    break;
                }
                break;
            case NM_P_SR_F:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
            break;
        case NM_SLTI:
            MIPS_FACTS_ARM();
            gen_slt_imm(ctx, OPC_SLTI, rt, rs, extract32(ctx->opcode, 0, 12));
            break;
        case NM_SLTIU:
            MIPS_FACTS_ARM();
            gen_slt_imm(ctx, OPC_SLTIU, rt, rs, extract32(ctx->opcode, 0, 12));
            break;
        case NM_SEQI:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            {
                TCGv t0 = tcg_temp_new();

                imm = extract32(ctx->opcode, 0, 12);
                gen_load_gpr(t0, rs);
                tcg_gen_setcondi_tl(TCG_COND_EQ, t0, t0, imm);
                gen_store_gpr(t0, rt);
            }
            break;
        case NM_ADDIUNEG:
            MIPS_FACTS_ARM();
            imm = (int16_t) extract32(ctx->opcode, 0, 12);
            gen_arith_imm(ctx, OPC_ADDIU, rt, rs, -imm);
            break;
        case NM_P_SHIFT:
            MIPS_FACTS_ARM();
            {
                int shift = extract32(ctx->opcode, 0, 5);
                switch (extract32(ctx->opcode, 5, 4)) {
                case NM_P_SLL:
                    MIPS_FACTS_ARM();
                    if (rt == 0 && shift == 0) {
                        /* NOP */
                    } else if (rt == 0 && shift == 3) {
                        /* EHB - treat as NOP */
                    } else if (rt == 0 && shift == 5) {
                        /* PAUSE - treat as NOP */
                    } else if (rt == 0 && shift == 6) {
                        /* SYNC */
                        gen_sync(extract32(ctx->opcode, 16, 5));
                    } else {
                        /* SLL */
                        gen_shift_imm(ctx, OPC_SLL, rt, rs,
                                      extract32(ctx->opcode, 0, 5));
                    }
                    break;
                case NM_SRL:
                    MIPS_FACTS_ARM();
                    gen_shift_imm(ctx, OPC_SRL, rt, rs,
                                  extract32(ctx->opcode, 0, 5));
                    break;
                case NM_SRA:
                    MIPS_FACTS_ARM();
                    gen_shift_imm(ctx, OPC_SRA, rt, rs,
                                  extract32(ctx->opcode, 0, 5));
                    break;
                case NM_ROTR:
                    MIPS_FACTS_ARM();
                    gen_shift_imm(ctx, OPC_ROTR, rt, rs,
                                  extract32(ctx->opcode, 0, 5));
                    break;
                default:
                    MIPS_FACTS_ARM();
                    gen_reserved_instruction(ctx);
                    break;
                }
            }
            break;
        case NM_P_ROTX:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            check_nms(ctx);
            if ((((ctx->opcode >> 10) & 2) | extract32(ctx->opcode, 5, 1)) !=
                NM_ROTX) {
                /* reserved, where the base ran it as ROTX */
                gen_reserved_instruction(ctx);
                break;
            }
            if (rt != 0) {
                TCGv t0 = tcg_temp_new();
                TCGv_i32 shift =
                    tcg_constant_i32(extract32(ctx->opcode, 0, 5));
                TCGv_i32 shiftx =
                    tcg_constant_i32(extract32(ctx->opcode, 7, 4) << 1);
                TCGv_i32 stripe =
                    tcg_constant_i32(extract32(ctx->opcode, 6, 1));

                gen_load_gpr(t0, rs);
                gen_helper_rotx(cpu_gpr[rt], t0, shift, shiftx, stripe);
            }
            break;
        case NM_P_INS:
            MIPS_FACTS_ARM();
            switch (((ctx->opcode >> 10) & 2) |
                    (extract32(ctx->opcode, 5, 1))) {
            case NM_INS:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                gen_bitops(ctx, OPC_INS, rt, rs, extract32(ctx->opcode, 0, 5),
                           extract32(ctx->opcode, 6, 5));
                break;
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
            break;
        case NM_P_EXT:
            MIPS_FACTS_ARM();
            switch (((ctx->opcode >> 10) & 2) |
                    (extract32(ctx->opcode, 5, 1))) {
            case NM_EXT:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                gen_bitops(ctx, OPC_EXT, rt, rs, extract32(ctx->opcode, 0, 5),
                           extract32(ctx->opcode, 6, 5));
                break;
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_POOL32F:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        gen_pool32f_nanomips_insn(ctx);
        break;
    case NM_POOL32S:
        MIPS_FACTS_ARM();
        /*
         * The pool is the MSA instructions, none of which this translator
         * has: the machine it models has no instruction of the encoding,
         * where the base translated the whole pool to nothing.
         * PLAN 02a §1: "whether the bytes decode at all (an undefined
         * encoding is stated as such, with its length, never dropped: 02
         * §1.6)"
         */
        gen_reserved_instruction(ctx);
        break;
    case NM_P_LUI:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 1, 1)) {
        case NM_LUI:
            MIPS_FACTS_ARM();
            if (rt != 0) {
                tcg_gen_movi_tl(cpu_gpr[rt],
                                sextract32(ctx->opcode, 0, 1) << 31 |
                                extract32(ctx->opcode, 2, 10) << 21 |
                                extract32(ctx->opcode, 12, 9) << 12);
            }
            break;
        case NM_ALUIPC:
            MIPS_FACTS_ARM();
            if (rt != 0) {
                offset = sextract32(ctx->opcode, 0, 1) << 31 |
                         extract32(ctx->opcode, 2, 10) << 21 |
                         extract32(ctx->opcode, 12, 9) << 12;
                target_long addr;
                addr = ~0xFFF & addr_add(ctx, ctx->base.pc_next + 4, offset);
                tcg_gen_movi_tl(cpu_gpr[rt], addr);
            }
            break;
        }
        break;
    case NM_P_GP_BH:
        MIPS_FACTS_ARM();
        {
            uint32_t u = extract32(ctx->opcode, 0, 18);

            switch (extract32(ctx->opcode, 18, 3)) {
            case NM_LBGP:
                MIPS_FACTS_ARM();
                gen_ld(ctx, OPC_LB, rt, 28, u);
                break;
            case NM_SBGP:
                MIPS_FACTS_ARM();
                gen_st(ctx, OPC_SB, rt, 28, u);
                break;
            case NM_LBUGP:
                MIPS_FACTS_ARM();
                gen_ld(ctx, OPC_LBU, rt, 28, u);
                break;
            case NM_ADDIUGP_B:
                MIPS_FACTS_ARM();
                if (rt != 0) {
                    gen_op_addr_addi(ctx, cpu_gpr[rt], cpu_gpr[28], u);
                }
                break;
            case NM_P_GP_LH:
                /*
                 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
                 * the companion `*_translate.c*` files"
                 */
                MIPS_FACTS_ARM();
                u &= ~1;
                switch (ctx->opcode & 1) {
                case NM_LHGP:
                    MIPS_FACTS_ARM();
                    gen_ld(ctx, OPC_LH, rt, 28, u);
                    break;
                case NM_LHUGP:
                    MIPS_FACTS_ARM();
                    gen_ld(ctx, OPC_LHU, rt, 28, u);
                    break;
                }
                break;
            case NM_P_GP_SH:
                MIPS_FACTS_ARM();
                u &= ~1;
                switch (ctx->opcode & 1) {
                case NM_SHGP:
                    MIPS_FACTS_ARM();
                    gen_st(ctx, OPC_SH, rt, 28, u);
                    break;
                default:
                    MIPS_FACTS_ARM();
                    gen_reserved_instruction(ctx);
                    break;
                }
                break;
            case NM_P_GP_CP1:
                MIPS_FACTS_ARM();
                u &= ~0x3;
                switch (ctx->opcode & 0x3) {
                case NM_LWC1GP:
                    MIPS_FACTS_ARM();
                    gen_cop1_ldst(ctx, OPC_LWC1, rt, 28, u);
                    break;
                case NM_LDC1GP:
                    MIPS_FACTS_ARM();
                    gen_cop1_ldst(ctx, OPC_LDC1, rt, 28, u);
                    break;
                case NM_SWC1GP:
                    MIPS_FACTS_ARM();
                    gen_cop1_ldst(ctx, OPC_SWC1, rt, 28, u);
                    break;
                case NM_SDC1GP:
                    MIPS_FACTS_ARM();
                    gen_cop1_ldst(ctx, OPC_SDC1, rt, 28, u);
                    break;
                }
                break;
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
        }
        break;
    case NM_P_LS_U12:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        {
            uint32_t u = extract32(ctx->opcode, 0, 12);

            switch (extract32(ctx->opcode, 12, 4)) {
            case NM_P_PREFU12:
                MIPS_FACTS_ARM();
                if (rt == 31) {
                    /* SYNCI */
                    /*
                     * Break the TB to be able to sync copied instructions
                     * immediately.
                     */
                    ctx->base.is_jmp = DISAS_STOP;
                } else {
                    /* PREF */
                    /* Treat as NOP. */
                }
                break;
            case NM_LB:
                MIPS_FACTS_ARM();
                gen_ld(ctx, OPC_LB, rt, rs, u);
                break;
            case NM_LH:
                MIPS_FACTS_ARM();
                gen_ld(ctx, OPC_LH, rt, rs, u);
                break;
            case NM_LW:
                MIPS_FACTS_ARM();
                gen_ld(ctx, OPC_LW, rt, rs, u);
                break;
            case NM_LBU:
                MIPS_FACTS_ARM();
                gen_ld(ctx, OPC_LBU, rt, rs, u);
                break;
            case NM_LHU:
                MIPS_FACTS_ARM();
                gen_ld(ctx, OPC_LHU, rt, rs, u);
                break;
            case NM_SB:
                MIPS_FACTS_ARM();
                gen_st(ctx, OPC_SB, rt, rs, u);
                break;
            case NM_SH:
                MIPS_FACTS_ARM();
                gen_st(ctx, OPC_SH, rt, rs, u);
                break;
            case NM_SW:
                MIPS_FACTS_ARM();
                gen_st(ctx, OPC_SW, rt, rs, u);
                break;
            case NM_LWC1:
                /*
                 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
                 * the companion `*_translate.c*` files"
                 */
                MIPS_FACTS_ARM();
                gen_cop1_ldst(ctx, OPC_LWC1, rt, rs, u);
                break;
            case NM_LDC1:
                MIPS_FACTS_ARM();
                gen_cop1_ldst(ctx, OPC_LDC1, rt, rs, u);
                break;
            case NM_SWC1:
                MIPS_FACTS_ARM();
                gen_cop1_ldst(ctx, OPC_SWC1, rt, rs, u);
                break;
            case NM_SDC1:
                MIPS_FACTS_ARM();
                gen_cop1_ldst(ctx, OPC_SDC1, rt, rs, u);
                break;
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
        }
        break;
    case NM_P_LS_S9:
        MIPS_FACTS_ARM();
        {
            int32_t s = (sextract32(ctx->opcode, 15, 1) << 8) |
                        extract32(ctx->opcode, 0, 8);

            switch (extract32(ctx->opcode, 8, 3)) {
            case NM_P_LS_S0:
                MIPS_FACTS_ARM();
                switch (extract32(ctx->opcode, 11, 4)) {
                case NM_LBS9:
                    MIPS_FACTS_ARM();
                    gen_ld(ctx, OPC_LB, rt, rs, s);
                    break;
                case NM_LHS9:
                    MIPS_FACTS_ARM();
                    gen_ld(ctx, OPC_LH, rt, rs, s);
                    break;
                case NM_LWS9:
                    MIPS_FACTS_ARM();
                    gen_ld(ctx, OPC_LW, rt, rs, s);
                    break;
                case NM_LBUS9:
                    MIPS_FACTS_ARM();
                    gen_ld(ctx, OPC_LBU, rt, rs, s);
                    break;
                case NM_LHUS9:
                    MIPS_FACTS_ARM();
                    gen_ld(ctx, OPC_LHU, rt, rs, s);
                    break;
                case NM_SBS9:
                    /*
                     * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c`
                     * and the companion `*_translate.c*` files"
                     */
                    MIPS_FACTS_ARM();
                    gen_st(ctx, OPC_SB, rt, rs, s);
                    break;
                case NM_SHS9:
                    MIPS_FACTS_ARM();
                    gen_st(ctx, OPC_SH, rt, rs, s);
                    break;
                case NM_SWS9:
                    MIPS_FACTS_ARM();
                    gen_st(ctx, OPC_SW, rt, rs, s);
                    break;
                case NM_LWC1S9:
                    MIPS_FACTS_ARM();
                    gen_cop1_ldst(ctx, OPC_LWC1, rt, rs, s);
                    break;
                case NM_LDC1S9:
                    MIPS_FACTS_ARM();
                    gen_cop1_ldst(ctx, OPC_LDC1, rt, rs, s);
                    break;
                case NM_SWC1S9:
                    MIPS_FACTS_ARM();
                    gen_cop1_ldst(ctx, OPC_SWC1, rt, rs, s);
                    break;
                case NM_SDC1S9:
                    MIPS_FACTS_ARM();
                    gen_cop1_ldst(ctx, OPC_SDC1, rt, rs, s);
                    break;
                case NM_P_PREFS9:
                    MIPS_FACTS_ARM();
                    if (rt == 31) {
                        /* SYNCI */
                        /*
                         * Break the TB to be able to sync copied instructions
                         * immediately.
                         */
                        ctx->base.is_jmp = DISAS_STOP;
                    } else {
                        /* PREF */
                        /* Treat as NOP. */
                    }
                    break;
                default:
                    MIPS_FACTS_ARM();
                    gen_reserved_instruction(ctx);
                    break;
                }
                break;
            case NM_P_LS_S1:
                MIPS_FACTS_ARM();
                switch (extract32(ctx->opcode, 11, 4)) {
                case NM_UALH:
                case NM_UASH:
                    /*
                     * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c`
                     * and the companion `*_translate.c*` files"
                     */
                    MIPS_FACTS_ARM();
                    check_nms(ctx);
                    {
                        TCGv t0 = tcg_temp_new();
                        TCGv t1 = tcg_temp_new();

                        gen_base_offset_addr(ctx, t0, rs, s);

                        switch (extract32(ctx->opcode, 11, 4)) {
                        case NM_UALH:
                            MIPS_FACTS_ARM();
                            tcg_gen_qemu_ld_tl(t0, t0, ctx->mem_idx,
                                            mo_endian(ctx) | MO_SW | MO_UNALN);
                            gen_store_gpr(t0, rt);
                            break;
                        case NM_UASH:
                            MIPS_FACTS_ARM();
                            gen_load_gpr(t1, rt);
                            tcg_gen_qemu_st_tl(t1, t0, ctx->mem_idx,
                                            mo_endian(ctx) | MO_UW | MO_UNALN);
                            break;
                        }
                    }
                    break;
                case NM_P_LL:
                    MIPS_FACTS_ARM();
                    switch (ctx->opcode & 0x03) {
                    case NM_LL:
                        MIPS_FACTS_ARM();
                        gen_ld(ctx, OPC_LL, rt, rs, s);
                        break;
                    case NM_LLWP:
                        MIPS_FACTS_ARM();
                        check_xnp(ctx);
                        gen_llwp(ctx, rs, 0, rt, extract32(ctx->opcode, 3, 5));
                        break;
                    default:
                        MIPS_FACTS_ARM();
                        gen_reserved_instruction(ctx);
                        break;
                    }
                    break;
                case NM_P_SC:
                    MIPS_FACTS_ARM();
                    switch (ctx->opcode & 0x03) {
                    case NM_SC:
                        MIPS_FACTS_ARM();
                        gen_st_cond(ctx, rt, rs, s, mo_endian(ctx) | MO_SL,
                                    false);
                        break;
                    case NM_SCWP:
                        /*
                         * PLAN 04 §2.1: "the `case OPC_*` arms of
                         * `translate.c` and the companion `*_translate.c*`
                         * files"
                         */
                        MIPS_FACTS_ARM();
                        check_xnp(ctx);
                        gen_scwp(ctx, rs, 0, rt, extract32(ctx->opcode, 3, 5),
                                 false);
                        break;
                    default:
                        MIPS_FACTS_ARM();
                        gen_reserved_instruction(ctx);
                        break;
                    }
                    break;
                case NM_CACHE:
                    MIPS_FACTS_ARM();
                    check_cp0_enabled(ctx);
                    if (ctx->hflags & MIPS_HFLAG_ITC_CACHE) {
                        gen_cache_operation(ctx, rt, rs, s);
                    }
                    break;
                default:
                    MIPS_FACTS_ARM();
                    gen_reserved_instruction(ctx);
                    break;
                }
                break;
            case NM_P_LS_E0:
                MIPS_FACTS_ARM();
                switch (extract32(ctx->opcode, 11, 4)) {
                case NM_LBE:
                    MIPS_FACTS_ARM();
                    check_eva(ctx);
                    check_cp0_enabled(ctx);
                    gen_ld(ctx, OPC_LBE, rt, rs, s);
                    break;
                case NM_SBE:
                    MIPS_FACTS_ARM();
                    check_eva(ctx);
                    check_cp0_enabled(ctx);
                    gen_st(ctx, OPC_SBE, rt, rs, s);
                    break;
                case NM_LBUE:
                    MIPS_FACTS_ARM();
                    check_eva(ctx);
                    check_cp0_enabled(ctx);
                    gen_ld(ctx, OPC_LBUE, rt, rs, s);
                    break;
                case NM_P_PREFE:
                    /*
                     * PLAN 04 §2.2: "Address-only operations fire one
                     * callback with `size = 0` at the synthesized address"
                     */
                    MIPS_FACTS_ARM();
                    mips_facts_eva();
                    if (rt == 31) {
                        /* case NM_SYNCIE */
                        check_eva(ctx);
                        check_cp0_enabled(ctx);
                        /*
                         * Break the TB to be able to sync copied instructions
                         * immediately.
                         */
                        ctx->base.is_jmp = DISAS_STOP;
                    } else {
                        /* case NM_PREFE */
                        check_eva(ctx);
                        check_cp0_enabled(ctx);
                        /* Treat as NOP. */
                    }
                    break;
                case NM_LHE:
                    MIPS_FACTS_ARM();
                    check_eva(ctx);
                    check_cp0_enabled(ctx);
                    gen_ld(ctx, OPC_LHE, rt, rs, s);
                    break;
                case NM_SHE:
                    MIPS_FACTS_ARM();
                    check_eva(ctx);
                    check_cp0_enabled(ctx);
                    gen_st(ctx, OPC_SHE, rt, rs, s);
                    break;
                case NM_LHUE:
                    MIPS_FACTS_ARM();
                    check_eva(ctx);
                    check_cp0_enabled(ctx);
                    gen_ld(ctx, OPC_LHUE, rt, rs, s);
                    break;
                case NM_CACHEE:
                    /*
                     * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c`
                     * and the companion `*_translate.c*` files"
                     */
                    MIPS_FACTS_ARM();
                    mips_facts_eva();
                    check_eva(ctx);
                    check_cp0_enabled(ctx);
                    check_nms_dl_il_sl_tl_l2c(ctx);
                    /*
                     * The emulator's one cache operation is the tag
                     * store's, as at every other CACHE and CACHEE: the base
                     * called it here whether there was one or not, and a
                     * user-mode build has none to call.
                     */
                    if (ctx->hflags & MIPS_HFLAG_ITC_CACHE) {
                        gen_cache_operation(ctx, rt, rs, s);
                    }
                    break;
                case NM_LWE:
                    MIPS_FACTS_ARM();
                    check_eva(ctx);
                    check_cp0_enabled(ctx);
                    gen_ld(ctx, OPC_LWE, rt, rs, s);
                    break;
                case NM_SWE:
                    MIPS_FACTS_ARM();
                    check_eva(ctx);
                    check_cp0_enabled(ctx);
                    gen_st(ctx, OPC_SWE, rt, rs, s);
                    break;
                case NM_P_LLE:
                    MIPS_FACTS_ARM();
                    switch (extract32(ctx->opcode, 2, 2)) {
                    case NM_LLE:
                        MIPS_FACTS_ARM();
                        check_xnp(ctx);
                        check_eva(ctx);
                        check_cp0_enabled(ctx);
                        gen_ld(ctx, OPC_LLE, rt, rs, s);
                        break;
                    case NM_LLWPE:
                        MIPS_FACTS_ARM();
                        check_xnp(ctx);
                        check_eva(ctx);
                        check_cp0_enabled(ctx);
                        gen_llwp(ctx, rs, 0, rt, extract32(ctx->opcode, 3, 5));
                        break;
                    default:
                        MIPS_FACTS_ARM();
                        gen_reserved_instruction(ctx);
                        break;
                    }
                    break;
                case NM_P_SCE:
                    MIPS_FACTS_ARM();
                    switch (extract32(ctx->opcode, 2, 2)) {
                    case NM_SCE:
                        /*
                         * PLAN 04 §2.1: "the `case OPC_*` arms of
                         * `translate.c` and the companion `*_translate.c*`
                         * files"
                         */
                        MIPS_FACTS_ARM();
                        check_xnp(ctx);
                        check_eva(ctx);
                        check_cp0_enabled(ctx);
                        gen_st_cond(ctx, rt, rs, s, mo_endian(ctx) | MO_SL,
                                    true);
                        break;
                    case NM_SCWPE:
                        MIPS_FACTS_ARM();
                        check_xnp(ctx);
                        check_eva(ctx);
                        check_cp0_enabled(ctx);
                        gen_scwp(ctx, rs, 0, rt, extract32(ctx->opcode, 3, 5),
                                 true);
                        break;
                    default:
                        MIPS_FACTS_ARM();
                        gen_reserved_instruction(ctx);
                        break;
                    }
                    break;
                default:
                    MIPS_FACTS_ARM();
                    gen_reserved_instruction(ctx);
                    break;
                }
                break;
            case NM_P_LS_WM:
            case NM_P_LS_UAWM:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                {
                    int count = extract32(ctx->opcode, 12, 3);
                    int counter = 0;

                    offset = sextract32(ctx->opcode, 15, 1) << 8 |
                             extract32(ctx->opcode, 0, 8);
                    TCGv va = tcg_temp_new();
                    TCGv t1 = tcg_temp_new();
                    MemOp memop = (extract32(ctx->opcode, 8, 3)) ==
                                      NM_P_LS_UAWM ? MO_UNALN : MO_ALIGN;

                    count = (count == 0) ? 8 : count;
                    while (counter != count) {
                        int this_rt = ((rt + counter) & 0x1f) | (rt & 0x10);
                        int this_offset = offset + (counter << 2);

                        gen_base_offset_addr(ctx, va, rs, this_offset);

                        switch (extract32(ctx->opcode, 11, 1)) {
                        /*
                         * LWM and SWM move the registers their fields
                         * count out, one for each word.
                         * PLAN 04 §2.1: "every register the instruction may
                         * read and may write, from the decode rule"
                         */
                        case NM_LWM:
                            MIPS_FACTS_ARM();
                            mips_facts_reg(ctx, true, REG_ROLE_GPR, this_rt,
                                           0, MIPS_FACTS_PLAIN);
                            tcg_gen_qemu_ld_tl(t1, va, ctx->mem_idx,
                                               memop | mo_endian(ctx) | MO_SL);
                            gen_store_gpr(t1, this_rt);
                            if ((this_rt == rs) &&
                                (counter != (count - 1))) {
                                /* UNPREDICTABLE */
                            }
                            break;
                        case NM_SWM:
                            MIPS_FACTS_ARM();
                            this_rt = (rt == 0) ? 0 : this_rt;
                            mips_facts_reg(ctx, false, REG_ROLE_GPR, this_rt,
                                           0, MIPS_FACTS_PLAIN);
                            gen_load_gpr(t1, this_rt);
                            tcg_gen_qemu_st_tl(t1, va, ctx->mem_idx,
                                               memop | mo_endian(ctx) | MO_UL);
                            break;
                        }
                        counter++;
                    }
                }
                break;
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
        }
        break;
    case NM_MOVE_BALC:
        check_nms(ctx);
        {
            TCGv t0 = tcg_temp_new();
            int32_t s = sextract32(ctx->opcode, 0, 1) << 21 |
                        extract32(ctx->opcode, 1, 20) << 1;
            rd = (extract32(ctx->opcode, 24, 1)) == 0 ? 4 : 5;
            rt = decode_gpr_gpr4_zero(extract32(ctx->opcode, 25, 1) << 3 |
                            extract32(ctx->opcode, 21, 3));
            /*
             * MOVE.BALC moves a register and calls; its row names the two
             * registers its fields select, and the branches of the arms
             * below are stated as nm_facts_direct() has it.
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            gen_load_gpr(t0, rt);
            tcg_gen_mov_tl(cpu_gpr[rd], t0);
            gen_compute_branch_nm(ctx, OPC_BGEZAL, 4, 0, 0, s);
            nm_facts_direct(ctx, 4, false, 31);
        }
        break;
    case NM_P_BAL:
        MIPS_FACTS_ARM();
        {
            int32_t s = sextract32(ctx->opcode, 0, 1) << 25 |
                        extract32(ctx->opcode, 1, 24) << 1;

            if ((extract32(ctx->opcode, 25, 1)) == 0) {
                /* BC */
                gen_compute_branch_nm(ctx, OPC_BEQ, 4, 0, 0, s);
                nm_facts_direct(ctx, 4, false, -1);
            } else {
                /* BALC */
                gen_compute_branch_nm(ctx, OPC_BGEZAL, 4, 0, 0, s);
                nm_facts_direct(ctx, 4, false, 31);
            }
        }
        break;
    case NM_P_J:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 12, 4)) {
        case NM_JALRC:
        case NM_JALRC_HB:
            MIPS_FACTS_ARM();
            gen_compute_branch_nm(ctx, OPC_JALR, 4, rs, rt, 0);
            mips_facts_branch(ctx, false, rt, rs);
            break;
        case NM_P_BALRSC:
            MIPS_FACTS_ARM();
            gen_compute_nanomips_pbalrsc_branch(ctx, rs, rt);
            /*
             * BALRSC goes to the PC and twice a register: through no
             * register alone (32 is none), so that by $ra it is no return;
             * it is BRSC, and links nothing, where its link is $zero.
             * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the
             * target the translator computed for its own block chaining
             * (03 P1)"
             */
            mips_facts_branch(ctx, false, rt ? rt : -1, 32);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_P_BR1:
        MIPS_FACTS_ARM();
        {
            int32_t s = sextract32(ctx->opcode, 0, 1) << 14 |
                        extract32(ctx->opcode, 1, 13) << 1;
            switch (extract32(ctx->opcode, 14, 2)) {
            case NM_BEQC:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                gen_compute_branch_nm(ctx, OPC_BEQ, 4, rs, rt, s);
                nm_facts_direct(ctx, 4, true, -1);
                break;
            case NM_P_BR3A:
                MIPS_FACTS_ARM();
                s = sextract32(ctx->opcode, 0, 1) << 14 |
                    extract32(ctx->opcode, 1, 13) << 1;
                switch (extract32(ctx->opcode, 16, 5)) {
                /*
                 * The generator selects by the names of this switch: the
                 * base handed it the classic encodings' opcodes, which it
                 * has no arm for, and raised the reserved-instruction
                 * exception for both branches.
                 * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the
                 * target the translator computed for its own block chaining
                 * (03 P1)"
                 */
                case NM_BC1EQZC:
                    MIPS_FACTS_ARM();
                    check_cp1_enabled(ctx);
                    gen_compute_branch_cp1_nm(ctx, NM_BC1EQZC, rt, s);
                    nm_facts_direct(ctx, 4, true, -1);
                    break;
                case NM_BC1NEZC:
                    MIPS_FACTS_ARM();
                    check_cp1_enabled(ctx);
                    gen_compute_branch_cp1_nm(ctx, NM_BC1NEZC, rt, s);
                    nm_facts_direct(ctx, 4, true, -1);
                    break;
                case NM_BPOSGE32C:
                    MIPS_FACTS_ARM();
                    check_dsp_r3(ctx);
                    /*
                     * The offset is signed, as the disassembler has it and
                     * as it is for the other branches of the pool: the base
                     * took it unsigned and went forward for a branch
                     * backward.
                     */
                    gen_compute_branch_nm(ctx, OPC_BPOSGE32, 4, -1, -2, s);
                    nm_facts_direct(ctx, 4, true, -1);
                    break;
                default:
                    MIPS_FACTS_ARM();
                    gen_reserved_instruction(ctx);
                    break;
                }
                break;
            case NM_BGEC:
                MIPS_FACTS_ARM();
                if (rs == rt) {
                    gen_compute_compact_branch_nm(ctx, OPC_BC, rs, rt, s);
                } else {
                    gen_compute_compact_branch_nm(ctx, OPC_BGEC, rs, rt, s);
                }
                nm_facts_direct(ctx, 4, true, -1);
                break;
            case NM_BGEUC:
                /*
                 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
                 * the companion `*_translate.c*` files"
                 */
                MIPS_FACTS_ARM();
                if (rs == rt || rt == 0) {
                    gen_compute_compact_branch_nm(ctx, OPC_BC, 0, 0, s);
                } else if (rs == 0) {
                    gen_compute_compact_branch_nm(ctx, OPC_BEQZC, rt, 0, s);
                } else {
                    gen_compute_compact_branch_nm(ctx, OPC_BGEUC, rs, rt, s);
                }
                nm_facts_direct(ctx, 4, true, -1);
                break;
            }
        }
        break;
    case NM_P_BR2:
        MIPS_FACTS_ARM();
        {
            int32_t s = sextract32(ctx->opcode, 0, 1) << 14 |
                        extract32(ctx->opcode, 1, 13) << 1;
            switch (extract32(ctx->opcode, 14, 2)) {
            case NM_BNEC:
                MIPS_FACTS_ARM();
                check_nms(ctx);
                /*
                 * A branch that is never taken is translated as nothing,
                 * here and in the two arms below; it is a conditional
                 * branch all the same, to the target its offset names.
                 * PLAN 03 §P1: "`kind`/`flags` come from the decode rule: a
                 * conditional branch is `DIRECT|CONDITIONAL`"
                 */
                if (rs == rt) {
                    /* NOP */
                    ctx->hflags |= MIPS_HFLAG_FBNSLOT;
                    ctx->btarget = addr_add(ctx, ctx->base.pc_next + 4, s);
                } else {
                    gen_compute_branch_nm(ctx, OPC_BNE, 4, rs, rt, s);
                }
                nm_facts_direct(ctx, 4, true, -1);
                break;
            case NM_BLTC:
                MIPS_FACTS_ARM();
                if (rs != 0 && rt != 0 && rs == rt) {
                    /* NOP */
                    ctx->hflags |= MIPS_HFLAG_FBNSLOT;
                    ctx->btarget = addr_add(ctx, ctx->base.pc_next + 4, s);
                } else {
                    gen_compute_compact_branch_nm(ctx, OPC_BLTC, rs, rt, s);
                }
                nm_facts_direct(ctx, 4, true, -1);
                break;
            case NM_BLTUC:
                MIPS_FACTS_ARM();
                /*
                 * Nothing is below $zero and no register below itself; and
                 * $zero is below every register that is not zero, which the
                 * base took for a branch never taken.
                 */
                if (rt == 0 || rs == rt) {
                    /* NOP */
                    ctx->hflags |= MIPS_HFLAG_FBNSLOT;
                    ctx->btarget = addr_add(ctx, ctx->base.pc_next + 4, s);
                } else if (rs == 0) {
                    gen_compute_branch_nm(ctx, OPC_BNE, 4, rt, 0, s);
                } else {
                    gen_compute_compact_branch_nm(ctx, OPC_BLTUC, rs, rt, s);
                }
                nm_facts_direct(ctx, 4, true, -1);
                break;
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
        }
        break;
    case NM_P_BRI:
        {
            int32_t s = sextract32(ctx->opcode, 0, 1) << 11 |
                        extract32(ctx->opcode, 1, 10) << 1;
            uint32_t u = extract32(ctx->opcode, 11, 7);

            /*
             * A branch on a register and an immediate, or on a bit of the
             * register: the immediate, or the bit's number, is the
             * instruction's, and its target says where it goes.
             * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the
             * target the translator computed for its own block chaining
             * (03 P1)"
             */
            MIPS_FACTS_ARM();
            gen_compute_imm_branch(ctx, extract32(ctx->opcode, 18, 3),
                                   rt, u, s);
            mips_facts_branch(ctx, true, -1, -1);
        }
        break;
    default:
        MIPS_FACTS_ARM();
        gen_reserved_instruction(ctx);
        break;
    }
    return 4;
}

static int decode_isa_nanomips(CPUMIPSState *env, DisasContext *ctx)
{
    uint32_t op;
    int rt = decode_gpr_gpr3(NANOMIPS_EXTRACT_RT3(ctx->opcode));
    int rs = decode_gpr_gpr3(NANOMIPS_EXTRACT_RS3(ctx->opcode));
    int rd = decode_gpr_gpr3(NANOMIPS_EXTRACT_RD3(ctx->opcode));
    int offset;
    int imm;

    /* make sure instructions are on a halfword boundary */
    if (ctx->base.pc_next & 0x1) {
        TCGv tmp = tcg_constant_tl(ctx->base.pc_next);
        tcg_gen_st_tl(tmp, tcg_env, offsetof(CPUMIPSState, CP0_BadVAddr));
        generate_exception_end(ctx, EXCP_AdEL);
        return 2;
    }

    op = extract32(ctx->opcode, 10, 6);
    switch (op) {
    case NM_P16_MV:
        MIPS_FACTS_ARM();
        rt = NANOMIPS_EXTRACT_RD5(ctx->opcode);
        if (rt != 0) {
            /*
             * MOVE: one half of a major opcode whose other half is not it.
             * PLAN 04 §2.1: "every register the instruction may read and may
             * write, from the decode rule"
             */
            rs = NANOMIPS_EXTRACT_RS5(ctx->opcode);
            mips_facts_word(ctx, "int.mov", false);
            mips_facts_reg(ctx, false, REG_ROLE_GPR, rs, 0, MIPS_FACTS_PLAIN);
            mips_facts_reg(ctx, true, REG_ROLE_GPR, rt, 0, MIPS_FACTS_PLAIN);
            gen_arith(ctx, OPC_ADDU, rt, rs, 0);
        } else {
            /* P16.RI */
            switch (extract32(ctx->opcode, 3, 2)) {
            case NM_P16_SYSCALL:
                /*
                 * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and
                 * the companion `*_translate.c*` files"
                 */
                MIPS_FACTS_ARM();
                if (extract32(ctx->opcode, 2, 1) == 0) {
                    generate_exception_end(ctx, EXCP_SYSCALL);
                } else {
                    gen_reserved_instruction(ctx);
                }
                break;
            case NM_BREAK16:
                MIPS_FACTS_ARM();
                generate_exception_end(ctx, EXCP_BREAK);
                break;
            case NM_SDBBP16:
                MIPS_FACTS_ARM();
                if (is_uhi(ctx, extract32(ctx->opcode, 0, 3))) {
                    ctx->base.is_jmp = DISAS_SEMIHOST;
                } else {
                    if (ctx->hflags & MIPS_HFLAG_SBRI) {
                        gen_reserved_in_state(ctx);
                    } else {
                        generate_exception_end(ctx, EXCP_DBp);
                    }
                }
                break;
            default:
                MIPS_FACTS_ARM();
                gen_reserved_instruction(ctx);
                break;
            }
        }
        break;
    case NM_P16_SHIFT:
        MIPS_FACTS_ARM();
        {
            int shift = extract32(ctx->opcode, 0, 3);
            uint32_t opc = 0;
            shift = (shift == 0) ? 8 : shift;

            switch (extract32(ctx->opcode, 3, 1)) {
            case NM_SLL16:
                MIPS_FACTS_ARM();
                opc = OPC_SLL;
                break;
            case NM_SRL16:
                MIPS_FACTS_ARM();
                opc = OPC_SRL;
                break;
            }
            gen_shift_imm(ctx, opc, rt, rs, shift);
        }
        break;
    case NM_P16C:
        MIPS_FACTS_ARM();
        switch (ctx->opcode & 1) {
        case NM_POOL16C_0:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            if (extract32(ctx->opcode, 1, 1) != NM_POOL16C_00) {
                /* reserved, where the base ran it as its neighbour */
                gen_reserved_instruction(ctx);
                break;
            }
            gen_pool16c_nanomips_insn(ctx);
            break;
        case NM_LWXS16:
            MIPS_FACTS_ARM();
            gen_ldxs(ctx, rt, rs, rd);
            break;
        }
        break;
    case NM_P16_A1:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 6, 1)) {
        case NM_ADDIUR1SP:
            MIPS_FACTS_ARM();
            imm = extract32(ctx->opcode, 0, 6) << 2;
            gen_arith_imm(ctx, OPC_ADDIU, rt, 29, imm);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_P16_A2:
        MIPS_FACTS_ARM();
        switch (extract32(ctx->opcode, 3, 1)) {
        case NM_ADDIUR2:
            MIPS_FACTS_ARM();
            imm = extract32(ctx->opcode, 0, 3) << 2;
            gen_arith_imm(ctx, OPC_ADDIU, rt, rs, imm);
            break;
        case NM_P_ADDIURS5:
            rt = extract32(ctx->opcode, 5, 5);
            /*
             * ADDIU[RS5] of $zero is the no-operation of the 16-bit
             * encodings, which is translated to nothing: the arm states the
             * instruction whatever its register.
             * PLAN 02 §1.1: "a register leaves the set only for an
             * architectural reason, never because the emulator's
             * translation elided it"
             */
            MIPS_FACTS_ARM();
            if (rt != 0) {
                /* imm = sign_extend(s[3] . s[2:0] , from_nbits = 4) */
                imm = (sextract32(ctx->opcode, 4, 1) << 3) |
                      (extract32(ctx->opcode, 0, 3));
                gen_arith_imm(ctx, OPC_ADDIU, rt, rt, imm);
            }
            break;
        }
        break;
    case NM_P16_ADDU:
        MIPS_FACTS_ARM();
        switch (ctx->opcode & 0x1) {
        case NM_ADDU16:
            MIPS_FACTS_ARM();
            gen_arith(ctx, OPC_ADDU, rd, rs, rt);
            break;
        case NM_SUBU16:
            MIPS_FACTS_ARM();
            gen_arith(ctx, OPC_SUBU, rd, rs, rt);
            break;
        }
        break;
    case NM_P16_4X4:
        MIPS_FACTS_ARM();
        rt = (extract32(ctx->opcode, 9, 1) << 3) |
              extract32(ctx->opcode, 5, 3);
        rs = (extract32(ctx->opcode, 4, 1) << 3) |
              extract32(ctx->opcode, 0, 3);
        rt = decode_gpr_gpr4(rt);
        rs = decode_gpr_gpr4(rs);
        switch ((extract32(ctx->opcode, 7, 2) & 0x2) |
                (extract32(ctx->opcode, 3, 1))) {
        case NM_ADDU4X4:
            MIPS_FACTS_ARM();
            check_nms(ctx);
            gen_arith(ctx, OPC_ADDU, rt, rs, rt);
            break;
        case NM_MUL4X4:
            MIPS_FACTS_ARM();
            check_nms(ctx);
            gen_r6_muldiv(ctx, R6_OPC_MUL, rt, rs, rt);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_LI16:
        {
            imm = extract32(ctx->opcode, 0, 7);
            imm = (imm == 0x7f ? -1 : imm);
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            if (rt != 0) {
                tcg_gen_movi_tl(cpu_gpr[rt], imm);
            }
        }
        break;
    case NM_ANDI16:
        MIPS_FACTS_ARM();
        {
            uint32_t u = extract32(ctx->opcode, 0, 4);
            u = (u == 12) ? 0xff :
                (u == 13) ? 0xffff : u;
            gen_logic_imm(ctx, OPC_ANDI, rt, rs, u);
        }
        break;
    case NM_P16_LB:
        MIPS_FACTS_ARM();
        offset = extract32(ctx->opcode, 0, 2);
        switch (extract32(ctx->opcode, 2, 2)) {
        case NM_LB16:
            MIPS_FACTS_ARM();
            gen_ld(ctx, OPC_LB, rt, rs, offset);
            break;
        case NM_SB16:
            MIPS_FACTS_ARM();
            rt = decode_gpr_gpr3_src_store(
                     NANOMIPS_EXTRACT_RT3(ctx->opcode));
            gen_st(ctx, OPC_SB, rt, rs, offset);
            break;
        case NM_LBU16:
            MIPS_FACTS_ARM();
            gen_ld(ctx, OPC_LBU, rt, rs, offset);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_P16_LH:
        MIPS_FACTS_ARM();
        offset = extract32(ctx->opcode, 1, 2) << 1;
        switch ((extract32(ctx->opcode, 3, 1) << 1) | (ctx->opcode & 1)) {
        case NM_LH16:
            MIPS_FACTS_ARM();
            gen_ld(ctx, OPC_LH, rt, rs, offset);
            break;
        case NM_SH16:
            /*
             * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
             * companion `*_translate.c*` files"
             */
            MIPS_FACTS_ARM();
            rt = decode_gpr_gpr3_src_store(
                     NANOMIPS_EXTRACT_RT3(ctx->opcode));
            gen_st(ctx, OPC_SH, rt, rs, offset);
            break;
        case NM_LHU16:
            MIPS_FACTS_ARM();
            gen_ld(ctx, OPC_LHU, rt, rs, offset);
            break;
        default:
            MIPS_FACTS_ARM();
            gen_reserved_instruction(ctx);
            break;
        }
        break;
    case NM_LW16:
        MIPS_FACTS_ARM();
        offset = extract32(ctx->opcode, 0, 4) << 2;
        gen_ld(ctx, OPC_LW, rt, rs, offset);
        break;
    case NM_LWSP16:
        MIPS_FACTS_ARM();
        rt = NANOMIPS_EXTRACT_RD5(ctx->opcode);
        offset = extract32(ctx->opcode, 0, 5) << 2;
        gen_ld(ctx, OPC_LW, rt, 29, offset);
        break;
    case NM_LW4X4:
        MIPS_FACTS_ARM();
        check_nms(ctx);
        rt = (extract32(ctx->opcode, 9, 1) << 3) |
             extract32(ctx->opcode, 5, 3);
        rs = (extract32(ctx->opcode, 4, 1) << 3) |
             extract32(ctx->opcode, 0, 3);
        offset = (extract32(ctx->opcode, 3, 1) << 3) |
                 (extract32(ctx->opcode, 8, 1) << 2);
        rt = decode_gpr_gpr4(rt);
        rs = decode_gpr_gpr4(rs);
        gen_ld(ctx, OPC_LW, rt, rs, offset);
        break;
    case NM_SW4X4:
        MIPS_FACTS_ARM();
        check_nms(ctx);
        rt = (extract32(ctx->opcode, 9, 1) << 3) |
             extract32(ctx->opcode, 5, 3);
        rs = (extract32(ctx->opcode, 4, 1) << 3) |
             extract32(ctx->opcode, 0, 3);
        offset = (extract32(ctx->opcode, 3, 1) << 3) |
                 (extract32(ctx->opcode, 8, 1) << 2);
        rt = decode_gpr_gpr4_zero(rt);
        rs = decode_gpr_gpr4(rs);
        gen_st(ctx, OPC_SW, rt, rs, offset);
        break;
    case NM_LWGP16:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        offset = extract32(ctx->opcode, 0, 7) << 2;
        gen_ld(ctx, OPC_LW, rt, 28, offset);
        break;
    case NM_SWSP16:
        MIPS_FACTS_ARM();
        rt = NANOMIPS_EXTRACT_RD5(ctx->opcode);
        offset = extract32(ctx->opcode, 0, 5) << 2;
        gen_st(ctx, OPC_SW, rt, 29, offset);
        break;
    case NM_SW16:
        MIPS_FACTS_ARM();
        rt = decode_gpr_gpr3_src_store(
                 NANOMIPS_EXTRACT_RT3(ctx->opcode));
        rs = decode_gpr_gpr3(NANOMIPS_EXTRACT_RS3(ctx->opcode));
        offset = extract32(ctx->opcode, 0, 4) << 2;
        gen_st(ctx, OPC_SW, rt, rs, offset);
        break;
    case NM_SWGP16:
        MIPS_FACTS_ARM();
        rt = decode_gpr_gpr3_src_store(
                 NANOMIPS_EXTRACT_RT3(ctx->opcode));
        offset = extract32(ctx->opcode, 0, 7) << 2;
        gen_st(ctx, OPC_SW, rt, 28, offset);
        break;
    case NM_BC16:
        MIPS_FACTS_ARM();
        gen_compute_branch_nm(ctx, OPC_BEQ, 2, 0, 0,
                              (sextract32(ctx->opcode, 0, 1) << 10) |
                              (extract32(ctx->opcode, 1, 9) << 1));
        /*
         * The branches of the 16-bit encodings, as nm_facts_direct() has
         * those of the 32-bit ones.
         * PLAN 04 §2.1: "the kind, flags and, for a DIRECT kind, the target
         * the translator computed for its own block chaining (03 P1)"
         */
        nm_facts_direct(ctx, 2, false, -1);
        break;
    case NM_BALC16:
        MIPS_FACTS_ARM();
        gen_compute_branch_nm(ctx, OPC_BGEZAL, 2, 0, 0,
                              (sextract32(ctx->opcode, 0, 1) << 10) |
                              (extract32(ctx->opcode, 1, 9) << 1));
        nm_facts_direct(ctx, 2, false, 31);
        break;
    case NM_BEQZC16:
        MIPS_FACTS_ARM();
        gen_compute_branch_nm(ctx, OPC_BEQ, 2, rt, 0,
                              (sextract32(ctx->opcode, 0, 1) << 7) |
                              (extract32(ctx->opcode, 1, 6) << 1));
        nm_facts_direct(ctx, 2, true, -1);
        break;
    case NM_BNEZC16:
        MIPS_FACTS_ARM();
        gen_compute_branch_nm(ctx, OPC_BNE, 2, rt, 0,
                              (sextract32(ctx->opcode, 0, 1) << 7) |
                              (extract32(ctx->opcode, 1, 6) << 1));
        nm_facts_direct(ctx, 2, true, -1);
        break;
    case NM_P16_BR:
        MIPS_FACTS_ARM();
        switch (ctx->opcode & 0xf) {
        case 0:
            /* P16.JRC */
            MIPS_FACTS_ARM();
            switch (extract32(ctx->opcode, 4, 1)) {
            case NM_JRC:
                MIPS_FACTS_ARM();
                gen_compute_branch_nm(ctx, OPC_JR, 2,
                                      extract32(ctx->opcode, 5, 5), 0, 0);
                mips_facts_branch(ctx, false, -1,
                                  extract32(ctx->opcode, 5, 5));
                break;
            case NM_JALRC16:
                MIPS_FACTS_ARM();
                gen_compute_branch_nm(ctx, OPC_JALR, 2,
                                      extract32(ctx->opcode, 5, 5), 31, 0);
                mips_facts_branch(ctx, false, 31,
                                  extract32(ctx->opcode, 5, 5));
                break;
            }
            break;
        default:
            MIPS_FACTS_ARM();
            {
                /* P16.BRI */
                uint32_t opc = extract32(ctx->opcode, 4, 3) <
                               extract32(ctx->opcode, 7, 3) ? OPC_BEQ : OPC_BNE;
                gen_compute_branch_nm(ctx, opc, 2, rs, rt,
                                      extract32(ctx->opcode, 0, 4) << 1);
                nm_facts_direct(ctx, 2, true, -1);
            }
            break;
        }
        break;
    case NM_P16_SR:
        /*
         * PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
         * companion `*_translate.c*` files"
         */
        MIPS_FACTS_ARM();
        {
            int count = extract32(ctx->opcode, 0, 4);
            int u = extract32(ctx->opcode, 4, 4) << 4;

            rt = 30 + extract32(ctx->opcode, 9, 1);
            switch (extract32(ctx->opcode, 8, 1)) {
            case NM_SAVE16:
                MIPS_FACTS_ARM();
                gen_save(ctx, rt, count, 0, u);
                break;
            case NM_RESTORE_JRC16:
                MIPS_FACTS_ARM();
                gen_restore(ctx, rt, count, 0, u);
                gen_compute_branch_nm(ctx, OPC_JR, 2, 31, 0, 0);
                nm_facts_restore_jrc(ctx);
                break;
            }
        }
        break;
    case NM_MOVEP:
    case NM_MOVEPREV:
        check_nms(ctx);
        {
            static const int gpr2reg1[] = {4, 5, 6, 7};
            static const int gpr2reg2[] = {5, 6, 7, 8};
            int re;
            int rd2 = extract32(ctx->opcode, 3, 1) << 1 |
                      extract32(ctx->opcode, 8, 1);
            int r1 = gpr2reg1[rd2];
            int r2 = gpr2reg2[rd2];
            int r3 = extract32(ctx->opcode, 4, 1) << 3 |
                     extract32(ctx->opcode, 0, 3);
            int r4 = extract32(ctx->opcode, 9, 1) << 3 |
                     extract32(ctx->opcode, 5, 3);
            TCGv t0 = tcg_temp_new();
            TCGv t1 = tcg_temp_new();
            if (op == NM_MOVEP) {
                rd = r1;
                re = r2;
                rs = decode_gpr_gpr4_zero(r3);
                rt = decode_gpr_gpr4_zero(r4);
            } else {
                rd = decode_gpr_gpr4(r3);
                re = decode_gpr_gpr4(r4);
                rs = r1;
                rt = r2;
            }
            /*
             * MOVEP and MOVEP[REV] move two registers; which four their
             * fields name is worked out above.
             * PLAN 04 §2.1: "every register the instruction may read and may
             * write, from the decode rule"
             */
            MIPS_FACTS_ARM();
            gen_load_gpr(t0, rs);
            gen_load_gpr(t1, rt);
            tcg_gen_mov_tl(cpu_gpr[rd], t0);
            tcg_gen_mov_tl(cpu_gpr[re], t1);
        }
        break;
    default:
        MIPS_FACTS_ARM();
        return decode_nanomips_32_48_opc(env, ctx);
    }

    return 2;
}
