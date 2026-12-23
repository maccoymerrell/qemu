/*
 * PLAN 04 §1.1: "`Vocab` table and lookup; `RegMap` (role, arch id) → generic id per ISA"
 *
 * ChampSim Tracer, part T1: the vocabulary
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// The word a decode rule states becomes a generic opcode here, and an architectural register a
// generic register id.  Nothing else of an instruction is translated.
// PLAN 03 §T1: "`kind` and `flags` pass through from `InsnFacts` unchanged."

#include <algorithm>
#include <cstring>
#include <iterator>

#include "champsim_tracer_vocab.h"

// A role with no row is a build error: the switch over RegRole below lists every role and has no
// default, and a missing role is a compile error rather than a warning.
// PLAN 03 §T1: "per ISA, by the rule of 01 §3.4; a register with no row is a build error"
#pragma GCC diagnostic error "-Wswitch"

namespace champsim_tracer {

namespace {

// ---- the words ----

struct Row {
    const char *word;
    GenericOpcode opcode;
};

// The one table of words, every ISA's.  A word names what an instruction does, as
// `domain.operation`; it never names a branch kind, a call, a return or a condition, which
// pass through as `kind` and `flags`, so a control transfer is the word `branch`.
// PLAN 04 §2.1: "the words are `domain.operation` names such as `int.add`, `fp.mul`, `mem.load`,
// `branch`, `sys.call`, `fence`"
// PLAN 04 §2.1: "fixed by T1's table; a word is stated with the same rule on every ISA"
// PLAN 04 §3.2: "a sorted static table of `(word, GenericOpcode)` rows"
//
// The `atomic` domain holds the atomic forms, each mapped to the opcode its operation has.
// PLAN 02 §1.5: "an atomic read-modify-write is its arithmetic operation, an exchange or
// compare-and-swap is an exchange, a load- or store-exclusive is a load or a store, each flagged
// atomic; a fence is the fence opcode with no access"
//
// `sys.ret` is the exception return (eret, sret, mret, iret); a function return is a `branch`,
// and `ret` is only an encoding whose one meaning is a return (cm.popret), its RETURN flag still
// the decode rule's.  `sys.wait` retires as a no-op.
// `undefined` is the word of bytes that decode to nothing: the opcode that names no operation.
// PLAN 02 §1.6: "The instruction is classified as illegal, with its length, in its block's
// template."
//
// The reserved fallback opcodes (GEN_OP_INT_ALU_SHORT .. GEN_OP_VEC_ALU_LONG) have no word: no
// decode rule of this tracer emits them.
// x86 states the LOCKed forms of sub, inc, dec, neg, not and of the bit tests as
// `atomic.sub` .. `atomic.test`, each under its operation's opcode.
// PLAN 02 §1.5: "an atomic read-modify-write is its arithmetic operation, an exchange or
// compare-and-swap is an exchange"
// `fp.cmov` is the x87 conditional move, a conditional move; `fp.elementary` is the x87
// elementary functions (fsin, fptan, fyl2x, f2xm1, ...), which the opcode set has no
// class for beyond the long-latency floating-point one, the divide's.
// PLAN 04 §2.1: "fixed by T1's table; a word is stated with the same rule on every ISA"
// The rows are sorted by strcmp, for the bisection in find().
const Row rows[] = {
    { "atomic.add", GEN_OP_INT_ADD },
    { "atomic.and", GEN_OP_AND },
    { "atomic.cas", GEN_OP_XCHG },
    { "atomic.dec", GEN_OP_DEC },
    { "atomic.inc", GEN_OP_INC },
    { "atomic.load", GEN_OP_LOAD },
    { "atomic.max", GEN_OP_XCHG },
    { "atomic.min", GEN_OP_XCHG },
    { "atomic.neg", GEN_OP_NEG },
    { "atomic.not", GEN_OP_NOT },
    { "atomic.or", GEN_OP_OR },
    { "atomic.store", GEN_OP_STORE },
    { "atomic.sub", GEN_OP_INT_SUB },
    { "atomic.swap", GEN_OP_XCHG },
    { "atomic.test", GEN_OP_TEST },
    { "atomic.xor", GEN_OP_XOR },
    { "branch", GEN_OP_BRANCH },
    { "cache.clean", GEN_OP_CACHE_FLUSH },
    { "cache.flush", GEN_OP_CACHE_FLUSH },
    { "cache.inval", GEN_OP_CACHE_FLUSH },
    { "fence", GEN_OP_FENCE },
    { "fp.add", GEN_OP_FP_ADD },
    { "fp.class", GEN_OP_FP_CMP },
    { "fp.cmov", GEN_OP_CMOV },
    { "fp.cmp", GEN_OP_FP_CMP },
    { "fp.cvt", GEN_OP_FP_CVT },
    { "fp.div", GEN_OP_FP_DIV },
    { "fp.elementary", GEN_OP_FP_DIV },
    { "fp.madd", GEN_OP_FP_MADD },
    { "fp.max", GEN_OP_FP_CMP },
    { "fp.min", GEN_OP_FP_CMP },
    { "fp.mov", GEN_OP_FP_MOV },
    { "fp.msub", GEN_OP_FP_MSUB },
    { "fp.mul", GEN_OP_FP_MUL },
    { "fp.round", GEN_OP_FP_CVT },
    { "fp.sqrt", GEN_OP_FP_SQRT },
    { "fp.sub", GEN_OP_FP_SUB },
    // PLAN 04 §2.1: "fixed by T1's table; a word is stated with the same rule on every ISA"
    { "int.add", GEN_OP_INT_ADD },
    { "int.addr", GEN_OP_LEA },
    { "int.and", GEN_OP_AND },
    { "int.bitmanip", GEN_OP_BITMANIP },
    { "int.clmul", GEN_OP_INT_MUL },
    { "int.cmov", GEN_OP_CMOV },
    { "int.cmp", GEN_OP_CMP },
    { "int.crypto", GEN_OP_BITMANIP },
    { "int.dec", GEN_OP_DEC },
    { "int.div", GEN_OP_INT_DIV },
    { "int.inc", GEN_OP_INC },
    { "int.madd", GEN_OP_INT_MADD },
    { "int.max", GEN_OP_CMOV },
    { "int.min", GEN_OP_CMOV },
    { "int.mov", GEN_OP_MOV },
    { "int.msub", GEN_OP_INT_MSUB },
    { "int.mul", GEN_OP_INT_MUL },
    { "int.neg", GEN_OP_NEG },
    { "int.not", GEN_OP_NOT },
    { "int.or", GEN_OP_OR },
    { "int.rol", GEN_OP_ROL },
    { "int.ror", GEN_OP_ROR },
    { "int.setcond", GEN_OP_SETCC },
    { "int.sext", GEN_OP_MOVSX },
    { "int.shl", GEN_OP_SHL },
    { "int.shr", GEN_OP_SHR },
    { "int.sub", GEN_OP_INT_SUB },
    { "int.test", GEN_OP_TEST },
    { "int.xor", GEN_OP_XOR },
    { "int.zext", GEN_OP_MOVZX },
    { "mem.load", GEN_OP_LOAD },
    { "mem.pop", GEN_OP_POP },
    { "mem.prefetch", GEN_OP_PREFETCH },
    { "mem.push", GEN_OP_PUSH },
    { "mem.store", GEN_OP_STORE },
    { "nop", GEN_OP_NOP },
    { "ret", GEN_OP_RET },
    { "sys.call", GEN_OP_SYSCALL },
    { "sys.mov", GEN_OP_MOV },
    { "sys.ret", GEN_OP_RET },
    { "sys.wait", GEN_OP_NOP },
    { "tlb.flush", GEN_OP_TLB_FLUSH },
    { "undefined", GEN_OP_UNKNOWN },
    // The opcode set does not grow: a vector word with no row of its own in its domain takes
    // the nearest vector row, a scalar word the row whose description fits the hardware.
    // PLAN 02 §10: "a convention of the generic vocabulary (01 §3.1), consistent with
    // hardware but not forced by it"
    { "vec.add", GEN_OP_VEC_ADD },
    { "vec.bitmanip", GEN_OP_VEC_LOGIC },
    { "vec.class", GEN_OP_VEC_LOGIC },
    { "vec.clmul", GEN_OP_VEC_MUL },
    { "vec.cmp", GEN_OP_VEC_SUB },
    { "vec.crypto", GEN_OP_VEC_LOGIC },
    { "vec.cvt", GEN_OP_VEC_ADD },
    { "vec.div", GEN_OP_VEC_DIV },
    { "vec.ext", GEN_OP_VEC_MOV },
    { "vec.load", GEN_OP_VEC_LOAD },
    { "vec.logic", GEN_OP_VEC_LOGIC },
    { "vec.madd", GEN_OP_VEC_MADD },
    { "vec.max", GEN_OP_VEC_SUB },
    { "vec.min", GEN_OP_VEC_SUB },
    { "vec.mov", GEN_OP_VEC_MOV },
    { "vec.msub", GEN_OP_VEC_MSUB },
    { "vec.mul", GEN_OP_VEC_MUL },
    { "vec.prefetch", GEN_OP_VEC_PREFETCH },
    { "vec.rol", GEN_OP_VEC_LOGIC },
    { "vec.ror", GEN_OP_VEC_LOGIC },
    { "vec.shl", GEN_OP_VEC_LOGIC },
    { "vec.shr", GEN_OP_VEC_LOGIC },
    { "vec.shuf", GEN_OP_VEC_SHUF },
    { "vec.sqrt", GEN_OP_VEC_SQRT },
    { "vec.store", GEN_OP_VEC_STORE },
    { "vec.sub", GEN_OP_VEC_SUB },
};

// The row of `word`, or null when the table has none.
const Row *find(const char *word)
{
    const Row *end = std::end(rows);
    const Row *row = std::lower_bound(std::begin(rows), end, word,
                                      [](const Row &r, const char *w) {
                                          return std::strcmp(r.word, w) < 0;
                                      });

    return row != end && std::strcmp(row->word, word) == 0 ? row : nullptr;
}

// ---- the registers ----

// A system register with a generic id of its own; every other one is REG_SYS.
struct SysRow {
    uint16_t arch_id;
    GenericRegId id;
};

// Slot `reg.arch_id` of the bank that starts at `base` and holds `count` registers on this
// target; a number past the target's bank has no row.
GenericRegId banked(GenericRegId base, const ::RegRef &reg, uint16_t count, const char *role)
{
    if (reg.arch_id >= count) {
        refuse("register %s %u has no row in the register map of this target", role,
               static_cast<unsigned>(reg.arch_id));
    }
    return static_cast<GenericRegId>(base + reg.arch_id);
}

} // namespace

// A word with no row is refused, never guessed: the emulator and the plugin disagree about the
// vocabulary, and no instruction may be published under an opcode nobody chose for it.
// PLAN 04 §0.4: "Every refusal (install, START) goes through one function that prints the cause
// and exits non-zero."
GenericOpcode Vocab::lookup(const char *word)
{
    const Row *row = find(word);

    if (row == nullptr) {
        refuse("the word `%s` has no row in the vocabulary: the emulator and the plugin "
               "disagree about the vocabulary", word);
    }
    return row->opcode;
}

// Atomic: a word of the `atomic` domain, and every word whose opcode always carries the flag
// (an exchange, a fence, a cache or TLB operation by address).
// PLAN 04 §3.10: "`RETURN`, `HAS_IMM`, `ATOMIC` from the opcode class, `VEC`, `LANE_PARALLEL`"
bool Vocab::atomic(const char *word)
{
    static const char domain[] = "atomic.";
    GenericOpcode opcode = lookup(word);

    return std::strncmp(word, domain, sizeof(domain) - 1) == 0 || opcode == GEN_OP_XCHG ||
           opcode == GEN_OP_FENCE || opcode == GEN_OP_CACHE_FLUSH ||
           opcode == GEN_OP_TLB_FLUSH;
}

// One target's rows: the size of each bank, the GPR numbers that are the architected
// singletons, and the system registers with an id of their own.  `arch_id` is the target's own
// number within the role.
// PLAN 04 §3.2: "`GPR n → REG_GPR{n}` (RISC-V `x0`, MIPS `$zero`, AArch64 `xzr` → `REG_ZERO`;
// the architected `SP`, `LR`, frame pointer → their singletons)"
struct RegMap::Isa {
    const char *target_name;
    uint16_t n_gpr, n_fpr, n_vec, n_pred;   // the banks: GPR n, FPR n, VEC n, PRED n
    int zero, sp, lr, fp;                   // GPR numbers; -1: the target has none
    int zero_vec;                           // the VEC number that is always zero; -1: none
    const SysRow *sys;
    size_t n_sys;
    // The register an OS reloads when it switches threads, under its generic id.
    // PLAN 04 §2.3: "x86 `FS_BASE` write (`wrmsr`, `wrfsbase`); Arm `TPIDR_EL0` write; RISC-V a
    // GPR write to `x4` (`tp`)"
    GenericRegId thread_pointer;
};

namespace {

// riscv64.  GPR n is x<n>: x0 the zero register, x1 the link register, x2 the stack pointer, x8
// the frame pointer (s0).  FPR n is f<n>, VEC n is v<n>; no predicate bank (the mask is v0).
// FPCTRL is frm/fflags/fcsr and VECCTRL vl/vtype, each by its role.  A SYS register's number is
// its CSR address: vstart 0x008 is REG_VSTART; vxsat 0x009, vxrm 0x00a and vcsr 0x00f are the
// one vcsr word, REG_VCSR; sstatus 0x100 is the view of mstatus 0x300 that S-mode reads and
// writes, and both are REG_FLAGS.
// PLAN 04 §3.2: "RISC-V `vstart → REG_VSTART`, `vcsr`/MSACSR → `REG_VCSR`, every other
// `SYS → REG_SYS`."
// PLAN 04 §3.2: "The rule deciding a new register's home is 01 §3.4 (shared id exactly when
// ordering one against the other is right)"
const SysRow riscv64_sys[] = {
    { 0x008, REG_VSTART }, { 0x009, REG_VCSR }, { 0x00a, REG_VCSR },
    { 0x00f, REG_VCSR },   { 0x100, REG_FLAGS }, { 0x300, REG_FLAGS },
};

// x86_64.  GPR n is the register of that number: 4 the stack pointer, 5 the frame pointer
// (rbp); no zero register and no link register.  FPR n is the x87 register of that physical
// number, which the MMX register n shares; VEC n is xmm/ymm<n>.  FPCTRL is what FP arithmetic
// rounds by, MXCSR and the x87 control word.  A SYS register's number is the translator's
// (X86SysReg in target/i386/tcg/translate.c): 0..5 the segments in the emulator's order (es cs
// ss ds fs gs), 0x10 + n the control registers, 0x20 + n the debug registers, 0x30 + n the
// bound registers; every other one (the direction flag, XCR0, PKRU, the descriptor-table
// registers, the model-specific registers, the bound configuration and status, and the x87
// status word with the tags, which every x87 instruction moves and which is therefore no FP
// control) is REG_SYS.
// The segment ids are reference.rst's: cs, ds, es, fs, gs, ss from REG_SEG0.
// PLAN 04 §3.2: "x86 segments → `REG_SEG{n}`, MIPS `HI/LO n → REG_ACCHI{n}/REG_ACC{n}`"
constexpr GenericRegId seg(int n)
{
    return static_cast<GenericRegId>(REG_SEG0 + n);
}

constexpr GenericRegId bound(int n)
{
    return static_cast<GenericRegId>(REG_BOUND0 + n);
}

const SysRow x86_64_sys[] = {
    { 0x00, seg(2) }, { 0x01, seg(0) }, { 0x02, seg(5) }, { 0x03, seg(1) },
    { 0x04, seg(3) }, { 0x05, seg(4) },
    { 0x10, REG_CTRL }, { 0x11, REG_CTRL }, { 0x12, REG_CTRL }, { 0x13, REG_CTRL },
    { 0x14, REG_CTRL }, { 0x18, REG_CTRL },
    { 0x20, REG_DEBUG }, { 0x21, REG_DEBUG }, { 0x22, REG_DEBUG }, { 0x23, REG_DEBUG },
    { 0x24, REG_DEBUG }, { 0x25, REG_DEBUG }, { 0x26, REG_DEBUG }, { 0x27, REG_DEBUG },
    { 0x30, bound(0) }, { 0x31, bound(1) }, { 0x32, bound(2) }, { 0x33, bound(3) },
};

// aarch64.  GPR n is x<n> for n below 31: x29 the frame pointer, x30 the link register.  GPR 31
// is the zero register; the stack pointer, which the same field of an encoding names
// elsewhere, comes under its own role.  No scalar FP bank: an FP register is the low part of
// its vector register.  VEC n is v/z<n>, PRED n is p<n>.  FLAGS is NZCV, FPCTRL is FPCR and
// FPSR, VECCTRL the vector length (what ZCR, SMCR and SVCR set) and FFR, THREADPTR is
// TPIDR_EL0, each by its role.
// PLAN 04 §3.2: "`FPCTRL → REG_FCSR`, `VECCTRL → REG_VCTRL`, `THREADPTR → REG_TLS`"
// A SYS register's number is its encoding, op0:op1:CRn:CRm:op2, packed as the translator packs
// it (FACTS_SYS_ID in target/arm/tcg/translate-a64.h).  The ids are reference.rst's: SCTLR, of
// EL1, EL2 and EL3 and EL1's under its EL12 name, is REG_CTRL; MDSCR_EL1 is REG_DEBUG;
// TPIDRRO_EL0, the thread pointer user code may only read, is REG_TLS with TPIDR_EL0.
// TPIDR_EL1, the kernel's per-CPU base, and every other one are REG_SYS.
// PLAN 04 §3.2: "The rule deciding a new register's home is 01 §3.4 (shared id exactly when
// ordering one against the other is right)"
constexpr uint16_t a64(int op0, int op1, int crn, int crm, int op2)
{
    return static_cast<uint16_t>(op0 << 14 | op1 << 11 | crn << 7 | crm << 3 | op2);
}

const SysRow aarch64_sys[] = {
    { a64(3, 0, 1, 0, 0), REG_CTRL }, { a64(3, 4, 1, 0, 0), REG_CTRL },
    { a64(3, 6, 1, 0, 0), REG_CTRL }, { a64(3, 5, 1, 0, 0), REG_CTRL },
    { a64(2, 0, 0, 2, 2), REG_DEBUG }, { a64(3, 3, 13, 0, 3), REG_TLS },
};

// mipsel.  GPR n is $<n>: $0 the zero register, $29 the stack pointer, $30 the frame pointer
// ($fp), $31 the link register.  No scalar FP bank: an FP register is the low half of the MSA
// register of its number, VEC n for n below 32; VEC 32 + n is the MXU register XR<n>, of which
// XR0 is always zero.  PRED n is the condition code $fcc<n> of the FCSR.  FPCTRL is the FCSR and
// THREADPTR UserLocal, each by its role.  A SYS register's number is the translator's
// (target/mips/tcg/translate.h):
// below 256 a CP0 register, its number * 8 + its select; 256 + n LO<n> and 260 + n HI<n>, the
// halves of accumulator n; 264 DSPControl; 265 MSACSR; 266 the MXU control register.
// UserLocal under its CP0 number (register 4, select 2), which a move to or from CP0 names, is
// the register RDHWR $29 reads, REG_TLS.  The MXU control register and every other CP0
// register are REG_SYS.
// PLAN 04 §3.2: "MIPS `HI/LO n → REG_ACCHI{n}/REG_ACC{n}`, `DSPControl → REG_DSPCTRL`"
// PLAN 04 §3.2: "`vcsr`/MSACSR → `REG_VCSR`, every other `SYS → REG_SYS`."
// PLAN 04 §3.2: "The rule deciding a new register's home is 01 §3.4 (shared id exactly when
// ordering one against the other is right)"
constexpr GenericRegId acc(int n)
{
    return static_cast<GenericRegId>(REG_ACC0 + n);
}

constexpr GenericRegId acchi(int n)
{
    return static_cast<GenericRegId>(REG_ACCHI0 + n);
}

const SysRow mipsel_sys[] = {
    { 256, acc(0) },   { 257, acc(1) },   { 258, acc(2) },   { 259, acc(3) },
    { 260, acchi(0) }, { 261, acchi(1) }, { 262, acchi(2) }, { 263, acchi(3) },
    { 264, REG_DSPCTRL }, { 265, REG_VCSR }, { 4 * 8 + 2, REG_TLS },
};

} // namespace

// The targets with rows, each with the rows above of its name.
// PLAN 04 §3.1: "Build `Vocab` and `RegMap` for `info->target_name` (T1); refuse an unknown
// target."
RegMap::RegMap(const char *target_name)
{
    // The per-thread pointer registers: x4 (tp), the fs segment's base, TPIDR_EL0, UserLocal.
    static const Isa known[] = {
        { "riscv64", 32, 32, 32, 0, 0, 2, 1, 8, -1, riscv64_sys, std::size(riscv64_sys),
          static_cast<GenericRegId>(REG_GPR0 + 4) },
        { "x86_64", 16, 8, 16, 0, -1, 4, -1, 5, -1, x86_64_sys, std::size(x86_64_sys), seg(3) },
        { "aarch64", 32, 0, 32, 16, 31, -1, 30, 29, -1, aarch64_sys, std::size(aarch64_sys),
          REG_TLS },
        { "mipsel", 32, 0, 48, 8, 0, 29, 31, 30, 32, mipsel_sys, std::size(mipsel_sys),
          REG_TLS },
    };

    for (const Isa &isa : known) {
        if (std::strcmp(isa.target_name, target_name) == 0) {
            isa_ = &isa;
            return;
        }
    }
    refuse("unknown target `%s`: the register map has rows for riscv64, x86_64, aarch64 and "
           "mipsel only", target_name);
}

GenericRegId RegMap::thread_pointer() const
{
    return isa_->thread_pointer;
}

// Two architectural registers share one generic id
// PLAN 01 §3.4: "exactly when a consumer ordering one against the other is right, and get
// separate IDs when it is not"
GenericRegId RegMap::generic(const ::RegRef &reg) const
{
    int n = reg.arch_id;

    switch (static_cast<RegRole>(reg.role)) {
    case REG_ROLE_GPR:
        if (n == isa_->zero) {
            return REG_ZERO;
        }
        if (n == isa_->sp) {
            return REG_SP;
        }
        if (n == isa_->lr) {
            return REG_LR;
        }
        if (n == isa_->fp) {
            return REG_FP_REG;
        }
        return banked(REG_GPR0, reg, isa_->n_gpr, "GPR");
    case REG_ROLE_FPR:
        return banked(REG_FPR0, reg, isa_->n_fpr, "FPR");
    case REG_ROLE_VEC:
        if (n == isa_->zero_vec) {
            return REG_ZERO;
        }
        return banked(REG_VEC0, reg, isa_->n_vec, "VEC");
    case REG_ROLE_PRED:
        return banked(REG_PRED0, reg, isa_->n_pred, "PRED");
    case REG_ROLE_FLAGS:
        return REG_FLAGS;
    case REG_ROLE_FPCTRL:
        return REG_FCSR;
    case REG_ROLE_VECCTRL:
        return REG_VCTRL;
    case REG_ROLE_THREADPTR:
        return REG_TLS;
    case REG_ROLE_SP:
        return REG_SP;
    case REG_ROLE_PC:
        return REG_PC;
    case REG_ROLE_LR:
        return REG_LR;
    case REG_ROLE_SYS:
        for (const SysRow *row = isa_->sys; row != isa_->sys + isa_->n_sys; ++row) {
            if (row->arch_id == reg.arch_id) {
                return row->id;
            }
        }
        return REG_SYS;
    }
    refuse("register role %u has no row in the register map", static_cast<unsigned>(reg.role));
}

} // namespace champsim_tracer
