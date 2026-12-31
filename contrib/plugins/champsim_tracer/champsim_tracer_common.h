/*
 * PLAN 04 §1.1: "`Kind`, `Flags`, `Access`, `RegRef`, generic register ids, `PRIV` helpers, the
 * refusal function"
 *
 * ChampSim Tracer: the definitions every part of the plugin shares
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// These are the shared definitions of 03 §1.
// PLAN 03 §1: "The structures below hold the facts 02 names, under plain names, and nothing
// derivable from them."

#ifndef CHAMPSIM_TRACER_COMMON_H
#define CHAMPSIM_TRACER_COMMON_H

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>

#include <glib.h>

// qemu-plugin.h is a C header with no linkage guard of its own, so the plugin gives it C
// linkage here, at its one include site: every entry point then resolves against QEMU's own
// symbol, and the plugin's qemu_plugin_install and qemu_plugin_version take C linkage from
// their declarations there.  No other plugin file includes qemu-plugin.h.
// PLAN 04 §2.8: "Every `qemu_plugin_*` entry point the plugin calls, upstream's or new."
G_BEGIN_DECLS
#include <qemu-plugin.h>
G_END_DECLS

namespace champsim_tracer {

// Kind, Flags and Access are the instrument interface's own types, declared in qemu-plugin.h:
// the plugin holds them exactly as they cross the boundary.
// PLAN 03 §T1: "`kind` and `flags` pass through from `InsnFacts` unchanged."
using ::Access;     // { dir, addr, size, value?, phys_page?, absent }
using ::Flags;      // FLAG_CONDITIONAL, FLAG_CALL, FLAG_RETURN, combined freely
using ::Kind;       // KIND_NONE, KIND_DIRECT, KIND_INDIRECT, KIND_SYSCALL, KIND_ERET, KIND_SELFLOOP
using ::PRIV;

// The generic register ids.  The names are the contract of reference.rst "Register IDs"
// (`GenericRegId`); a trace carries the numbers with their names in its `reg` map, so no reader
// depends on a numeric base.  A banked name is slot 0 of a contiguous family: REG_GPR0 + n is
// slot n.  RegMap (T1) is the only producer of these ids.
// PLAN 04 §3.2: "`FPCTRL → REG_FCSR`, `VECCTRL → REG_VCTRL`, `THREADPTR → REG_TLS`, `PC →
// REG_PC`"
enum GenericRegId : uint8_t {
    REG_NONE = 0,                   // no register; never written into a template
    REG_GPR0 = 1,                   // .. REG_GPR59: general-purpose integer registers
    REG_ACCHI0 = REG_GPR0 + 60,     // .. REG_ACCHI3: accumulator high halves (MIPS HI0..HI3)
    REG_FPR0 = REG_ACCHI0 + 4,      // .. REG_FPR63: scalar floating-point registers
    REG_VEC0 = REG_FPR0 + 64,       // .. REG_VEC63: vector registers
    REG_PRED0 = REG_VEC0 + 64,      // .. REG_PRED31: predicate and mask registers
    REG_SEG0 = REG_PRED0 + 32,      // .. REG_SEG5: x86 cs, ds, es, fs, gs, ss
    REG_CTRL = REG_SEG0 + 6,        // architectural control register family
    REG_DEBUG,                      // debug-control register family
    REG_BOUND0,                     // .. REG_BOUND3: x86 MPX bound registers
    REG_ACC0 = REG_BOUND0 + 4,      // .. REG_ACC3: accumulator low halves (MIPS LO0..LO3)
    REG_ZERO = REG_ACC0 + 4,        // the hardwired-zero register
    REG_MATRIX,                     // tile and matrix register family
    REG_SYS,                        // every system register with no id of its own
    REG_FCSR,                       // floating-point control and status
    REG_VCTRL,                      // vector configuration
    REG_TLS,                        // the per-thread pointer
    REG_VSTART,                     // RISC-V vstart
    REG_DSPCTRL,                    // MIPS DSPControl
    REG_VCSR,                       // the vector unit's rounding-mode and status word
    REG_SP,                         // stack pointer
    REG_FLAGS,                      // flags / condition codes
    REG_PC,                         // program counter
    REG_LR,                         // link register
    REG_FP_REG,                     // frame pointer
};

// PLAN 01 §3.10: "64-byte (512-bit) value/register-snapshot width (`CST_MAX_WIDE_BYTES`), 255
// generic register IDs"
static_assert(REG_FP_REG + 1 == 255, "the generic register id space is 255 ids");

// The accesses of one direction a record carries of one instruction.
// PLAN 01 §3.10: "512 slots per direction per instruction (`CST_FID_SLOT_COUNT`)"
constexpr unsigned int CST_FID_SLOT_COUNT = 512;

// One register operand of an instruction as the plugin keeps it: the instrument's
// (role, arch id) pair mapped to its generic id by RegMap.
// PLAN 03 §T2: "generic register id (01 §3.4); width and extent as decoded"
// PLAN 02a §1: "a narrow write names the whole register with its extent"
struct RegRef {
    uint8_t id;         // GenericRegId
    uint16_t width;     // bytes of the whole register
    uint16_t extent;    // bytes of it this access covers; <= width
};

// PLAN 04 §1.1: "`Kind`, `Flags`, `Access`, `RegRef`, generic register ids, `PRIV` helpers, the
// refusal function"
inline bool priv_is_user(PRIV priv)
{
    return priv == PRIV_USER;
}

// The one refusal function: every install-time and START-time refusal of 03 T7 and 04 §3.1
// ends here.  It prints the cause on stderr and does not return.
// PLAN 04 §0.4: "Every refusal (install, START) goes through one function that prints the cause
// and exits non-zero."
[[noreturn]] __attribute__((format(printf, 1, 2)))
inline void refuse(const char *format, ...)
{
    va_list args;

    std::fputs("champsim_tracer: refused: ", stderr);
    va_start(args, format);
    std::vfprintf(stderr, format, args);
    va_end(args);
    std::fputc('\n', stderr);
    std::exit(EXIT_FAILURE);
}

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_COMMON_H
