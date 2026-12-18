/*
 * PLAN 04 §1.1: "`Vocab` table and lookup; `RegMap` (role, arch id) → generic id per ISA"
 *
 * ChampSim Tracer, part T1: the vocabulary
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// T1 turns the two things the instrument states in its own terms into the trace's generic terms:
// the word a decode rule names becomes a generic opcode, and an architectural register becomes a
// generic register id.  Nothing else of an instruction is translated here.
// PLAN 03 §T1: "`kind` and `flags` pass through from `InsnFacts` unchanged."
//
// SKELETON: declarations only.  Part T1 writes champsim_tracer_vocab.cc behind them.

#ifndef CHAMPSIM_TRACER_VOCAB_H
#define CHAMPSIM_TRACER_VOCAB_H

#include "champsim_tracer_common.h"

namespace champsim_tracer {

// The generic opcodes.  The names and their order are reference.rst "Generic opcodes"
// (`GenericOpcode`); a trace carries one per instruction and names them in its encoding maps.
// PLAN 04 §3.2: "a sorted static table of `(word, GenericOpcode)` rows"
enum GenericOpcode : uint8_t {
    GEN_OP_UNKNOWN,
    GEN_OP_INT_ADD,
    GEN_OP_INT_SUB,
    GEN_OP_INT_MUL,
    GEN_OP_INT_DIV,
    GEN_OP_AND,
    GEN_OP_OR,
    GEN_OP_XOR,
    GEN_OP_NOT,
    GEN_OP_SHL,
    GEN_OP_SHR,
    GEN_OP_ROL,
    GEN_OP_ROR,
    GEN_OP_BITMANIP,
    GEN_OP_MOV,
    GEN_OP_LOAD,
    GEN_OP_STORE,
    GEN_OP_PUSH,
    GEN_OP_POP,
    GEN_OP_LEA,
    GEN_OP_MOVSX,
    GEN_OP_MOVZX,
    GEN_OP_XCHG,
    GEN_OP_CMP,
    GEN_OP_TEST,
    GEN_OP_BRANCH,
    GEN_OP_RET,
    GEN_OP_FP_ADD,
    GEN_OP_FP_SUB,
    GEN_OP_FP_MUL,
    GEN_OP_FP_DIV,
    GEN_OP_FP_SQRT,
    GEN_OP_FP_MOV,
    GEN_OP_FP_CVT,
    GEN_OP_FP_CMP,
    GEN_OP_VEC_ADD,
    GEN_OP_VEC_SUB,
    GEN_OP_VEC_MUL,
    GEN_OP_VEC_DIV,
    GEN_OP_VEC_SQRT,
    GEN_OP_VEC_MOV,
    GEN_OP_VEC_LOAD,
    GEN_OP_VEC_STORE,
    GEN_OP_VEC_SHUF,
    GEN_OP_VEC_LOGIC,
    GEN_OP_NOP,
    GEN_OP_SYSCALL,
    GEN_OP_FENCE,
    GEN_OP_CMOV,
    GEN_OP_SETCC,
    GEN_OP_NEG,
    GEN_OP_INC,
    GEN_OP_DEC,
    GEN_OP_INT_MADD,
    GEN_OP_INT_MSUB,
    GEN_OP_FP_MADD,
    GEN_OP_FP_MSUB,
    GEN_OP_VEC_MADD,
    GEN_OP_VEC_MSUB,
    GEN_OP_PREFETCH,
    GEN_OP_CACHE_FLUSH,
    GEN_OP_TLB_FLUSH,
    GEN_OP_VEC_PREFETCH,
    GEN_OP_INT_ALU_SHORT,
    GEN_OP_INT_ALU_LONG,
    GEN_OP_FP_ALU_SHORT,
    GEN_OP_FP_ALU_LONG,
    GEN_OP_VEC_ALU_SHORT,
    GEN_OP_VEC_ALU_LONG,
};

// The word table.  One table serves every target.
// PLAN 03 §T1: "one sorted static table; a word with no row is a build error"
// PLAN 04 §2.1: "a word is stated with the same rule on every ISA"
//
// The build gate is tools/vocab_check.py.
// PLAN 04 §3.2: "which diffs every target's `insn-facts-words.tsv` against the table and exits
// non-zero on a missing row"
class Vocab {
public:
    // The opcode of the word an InsnFacts carries (InsnFacts.word, or
    // QEMU_PLUGIN_WORD_UNDEFINED for bytes that decode to nothing).
    static GenericOpcode lookup(const char *word);

    // Whether the word's instructions carry the atomic flag: the atomic forms, each a word of
    // its own under the opcode its operation has, and the opcodes that always carry it.
    // PLAN 04 §3.10: "`RETURN`, `HAS_IMM`, `ATOMIC` from the opcode class, `VEC`, `LANE_PARALLEL`"
    // PLAN 02 §1.5: "an atomic read-modify-write is its arithmetic operation, an exchange or
    // compare-and-swap is an exchange, a load- or store-exclusive is a load or a store, each
    // flagged atomic"
    static bool atomic(const char *word);
};

// The register map of one target.
// PLAN 03 §T1: "per ISA, by the rule of 01 §3.4; a register with no row is a build error"
// PLAN 04 §3.2: "The rule deciding a new register's home is 01 §3.4 (shared id exactly when
// ordering one against the other is right)"
class RegMap {
public:
    // The map for the target QEMU names in qemu_info_t.target_name.
    // PLAN 04 §3.1: "Build `Vocab` and `RegMap` for `info->target_name` (T1); refuse an unknown
    // target."
    explicit RegMap(const char *target_name);

    // The generic id of one architectural register, by its role and the target's own number
    // within the role, as 04 §3.2 lists the roles.
    GenericRegId generic(const ::RegRef &reg) const;

    // The generic id of the target's per-thread pointer register: the one an OS reloads when
    // it switches threads inside the kernel.
    // PLAN 02 §5.2: "the per-thread pointer register an OS reloads when it switches threads
    // inside the kernel"
    GenericRegId thread_pointer() const;

private:
    struct Isa;         // one target's rows; defined in champsim_tracer_vocab.cc
    const Isa *isa_;
};

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_VOCAB_H
