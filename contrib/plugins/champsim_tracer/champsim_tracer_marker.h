/*
 * PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
 *
 * ChampSim Tracer, part T7: the START and END marker sequences
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// A marker is a run of instructions a guest program executes to open or close its own window.
// This header is the one statement of those instructions.  The plugin matches a translation
// block's bytes against them, registers them with the instrument as never-split sequences and
// compares them at the content gate; cst_attach writes them at a program's entry point.  The
// header is plain C, so that cst_attach, a guest-architecture C program, includes this same
// file and nothing restates an encoding.
// PLAN 02 §8.4: "A marker is a property of the bytes, detected whole and only on the correct
// path"
// PLAN 03 §P7: "a translation block never ends inside a registered byte pattern"
//
// The shape is the one architecture.rst documents under "Marker windows and the address-space
// pin": instructions that load one 32-bit magic into one scratch register, repeated
// CST_MARKER_SEQ_LEN times.  Reloading a register with the value it already holds is work no
// compiler emits, so the run cannot occur in real code by accident.  x86 loads the magic with
// one instruction; the fixed-width ISAs load it with a pair.  Every sequence is a fixed run of
// fixed-width instruction slots, little-endian, which is what lets a matcher look back from the
// last instruction of the run by whole slots.

#ifndef CHAMPSIM_TRACER_MARKER_H
#define CHAMPSIM_TRACER_MARKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define CST_MARKER_MAGIC        0x43535453u     // START: 'C' 'S' 'T' 'S'
#define CST_MARKER_END_MAGIC    0x43535445u     // END:   'C' 'S' 'T' 'E'
#define CST_MARKER_SEQ_LEN      3               // times the magic is loaded
#define CST_MARKER_MAX_BYTES    24              // the longest sequence: three 8-byte pairs

// One marker sequence for one ISA.  The marker is its `insns` instructions, each `insn_bytes`
// wide, at consecutive addresses; the sequence's address is the address of bytes[0].
struct CstMarkerSeq {
    uint8_t bytes[CST_MARKER_MAX_BYTES];
    uint8_t len;            // bytes used
    uint8_t insn_bytes;     // the width of one instruction slot
    uint8_t insns;          // instruction slots: len / insn_bytes
};

// Append one 32-bit word, little-endian.
static inline void cst_marker_put32(struct CstMarkerSeq *seq, uint32_t word)
{
    seq->bytes[seq->len++] = (uint8_t)word;
    seq->bytes[seq->len++] = (uint8_t)(word >> 8);
    seq->bytes[seq->len++] = (uint8_t)(word >> 16);
    seq->bytes[seq->len++] = (uint8_t)(word >> 24);
}

// The fixed-width shape: the pair (first, second) of 4-byte instructions, CST_MARKER_SEQ_LEN
// times.
static inline void cst_marker_pairs(struct CstMarkerSeq *seq, uint32_t first, uint32_t second)
{
    seq->len = 0;
    seq->insn_bytes = 4;
    seq->insns = 2 * CST_MARKER_SEQ_LEN;
    for (int i = 0; i < CST_MARKER_SEQ_LEN; i++) {
        cst_marker_put32(seq, first);
        cst_marker_put32(seq, second);
    }
}

// x86-64: `mov $magic, %eax` (B8 id), one 5-byte instruction per load.
static inline void cst_marker_x86_64(struct CstMarkerSeq *seq, uint32_t magic)
{
    seq->len = 0;
    seq->insn_bytes = 5;
    seq->insns = CST_MARKER_SEQ_LEN;
    for (int i = 0; i < CST_MARKER_SEQ_LEN; i++) {
        seq->bytes[seq->len++] = 0xB8;
        cst_marker_put32(seq, magic);
    }
}

// AArch64: `movz w9, #lo16` then `movk w9, #hi16, lsl #16`.
static inline void cst_marker_aarch64(struct CstMarkerSeq *seq, uint32_t magic)
{
    uint32_t movz = 0x52800009u | ((magic & 0xFFFFu) << 5);
    uint32_t movk = 0x72A00009u | ((magic >> 16) << 5);

    cst_marker_pairs(seq, movz, movk);
}

// RISC-V: `lui t1, hi20` then `addi t1, t1, lo12`.  addi sign-extends lo12, so hi20 is rounded
// to absorb it.  Both are written as 4-byte encodings whatever the C extension would choose.
static inline void cst_marker_riscv64(struct CstMarkerSeq *seq, uint32_t magic)
{
    uint32_t lui = ((magic + 0x800u) & 0xFFFFF000u) | (6u << 7) | 0x37u;
    uint32_t addi = ((magic & 0xFFFu) << 20) | (6u << 15) | (6u << 7) | 0x13u;

    cst_marker_pairs(seq, lui, addi);
}

// MIPS32, little-endian: `lui $t0, hi16` then `ori $t0, $t0, lo16`.
static inline void cst_marker_mipsel(struct CstMarkerSeq *seq, uint32_t magic)
{
    uint32_t lui = 0x3C080000u | (magic >> 16);
    uint32_t ori = 0x35080000u | (magic & 0xFFFFu);

    cst_marker_pairs(seq, lui, ori);
}

// Build the sequence of `magic` (CST_MARKER_MAGIC or CST_MARKER_END_MAGIC) for the target QEMU
// names `target_name`.  False for a target the tracer does not cover; `seq` is then untouched.
// PLAN 02 §0: "the ISA, one of the four targets: x86-64, AArch64, RV64 and 32-bit little-endian
// MIPS"
static inline bool cst_marker_seq(const char *target_name, uint32_t magic,
                                  struct CstMarkerSeq *seq)
{
    if (strcmp(target_name, "x86_64") == 0) {
        cst_marker_x86_64(seq, magic);
    } else if (strcmp(target_name, "aarch64") == 0) {
        cst_marker_aarch64(seq, magic);
    } else if (strcmp(target_name, "riscv64") == 0) {
        cst_marker_riscv64(seq, magic);
    } else if (strcmp(target_name, "mipsel") == 0) {
        cst_marker_mipsel(seq, magic);
    } else {
        return false;
    }
    return true;
}

#endif // CHAMPSIM_TRACER_MARKER_H
