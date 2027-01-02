//
// ChampSim Tracer validator: the marker sequences of one target as assembler macros
//
// Copyright (c) 2026 Maccoy Merrell
//
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Built for the host and run once per system-mode run.  It prints the START and END sequences
// of the target it is named, read from the plugin's own header, as the assembler macros
// START_SEQ and END_SEQ the guest program executes, so the guest restates no encoding.
//   system_markers <target>
// PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"

#include <cstdio>

#include "champsim_tracer_marker.h"

int main(int argc, char **argv)
{
    static const char *const names[2] = { "START_SEQ", "END_SEQ" };
    const uint32_t magic[2] = { CST_MARKER_MAGIC, CST_MARKER_END_MAGIC };
    struct CstMarkerSeq seq;

    for (int which = 0; which < 2; which++) {
        if (argc != 2 || !cst_marker_seq(argv[1], magic[which], &seq)) {
            std::fprintf(stderr, "system_markers: no marker for %s\n", argc == 2 ? argv[1] : "?");
            return 1;
        }
        std::printf(".macro %s\n", names[which]);
        for (unsigned i = 0; i < seq.len; i++) {
            std::printf("    .byte 0x%02x\n", seq.bytes[i]);
        }
        std::printf(".endm\n");
    }
    return 0;
}
