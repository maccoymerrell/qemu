/*
 * ChampSim Tracer validator: where the x86-64 gadget machine of the wrong-path cells lies
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The board's loader takes the image by the addresses its multiboot header states, so what is
 * loaded is one run of the file from that header on, and what is not is zeroed after it.
 * PLAN 04 §2.5: "Containment, one row per place a squashed path could reach the machine"
 */
ENTRY(_start)
SECTIONS
{
    . = 0x100000;
    .load : { *(.text.start) *(.text) *(.data) }
    _edata = .;
    .bss : { *(.bss) }
    _end = .;
    /DISCARD/ : { *(.note*) *(.comment) *(.eh_frame*) }
}
