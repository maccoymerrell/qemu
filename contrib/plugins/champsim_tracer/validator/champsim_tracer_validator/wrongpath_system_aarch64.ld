/*
 * ChampSim Tracer validator: where the AArch64 gadget machine of the wrong-path cells lies
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The kernel's text and its data are at the addresses they are loaded at, two and four
 * megabytes into the machine's memory.  The program is linked at an address of its own, two
 * gigabytes above, and loaded six megabytes into the memory: with translation off nothing is
 * at the address the program's marker is latched at.
 * PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target: content gate, thread
 * naming"
 */
ENTRY(_start)
SECTIONS
{
    . = 0x40200000;
    .text : { *(.text.start) *(.text) }
    . = 0x40400000;
    .data : { *(.data) }
    .bss : { *(.bss) }
    .program 0xc0000000 : AT(0x40600000) { *(.program) }
    /DISCARD/ : { *(.note*) *(.comment) }
}
