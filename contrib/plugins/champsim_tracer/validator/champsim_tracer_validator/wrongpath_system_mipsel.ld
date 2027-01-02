/*
 * ChampSim Tracer validator: where the MIPS gadget machine of the wrong-path cells lies
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The machine is one section, its vectors first, a megabyte into kseg0: the board loads it
 * there and starts it at its entry.
 * PLAN 04 §2.5: "each row is a function or gate above and a validator cell that drives a wrong
 * path at exactly that leak and compares the machine with a `wp=0` run"
 */
ENTRY(_start)
SECTIONS
{
    . = 0x80100000;
    .text : { *(.text) }
    .data : { *(.data) }
    .bss : { *(.bss) }
    /DISCARD/ : { *(.note*) *(.comment) *(.reginfo) *(.MIPS.abiflags) *(.pdr)
                  *(.gnu.attributes) *(.mdebug*) }
}
