/*
 * ChampSim Tracer validator: where the RISC-V guests of the trap cells lie
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The machine starts at the first byte of its memory.  The program is linked at an address of
 * its own, a gigabyte below, and loaded two megabytes into the memory: with translation off
 * nothing is at the address the program's marker is latched at.
 * PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target: content gate, thread
 * naming"
 */
ENTRY(_start)
SECTIONS
{
    . = 0x80000000;
    .text : { *(.text.start) *(.text) }
    .bss : { *(.bss) }
    .program 0x40200000 : AT(0x80200000) { *(.program) }
    /DISCARD/ : { *(.note*) *(.riscv.attributes) *(.comment) }
}
