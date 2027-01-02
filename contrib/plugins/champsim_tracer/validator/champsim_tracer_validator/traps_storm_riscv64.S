/*
 * ChampSim Tracer validator: the RISC-V guest of the trap cells' storm
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A machine with no firmware but this file.  Machine mode opens the memory, gives the
 * supervisor a root table that maps the machine's memory and its devices where they are, sets
 * its timer TICKS ahead and leaves for the supervisor.  The supervisor runs START, points its
 * trap vector at an address the table has nothing at, and jumps there: the fetch faults, the
 * fault is taken at the vector, and the fetch of the vector faults.  No instruction retires
 * until the machine's timer interrupts: its handler points the vector at code and returns, the
 * fetch faults once more, and the handler it now reaches prints its word, runs END and turns
 * the machine off.
 * PLAN 02 §3.1: "An **instruction-fetch fault** inside a block has no instruction"
 * PLAN 03 §P3: "The queue never drops. The plugin drains at the start of every `after` callback"
 */

    .include "markers.inc"

#define UART        0x10000000
#define POWER       0x100000
#define TIMER_AT    0x2004000           /* the time the machine's timer interrupts at */
#define TIME        0x200bff8
#define SATP_SV39   (8 << 60)
#define PTE_DEVICES 0xc7                /* valid, read, write, accessed, dirty */
#define PTE_KERNEL  0xcf                /* the same, and execute */
#define NOWHERE     0x40000000          /* in the root's second gigabyte, which it has not */

    .text
    .globl _start
_start:
    li      t0, -1
    csrw    pmpaddr0, t0
    li      t0, 0x1f
    csrw    pmpcfg0, t0
    la      t0, m_timer
    csrw    mtvec, t0
    li      t0, 1 << 12                 /* an instruction page fault is the supervisor's */
    csrw    medeleg, t0
    la      t0, root
    li      t1, PTE_DEVICES
    sd      t1, 0(t0)
    li      t1, (0x80000000 >> 2) | PTE_KERNEL
    sd      t1, 16(t0)
    srli    t0, t0, 12
    li      t1, SATP_SV39
    or      t0, t0, t1
    csrw    satp, t0
    li      t0, TIME
    ld      t1, 0(t0)
    li      t2, TICKS
    add     t1, t1, t2
    li      t0, TIMER_AT
    sd      t1, 0(t0)
    li      t0, 1 << 7                  /* the machine's timer */
    csrw    mie, t0
    li      t0, 1 << 11                 /* the mode left for is the supervisor's */
    csrw    mstatus, t0
    la      t0, s_start
    csrw    mepc, t0
    mret

    /* The storm has lasted its time: the vector is code from here, and the timer is off. */
    .balign 4
m_timer:
    la      t0, s_after
    csrw    stvec, t0
    csrw    mie, zero
    mret

    .balign 4
s_start:
    START_SEQ
    li      t0, NOWHERE
    csrw    stvec, t0
s_storm:
    jr      t0

    .balign 4
s_after:
    li      t0, UART
    .irp    c, 0x54, 0x52, 0x41, 0x50, 0x53, 10
    li      t1, \c
    sb      t1, 0(t0)
    .endr
    j       s_end
s_end:
    END_SEQ
    j       s_off
s_off:
    li      t0, POWER
    li      t1, 0x5555
    sw      t1, 0(t0)
1:  wfi
    j       1b

    .balign 4096
root:
    .skip   4096
