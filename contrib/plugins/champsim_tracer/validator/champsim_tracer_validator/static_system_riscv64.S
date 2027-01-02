/*
 * ChampSim Tracer validator: the machine of the static-template cells, RISC-V, system mode
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A machine with no firmware but this file, linked as the guests of the trap cells are
 * (traps_riscv64.ld).  Its program is marked, runs at user privilege under Sv39 and calls its
 * supervisor kernel TURNS times.  A word of memory outside the image, SWITCH, chooses what is
 * executed: zero, and the kernel returns past the block behind the call, and the blocks
 * `u_skip`, `k_after` and `k_side` are executed by no path; one, and each of them is.
 * PLAN 02 §9.2: "Nothing is executed: a minted template is exactly a block that never ran, with
 * no entry and no flag."
 *
 * `u_skip` follows a call into the kernel and `k_after` a return from it, and no branch leads to
 * either: each is the untaken side of a terminator that leaves its privilege, and only of that.
 *
 * One page of kernel code, whose last instruction is a return, is mapped at three places: ahead
 * of a device's page, of a page of memory that may not be executed, and of no page at all.
 * Every call of the program runs the return at each.
 * PLAN 02 §6.4: "a non-executable page stops it; a device region stops it, since reading a device
 * can change it; an address with no memory behind it stops it, since that fetch faults"
 *
 * The kernel calls the machine's firmware, which runs with translation off: there is no address
 * space to judge a fetch in, and nothing is minted.
 * PLAN 02 §6.4: "wrong path needs a valid address space to judge fetches in: while address
 * translation is off (the pre-paging boot path, RISC-V bare mode) there is no wrong path"
 */

    .include "markers.inc"

#define UART            0x10000000
#define POWER           0x100000
#define SWITCH          0x84000000
#define SATP_SV39       (8 << 60)
#define HIGH            0xffffffff00000000  /* the upper half: the kernel's side of the split */
#define EDGES          0xc0000000      /* three times two pages: the code, and what follows it */
#define LAST            0xffc           /* where in its page the code's last instruction is */

#define CALL_WORK       1
#define CALL_OFF        2

    .option norvc
    .option nopic

    .macro PTE table, at, page, bits
    la      t5, \page
    srli    t5, t5, 2
    ori     t5, t5, \bits
    sd      t5, \at(\table)
    .endm

    /* An address of the program, from the kernel, which runs HIGH above where it is linked: its
       own are taken from where it runs. */
    .macro PROGRAM reg, at
    lui     \reg, %hi(\at)
    addi    \reg, \reg, %lo(\at)
    .endm

    /* What a walk past the last block of a section comes to: blocks of one jump each. */
    .macro STOPS
    .rept   8
    j       .
    .endr
    .endm

    .section .text.start, "ax"
    .globl _start
_start:
    la      t0, m_trap
    csrw    mtvec, t0
    li      t0, -1
    csrw    pmpaddr0, t0
    li      t0, 0x1f
    csrw    pmpcfg0, t0
    li      t0, 1 << 8                  /* the program's call is the supervisor's */
    csrw    medeleg, t0

    /* The devices' gigabyte, the program's, the kernel's, and one of 4 KiB pages. */
    la      t0, root
    li      t1, 0xc7
    sd      t1, 0(t0)
    PTE     t0, 8, middle, 0x01
    li      t1, (0x80000000 >> 2) | 0xcf
    sd      t1, 16(t0)
    li      t2, 510 * 8                 /* and the kernel's again, where it runs */
    add     t2, t0, t2
    sd      t1, 0(t2)
    PTE     t0, 24, pages, 0x01
    la      t0, middle
    li      t1, (0x80200000 >> 2) | 0xdf
    sd      t1, 8(t0)
    la      t0, pages
    PTE     t0, 0, leaves, 0x01
    la      t0, leaves
    PTE     t0, 0, edge, 0xcb           /* valid, read, execute, accessed, dirty */
    li      t1, (UART >> 2) | 0xcf      /* the device: and write */
    sd      t1, 8(t0)
    PTE     t0, 16, edge, 0xcb
    PTE     t0, 24, plain, 0xc7         /* memory: read and write */
    PTE     t0, 32, edge, 0xcb

    la      t0, root
    srli    t0, t0, 12
    li      t1, SATP_SV39
    or      t0, t0, t1
    csrw    satp, t0
    la      t0, k_start
    li      t1, HIGH
    add     t0, t0, t1
    csrw    mepc, t0
    li      t0, 3 << 11
    csrc    mstatus, t0
    li      t0, 1 << 11
    csrs    mstatus, t0
    mret

    /* The machine's trap, taken with translation off: `m_side` is the side its branch does not
       take. */
    .balign 4
m_trap:
    csrr    s11, mepc
    addi    s11, s11, 4
    csrw    mepc, s11
    bnez    zero, m_side
    mret
m_side:
    addi    s11, s11, 1
    j       m_trap
    STOPS

    .text
k_start:
    la      t0, k_trap
    csrw    stvec, t0
    li      t0, 1 << 8
    csrc    sstatus, t0
    PROGRAM t0, program
    csrw    sepc, t0
    sret

    .balign 4
k_trap:
    li      s11, CALL_OFF
    beq     a7, s11, k_off
    li      s1, EDGES + LAST
    jalr    ra, 0(s1)
    li      s1, EDGES + 0x2000 + LAST
    jalr    ra, 0(s1)
    li      s1, EDGES + 0x4000 + LAST
    jalr    ra, 0(s1)
    ecall                               /* the machine's */
    addi    tp, tp, 1                   /* a switch of threads: whose the rest is, the return
                                           to the program tells */
    li      s2, SWITCH
    ld      s2, 0(s2)
    bnez    s2, k_side
k_go:
    PROGRAM s3, u_on                    /* past the block behind the call */
    beqz    s2, k_return
    csrr    s3, sepc
    addi    s3, s3, 4
    la      s5, k_after
    jr      s5
k_side:
    addi    s6, s6, 1
    lw      s7, 0(s1)
    j       k_go
k_return:
    csrw    sepc, s3
    sret
k_after:
    addi    s4, s4, 1
    lw      s7, 0(s1)
    j       k_return

k_off:
    li      t0, POWER
    li      t1, 0x5555
    sw      t1, 0(t0)
9:  wfi
    j       9b
    STOPS

    .balign 4096
edge:
    .skip   LAST
    ret
    STOPS

    .section .program, "ax"
program:
    la      sp, stack
    li      s8, TURNS
    START_SEQ
    j       u_call
u_call:
    li      a7, CALL_WORK
    ecall
u_skip:
    addi    s9, s9, 1
    ld      s10, 0(sp)
    j       u_on
u_on:
    addi    s8, s8, -1
    bnez    s8, u_call
    END_SEQ
    li      a7, CALL_OFF
    ecall
    STOPS
    .balign 8
stack:  .dword 0, 0

    .bss
    .balign 4096
root:       .skip 4096
middle:     .skip 4096
pages:      .skip 4096
leaves:     .skip 4096
plain:      .skip 4096
