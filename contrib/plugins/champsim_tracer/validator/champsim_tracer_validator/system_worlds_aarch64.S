/*
 * ChampSim Tracer validator: two worlds under a hypervisor and a monitor, AArch64
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A bare-metal guest of four exception levels.  Two worlds, each a program at EL0 and a kernel
 * at EL1 with a TTBR0_EL1 of its own, run by turns under a hypervisor at EL2, beside a monitor
 * at EL3 that goes from one of its two tables to the other at every call.  Every root is the
 * address of a table named here, and every label below that names code names code that runs
 * under one root (the monitor's halves: under one of two).
 * PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
 * calls, `hvc`/`smc`) is that thread's work one level deeper."
 *
 * World A, in each round: calls the hypervisor through its kernel, which gives world B a turn;
 * uses a floating-point register, which traps to the hypervisor from EL0 and is run again; waits
 * for an interrupt, which traps to the hypervisor from EL0 and gives world B a turn; and calls
 * the monitor through its kernel.  World B, in each turn, calls the hypervisor through its
 * kernel, which gives the turn back.  One round is run ahead of START, so that at START world B
 * waits in its call, and ROUNDS rounds between START and END.
 *
 * A guest that counted every switch and every monitor call it is built to make exits with
 * status 42, by semihosting.
 *
 * MAPS_HYP, MAPS_MON (the monitor's second table) and MAPS_B: whether that table maps the page
 * START is on, which the others all map.
 */

    .include "markers.inc"

    .equ CTX_SP0, 248
    .equ CTX_SP1, 256
    .equ CTX_ELR2, 264
    .equ CTX_SPSR2, 272
    .equ CTX_ELR1, 280
    .equ CTX_SPSR1, 288
    .equ CTX_TTBR0, 296
    .equ CTX_VBAR, 304
    .equ CTX_TP, 312
    .equ CTX_NEXT, 320

    .equ TRAP_FP, 0x36ff                /* CPTR_EL2: RES1 and TFP */
    .equ PASS_FP, 0x32ff

/* ---- EL3: from reset to the hypervisor ---- */

    .text
    .globl _start
_start:
    ldr x0, =mon_stack
    mov sp, x0
    ldr x0, =mon_vectors
    msr vbar_el3, x0
    msr cptr_el3, xzr
    mov x0, #0x531                      /* SCR_EL3: RW, HCE, RES1, NS */
    msr scr_el3, x0
    mov x0, #0xff                       /* attribute 0 normal memory, 1 a device */
    msr mair_el3, x0
    msr mair_el2, x0
    msr mair_el1, x0
    ldr x0, =0x80813519                 /* 39 bits from a level 1 table, 4 KB pages */
    msr tcr_el3, x0
    msr tcr_el2, x0
    ldr x0, =0x100803519                /* the same, and no walk by TTBR1 */
    msr tcr_el1, x0
    ldr x0, =table_mon_0
    msr ttbr0_el3, x0
    ldr x0, =table_hyp
    msr ttbr0_el2, x0
    ldr x0, =0x80002000                 /* HCR_EL2: RW, TWI */
    msr hcr_el2, x0
    ldr x0, =TRAP_FP
    msr cptr_el2, x0
    ldr x0, =hyp_vectors
    msr vbar_el2, x0
    ldr x0, =hyp_stack
    msr sp_el2, x0
    mov x0, #(3 << 20)                  /* CPACR_EL1: no trap to EL1 */
    msr cpacr_el1, x0
    ldr x0, =0x30d51805                 /* M, C, I, nTWI, nTWE, SPAN and RES1 */
    msr sctlr_el1, x0
    ldr x0, =0x30c51835                 /* M, C, I and RES1 */
    msr sctlr_el2, x0
    isb
    msr sctlr_el3, x0
    isb
    ldr x0, =hyp_first
    msr elr_el3, x0
    mov x0, #0x3c9                      /* EL2h, every interrupt masked */
    msr spsr_el3, x0
    eret
    .ltorg

/* ---- EL3: the monitor.  mon runs under the table in force at the call, mon_in under the other */

    .balign 2048
mon_vectors:
    .skip 0x400
mon:
    ldr x16, =mon_calls
    ldr x17, [x16]
    add x17, x17, #1
    str x17, [x16]
    ldr x15, =table_mon_0
    ldr x17, =table_mon_1
    mrs x16, ttbr0_el3
    cmp x16, x15
    csel x16, x17, x15, eq
    msr ttbr0_el3, x16
mon_in:
    isb
    tlbi alle3
    dsb nsh
    isb
    eret
mon_end:
    .ltorg

/* ---- EL2: the hypervisor.  hyp runs for the world that left, hyp_in for the one that goes on */

    .balign 2048
hyp_vectors:
    .skip 0x400
hyp:
    stp x0, x1, [sp, #-16]!
    mrs x0, tpidr_el2
    stp x2, x3, [x0, #16]
    stp x4, x5, [x0, #32]
    stp x6, x7, [x0, #48]
    stp x8, x9, [x0, #64]
    stp x10, x11, [x0, #80]
    stp x12, x13, [x0, #96]
    stp x14, x15, [x0, #112]
    stp x16, x17, [x0, #128]
    stp x18, x19, [x0, #144]
    stp x20, x21, [x0, #160]
    stp x22, x23, [x0, #176]
    stp x24, x25, [x0, #192]
    stp x26, x27, [x0, #208]
    stp x28, x29, [x0, #224]
    str x30, [x0, #240]
    ldp x2, x3, [sp], #16
    stp x2, x3, [x0]
    mrs x1, esr_el2
    lsr x2, x1, #26
    cmp x2, #0x07
    b.eq hyp_fp                         /* a floating-point register used at EL0 */
    cmp x2, #0x01
    b.eq hyp_wfi
    tbz x1, #0, hyp_switch              /* hvc #0 is world B's */
    ldr x2, =TRAP_FP                    /* hvc #1 world A's, whose next use of one traps */
    msr cptr_el2, x2
    b hyp_switch
hyp_fp:
    ldr x2, =PASS_FP
    msr cptr_el2, x2
    ldp x2, x3, [x0, #16]
    ldp x0, x1, [x0]
    eret
hyp_wfi:
    mrs x2, elr_el2
    add x2, x2, #4
    msr elr_el2, x2
hyp_switch:
    ldr x2, =hyp_switches
    ldr x3, [x2]
    add x3, x3, #1
    str x3, [x2]
    mrs x2, sp_el0
    str x2, [x0, #CTX_SP0]
    mrs x2, sp_el1
    str x2, [x0, #CTX_SP1]
    mrs x2, elr_el2
    str x2, [x0, #CTX_ELR2]
    mrs x2, spsr_el2
    str x2, [x0, #CTX_SPSR2]
    mrs x2, elr_el1
    str x2, [x0, #CTX_ELR1]
    mrs x2, spsr_el1
    str x2, [x0, #CTX_SPSR1]
    ldr x0, [x0, #CTX_NEXT]
hyp_load:
    msr tpidr_el2, x0
    ldr x1, [x0, #CTX_TP]
    msr tpidr_el0, x1
hyp_in:
    ldr x2, [x0, #CTX_SP0]
    msr sp_el0, x2
    ldr x2, [x0, #CTX_SP1]
    msr sp_el1, x2
    ldr x2, [x0, #CTX_ELR2]
    msr elr_el2, x2
    ldr x2, [x0, #CTX_SPSR2]
    msr spsr_el2, x2
    ldr x2, [x0, #CTX_ELR1]
    msr elr_el1, x2
    ldr x2, [x0, #CTX_SPSR1]
    msr spsr_el1, x2
    ldr x2, [x0, #CTX_VBAR]
    msr vbar_el1, x2
    ldr x2, [x0, #CTX_TTBR0]
    msr ttbr0_el1, x2
    isb
    tlbi vmalle1
    dsb nsh
    isb
    ldp x2, x3, [x0, #16]
    ldp x4, x5, [x0, #32]
    ldp x6, x7, [x0, #48]
    ldp x8, x9, [x0, #64]
    ldp x10, x11, [x0, #80]
    ldp x12, x13, [x0, #96]
    ldp x14, x15, [x0, #112]
    ldp x16, x17, [x0, #128]
    ldp x18, x19, [x0, #144]
    ldp x20, x21, [x0, #160]
    ldp x22, x23, [x0, #176]
    ldp x24, x25, [x0, #192]
    ldp x26, x27, [x0, #208]
    ldp x28, x29, [x0, #224]
    ldr x30, [x0, #240]
    ldp x0, x1, [x0]
    eret
hyp_end:
    .ltorg
hyp_first:
    ldr x0, =world_a
    b hyp_load
    .ltorg

/* ---- EL1: a kernel for each world.  x8: 0 the hypervisor, 1 the end of the run, 2 the monitor */

    .macro KERNEL world, number
    .balign 2048
vectors_\world:
    .skip 0x400
kern_\world:
    cbnz x8, 1f
    hvc #\number
    eret
1:  cmp x8, #1
    b.eq finish
    smc #0
    eret
kern_\world\()_end:
    .endm

    KERNEL a, 1
    KERNEL b, 0

/* The bare run's end: 42 where the counts are the ones the guest is built to make. */
finish:
    ldr x2, =hyp_switches
    ldr x2, [x2]
    ldr x3, =mon_calls
    ldr x3, [x3]
    mov x4, #42
    cmp x2, #(4 * (ROUNDS + 1))
    csinc x4, x4, xzr, eq
    cmp x3, #(ROUNDS + 1)
    csinc x4, x4, xzr, eq
    ldr x1, =exit_block
    str x4, [x1, #8]
    mov x0, #0x20                       /* SYS_EXIT_EXTENDED */
    hlt #0xf000
    b .
    .ltorg

/* ---- EL0 ---- */

    .balign 64
user_a:
    bl round
    bl start_marker
    mov x19, #ROUNDS
1:  bl round
    subs x19, x19, #1
    b.ne 1b
    b stop
round:
    mov x8, #0
    svc #0
    mov x9, #1                          /* one that retires between the return and the trap */
    fmov d0, xzr
    wfi
    mov x8, #2
    svc #0
    ret
stop:
    END_SEQ
    mov x8, #1
    svc #0
user_a_end:

    .balign 64
user_b:
    mov x8, #0
    svc #0
    b user_b
user_b_end:

    .section .marker, "ax"
start_marker:
    START_SEQ
    ret
start_marker_end:

/* ---- the tables, and what the guest writes ---- */

/* The low gigabyte is devices; the program's code is read-only to every level, its data
   writable by every level and executable by none, and START has 2 MB of its own. */
    .macro TABLE name, marker
    .balign 4096
\name:
    .quad 0x0060000000000405
    .quad \name\()_ram + 3
    .fill 510, 8, 0
\name\()_ram:
    .quad 0
    .quad 0x40200000 + 0x7c1
    .quad 0x40400000 + 0x0040000000000741
    .if \marker
    .quad 0x40600000 + 0x7c1
    .else
    .quad 0
    .endif
    .fill 508, 8, 0
    .endm

/* A world: its registers, zero as it begins at EL0; its kernel's vectors and stacks; its table
   under an ASID; its thread pointer; and the world the hypervisor gives the turn to. */
    .macro CONTEXT world, asid, next
    .balign 16
world_\world:
    .fill 31, 8, 0
    .quad ustack_\world, kstack_\world, user_\world, 0x3c0, 0, 0
    .quad table_\world + (\asid << 48)
    .quad vectors_\world, 0x1000 * \asid, world_\next
    .skip 1024
kstack_\world:
    .skip 1024
ustack_\world:
    .endm

    .data
    TABLE table_mon_0, 1
    TABLE table_mon_1, MAPS_MON
    TABLE table_hyp, MAPS_HYP
    TABLE table_a, 1
    TABLE table_b, MAPS_B
    CONTEXT a, 1, b
    CONTEXT b, 2, a
hyp_switches:
    .quad 0
mon_calls:
    .quad 0
exit_block:
    .quad 0x20026, 0                    /* ADP_Stopped_ApplicationExit, the status */
    .balign 16
    .skip 1024
hyp_stack:
    .skip 1024
mon_stack:
