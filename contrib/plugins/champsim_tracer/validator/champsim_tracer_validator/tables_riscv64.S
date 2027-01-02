/*
 * ChampSim Tracer validator: the RISC-V guest of the page-table cells
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A machine's whole software, with no firmware below it and no kernel above: two harts, a
 * machine-mode part that sets up translation and serves calls, and a marked program in user
 * mode under Sv39 tables this file states entry by entry.  The addresses come from the command
 * line (tables.py's LAYOUT), so the cells and the guest name one layout.
 *
 * Every frame a page of the program may be mapped to begins with its own address.  Before START
 * the program loads from each page of `pages` and prints the page and what the load gave, all
 * ones where it faulted: the guest's own witness of which pages its tables translate, and to
 * what.  Between its markers it loads from and stores to each of them again, has the machine
 * part change the root of its address space, and touches one more.
 * PLAN 02 §9.6: "in system mode a page is present when the live page
 * tables translate it (an absent page faults, and that fault is a real event the trace records)"
 *
 * The second hart runs the same program.  It calls the machine part before START and is inside
 * it, turning, until the first hart has seen it turn a thousand times under the latch; it then
 * returns to the program and counts TURNS down.
 * PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI calls,
 * `hvc`/`smc`) is that thread's work one level deeper."
 *
 * Built with BARE, the first hart runs START in supervisor mode with satp bare instead.
 * PLAN 02 §5.4: "is refused at the START marker, before any window
 * opens"
 */
    .include "markers.inc"
    .option norelax
    .option norvc
    .option nopic               /* la is relative to the PC: the program runs where it is mapped */

    .equ MENVCFG, 0x30a
    .equ SENVCFG, 0x10a
    .equ SSE, 8                 /* shadow stacks, where the hart has them */
    .equ UART, 0x10000000
    .equ TEST, 0x100000
    .equ SV39, 8 << 60

    /* the words of SHARED the harts talk through, after its tag */
    .equ INSIDE, 8              /* the turns the second hart made inside its call */
    .equ RELEASE, 16
    .equ DONE, 24
    /* and of MACHINE */
    .equ READY, 8               /* the first hart has written the tags */
    .equ SAVED, 256             /* a trap's two registers, for each hart */

    .equ PUT, 1                 /* print a0 in hexadecimal and the byte a1 */
    .equ WAIT, 2                /* turn until released */
    .equ OTHER, 3               /* govern the address space by ROOT_B */
    .equ OFF, 4
    .equ PARK, 5

    .equ V, 0x01
    .equ R, 0x02
    .equ W, 0x04
    .equ X, 0x08
    .equ U, 0x10
    .equ G, 0x20
    .equ A, 0x40
    .equ D, 0x80

    .macro pte frame, bits
    .quad ((\frame) >> 12 << 10) | (\bits)
    .endm

    .text
    .globl _start
_start:
    csrr s0, mhartid
    la t0, trap
    csrw mtvec, t0
    csrw mie, zero
    li t0, MACHINE + SAVED
    slli t1, s0, 5
    add t0, t0, t1
    csrw mscratch, t0
    /* no other privilege may touch LOCKED, a page a table is in; it may touch the rest */
    li t0, (LOCKED >> 2) | 0x1ff
    csrw pmpaddr0, t0
    li t0, -1
    csrw pmpaddr1, t0
    li t0, 0x1f18
    csrw pmpcfg0, t0
    li t0, SSE
    csrs MENVCFG, t0
    csrs SENVCFG, t0
    li s1, MACHINE
    bnez s0, 2f

    /* each frame's first word is its address */
    li t0, FRAMES
    li t1, FRAMES_END
    li t2, 4096
1:  sd t0, 0(t0)
    add t0, t0, t2
    bltu t0, t1, 1b
    li t0, SUPER
    sd t0, 0(t0)
    li t0, SUPER + 0x3000
    sd t0, 0(t0)
    li t0, 1
    fence
    sd t0, READY(s1)
2:  ld t0, READY(s1)
    beqz t0, 2b
    fence

#ifdef BARE
    bnez s0, park
    li t0, 1 << 11              /* MPP: supervisor */
    csrs mstatus, t0
    la t0, bare
#else
    li t0, SV39 | (ROOT >> 12)
    csrw satp, t0
    sfence.vma
    la t0, user0
    beqz s0, 3f
    la t0, user1
3:  li t1, USER - CODE
    sub t0, t0, t1
#endif
    csrw mepc, t0
    addi tp, s0, 1
    slli tp, tp, 12
    li sp, SHARED_PAGE + 0x800
    slli t1, s0, 8
    add sp, sp, t1
    mret

    /* A load or store that faults is stepped over, a1 all ones.  A call clobbers t3 to t6. */
    .align 2
trap:
    csrrw t0, mscratch, t0
    sd t1, 0(t0)
    sd t2, 8(t0)
    csrr t1, mcause
    li t2, 8
    beq t1, t2, call
    li t2, 9
    beq t1, t2, call
    li a1, -1
    li t2, 5
    beq t1, t2, over
    li t2, 7
    beq t1, t2, over
    li t2, 13
    beq t1, t2, over
    li t2, 15
    beq t1, t2, over
    li t1, TEST                 /* nothing else happens to this guest */
    li t2, (1 << 16) | 0x3333
    sw t2, 0(t1)
park:
    wfi
    j park

call:
    li t2, PUT
    beq a7, t2, put
    li t2, WAIT
    beq a7, t2, wait
    li t2, OTHER
    beq a7, t2, other
    li t2, PARK
    beq a7, t2, park
    li t1, TEST
    li t2, 0x5555
    sw t2, 0(t1)
    j park

over:
    csrr t1, mepc
    addi t1, t1, 4
    csrw mepc, t1
    ld t1, 0(t0)
    ld t2, 8(t0)
    csrrw t0, mscratch, t0
    mret

put:
    li t3, 60
1:  srl t4, a0, t3
    andi t4, t4, 15
    li t5, 10
    addi t6, t4, '0'
    bltu t4, t5, 2f
    addi t6, t4, 'a' - 10
2:  li t4, UART
3:  lbu t5, 5(t4)
    andi t5, t5, 0x20
    beqz t5, 3b
    sb t6, 0(t4)
    bltz t3, over
    addi t3, t3, -4
    bgez t3, 1b
    mv t6, a1
    j 2b

wait:
    li t3, SHARED
1:  ld t4, INSIDE(t3)
    addi t4, t4, 1
    sd t4, INSIDE(t3)
    ld t4, RELEASE(t3)
    beqz t4, 1b
    j over

    /* The call is made between the markers.  Beside the root, the machine part loads from the
       machine's flash, which is read as memory, and stores it a command (read the array, the
       mode it is in), which no memory takes. */
other:
    li t3, FLASH
    lbu t4, 0(t3)
    li t4, 0xff
    sb t4, 0(t3)
    li t3, SV39 | (ROOT_B >> 12)
    csrw satp, t3
    sfence.vma
    j over

#ifdef BARE
    .align 4
bare:
    START_SEQ
    j 1f
1:  END_SEQ
    j 1f
1:  li a7, OFF
    ecall
#endif

    /* The program: one page, run where CODE maps it. */
    .org USER - BASE
user0:
    la s0, pages
1:  ld s1, 0(s0)
    beqz s1, 2f
    li a7, PUT
    mv a0, s1
    li a1, ' '
    ecall
    ld a1, 0(s1)
    mv a0, a1
    li a1, '\n'
    ecall
    addi s0, s0, 8
    j 1b
2:  li s2, SHARED_PAGE
3:  ld t0, INSIDE(s2)
    beqz t0, 3b
    j 4f
    .align 6
4:  START_SEQ
    ld s3, INSIDE(s2)
    addi s3, s3, 1000
5:  ld t0, INSIDE(s2)
    blt t0, s3, 5b
    la s0, pages
6:  ld s1, 0(s0)
    beqz s1, 7f
    ld a1, 0(s1)
    sd a1, 0x100(s1)
    addi s0, s0, 8
    j 6b
7:  li a7, OTHER
    ecall
    .size moved, 4              /* the cells read the two labels with a size */
moved:
    li s1, DATA_PAGE
    ld a1, 0(s1)
    li t0, 1
    sd t0, RELEASE(s2)
8:  ld t0, DONE(s2)
    beqz t0, 8b
    j 9f
    .align 6
9:  END_SEQ
    j 1f
1:  li a7, PUT                  /* a guest that runs on past END says so */
    li a0, 0
    li a1, '\n'
    ecall
    li a7, OFF
    ecall

user1:
    li s2, SHARED_PAGE
    li a7, WAIT
    ecall
    li s5, TURNS
    j turn
    .size turn, 4
turn:
    addi s5, s5, -1
    bnez s5, turn
    li t0, 1
    sd t0, DONE(s2)
    li a7, PARK
    ecall

    .align 3
pages:
    .quad PAGES
    .quad 0

    /* A gigabyte at a time: the program's, the machine's memory as it stands, for the
     * supervisor, and the same again at the top of the address space. */
    .org ROOT - BASE
    pte MIDDLE, V
    .org ROOT - BASE + 2 * 8
    pte BASE, V | R | W | X | A | D
    .org ROOT - BASE + 511 * 8
    pte BASE, V | R | W | G | A | D

    .org ROOT_B - BASE
    pte MIDDLE, V
    .org ROOT_B - BASE + 2 * 8
    pte BASE, V | R | W | X | A | D
    .org ROOT_B - BASE + 511 * 8
    pte BASE, V | R | W | G | A | D

    /* Two megabytes at a time. */
    .org MIDDLE - BASE
    pte LAST, V
    pte SUPER, V | R | W | U | A | D
    pte SUPER + 0x1000, V | R | W | U | A | D           /* a frame not aligned to its size */
    pte SUPER, V | R | W | U | A | D | 1 << 63          /* N where no size has it */
    pte BEHIND, V | A                                   /* A, reserved in a table's entry */
    pte LOCKED, V                                       /* a table the hart may not read */

    .org LAST - BASE + (CODE >> 12) * 8
    pte USER, V | R | X | U | A
    .org LAST - BASE + (DATA_PAGE >> 12) * 8
    pte DATA, V | R | W | U | A | D
    pte SHARED, V | R | W | U | A | D
    .org LAST - BASE + (GROUP_PAGE >> 12) * 8
    .rept 16                                            /* 64 KiB, each entry the same */
    pte GROUP + 0x8000, V | R | W | U | A | D | 1 << 63
    .endr
    .org LAST - BASE + (ODD_PAGE >> 12) * 8
    pte ODD, V | R | W | U | A | D | 1 << 54            /* a reserved bit */
    pte ODD, V | R | W | U | A | D | 1 << 61            /* a memory type */
    pte SHADOW, V | W | U | A | D                       /* a shadow stack */
    pte ODD, V | W | X | U | A | D                      /* reserved */
    pte ODD, V | R | W | U | D                          /* not accessed yet */
    pte ODD, R | W | U | A | D                          /* not valid */
    pte ODD, V | R | W | U | A | D | 1 << 63            /* N with a size there is none of */
    pte ODD, V | R | W | U | A                          /* not dirty yet */

    .org BEHIND - BASE
    pte ODD, V | R | W | U | A | D
    .org LOCKED - BASE
    pte ODD, V | R | W | U | A | D
    .org FRAMES_END - BASE
