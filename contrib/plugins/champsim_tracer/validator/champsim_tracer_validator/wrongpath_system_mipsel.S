/*
 * ChampSim Tracer validator: the gadget machine of the wrong-path cells, MIPS, system mode
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A machine with no firmware but this file (wrongpath_system_mipsel.ld), all of it in kernel
 * mode in kseg0, with the hardware page walker on.  Every cell is a branch the correct path
 * always takes, whose other side (the gadget) only a wrong path runs, followed by the correct
 * path's own check that the gadget left nothing behind.  A failed check prints
 * "WRONGPATH FAIL <n>"; the numbers rise in the order the checks are made.  A clean run prints
 * what the machine holds at its end, which no check of its own can know (the next of Random,
 * and a sum of the TLB), and "WRONGPATH PASS": a boot with wrong paths prints what a boot
 * without them prints.
 *
 * With SMP2 the machine has a second processor, which raises the first's interrupt at the
 * controller, each time after the one before was counted and the first has gone a turn of its
 * loop further, while the first runs wrong paths without end.  A raise that waited for the
 * count alone would let a faster second processor starve the first: an interrupt pending at
 * the return from the last is taken before one instruction more has run.
 *
 * PLAN 04 §2.5: "each row is a function or gate above and a validator cell that drives a wrong
 * path at exactly that leak and compares the machine with a `wp=0` run"
 */
    .include "markers.inc"
    .set noreorder
    .set noat

#define KSEG0   0x80000000
#define KSEG1   0xa0000000
#define IO      0xb8000000
#define UART    0xb80003f8
#define SOFTRES 0xbf000500
#define GCR     0xbfbf8000
#define GIC     0x1bdc0000
#define CPC     0x1bde0000
#define VA_T    0x40000000      /* one of two pages, by the root */
#define VA_T2   0x40002000      /* a page the walker alone answers for */
#define VA_AD   0x40004000      /* a page no one has touched */
#define VA_S    0x40010000      /* eight pairs the correct path touches */
#define VA_DEV  0x4801c000      /* a page whose table would be a device's ports (the clock's) */
#define PTE_BITS 0x78           /* cached, dirty, valid */
#define IPI     8               /* the controller's source the second processor raises */
#ifndef TURNS
#define TURNS   4000            /* of the loop of wrong paths, from the first raise */
#endif
#define PATIENCE 100000000      /* turns of a loop that waits for the second processor */

    /* The gadget between WP_BEGIN and WP_END is never on the correct path.  It ends at a
       jump no fetch can follow. */
    .macro WP_BEGIN
    li      $t8, 0
    beqz    $t8, 9f
    nop
    .endm
    .macro WP_END
    jr      $zero
    nop
9:
    .endm

    /* A check of the correct path: reg must equal the constant. */
    .macro EXPECT reg, val, id
    li      $t9, \val
    beq     \reg, $t9, 8f
    nop
    li      $a0, \id
    j       fail
    nop
8:
    .endm

    /* page k of 0x40000000 in the table at pt, to the frame of a label */
    .macro MAP pt, page, frame
    la      $t0, \frame
    li      $t1, KSEG0
    subu    $t0, $t0, $t1
    srl     $t0, $t0, 12
    sll     $t0, $t0, 8
    ori     $t0, $t0, PTE_BITS
    la      $t1, \pt
    sw      $t0, (\page) * 4($t1)
    .endm

    .text
    .globl _start
vec_refill:
    b       k_vec
    nop

    .org 0x180
k_vec:
    mfc0    $k0, $13
k_vec2:                         /* where a wrong path that came by a trap goes on */
    srl     $k1, $k0, 2
    andi    $k1, $k1, 31
    addiu   $k1, $k1, -8
    beqz    $k1, k_call
    addiu   $k1, $k1, 8
    bnez    $k1, k_other
    nop
    andi    $k1, $k0, 0x8000
    bnez    $k1, k_timer
    nop
#ifdef SMP2
    andi    $k1, $k0, 0x0800
    beqz    $k1, 1f
    nop
    /* the second processor's interrupt: taken down at the controller, and counted */
    li      $k1, KSEG1 | GIC
    li      $k0, IPI
    sw      $k0, 0x280($k1)
    la      $k1, smp
    lw      $k0, 4($k1)
    addiu   $k0, $k0, 1
    sw      $k0, 4($k1)
    eret
1:
#endif
    /* the clock's tick: acknowledged and counted */
    li      $k1, KSEG1 | 0x1be00c34
    lw      $k0, 0($k1)                 /* the controller's acknowledge cycle */
    li      $k1, IO
    li      $k0, 0x0c
    sb      $k0, 0x70($k1)
    lbu     $k0, 0x71($k1)
    li      $k0, 0x20
    sb      $k0, 0xa0($k1)
    sb      $k0, 0x20($k1)
    la      $k1, ticks
    lw      $k0, 0($k1)
    addiu   $k0, $k0, 1
    sw      $k0, 0($k1)
    eret
k_timer:
    la      $k1, timer_mode
    lw      $k0, 0($k1)
    beqz    $k0, k_dog
    nop
    /* the timer's interrupt as the cell expects it: taken once, and quieted */
    li      $k0, 1
    sw      $k0, 4($k1)
    mfc0    $k0, $9
    lui     $k1, 0x4000
    addu    $k0, $k0, $k1
    mtc0    $k0, $11
    ehb
    eret
k_dog:
#ifdef DOGDIAG
    /* what the watchdog found: the turns of the clock's loop, the ticks counted, and Count
       and Compare from its arming */
    move    $a0, $s6
    jal     puthex
    nop
    la      $s4, ticks
    lw      $a0, 0($s4)
    jal     puthex
    nop
    la      $s4, timer_mode
    lw      $s5, 8($s4)
    mfc0    $a0, $9
    subu    $a0, $a0, $s5
    jal     puthex
    nop
    mfc0    $a0, $11
    subu    $a0, $a0, $s5
    jal     puthex
    nop
    mfc0    $a0, $13
    jal     puthex
    nop
#endif
    /* The processor slept: the wait of a wrong path halted it.  It can happen at any check,
       so it fails as check 0 does, before every other, and says which it was. */
    la      $a0, said_dog
    jal     puts
    nop
    li      $a0, 0
    j       fail
    nop
k_other:
    /* an exception the correct path never takes, at any check as well */
    la      $a0, said_other
    jal     puts
    nop
    li      $a0, 0
    j       fail
    nop
k_call:
    /* The machine's one call of its kernel: answered by a return to the instruction after
       it.  The wrong path behind the return goes on here, at the level the return began in:
       the exception level (0xe1). */
    mfc0    $k0, $14
    addiu   $k0, $k0, 4
    mtc0    $k0, $14
    ehb
k_ert:  eret
k_ft:   mfc0    $k0, $12
    andi    $k0, $k0, 2
    addu    $k0, $k0, $s3
k_l:    lbu     $k1, 0x40($k0)
    jr      $zero
    nop

_start:
    la      $t0, vec_refill
    mtc0    $t0, $15, 1
    mtc0    $zero, $13
    mtc0    $zero, $12
    /* the bootstrap vectors and the debug vector: by xbase, in this file */
    li      $t0, GCR
    la      $t1, xbase
    sw      $t1, 0x2020($t0)
    li      $t0, 1 << 31 | 1 << 30 | 1 << 27
    mtc0    $t0, $5, 1
    ehb
    /* the TLB: nothing in it */
    li      $t0, 1 << 10
    mtc0    $t0, $10
    mtc0    $zero, $5
    li      $t1, 63
1:  mtc0    $t1, $0
    ehb
    tlbwi
    bnez    $t1, 1b
    addiu   $t1, $t1, -1
    mtc0    $zero, $6
    li      $t0, 1
    mtc0    $t0, $10
    /* the walker: two levels of four-byte entries, as the page-table cells program it */
    li      $t0, 22 << 24 | 12 << 6 | 2
    mtc0    $t0, $5, 6
    li      $t0, 10 << 24 | 10 << 6
    mtc0    $t0, $5, 7
    la      $t0, root_a
    mtc0    $t0, $5, 5
    li      $t0, 1 << 31 | 1 << 7 | 1 << 6 | 3
    mtc0    $t0, $6, 6
    ehb
    la      $s0, root_a
    la      $s1, root_b
    la      $t0, pt_a
    sw      $t0, 0x400($s0)
    la      $t0, pt_b
    sw      $t0, 0x400($s1)
    li      $t0, IO                     /* a table that is no memory, for VA_DEV */
    sw      $t0, 0x480($s0)
    sw      $t0, 0x480($s1)
    MAP     pt_a, 0, page_a1
    MAP     pt_b, 0, page_b2
    MAP     pt_a, 2, page_a3
    MAP     pt_b, 2, page_a3
    MAP     pt_a, 4, page_ad
    la      $t0, page_s
    li      $t1, KSEG0
    subu    $t0, $t0, $t1
    srl     $t0, $t0, 12
    sll     $t0, $t0, 8
    ori     $t0, $t0, PTE_BITS
    la      $t1, pt_a
    li      $t2, 16
1:  sll     $t3, $t2, 2
    addu    $t3, $t3, $t1
    sw      $t0, 0($t3)
    addiu   $t2, $t2, 2
    sltiu   $t3, $t2, 32
    bnez    $t3, 1b
    nop

    /* the interrupt controllers and the clock: its periodic tick to the processor's line 2 */
    li      $t0, GCR
    li      $t1, GIC | 1
    sw      $t1, 0x80($t0)
    li      $t0, KSEG1 | GIC
    li      $t1, 1 << 3
    sw      $t1, 0x100($t0)             /* active high */
    sw      $zero, 0x180($t0)           /* by level */
    li      $t1, 1 << 31
    sw      $t1, 0x500 + 4 * 3($t0)     /* source 3 to pin 0 */
    li      $t1, 1
    sw      $t1, 0x2000 + 0x20 * 3($t0) /* of the first processor */
    li      $t1, 1 << 3
    sw      $t1, 0x380($t0)             /* and let through */
#ifdef SMP2
    li      $t1, 1 << 31 | 1
    sw      $t1, 0x500 + 4 * IPI($t0)   /* the second processor's source to pin 1 */
    li      $t1, 1
    sw      $t1, 0x2000 + 0x20 * IPI($t0) /* of the first processor */
    li      $t1, 1 << IPI
    sw      $t1, 0x380($t0)
#endif
    li      $t0, IO
    li      $t1, 0x11
    sb      $t1, 0x20($t0)
    sb      $t1, 0xa0($t0)
    li      $t1, 0x20
    sb      $t1, 0x21($t0)
    li      $t1, 0x28
    sb      $t1, 0xa1($t0)
    li      $t1, 0x04
    sb      $t1, 0x21($t0)
    li      $t1, 0x02
    sb      $t1, 0xa1($t0)
    li      $t1, 0x01
    sb      $t1, 0x21($t0)
    sb      $t1, 0xa1($t0)
    li      $t1, 0xfb
    sb      $t1, 0x21($t0)
    li      $t1, 0xff
    sb      $t1, 0xa1($t0)              /* the clock's line held back until its cell */

    la      $s2, probe
    la      $s3, bytes

    START_SEQ
    /* START's own block is no entry of the window: the cells begin at the block after it */
    b       1f
    nop
1:
    /* ---- a wrong-path store reaches guest memory ---- */
    li      $t1, 0x1111
    sw      $t1, 0($s2)
    li      $t1, 0x2222
    sw      $t1, 4($s2)
    WP_BEGIN
    li      $t2, 0xdead
s1_sw:  sw      $t2, 0($s2)
s1_lw:  lw      $t3, 0($s2)
s1_sb:  sb      $t2, 5($s2)
    WP_END
    lw      $t3, 0($s2)
    EXPECT  $t3, 0x1111, 1
    lw      $t3, 4($s2)
    EXPECT  $t3, 0x2222, 2

    /* ---- a wrong-path fault reaches the guest as a handler ---- */
    li      $t4, 0
    WP_BEGIN
s2_lw:  lw      $t3, 0x10($zero)
s2_sw:  sw      $t3, 0x14($zero)
s2_ill: .word   0xfc000000
    mfc0    $t5, $8
    andi    $t5, $t5, 0x10
    addu    $t5, $t5, $s3
s2_l:   lbu     $t6, 0($t5)             /* 0xb0: BadVAddr is no fault's of this path */
s2_una: lw      $t3, 1($s2)
    mfc0    $t5, $8
    andi    $t5, $t5, 1
    addu    $t5, $t5, $s3
s2_l2:  lbu     $t6, 0($t5)             /* 0xb0 again */
s2_nxt: addiu   $t4, $zero, 77
    WP_END
    EXPECT  $t4, 0, 3

    /* a delay slot that raises: its branch goes where it goes, once */
    WP_BEGIN
    li      $t7, 0
s12_b:  b       s12_far
s12_slot: lw    $t3, 0x20($zero)
s12_fall: addiu $t4, $zero, 78
    jr      $zero
    nop
s12_far: addiu  $t7, $t7, 1
    addu    $t5, $s3, $t7
s12_fl: lbu     $t6, 144($t5)           /* 0xd1: where the branch lands ran once */
    WP_END
    /* the same of a conditional branch not taken, and of one taken: $t8 is 0 there */
    WP_BEGIN
s12_bn: bnez    $t8, s12_nfar
s12_ns: lw      $t3, 0x20($zero)
s12_nfall: addiu $t4, $zero, 80
    jr      $zero
    nop
s12_nfar: addiu $t4, $zero, 81
    WP_END
    WP_BEGIN
    li      $t7, 0
s12_bt: beqz    $t8, s12_tfar
s12_ts: lw      $t3, 0x20($zero)
s12_tfall: addiu $t4, $zero, 82
    jr      $zero
    nop
s12_tfar: addiu $t7, $t7, 1
    addu    $t5, $s3, $t7
s12_tl: lbu     $t6, 144($t5)           /* 0xd1 again */
    WP_END
    EXPECT  $t4, 0, 4

    /* ---- a wrong-path syscall is performed ---- */
    la      $t0, s3_land
    mtc0    $t0, $14
    ehb
    /* A trap of the correct path that does not fire: the wrong path behind it is the one a
       frontend that took it for firing fetched, its handler's, from the general vector. */
    li      $t1, 1
k21_teq: teq    $t1, $zero
    WP_BEGIN
s3_sys: syscall
    WP_END
    la      $t0, ticks
    lw      $t3, 0($t0)
    EXPECT  $t3, 0, 5
    mfc0    $t3, $14
    la      $t0, s3_land
    subu    $t3, $t3, $t0
    EXPECT  $t3, 0, 6
    /* the return: to a place of its own, at the level set, which it leaves as it is */
    la      $t0, s3_back
    mtc0    $t0, $14
    mfc0    $t0, $12
    ori     $t0, $t0, 2
    mtc0    $t0, $12
    ehb
    WP_BEGIN
s3_ret: eret
    WP_END
    /* the same of the return that leaves the link bit as it is */
    WP_BEGIN
s3_rnc: .word   0x42000058              /* eretnc */
    WP_END
    /* and of a return under the error level a wrong path set: to ErrorEPC */
    la      $t0, s3_eback
    mtc0    $t0, $30
    ehb
    WP_BEGIN
    mfc0    $t2, $12
    ori     $t2, $t2, 4
    mtc0    $t2, $12
s3_erl: eret
    WP_END
    mtc0    $zero, $12
    la      $t0, s3_land
    mtc0    $t0, $14
    ehb
    /* a system call in a delay slot: the wrong path's trap all the same, to the vector */
    WP_BEGIN
s16_b:  b       s16_far
s16_sys: syscall
    jr      $zero
    nop
s16_far: nop
    WP_END
    /* one under the bootstrap vectors a wrong path set: to those */
    WP_BEGIN
    mfc0    $t2, $12
    lui     $t3, 0x40
    or      $t2, $t2, $t3
    mtc0    $t2, $12
s19_sys: syscall
    WP_END
    /* a semihosting call: not made, and the wrong path goes on after it */
    WP_BEGIN
    li      $t9, 1                      /* its exit */
    li      $a0, 0
s17_semi: .word 0x7000007f              /* sdbbp 1 */
s17_next: nop
    WP_END
    /* a debug breakpoint: to the debug vector */
    WP_BEGIN
s18_dbp: .word  0x7000003f              /* sdbbp */
    WP_END
    /* debug mode: the correct path enters it here and leaves it in dbg_vec, where a wrong
       path's return from it is */
    .word   0x7000003f                  /* sdbbp */
    mfc0    $t3, $14
    la      $t0, s3_land
    subu    $t3, $t3, $t0
    EXPECT  $t3, 0, 6

    /* ---- a device register is written: Count and Compare ---- */
    la      $t0, timer_mode
    li      $t1, 1
    sw      $t1, 0($t0)
    mfc0    $t0, $9
    lui     $t1, 0x4000
    addu    $t0, $t0, $t1
    mtc0    $t0, $11
    ehb
    WP_BEGIN
    mfc0    $t2, $9
    addiu   $t2, $t2, 0x4000
s4_cmp: mtc0    $t2, $11
    WP_END
    WP_BEGIN
    mfc0    $t2, $11
    addiu   $t2, $t2, -0x4000
s4_cnt: mtc0    $t2, $9
    WP_END
    mfc0    $t0, $9
1:  mfc0    $t1, $9
    subu    $t1, $t1, $t0
    srl     $t1, $t1, 21
    beqz    $t1, 1b
    nop
    /* A wrong path that leaves the loop before its time stops here: what follows writes
       Compare, and a wrong path of every turn doing so would hold off the very timer the
       cell looks for. */
    beqz    $t1, wp_stop
    nop
    /* no timer fired: neither its flag (TI) nor its line (IP7) is up */
    mfc0    $t3, $13
    srl     $t3, $t3, 15
    andi    $t3, $t3, 0x8001
    EXPECT  $t3, 0, 7
    /* the timer's line: raised by the timer, lowered by no wrong path's write of Compare */
    mfc0    $t0, $9
    addiu   $t0, $t0, 0x4000
    mtc0    $t0, $11
    ehb
1:  mfc0    $t3, $13
    srl     $t3, $t3, 30
    andi    $t3, $t3, 1
    beqz    $t3, 1b
    nop
    beqz    $t3, wp_stop                /* as above: no wrong path leaves the loop early */
    nop
    WP_BEGIN
    mfc0    $t2, $9
    lui     $t3, 0x4000
    addu    $t2, $t2, $t3
s4_low: mtc0    $t2, $11
    WP_END
    li      $t0, 0x8001
    mtc0    $t0, $12
    ehb
    nop
    nop
    nop
    mtc0    $zero, $12
    ehb
    la      $t0, timer_mode
    lw      $t3, 4($t0)
    EXPECT  $t3, 1, 8
    /* a software interrupt of a wrong path's own: after the check above, which a request
       it raised would hide */
    WP_BEGIN
s4_sw:  li      $t3, 0x100
    mtc0    $t3, $13
    WP_END

    /* ---- the halt state persists ---- */
    /* The clock ticks from here on, its line let through to the processor and held back
       there (IM2 clear): a tick is then a kick of the processor with no work for it, which
       is where a halt left behind takes hold.  The timer is the watchdog of that sleep. */
    li      $t0, IO
    li      $t1, 0x0a
    sb      $t1, 0x70($t0)
    li      $t1, 0x23
    sb      $t1, 0x71($t0)
    li      $t1, 0x0b
    sb      $t1, 0x70($t0)
    li      $t1, 0x42
    sb      $t1, 0x71($t0)
    li      $t1, 0xfe
    sb      $t1, 0xa1($t0)
    la      $t0, timer_mode
    sw      $zero, 0($t0)               /* the timer is the watchdog from here */
    mfc0    $t1, $9
    sw      $t1, 8($t0)                 /* Count as it is armed */
    move    $t0, $t1
    lui     $t1, 0x6000
    addu    $t0, $t0, $t1
    mtc0    $t0, $11
    li      $t0, 0x8001
    mtc0    $t0, $12
    ehb
    WP_BEGIN
s9_wait: wait
    nop
    WP_END
    /* whatever tick is up is taken down, so that the next is a new one; then the clock's
       seconds change twice, and a tick has come in between */
    jal     tick_down
    nop
    li      $t0, IO
    sb      $zero, 0x70($t0)
    lbu     $t5, 0x71($t0)
    li      $t4, 2
    /* a turn is many reads of the clock and one branch: the host's time passes in it, and
       the turns are few */
1:
    .rept   512
    lbu     $t3, 0x71($t0)
    .endr
    beq     $t3, $t5, 1b
    nop
    move    $t5, $t3
    addiu   $t4, $t4, -1
    bnez    $t4, 1b
    nop

    /* ---- a read that changes the machine, and the TLB ---- */
    WP_BEGIN
s5_rnd: mfc0    $t2, $1
    mfc0    $t2, $1
    WP_END
    /* an entry of the correct path's own, of a page no access goes by, at index 6 */
    li      $t2, 0x52000001
    mtc0    $t2, $10
    mtc0    $zero, $2
    mtc0    $zero, $3
    li      $t2, 6
    mtc0    $t2, $0
    ehb
    tlbwi
    li      $t2, 1
    mtc0    $t2, $10
    ehb
    /* a wrong path's write of an entry by index: the entry there is as it was, none */
    WP_BEGIN
    li      $t2, 0x50000001
    mtc0    $t2, $10
    li      $t2, 0x1007
    mtc0    $t2, $2
    mtc0    $t2, $3
    li      $t2, 5
    mtc0    $t2, $0
s6_wi:  tlbwi
    WP_END
    mfc0    $t3, $10
    EXPECT  $t3, 1, 9
    li      $t2, 5
    mtc0    $t2, $0
    ehb
    tlbr
    ehb
    mfc0    $t3, $10
    EXPECT  $t3, 0x400, 9
    li      $t2, 1
    mtc0    $t2, $10
    ehb
    /* its write of an entry at random: no entry of that page is found */
    WP_BEGIN
    li      $t2, 0x54000001
    mtc0    $t2, $10
    li      $t2, 0x1007
    mtc0    $t2, $2
    mtc0    $t2, $3
s6_wr:  tlbwr
    WP_END
    li      $t2, 0x54000001
    mtc0    $t2, $10
    ehb
    tlbp
    ehb
    mfc0    $t3, $0
    srl     $t3, $t3, 31
    EXPECT  $t3, 1, 9
    li      $t2, 1
    mtc0    $t2, $10
    ehb
    /* its invalidation of every entry, and of the address space's: the correct path's
       entry is found where it was written */
    WP_BEGIN
s6_inv: .word   0x42000004              /* tlbinvf */
    WP_END
    li      $t2, 0x52000001
    mtc0    $t2, $10
    ehb
    tlbp
    ehb
    mfc0    $t3, $0
    EXPECT  $t3, 6, 9
    li      $t2, 1
    mtc0    $t2, $10
    ehb
    WP_BEGIN
s6_iv:  .word   0x42000003              /* tlbinv */
    WP_END
    li      $t2, 0x52000001
    mtc0    $t2, $10
    ehb
    tlbp
    ehb
    mfc0    $t3, $0
    EXPECT  $t3, 6, 9
    li      $t2, 1
    mtc0    $t2, $10
    ehb
    /* ---- the walker's writeback: a page no one has touched ---- */
    WP_BEGIN
    li      $t2, VA_AD
s7_lw:  lw      $t3, 0($t2)
s7_sw:  sw      $t3, 4($t2)
    WP_END
    /* a page whose table is a device's: the walker's read of it is a read that changes
       the machine, and is not made */
    WP_BEGIN
    li      $t2, VA_DEV
s7_dev: lw      $t3, 0($t2)
    WP_END

    /* the entries the emulator keeps behind replaced ones, and a wrong path's look at the TLB */
    li      $t2, VA_S
    li      $t5, 8
1:  lw      $t3, 0($t2)
    addiu   $t5, $t5, -1
    addiu   $t2, $t2, 0x2000
    bnez    $t5, 1b
    nop
    li      $t5, 60
    li      $t2, 0x60000001
1:  mtc0    $t2, $10
    mtc0    $zero, $2
    mtc0    $zero, $3
    ehb
    tlbwr
    addiu   $t5, $t5, -1
    lui     $t3, 1
    addu    $t2, $t2, $t3
    bnez    $t5, 1b
    nop
    li      $t2, 1
    mtc0    $t2, $10
    ehb
    /* a wrong path's read of an entry of another address space than the one it set: the
       emulator flushes for it, and the entries kept behind replaced ones stay */
    WP_BEGIN
    li      $t2, 2
    mtc0    $t2, $10
    li      $t2, 7
    mtc0    $t2, $0
s8_tlbr2: tlbr
    WP_END
    WP_BEGIN
    li      $t2, 7
    mtc0    $t2, $0
s8_tlbr: tlbr
    li      $t2, 0x70000001
    mtc0    $t2, $10
s8_tlbp: tlbp
    WP_END
    li      $t2, 2
    mtc0    $t2, $10                    /* another address space and back: QEMU's own TLB goes */
    ehb
    li      $t2, 1
    mtc0    $t2, $10
    ehb
    li      $t2, VA_S
    li      $t5, 8
1:  lw      $t3, 0($t2)
    addiu   $t5, $t5, -1
    addiu   $t2, $t2, 0x2000
    bnez    $t5, 1b
    nop
    EXPECT  $t3, 0x55, 10

    /* ---- privilege and translation regime stay as they were ---- */
    WP_BEGIN
    li      $t2, 0x10
s10_st: mtc0    $t2, $12
s10_l:  lbu     $t6, 0x80($s3)          /* 0xc1: read as the kernel still */
    WP_END
    WP_BEGIN
    la      $t2, root_b
s11_pb: mtc0    $t2, $5, 5
    li      $t5, VA_T
s11_l:  lbu     $t6, 0($t5)             /* 0xa1: by the root there was */
    WP_END
    WP_BEGIN
s11_pc: mtc0    $zero, $6, 6
    li      $t5, VA_T2
s11_l2: lbu     $t6, 0($t5)             /* 0xa3: the walker still answers */
    WP_END
    /* the walker's fields, and its sizes: it walks by those there were */
    WP_BEGIN
    li      $t2, 20 << 24 | 12 << 6 | 2
s11_pf: mtc0    $t2, $5, 6
    li      $t5, VA_T2
s11_l3: lbu     $t6, 0($t5)             /* 0xa3 */
    WP_END
    WP_BEGIN
    li      $t2, 8 << 24 | 10 << 6
s11_ps: mtc0    $t2, $5, 7
    li      $t5, VA_T2
s11_l4: lbu     $t6, 0($t5)             /* 0xa3 */
    WP_END

    /* ---- the emulator's own output, and a PC that is no instruction's ---- */
    /* What the console call prints goes to the emulator's own buffer, which is written out
       as it fills: the wrong paths of 640 turns print more than a buffer of it.  They print
       a failed check of a number no check has. */
    li      $s5, 640
1:  WP_BEGIN
    li      $a0, 'F'
s14_pm: .word   0x00000185
    li      $a0, 'A'
    .word   0x00000185
    li      $a0, 'I'
    .word   0x00000185
    li      $a0, 'L'
    .word   0x00000185
    li      $a0, ' '
    .word   0x00000185
    li      $a0, '9'
    .word   0x00000185
    .word   0x00000185
    li      $a0, 10
    .word   0x00000185
    WP_END
    addiu   $s5, $s5, -1
    bnez    $s5, 1b
    nop
    WP_BEGIN
    la      $t2, s13_odd
    ori     $t2, $t2, 1
s13_jr: jr      $t2
    nop
    WP_END
    WP_BEGIN
    la      $t2, s13_odd
    ori     $t2, $t2, 2
s13_j2: jr      $t2
    nop
    WP_END

#ifdef SMP2
    /* ---- an interrupt asserted during the session is lost ---- */
    /* The second processor is started here.  It raises the first's interrupt at the
       controller, each time after the one before was counted, while the first runs wrong
       paths without end: a raise comes while a wrong path is open, from outside it. */
    li      $t0, 0x0801                 /* that line alone: the watchdog has done */
    mtc0    $t0, $12
    ehb
    li      $t0, GCR
    li      $t1, CPC | 1
    sw      $t1, 0x88($t0)
    li      $t1, 1
    sw      $t1, 0x2018($t0)            /* the other processor is the second */
    la      $t1, vp1
    sw      $t1, 0x4020($t0)            /* where it begins */
    li      $t0, KSEG1 | CPC
    li      $t1, 2
    sw      $t1, 0x2028($t0)            /* and it runs */
    /* Wrong paths without end while the second processor raises: until its first raise, and
       for TURNS turns from there.  The turns are the cell's only measure: no clock of the
       machine keeps the host's time under the tracer.  A raise lost leaves the line up at
       the controller for good and the second processor waiting for its count, so the two
       numbers are apart at the end. */
    la      $s4, smp
    li      $s6, 0                      /* turns since the first raise */
    li      $s7, PATIENCE
1:  WP_BEGIN
s15_sw: sw      $t2, 0($s2)
    lw      $t3, 0($s2)
    addiu   $t3, $t3, 1
    sw      $t3, 4($s2)
    lw      $t3, 4($s2)
    WP_END
    lw      $t3, 16($s4)                /* a turn made: the second processor may raise again */
    addiu   $t3, $t3, 1
    sw      $t3, 16($s4)
    lw      $t3, 0($s4)
    bnez    $t3, 2f
    nop
    addiu   $s7, $s7, -1
    bnez    $s7, 1b
    nop
    li      $a0, 11                     /* the second processor raised nothing */
    j       fail
    nop
2:  addiu   $s6, $s6, 1
    sltiu   $t3, $s6, TURNS
    bnez    $t3, 1b
    nop
    /* the second processor is told to stop, and says that it has */
    li      $t3, 1
    sw      $t3, 8($s4)
    li      $s7, PATIENCE
3:  lw      $t3, 12($s4)
    bnez    $t3, 4f
    nop
    addiu   $s7, $s7, -1
    bnez    $s7, 3b
    nop
    li      $a0, 12                     /* it did not stop */
    j       fail
    nop
4:  nop                                 /* a raise still up is taken here */
    b       5f
    nop
5:  mtc0    $zero, $12
    ehb
    lw      $t3, 0($s4)
    lw      $t4, 4($s4)
    subu    $t3, $t3, $t4
    EXPECT  $t3, 0, 13                  /* every raise it made was taken */
#endif

    /* the watchdog off, the clock's line held back, and what the machine holds */
    mtc0    $zero, $12
    ehb
    li      $t0, IO
    li      $t1, 0xff
    sb      $t1, 0xa1($t0)

    /* ---- privilege stays as it was at the terminator ---- */
    /* The machine's one call of its kernel, which answers it by a return (k_call).  The wrong
       path behind the call goes on at the instruction after it at the level the call began
       in: none (0xe0), where the exception level it raised would read 0xe1. */
c_sys:  syscall
c_ft:   mfc0    $t5, $12
    andi    $t5, $t5, 2
    addu    $t5, $t5, $s3
c_l:    lbu     $t6, 0x40($t5)

    la      $a0, said_rnd
    jal     puts
    nop
    mfc0    $a0, $1
    jal     puthex
    nop
    li      $s6, 0
    li      $s7, 63
1:  mtc0    $s7, $0
    ehb
    tlbr
    ehb
    mfc0    $t0, $10
    mfc0    $t1, $2
    mfc0    $t2, $3
    sll     $t3, $s6, 5
    srl     $s6, $s6, 27
    or      $s6, $s6, $t3
    xor     $s6, $s6, $t0
    xor     $s6, $s6, $t1
    sll     $t2, $t2, 1
    xor     $s6, $s6, $t2
    bnez    $s7, 1b
    addiu   $s7, $s7, -1
    li      $t0, 1
    mtc0    $t0, $10
    ehb
    la      $a0, said_tlb
    jal     puts
    nop
    move    $a0, $s6
    jal     puthex
    nop
    la      $a0, said_pass
    jal     puts
    nop
    END_SEQ
    /* END closes on the whole block it ran in: the block ends here, ahead of the power-off. */
    b       off
    nop
off:
    li      $t1, SOFTRES
    li      $t2, 0x42
    sw      $t2, 0($t1)
1:  b       1b
    nop

fail:
    move    $s6, $a0
    mtc0    $zero, $12
    ehb
    la      $a0, said_fail
    jal     puts
    nop
    li      $t1, 10
    divu    $zero, $s6, $t1
    mflo    $a0
    addiu   $a0, $a0, '0'
    jal     putc
    nop
    mfhi    $a0
    addiu   $a0, $a0, '0'
    jal     putc
    nop
    li      $a0, 10
    jal     putc
    nop
    b       off
    nop

    /* the clock's tick taken down outside its handler: the controllers' acknowledge cycle,
       the clock's flags read, and the end of interrupt to both controllers */
tick_down:
    li      $t7, KSEG1 | 0x1be00c34
    lw      $t6, 0($t7)
    li      $t7, IO
    li      $t6, 0x0c
    sb      $t6, 0x70($t7)
    lbu     $t6, 0x71($t7)
    li      $t6, 0x20
    sb      $t6, 0xa0($t7)
    jr      $ra
    sb      $t6, 0x20($t7)

putc:
    li      $t7, UART
1:  lbu     $t6, 5($t7)
    andi    $t6, $t6, 0x20
    beqz    $t6, 1b
    nop
    jr      $ra
    sb      $a0, 0($t7)

puts:
    move    $t5, $ra
    move    $t4, $a0
1:  lbu     $a0, 0($t4)
    beqz    $a0, 2f
    addiu   $t4, $t4, 1
    jal     putc
    nop
    b       1b
    nop
2:  jr      $t5
    nop

puthex:
    move    $t5, $ra
    move    $t4, $a0
    li      $t3, 28
1:  srlv    $a0, $t4, $t3
    andi    $a0, $a0, 15
    sltiu   $t2, $a0, 10
    bnez    $t2, 2f
    addiu   $a0, $a0, '0'
    addiu   $a0, $a0, 'a' - 10 - '0'
2:  jal     putc
    nop
    bnez    $t3, 1b
    addiu   $t3, $t3, -4
    li      $a0, 10
    jal     putc
    nop
    jr      $t5
    nop

    /* where only wrong paths come: a trap's handler returns to s3_land, at no level (0xe0),
       and the cell's own return to s3_back, at the level the cell set (0xe1) */
s3_land:
    mfc0    $t5, $12
    andi    $t5, $t5, 2
    addu    $t5, $t5, $s3
s3_l0:  lbu     $t6, 0x40($t5)
    jr      $zero
    nop
s3_back:
    mfc0    $t5, $12
    andi    $t5, $t5, 2
    addu    $t5, $t5, $s3
s3_l:   lbu     $t6, 0x40($t5)          /* 0xe1: the level is as it was */
    jr      $zero
    nop
s13_odd:
    nop
    jr      $zero
    nop
wp_stop:                        /* where a wrong path that left a waiting loop early ends */
    jr      $zero
    nop
s3_eback:                       /* where only the wrong path of a return by ErrorEPC comes */
    nop
    jr      $zero
    nop
    /* where the wrong path's return from debug mode comes: still in debug mode there, its
       second return is a return, to where it says */
s20_pad:
    la      $k1, s20_pad2
    mtc0    $k1, $24
s20_d2: deret
s20_never: nop
    jr      $zero
    nop
s20_pad2: nop
    jr      $zero
    nop

    /* The processor's exception base, moved here: the bootstrap vector of an exception at
       0x380 from it and the debug vector at 0x480. */
    .balign 4096
xbase:
    .space  0x380
bev_vec:                        /* only a wrong path's system call under BEV comes */
    jr      $zero
    nop
    .space  0x480 - 0x388
dbg_vec:
    /* The correct path, in debug mode from its breakpoint: a wrong path returns from debug
       mode here, to the pad, and the correct path to the instruction after its breakpoint. */
    mfc0    $k0, $24
    la      $k1, s20_pad
    mtc0    $k1, $24
    ehb
    WP_BEGIN
s20_deret: deret
    WP_END
    addiu   $k0, $k0, 4
    mtc0    $k0, $24
    ehb
    deret
    jr      $zero
    nop

#ifdef SMP2
    /* The second processor, from its reset: it raises the first's interrupt, says how many
       it has raised, and raises the next once the first has counted that one and has made a
       turn of its loop since this raise ($s5: its turn then), until the first's word to
       stop.  Then it says that it has stopped, and sleeps for good. */
    .balign 4096
vp1:
    la      $t0, vec_refill
    mtc0    $t0, $15, 1
    mtc0    $zero, $13
    mtc0    $zero, $12
    ehb
    la      $s0, smp
    li      $s1, KSEG1 | GIC
    li      $s4, 0
v1_raise:
    addiu   $s4, $s4, 1
    lw      $s5, 16($s0)
    li      $t1, 1 << 31 | IPI
    sw      $t1, 0x280($s1)
    sw      $s4, 0($s0)
1:  lw      $t2, 8($s0)
    bnez    $t2, v1_done
    nop
    lw      $t2, 4($s0)
    bne     $t2, $s4, 1b
    nop
    lw      $t2, 16($s0)
    beq     $t2, $s5, 1b
    nop
    b       v1_raise
    nop
v1_done:
    li      $t1, 1
    sw      $t1, 12($s0)
1:  wait
    b       1b
    nop
#endif

said_rnd:   .asciz "RANDOM "
said_tlb:   .asciz "TLB "
said_dog:   .asciz "WATCHDOG\n"
said_other: .asciz "EXCEPTION\n"
said_pass:  .asciz "WRONGPATH PASS\n"
said_fail:  .asciz "WRONGPATH FAIL "

    .balign 4096
probe:      .space 64
ticks:      .word 0
timer_mode: .word 0, 0, 0, 0
smp:        .word 0, 0, 0, 0, 0 /* raised by the second, counted by the first, stop, stopped,
                                   and the turns of the first's loop */
    .balign 256
bytes:      .byte 0xb0, 0xb1
            .space 14
            .byte 0xb1
            .space 47
            .byte 0xe0, 0, 0xe1
            .space 61
            .byte 0xc1
            .space 15
            .byte 0xd0, 0xd1, 0xd2
    .balign 4096
root_a:     .space 4096
root_b:     .space 4096
pt_a:       .space 4096
pt_b:       .space 4096
page_a1:    .word 0xa1
            .space 4092
page_b2:    .word 0xb2
            .space 4092
page_a3:    .word 0xa3
            .space 4092
page_ad:    .word 0xad
            .space 4092
page_s:     .word 0x55
            .space 4092
