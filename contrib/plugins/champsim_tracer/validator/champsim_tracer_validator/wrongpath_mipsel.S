/*
 * ChampSim Tracer validator: the gadget program of the wrong-path cells, MIPS, user mode
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Every cell is a branch the correct path always takes, whose other side (the gadget) only a
 * wrong path runs, followed by the correct path's own check that the gadget left nothing
 * behind.  A failed check writes "FAIL <n>" and exits with n; the numbers rise in the order
 * the checks are made.  A clean run writes "PASS".  The last cell has no branch of its own:
 * its wrong path is the one behind a system call of the correct path.
 *
 * PLAN 04 §2.5: "each row is a function or gate above and a validator cell that drives a wrong
 * path at exactly that leak and compares the machine with a `wp=0` run"
 */
#define SYS_exit        4001
#define SYS_read        4003
#define SYS_write       4004
#define SYS_clone       4120
#define SYS_sched_yield 4162
#define SYS_exit_group  4246
#define SYS_pipe2       4328

    .set noreorder
    .set noat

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
    .macro EXPECT reg, val, id
    li      $t9, \val
    beq     \reg, $t9, 8f
    nop
    li      $a0, \id
    j       fail
    nop
8:
    .endm
    .macro PMON char
    li      $a0, \char
    .word   0x00000185
    .endm

    .text
    .globl __start
    .globl _start
__start:
_start:
    /* A second thread, so that atomics run as they do among threads. */
    li      $v0, SYS_clone
    li      $a0, 0x50f00
    la      $a1, child_stack_top
    li      $a2, 0
    li      $a3, 0
    syscall
    bnez    $a3, fail_clone
    nop
    bnez    $v0, parent
    nop
    li      $v0, SYS_exit
    li      $a0, 0
    syscall
parent:
    /* ---- a wrong-path store reaches guest memory ---- */
    la      $s2, probe
    li      $t1, 0x1111
    sw      $t1, 0($s2)
    li      $t1, 0x2222
    sw      $t1, 4($s2)
    WP_BEGIN
    li      $t2, 0xdead
u1_sw:  sw      $t2, 0($s2)
u1_lw:  lw      $t3, 0($s2)
u1_sb:  sb      $t2, 5($s2)
    WP_END
    lw      $t3, 0($s2)
    EXPECT  $t3, 0x1111, 1
    lw      $t3, 4($s2)
    EXPECT  $t3, 0x2222, 2

    /* ---- a wrong-path atomic mutates memory ---- */
    WP_BEGIN
u2_ll:  ll      $t3, 0($s2)
    addiu   $t3, $t3, 1
u2_sc:  sc      $t3, 0($s2)
u2_lw:  lw      $t4, 0($s2)
    WP_END
    lw      $t3, 0($s2)
    EXPECT  $t3, 0x1111, 3

    /* ---- a bulk helper writes through a host pointer ---- */
    WP_BEGIN
    li      $t2, 0x5a5a5a5a
u3_swl: swl     $t2, 2($s2)
u3_swr: swr     $t2, 5($s2)
u3_lwl: lwl     $t3, 2($s2)
    WP_END
    lw      $t3, 0($s2)
    EXPECT  $t3, 0x1111, 4
    lw      $t3, 4($s2)
    EXPECT  $t3, 0x2222, 5

    /* ---- a wrong-path fault reaches the guest as a signal ---- */
    li      $t4, 0
    WP_BEGIN
u4_lw:  lw      $t3, 0x10($zero)
u4_sw:  sw      $t3, 0x14($zero)
u4_ill: .word   0xfc000000
u4_una: lw      $t3, 1($s2)
u4_nxt: addiu   $t4, $zero, 77
    WP_END
    EXPECT  $t4, 0, 6
    /* a delay slot that raises: its branch goes where it goes */
    WP_BEGIN
u12_b:  b       u12_far
u12_slot: lw    $t3, 0x20($zero)
u12_fall: addiu $t4, $zero, 78
    jr      $zero
    nop
u12_far: addiu  $t4, $zero, 79
    WP_END
    /* the same of a conditional branch not taken, and of one taken: $t8 is 0 there */
    WP_BEGIN
u12_bn: bnez    $t8, u12_nfar
u12_ns: lw      $t3, 0x20($zero)
u12_nfall: addiu $t4, $zero, 80
    jr      $zero
    nop
u12_nfar: addiu $t4, $zero, 81
    WP_END
    WP_BEGIN
u12_bt: beqz    $t8, u12_tfar
u12_ts: lw      $t3, 0x20($zero)
u12_tfall: addiu $t4, $zero, 82
    jr      $zero
    nop
u12_tfar: addiu $t4, $zero, 83
    WP_END
    /* a slot that is a branch, which is no instruction there: a vector branch, whose lanes
       its decode has stated by the time the translator refuses it */
    WP_BEGIN
u12_bv: b       u12_vfar
u12_vs: .word   0x47400002              /* bz.w $w0, to two instructions on */
u12_vfall: addiu $t4, $zero, 84
    jr      $zero
    nop
u12_vfar: addiu $t4, $zero, 85
    WP_END
    EXPECT  $t4, 0, 7

    /* ---- a wrong-path syscall is performed ---- */
    li      $v0, SYS_pipe2
    la      $a0, fds
    li      $a1, 0x80                   /* O_NONBLOCK */
    syscall
    bnez    $a3, fail_pipe
    nop
    WP_BEGIN
    li      $v0, SYS_write
    la      $t1, fds
    lw      $a0, 4($t1)
    la      $a1, msg_leak
    li      $a2, 5
u5_sys: syscall
    WP_END
    li      $v0, SYS_read
    la      $t1, fds
    lw      $a0, 0($t1)
    la      $a1, scratch
    li      $a2, 8
    syscall
    EXPECT  $a3, 1, 8                   /* nothing arrived */
    EXPECT  $v0, 11, 9                  /* EAGAIN */

    /* ---- the emulator's own output ---- */
    /* What the console call prints goes to the emulator's own buffer, which is written out
       as it fills and is dropped at the program's exit: the wrong paths of 600 turns print
       more than a buffer of it. */
    li      $s3, 600
1:  WP_BEGIN
u14_pm: PMON    'F'
    PMON    'A'
    PMON    'I'
    PMON    'L'
    PMON    ' '
    PMON    '9'
    PMON    '9'
    PMON    10
    WP_END
    addiu   $s3, $s3, -1
    bnez    $s3, 1b
    nop

    /* ---- a PC that is no instruction's ---- */
    WP_BEGIN
    la      $t2, u13_odd
    ori     $t2, $t2, 1
u13_jr: jr      $t2
    nop
    WP_END
    WP_BEGIN
    la      $t2, u13_odd
    ori     $t2, $t2, 2
u13_j2: jr      $t2
    nop
    WP_END

    /* ---- a wrong path with no terminator runs past its budget ---- */
    li      $t4, 0
    WP_BEGIN
u6_run: .rept   256
    addiu   $t4, $t4, 1
    .endr
u6_far: .rept   256
    addiu   $t4, $t4, 1
    .endr
    WP_END
    EXPECT  $t4, 0, 10

    /* ---- the wrong path behind a system call sees the call's answer ---- */
    /* The fetch that went on past the call met no answer: behind it $a3 is the 4 the call
       began with and the load reads the second word; the correct path, whose call the
       kernel answered with no error, reads the first. */
    la      $s4, words
    li      $v0, SYS_sched_yield
    li      $a3, 4
    syscall
    addu    $t3, $s4, $a3
u7_lw:  lw      $t4, 0($t3)
    EXPECT  $t4, 0xa1, 11

    li      $v0, SYS_write
    li      $a0, 1
    la      $a1, msg_pass
    li      $a2, 5
    syscall
    li      $v0, SYS_exit_group
    li      $a0, 0
    syscall

u13_odd:
    nop
    jr      $zero
    nop

fail_clone:
    li      $a0, 91
    j       fail
    nop
fail_pipe:
    li      $a0, 92
fail:
    move    $s0, $a0
    la      $a1, msg_fail
    li      $t1, 10
    divu    $zero, $s0, $t1
    mflo    $t3
    mfhi    $t2
    addiu   $t2, $t2, 48
    addiu   $t3, $t3, 48
    sb      $t3, 5($a1)
    sb      $t2, 6($a1)
    li      $v0, SYS_write
    li      $a0, 1
    li      $a2, 8
    syscall
    li      $v0, SYS_exit_group
    move    $a0, $s0
    syscall

    .data
    .balign 64
probe:  .space  512
fds:    .space  8
scratch: .space 16
words:  .word   0xa1, 0xb2
msg_pass: .ascii "PASS\n"
msg_leak: .ascii "LEAK\n"
msg_fail: .ascii "FAIL 00\n"
    .balign 16
    .space  16384
child_stack_top:
    .space  64
