/*
 * ChampSim Tracer validator: the gadget program of the wrong-path cells, RISC-V, user mode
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

#define SYS_pipe2       59
#define SYS_read        63
#define SYS_write       64
#define SYS_exit        93
#define SYS_exit_group  94
#define SYS_sched_yield 124
#define SYS_clone       220

        /* The gadget between WP_BEGIN and WP_END is never on the correct path.  It ends at
         * a jump no fetch can follow. */
        .macro WP_BEGIN
        li      t0, 0
        beqz    t0, 9f
        .endm
        .macro WP_END
        jr      zero
9:
        .endm

        /* A check of the correct path: reg must equal the constant. */
        .macro EXPECT reg, val, id
        li      t6, \val
        beq     \reg, t6, 8f
        li      a0, \id
        j       fail
8:
        .endm

        .section .text
        .globl  _start
_start:
        .option push
        .option norelax
        la      gp, __global_pointer$
        .option pop

        /* A second thread, so that atomics run as they do among threads. */
        li      a7, SYS_clone
        li      a0, 0x50f00
        la      a1, child_stack_top
        li      a2, 0
        li      a3, 0
        li      a4, 0
        ecall
        bnez    a0, parent
        li      a7, SYS_exit
        li      a0, 0
        ecall
parent:
        bltz    a0, fail_clone

        /* ---- a wrong-path store reaches guest memory ---- */
        la      s1, probe
        li      t1, 0x1111
        sd      t1, 0(s1)
        li      t1, 0x2222
        sd      t1, 8(s1)
        WP_BEGIN
        li      t2, 0xdead
u1_sd:  sd      t2, 0(s1)
u1_ld:  ld      t3, 0(s1)               /* the wrong path's own store */
u1_sb:  sb      t2, 9(s1)
u1_ld2: ld      t4, 8(s1)               /* one byte stored, seven memory's */
        WP_END
        ld      t3, 0(s1)
        EXPECT  t3, 0x1111, 1
        ld      t3, 8(s1)
        EXPECT  t3, 0x2222, 2

        /* ---- a wrong-path atomic mutates memory ---- */
        li      t2, 0x10
        WP_BEGIN
u2_amo: amoadd.d t3, t2, (s1)
u2_ld:  ld      t4, 0(s1)
u2_lr:  lr.d    t5, (s1)
u2_sc:  sc.d    t1, t2, (s1)
u2_ld2: ld      t4, 0(s1)
u2_swp: amoswap.w t3, t2, (s1)
        WP_END
        ld      t3, 0(s1)
        EXPECT  t3, 0x1111, 3

        /* An atomic at an address the emulator makes none at among other threads. */
        addi    s4, s1, 4
        WP_BEGIN
uE_amo: amoadd.d t3, t2, (s4)
uE_ld:  ld      t4, 4(s1)
        WP_END
        ld      t3, 0(s1)
        EXPECT  t3, 0x1111, 4
        ld      t3, 8(s1)
        EXPECT  t3, 0x2222, 5

        /* ---- a bulk helper writes through a host pointer ---- */
        la      s2, block
        li      t1, 0x5a5a5a5a5a5a5a5a
        sd      t1, 0(s2)
        sd      t1, 56(s2)
        WP_BEGIN
u3_cbo: cbo.zero (s2)
u3_ld:  ld      t3, 56(s2)
        WP_END
        ld      t3, 0(s2)
        EXPECT  t3, 0x5a5a5a5a5a5a5a5a, 6
        ld      t3, 56(s2)
        EXPECT  t3, 0x5a5a5a5a5a5a5a5a, 7

        li      t1, 16
        vsetvli t2, t1, e8, m1, ta, ma
        vmv.v.i v1, 5
        WP_BEGIN
u3_vse: vse8.v  v1, (s2)
u3_vle: vle8.v  v2, (s2)
u3_ld2: ld      t3, 0(s2)
        WP_END
        ld      t3, 0(s2)
        EXPECT  t3, 0x5a5a5a5a5a5a5a5a, 8
        ld      t3, 8(s2)
        EXPECT  t3, 0, 9

        /* ---- a wrong-path fault reaches the guest as a signal ---- */
        li      t4, 0
        WP_BEGIN
u4_ld:  ld      t3, 0(zero)
u4_sd:  sd      t3, 8(zero)
u4_ill: .4byte  0xc0001073              /* unimp */
u4_nxt: addi    t4, zero, 77
u4_brk: ebreak
        WP_END
        EXPECT  t4, 0, 10

        /* ---- a wrong-path syscall is performed ---- */
        li      a7, SYS_pipe2
        la      a0, fds
        li      a1, 0x800                /* O_NONBLOCK */
        ecall
        bnez    a0, fail_pipe
        WP_BEGIN
        li      a7, SYS_write
        la      t1, fds
        lw      a0, 4(t1)
        la      a1, msg_leak
        li      a2, 5
u5_sys: ecall
        WP_END
        li      a7, SYS_read
        la      t1, fds
        lw      a0, 0(t1)
        la      a1, scratch
        li      a2, 8
        ecall
        EXPECT  a0, -11, 11              /* -EAGAIN: nothing arrived */

        /* ---- a wrong path with no terminator runs past its budget ---- */
        li      t4, 0
        WP_BEGIN
u6_run: .rept   256
        addi    t4, t4, 1
        .endr
u6_far: .rept   256
        addi    t4, t4, 1
        .endr
        WP_END
        EXPECT  t4, 0, 12

        /* ---- the wrong path behind a system call sees the call's answer ---- */
        /* The fetch that went on past the call met no answer: behind it a0 is the 8 the
         * call began with and the load reads the second word; the correct path, answered 0,
         * reads the first. */
        la      s3, words
        li      a7, SYS_sched_yield
        li      a0, 8
        ecall
        add     t3, s3, a0
u7_ld:  ld      t4, 0(t3)
        EXPECT  t4, 0xa1, 13

        li      a7, SYS_write
        li      a0, 1
        la      a1, msg_pass
        li      a2, 5
        ecall
        li      a7, SYS_exit_group
        li      a0, 0
        ecall

fail_clone:
        li      a0, 91
        j       fail
fail_pipe:
        li      a0, 92
fail:
        mv      s0, a0
        la      a1, msg_fail
        /* two decimal digits of the check */
        li      t1, 10
        remu    t2, s0, t1
        divu    t3, s0, t1
        remu    t3, t3, t1
        addi    t2, t2, 48
        addi    t3, t3, 48
        sb      t3, 5(a1)
        sb      t2, 6(a1)
        li      a7, SYS_write
        li      a0, 1
        li      a2, 8
        ecall
        li      a7, SYS_exit_group
        mv      a0, s0
        ecall

        .section .data
        .balign 64
probe:  .space  512
        .balign 64
block:  .space  128
fds:    .space  8
scratch: .space 16
words:  .dword  0xa1, 0xb2
msg_pass: .ascii "PASS\n"
msg_leak: .ascii "LEAK\n"
msg_fail: .ascii "FAIL 00\n"
        .balign 16
        .space  16384
child_stack_top:
