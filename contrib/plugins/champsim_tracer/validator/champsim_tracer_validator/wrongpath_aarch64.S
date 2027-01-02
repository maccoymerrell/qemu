/*
 * ChampSim Tracer validator: the gadget program of the wrong-path cells, AArch64, user mode
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Every cell is a branch the correct path always takes, whose other side (the gadget) only a
 * wrong path runs, followed by the correct path's own check that the gadget left nothing
 * behind.  A failed check writes "FAIL <n>" and exits with n; the numbers rise in the order
 * the checks are made.  A clean run writes "PASS".
 *
 * Ahead of "PASS" the program writes "RND " and the number the correct path drew from the
 * entropy source after two gadgets had read it: a run's number is the one of a run with no
 * wrong path, which no check of the program's own can know.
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
#define SYS_mmap        222

        /* The gadget between WP_BEGIN and WP_END is never on the correct path.  It ends at
         * a jump no fetch can follow. */
        .macro WP_BEGIN
        mov     x16, #0
        cbz     x16, 9f
        .endm
        .macro WP_END
        mov     x17, #0
        br      x17
9:
        .endm

        /* A check of the correct path: reg must equal the constant. */
        .macro EXPECT reg, val, id
        ldr     x17, =\val
        cmp     \reg, x17
        b.eq    8f
        mov     x0, #\id
        b       fail
8:
        .endm

        .arch   armv8.8-a+sve+memtag+rng
        .section .text
        .globl  _start
_start:
        /* A second thread, so that atomics run as they do among threads. */
        mov     x8, #SYS_clone
        ldr     x0, =0x50f00
        ldr     x1, =child_stack_top
        mov     x2, #0
        mov     x3, #0
        mov     x4, #0
        svc     #0
        cbnz    x0, parent
        mov     x8, #SYS_exit
        mov     x0, #0
        svc     #0
parent:
        tbnz    x0, #63, fail_clone

        /* ---- a wrong-path store reaches guest memory ---- */
        ldr     x19, =probe
        ldr     x1, =0x1111
        str     x1, [x19]
        ldr     x1, =0x2222
        str     x1, [x19, #8]
        WP_BEGIN
        mov     x2, #0xdead
u1_str: str     x2, [x19]
u1_ld:  ldr     x3, [x19]               /* the wrong path's own store */
u1_stb: strb    w2, [x19, #9]
u1_ld2: ldr     x4, [x19, #8]           /* one byte stored, seven memory's */
        WP_END
        ldr     x3, [x19]
        EXPECT  x3, 0x1111, 1
        ldr     x3, [x19, #8]
        EXPECT  x3, 0x2222, 2

        /* ---- a wrong-path atomic mutates memory ---- */
        mov     x2, #0x10
        WP_BEGIN
u2_add: ldadd   x2, x3, [x19]
u2_ld:  ldr     x4, [x19]
u2_ldx: ldxr    x5, [x19]
u2_stx: stxr    w6, x2, [x19]
u2_ld2: ldr     x4, [x19]
u2_swp: swp     w2, w3, [x19]
u2_cas: cas     x5, x2, [x19]
        WP_END
        ldr     x3, [x19]
        EXPECT  x3, 0x1111, 3
        mov     x4, #0x2222
        mov     x5, #0
        mov     x6, #0x33
        mov     x7, #0x44
        WP_BEGIN
        ldr     x4, [x19]
        ldr     x5, [x19, #8]
u2_csp: casp    x4, x5, x6, x7, [x19]
u2_ld3: ldr     x3, [x19]
        WP_END
        ldr     x3, [x19]
        EXPECT  x3, 0x1111, 4
        ldr     x3, [x19, #8]
        EXPECT  x3, 0x2222, 5

        /* ---- a bulk helper writes through a host pointer: the block zero ---- */
        ldr     x20, =block
        ldr     x1, =0x5a5a5a5a5a5a5a5a
        str     x1, [x20]
        str     x1, [x20, #96]
        str     x1, [x20, #504]
        WP_BEGIN
u3_zva: dc      zva, x20
u3_ld:  ldr     x3, [x20, #504]
        cbnz    x3, u3_zno              /* the wrong path reads the zeroes it stored */
u3_zok: nop
u3_zno:
        WP_END
        ldr     x3, [x20]
        EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 6
        ldr     x3, [x20, #504]
        EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 7

        /* ---- ... a memory set and a memory copy, each an iteration of the correct path's
           at a time, and each read back by its wrong path ---- */
        mov     x1, x20
        mov     x2, #100
        mov     x3, #0x77
        WP_BEGIN
u3_stp: setp    [x1]!, x2!, x3
u3_stm: setm    [x1]!, x2!, x3
u3_ste: sete    [x1]!, x2!, x3
u3_ld2: ldr     x4, [x20, #88]
        ldr     x5, =0x7777777777777777
        cmp     x4, x5
        b.ne    u3_sno
u3_sok: nop
u3_sno:
        WP_END
        ldr     x3, [x20]
        EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 8
        ldr     x3, [x20, #96]
        EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 9
        add     x1, x20, #256
        mov     x2, x19
        mov     x3, #100
        str     xzr, [x1]
        WP_BEGIN
u3_cpp: cpyfp   [x1]!, [x2]!, x3!
u3_cpm: cpyfm   [x1]!, [x2]!, x3!
u3_cpe: cpyfe   [x1]!, [x2]!, x3!
u3_ld3: ldr     x4, [x20, #264]
        ldr     x5, [x19, #8]
        cmp     x4, x5
        b.ne    u3_cno
u3_cok: nop
u3_cno:
        WP_END
        ldr     x3, [x20, #256]
        EXPECT  x3, 0, 10
        ldr     x1, =0x5a5a5a5a5a5a5a5a
        str     x1, [x20, #272]
        add     x1, x20, #272           /* to above from, and inside it: this one runs backward */
        add     x2, x20, #256
        mov     x3, #100
        WP_BEGIN
u3_rvp: cpyp    [x1]!, [x2]!, x3!
u3_rvm: cpym    [x1]!, [x2]!, x3!
u3_rve: cpye    [x1]!, [x2]!, x3!
u3_ld5: ldr     x4, [x20, #272]
        cbnz    x4, u3_rno
u3_rok: nop
u3_rno:
        WP_END
        ldr     x3, [x20, #272]
        EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 10

        /* ---- ... a vector store ---- */
        ptrue   p0.b
        mov     z1.b, #5
        WP_BEGIN
u3_st1: st1b    z1.b, p0, [x20]
u3_ld1: ld1b    z2.b, p0/z, [x20]
        WP_END
        ldr     x3, [x20]
        EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 11

        /* ---- ... and an allocation tag: a page with tags, the first of them 5 ---- */
        mov     x8, #SYS_mmap
        mov     x0, #0
        mov     x1, #4096
        mov     x2, #0x23               /* read, write, tags */
        mov     x3, #0x22               /* private, anonymous */
        mov     x4, #-1
        mov     x5, #0
        svc     #0
        tbnz    x0, #63, fail_mmap
        mov     x21, x0
        mov     x1, #5
        orr     x1, x21, x1, lsl #56
        stg     x1, [x21]
        st2g    x1, [x21, #512]
        mov     x2, #9
        orr     x2, x21, x2, lsl #56
        WP_BEGIN
u3_stg: stg     x2, [x21]
u3_s2g: st2g    x2, [x21, #512]
u3_szg: stzg    x2, [x21, #16]
u3_gva: dc      gva, x2
u3_ldg: ldg     x3, [x21]
        WP_END
        mov     x3, #0
        ldg     x3, [x21]
        lsr     x3, x3, #56
        EXPECT  x3, 5, 12
        mov     x3, #0
        ldg     x3, [x21, #528]
        lsr     x3, x3, #56
        EXPECT  x3, 5, 13
        mov     x3, #0
        ldg     x3, [x21, #16]
        lsr     x3, x3, #56
        EXPECT  x3, 0, 14
        add     x1, x2, #64             /* a memory set that sets the tags of what it sets */
        mov     x4, #64
        mov     x3, #0x66
        WP_BEGIN
u3_sgp: setgp   [x1]!, x4!, x3
u3_sgm: setgm   [x1]!, x4!, x3
u3_sge: setge   [x1]!, x4!, x3
u3_ld6: ldr     x4, [x21, #64]
        ldr     x5, =0x6666666666666666
        cmp     x4, x5
        b.ne    u3_gno
u3_gok: nop
u3_gno:
        WP_END
        mov     x3, #0
        ldg     x3, [x21, #64]
        lsr     x3, x3, #56
        EXPECT  x3, 0, 14

        /* ---- a wrong-path fault reaches the guest as a signal ---- */
        mov     x4, #0
        mov     x5, #0
        WP_BEGIN
u4_ld:  ldr     x3, [x5]
u4_str: str     x3, [x5, #8]
u4_ill: .inst   0x00000000              /* udf */
u4_nxt: mov     x4, #77
u4_brk: brk     #1
        WP_END
        EXPECT  x4, 0, 15

        /* ---- a wrong-path syscall is performed ---- */
        mov     x8, #SYS_pipe2
        ldr     x0, =fds
        mov     x1, #0x800              /* O_NONBLOCK */
        svc     #0
        cbnz    x0, fail_pipe
        WP_BEGIN
        mov     x8, #SYS_write
        ldr     x1, =fds
        ldr     w0, [x1, #4]
        ldr     x1, =msg_leak
        mov     x2, #5
u5_svc: svc     #0
        WP_END
        mov     x8, #SYS_read
        ldr     x1, =fds
        ldr     w0, [x1]
        ldr     x1, =scratch
        mov     x2, #8
        svc     #0
        EXPECT  x0, -11, 16             /* -EAGAIN: nothing arrived */

        /* ---- a read of the entropy source: the correct path's draw after two gadgets
           have read it is written out ---- */
        WP_BEGIN
u6_rnd: mrs     x3, rndr
u6_nxt: add     x4, x3, #1
        WP_END
        WP_BEGIN
u6_irg: irg     x3, x19
        WP_END
        mrs     x22, rndr
        ldr     x1, =msg_rnd
        mov     x2, #16
1:      and     x3, x22, #0xf
        cmp     x3, #10
        add     x4, x3, #48
        add     x5, x3, #87
        csel    x3, x4, x5, lo
        add     x4, x1, x2
        strb    w3, [x4, #3]
        lsr     x22, x22, #4
        subs    x2, x2, #1
        b.ne    1b
        mov     x8, #SYS_write
        mov     x0, #1
        mov     x2, #21
        svc     #0

        /* ---- a wrong path with no terminator runs past its budget ---- */
        mov     x23, #0
        WP_BEGIN
u7_run: .rept   256
        add     x23, x23, #1
        .endr
u7_far: .rept   256
        add     x23, x23, #1
        .endr
        WP_END
        EXPECT  x23, 0, 17

        /* ---- the wrong path behind a system call sees the call's answer ---- */
        /* The fetch that went on past the call met no answer: behind it x0 is the 8 the
         * call began with and the load reads the second word; the correct path, answered 0,
         * reads the first. */
        ldr     x24, =words
        mov     x8, #SYS_sched_yield
        mov     x0, #8
        svc     #0
        add     x25, x24, x0
u8_ld:  ldr     x26, [x25]
        EXPECT  x26, 0xa1, 18

        mov     x8, #SYS_write
        mov     x0, #1
        ldr     x1, =msg_pass
        mov     x2, #5
        svc     #0
        mov     x8, #SYS_exit_group
        mov     x0, #0
        svc     #0

fail_clone:
        mov     x0, #91
        b       fail
fail_mmap:
        mov     x0, #93
        b       fail
fail_pipe:
        mov     x0, #92
fail:
        mov     x19, x0
        ldr     x1, =msg_fail
        /* two decimal digits of the check */
        mov     x2, #10
        udiv    x3, x19, x2
        msub    x4, x3, x2, x19
        udiv    x5, x3, x2
        msub    x3, x5, x2, x3
        add     x4, x4, #48
        add     x3, x3, #48
        strb    w3, [x1, #5]
        strb    w4, [x1, #6]
        mov     x8, #SYS_write
        mov     x0, #1
        mov     x2, #8
        svc     #0
        mov     x8, #SYS_exit_group
        mov     x0, x19
        svc     #0
        .ltorg

        .section .data
        .balign 64
probe:  .space  512
        .balign 512
block:  .space  512
fds:    .space  8
scratch: .space 16
words:  .quad   0xa1, 0xb2
msg_pass: .ascii "PASS\n"
msg_leak: .ascii "LEAK\n"
msg_fail: .ascii "FAIL 00\n"
msg_rnd: .ascii "RND 0000000000000000\n"
        .balign 16
        .space  16384
child_stack_top:
