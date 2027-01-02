/*
 * ChampSim Tracer validator: the program of the time-base cells, user mode, four targets
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * One thread reads its target's cycle and time counters three times on the correct path and
 * stores each reading; between the second and the third a branch the correct path always
 * takes has, on its other side, a reading only a wrong path makes and a load at an address
 * that reading gives.  Where the target's counters move, a reading that is not past the one
 * before it ends the program with 1; MIPS's counter stands still in user mode, and a reading
 * that is not the one before it ends the program with 1.  A clean run ends with 0.
 *
 * PLAN 02 §7.4: "While the tracer is loaded a user-mode guest's time reads come from one
 * deterministic time base per process, shared by its threads as a real machine's synchronized
 * counter is, so the trace does not depend on the host oscillator"
 */

#if defined(__x86_64__)

        .section .text
        .globl  _start
_start:
        xor     %r15d, %r15d
        lea     reads(%rip), %rbx
t_one:  rdtsc
        shl     $32, %rdx
        or      %rdx, %rax
        mov     %rax, %r12
        mov     %r12, (%rbx)
t_two:  rdtscp
        shl     $32, %rdx
        or      %rdx, %rax
        mov     %rax, %r13
        mov     %r13, 8(%rbx)
        xor     %eax, %eax
        jz      9f
t_wp:   rdtsc
        and     $0xff8, %eax
        mov     (%rbx,%rax,1), %rcx
        jmp     *%r15
9:
t_three: rdtsc
        shl     $32, %rdx
        or      %rdx, %rax
        mov     %rax, %r14
        mov     %r14, 16(%rbx)
        cmp     %r12, %r13
        jbe     fail
        cmp     %r13, %r14
        jbe     fail
        mov     $231, %eax              /* exit_group */
        xor     %edi, %edi
        syscall
fail:
        mov     $231, %eax
        mov     $1, %edi
        syscall

#elif defined(__aarch64__)

        .arch   armv8.6-a
        .section .text
        .globl  _start
_start:
        ldr     x20, =reads
t_one:  mrs     x21, cntvct_el0
        str     x21, [x20]
t_two:  mrs     x22, s3_3_c14_c0_6      /* CNTVCTSS_EL0 */
        str     x22, [x20, #8]
        mov     x16, #0
        cbz     x16, 9f
t_wp:   mrs     x9, cntvct_el0
        and     x9, x9, #0xff8
        ldr     x10, [x20, x9]
        mov     x17, #0
        br      x17
9:
t_three: mrs    x23, cntvct_el0
        str     x23, [x20, #16]
        cmp     x22, x21
        b.ls    fail
        cmp     x23, x22
        b.ls    fail
        mov     x8, #94                 /* exit_group */
        mov     x0, #0
        svc     #0
fail:
        mov     x8, #94
        mov     x0, #1
        svc     #0

#elif defined(__riscv)

        .section .text
        .globl  _start
_start:
        la      s0, reads
t_one:  rdcycle s1
        sd      s1, 0(s0)
t_two:  rdtime  s2
        sd      s2, 8(s0)
        li      t0, 0
        beqz    t0, 9f
t_wp:   rdinstret t1
        andi    t1, t1, 0x7f8
        add     t1, t1, s0
        ld      t2, 0(t1)
        jr      zero
9:
t_three: rdinstret s3
        sd      s3, 16(s0)
        bleu    s2, s1, fail
        bleu    s3, s2, fail
        li      a7, 94                  /* exit_group */
        li      a0, 0
        ecall
fail:
        li      a7, 94
        li      a0, 1
        ecall

#elif defined(__mips__)

    .set noreorder
    .set noat
    .text
    .globl __start
    .globl _start
__start:
_start:
    la      $s0, reads
t_one:
    rdhwr   $s1, $2
    sw      $s1, 0($s0)
t_two:
    rdhwr   $s2, $2
    sw      $s2, 4($s0)
    li      $t8, 0
    beqz    $t8, 9f
    nop
t_wp:
    rdhwr   $t1, $2
    andi    $t1, $t1, 0xff8
    addu    $t1, $t1, $s0
    lw      $t2, 0($t1)
    jr      $zero
    nop
9:
t_three:
    rdhwr   $s3, $2
    sw      $s3, 8($s0)
    bne     $s2, $s1, fail
    nop
    bne     $s3, $s2, fail
    nop
    li      $v0, 4246                   /* exit_group */
    li      $a0, 0
    syscall
fail:
    li      $v0, 4246
    li      $a0, 1
    syscall

#else
#error "the time-base program has no arm for this target"
#endif

        .section .data
        .balign 4096
reads:  .space  4096
