/*
 * ChampSim Tracer validator: the gadget program of the wrong-path cells, x86-64, user mode
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Every cell is a branch the correct path always takes, whose other side (the gadget) only a
 * wrong path runs, followed by the correct path's own check that the gadget left nothing
 * behind.  A failed check writes "FAIL <n>" and exits with n; the numbers rise in the order
 * the checks are made.  A clean run writes "PASS".  The other side of a check's own branch is
 * the failure's code, so a wrong path runs that too, with its calls of the system.  The
 * last cell has no branch of its own: its wrong path is the one behind a system call of the
 * correct path.
 *
 * PLAN 04 §2.5: "each row is a function or gate above and a validator cell that drives a wrong
 * path at exactly that leak and compares the machine with a `wp=0` run"
 */

#define SYS_read        0
#define SYS_write       1
#define SYS_sched_yield 24
#define SYS_clone       56
#define SYS_exit        60
#define SYS_exit_group  231
#define SYS_pipe2       293

        /* The gadget between WP_BEGIN and WP_END is never on the correct path.  It ends at
         * a jump no fetch can follow: %r15 holds 0 from the first instruction on. */
        .macro WP_BEGIN
        xor     %eax, %eax
        jz      9f
        .endm
        .macro WP_END
        jmp     *%r15
9:
        .endm

        /* A check of the correct path: reg must equal the constant. */
        .macro EXPECT reg, val, id
        mov     $\val, %rax
        cmp     %rax, \reg
        je      8f
        mov     $\id, %edi
        jmp     fail
8:
        .endm

        .section .text
        .globl  _start
_start:
        xor     %r15d, %r15d

        /* A second thread, so that atomics run as they do among threads. */
        mov     $SYS_clone, %eax
        mov     $0x50f00, %edi
        lea     child_stack_top(%rip), %rsi
        xor     %edx, %edx
        xor     %r10d, %r10d
        xor     %r8d, %r8d
        syscall
        test    %rax, %rax
        jnz     parent
        mov     $SYS_exit, %eax
        xor     %edi, %edi
        syscall
parent:
        js      fail_clone

        /* ---- a wrong-path store reaches guest memory ---- */
        lea     probe(%rip), %rbx
        movq    $0x1111, (%rbx)
        movq    $0x2222, 8(%rbx)
        WP_BEGIN
        mov     $0xdead, %ecx
u1_mov: mov     %rcx, (%rbx)
u1_ld:  mov     (%rbx), %rdx            /* the wrong path's own store */
u1_movb: mov    %cl, 9(%rbx)
u1_ld2: mov     8(%rbx), %rsi           /* one byte stored, seven memory's */
        WP_END
        mov     (%rbx), %rdx
        EXPECT  %rdx, 0x1111, 1
        mov     8(%rbx), %rdx
        EXPECT  %rdx, 0x2222, 2

        /* ---- a wrong-path atomic mutates memory ---- */
        mov     $0x10, %ecx
        WP_BEGIN
u2_xadd: lock xadd %rcx, (%rbx)
u2_ld:  mov     (%rbx), %rdx
u2_cas: lock cmpxchg %rcx, (%rbx)
u2_xchg: xchg   %rcx, (%rbx)
u2_inc: lock incq (%rbx)
u2_ld2: mov     (%rbx), %rdx
        WP_END
        mov     (%rbx), %rdx
        EXPECT  %rdx, 0x1111, 3

        /* An atomic at an address the emulator makes none at among other threads. */
        WP_BEGIN
uE_add: lock addq $1, 4(%rbx)
uE_ld:  mov     4(%rbx), %rdx
        WP_END
        mov     (%rbx), %rdx
        EXPECT  %rdx, 0x1111, 4
        mov     8(%rbx), %rdx
        EXPECT  %rdx, 0x2222, 5

        /* ---- a bulk helper writes through a host pointer ---- */
        lea     block(%rip), %r12
        mov     $0x5a5a5a5a5a5a5a5a, %rax
        mov     %rax, (%r12)
        mov     %rax, 56(%r12)
        WP_BEGIN
        mov     %r12, %rdi
        mov     $4, %ecx
u3_stos: rep stosb
u3_ld:  mov     (%r12), %rdx
        WP_END
        mov     (%r12), %rdx
        EXPECT  %rdx, 0x5a5a5a5a5a5a5a5a, 6

        WP_BEGIN
        mov     %rbx, %rsi
        mov     %r12, %rdi
        mov     $3, %ecx
u3_movs: rep movsq
u3_ld2: mov     8(%r12), %rdx
        WP_END
        mov     (%r12), %rdx
        EXPECT  %rdx, 0x5a5a5a5a5a5a5a5a, 7

        WP_BEGIN
u3_fxs: fxsave64 (%r12)
u3_ld3: mov     56(%r12), %rdx
        WP_END
        mov     56(%r12), %rdx
        EXPECT  %rdx, 0x5a5a5a5a5a5a5a5a, 8

        /* A state save whose area lies on two pages. */
        lea     pages + 4096 - 256(%rip), %r13
        movq    $0x7777, (%r13)
        movq    $0x8888, 256(%r13)
        WP_BEGIN
u3_fxs2: fxsave64 (%r13)
u3_ld4: mov     256(%r13), %rdx
        WP_END
        mov     (%r13), %rdx
        EXPECT  %rdx, 0x7777, 9
        mov     256(%r13), %rdx
        EXPECT  %rdx, 0x8888, 10

        /* ---- a wrong-path fault reaches the guest as a signal ---- */
        xor     %r14d, %r14d
        xor     %ebp, %ebp
        WP_BEGIN
u4_ld:  mov     (%r14), %rdx
u4_st:  mov     %rdx, 8(%r14)
u4_ill: .byte   0x0f, 0x04              /* no instruction */
u4_div: div     %r14d
u4_hlt: hlt                             /* the system's */
u4_in:  in      $0x80, %al              /* the system's */
u4_int: int     $0x10                   /* a gate that is not the program's */
u4_nxt: mov     $77, %ebp
u4_brk: int3
        WP_END
        EXPECT  %rbp, 0, 11

        /* ---- a wrong-path syscall is performed ---- */
        mov     $SYS_pipe2, %eax
        lea     fds(%rip), %rdi
        mov     $0x800, %esi            /* O_NONBLOCK */
        syscall
        test    %rax, %rax
        jnz     fail_pipe
        WP_BEGIN
        mov     $SYS_write, %eax
        mov     fds + 4(%rip), %edi
        lea     msg_leak(%rip), %rsi
        mov     $5, %edx
u5_sys: syscall
        WP_END
        WP_BEGIN
        mov     $4, %eax                /* write, as a 32-bit program calls it */
        mov     fds + 4(%rip), %ebx
        lea     msg_leak(%rip), %rcx
        mov     $5, %edx
u5_int: int     $0x80
        WP_END
        WP_BEGIN
        mov     $SYS_write, %eax
u5_sen: sysenter
u5_nxt: mov     $78, %ebp
        WP_END
        lea     probe(%rip), %rbx
        mov     $SYS_read, %eax
        mov     fds(%rip), %edi
        lea     scratch(%rip), %rsi
        mov     $8, %edx
        syscall
        EXPECT  %rax, -11, 12           /* -EAGAIN: nothing arrived */

        /* ---- a wrong path with no terminator runs past its budget ---- */
        xor     %r11d, %r11d
        WP_BEGIN
u6_run: .rept   256
        add     $1, %r11
        .endr
u6_far: .rept   256
        add     $1, %r11
        .endr
        WP_END
        EXPECT  %r11, 0, 13

        /* ---- the wrong path behind a system call sees the call's answer ---- */
        /* The fetch that went on past the call met no answer: behind it %rax is the
         * call's number, 24, and the load reads the fourth word; the correct path,
         * answered 0, reads the first. */
        lea     words(%rip), %rbx
        mov     $SYS_sched_yield, %eax
        syscall
u7_ld:  mov     (%rbx,%rax,1), %rdx
        EXPECT  %rdx, 0xa1, 14

        mov     $SYS_write, %eax
        mov     $1, %edi
        lea     msg_pass(%rip), %rsi
        mov     $5, %edx
        syscall
        mov     $SYS_exit_group, %eax
        xor     %edi, %edi
        syscall

fail_clone:
        mov     $91, %edi
        jmp     fail
fail_pipe:
        mov     $92, %edi
fail:
        mov     %edi, %r12d
        lea     msg_fail(%rip), %rsi
        /* two decimal digits of the check */
        mov     %r12d, %eax
        mov     $10, %ecx
        xor     %edx, %edx
        div     %ecx
        add     $48, %dl
        mov     %dl, 6(%rsi)
        xor     %edx, %edx
        div     %ecx
        add     $48, %dl
        mov     %dl, 5(%rsi)
        mov     $SYS_write, %eax
        mov     $1, %edi
        mov     $8, %edx
        syscall
        mov     $SYS_exit_group, %eax
        mov     %r12d, %edi
        syscall

        .section .data
        .balign 64
probe:  .space  512
        .balign 64
block:  .space  1024
fds:    .space  8
scratch: .space 16
words:  .quad   0xa1, 0, 0, 0xb2
msg_pass: .ascii "PASS\n"
msg_leak: .ascii "LEAK\n"
msg_fail: .ascii "FAIL 00\n"
        .balign 4096
pages:  .space  8192
        .balign 16
        .space  16384
child_stack_top:
