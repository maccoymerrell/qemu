/*
 * ChampSim Tracer validator: the guest of the static-template cells, user mode, every target
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * One program, whose argument count chooses what it executes: with one argument (its name) it
 * takes `side` and none of the blocks named f, c, r, t, x, y, p or `after`; each of those is
 * executed under another count.  What a run did not execute, another run did.
 * PLAN 02 §9.2: "Nothing is executed: a minted template is exactly a block that never ran, with
 * no entry and no flag."
 *
 * With one argument the level of each block that does not run, counted from the untaken side of a
 * branch that does, is the number in the comment beside it.
 * PLAN 02 §9.2: "its statically known successors (the fall-through, a direct branch's target)
 * are followed `static_depth` blocks deep"
 *
 * Two pages hold code that ends where no page follows.  The branches there go nowhere a fetch
 * would reach: TURNS_A times a conditional branch not taken whose target is in no page, and as
 * often a jump that is its page's last instruction; TURNS_B times a jump that no-operations
 * follow up to the page's end.
 * PLAN 02 §9.2: "an address that would fault is skipped and counted"
 */

#define PAGE    4096
#define LONG    4100            /* more than a minted block may hold (BLOCK_MAX, 4096) */

#if defined(__x86_64__)
#define JUMP    5
#define EDGE    15
#define NOPS    .fill PAGE - JUMP, 1, 0x90
    .macro ARGUMENTS
    mov     (%rsp), %rbx
    .endm
    .macro IF n, to
    cmp     $\n, %rbx
    je      \to
    .endm
    .macro GO to
    jmp     \to
    .endm
    .macro FAR to
    .byte   0xe9
    .long   \to - . - 4
    .endm
    .macro FAR_IF n, to
    cmp     $\n, %rbx
    .byte   0x0f, 0x84
    .long   \to - . - 4
    .endm
    .macro OP n
    add     $\n, %rax
    mov     (%rsp), %rcx
    .endm
    .macro CALLS to
    call    \to
    .endm
    .macro RETURN
    ret
    .endm
    .macro LEAVE to
    mov     $\to, %r11d
    jmp     *%r11
    .endm
    .macro TURNS n
    mov     $\n, %r12
    .endm
    .macro AGAIN to
    dec     %r12
    jnz     \to
    .endm
    .macro SYSTEM_CALL              /* getpid */
    mov     $39, %eax
    syscall
    .endm
    .macro EXIT
    mov     $231, %eax
    xor     %edi, %edi
    syscall
    .endm
#elif defined(__aarch64__)
#define JUMP    4
#define EDGE    12
#define NOPS    .fill (PAGE - JUMP) / 4, 4, 0xd503201f
    .macro ARGUMENTS
    ldr     x19, [sp]
    .endm
    .macro IF n, to
    cmp     x19, #\n
    b.eq    \to
    .endm
    .macro GO to
    b       \to
    .endm
    .macro FAR to
    b       \to
    .endm
    .macro FAR_IF n, to
    IF      \n, \to
    .endm
    .macro OP n
    add     x0, x0, #\n
    ldr     x1, [sp]
    .endm
    .macro CALLS to
    bl      \to
    .endm
    .macro RETURN
    ret
    .endm
    .macro LEAVE to
    adr     x9, \to
    br      x9
    .endm
    .macro TURNS n
    mov     x20, #\n
    .endm
    .macro AGAIN to
    subs    x20, x20, #1
    b.ne    \to
    .endm
    .macro SYSTEM_CALL
    mov     x8, #172
    svc     #0
    .endm
    .macro EXIT
    mov     x8, #94
    mov     x0, #0
    svc     #0
    .endm
#elif defined(__riscv)
#define JUMP    4
#define EDGE    12
#define NOPS    .fill (PAGE - JUMP) / 4, 4, 0x00000013
    .option norvc
    .option norelax
    .macro ARGUMENTS
    ld      s0, 0(sp)
    .endm
    .macro IF n, to
    li      t1, \n
    beq     s0, t1, \to
    .endm
    .macro GO to
    j       \to
    .endm
    .macro FAR to
    j       \to
    .endm
    .macro FAR_IF n, to
    IF      \n, \to
    .endm
    .macro OP n
    addi    a5, a5, \n
    ld      a4, 0(sp)
    .endm
    .macro CALLS to
    jal     ra, \to
    .endm
    .macro RETURN
    ret
    .endm
    .macro LEAVE to
    la      t2, \to
    jr      t2
    .endm
    .macro TURNS n
    li      s1, \n
    .endm
    .macro AGAIN to
    addi    s1, s1, -1
    bnez    s1, \to
    .endm
    .macro SYSTEM_CALL
    li      a7, 172
    ecall
    .endm
    .macro EXIT
    li      a7, 94
    li      a0, 0
    ecall
    .endm
#elif defined(__mips__)
#define JUMP    8                   /* the jump and its delay slot */
#define EDGE    20
#define NOPS    .fill (PAGE - JUMP) / 4, 4, 0
    .set noreorder
    .set noat
    .macro ARGUMENTS
    lw      $s0, 0($sp)
    .endm
    .macro IF n, to
    addiu   $t1, $zero, \n
    beq     $s0, $t1, \to
    nop
    .endm
    .macro GO to
    j       \to
    addiu   $t2, $t2, 1
    .endm
    .macro FAR to
    GO      \to
    .endm
    .macro FAR_IF n, to
    IF      \n, \to
    .endm
    .macro OP n
    addiu   $v1, $v1, \n
    lw      $t3, 0($sp)
    .endm
    .macro CALLS to
    jal     \to
    nop
    .endm
    .macro RETURN
    jr      $ra
    nop
    .endm
    .macro LEAVE to
    lui     $t4, %hi(\to)
    addiu   $t4, $t4, %lo(\to)
    jr      $t4
    nop
    .endm
    .macro TURNS n
    addiu   $s1, $zero, \n
    .endm
    .macro AGAIN to
    addiu   $s1, $s1, -1
    bne     $s1, $zero, \to
    nop
    .endm
    .macro SYSTEM_CALL
    addiu   $v0, $zero, 4020
    syscall
    .endm
    .macro EXIT
    addiu   $v0, $zero, 4246
    addiu   $a0, $zero, 0
    syscall
    .endm
#endif

    /* More blocks than a walk goes deep, each of one jump to itself. */
    .macro STOPS
    .rept   8
1:  GO      1b
    .endr
    .endm

    .text
    .globl  _start
_start:
    ARGUMENTS
    IF      1, side
    /* The blocks of a group are led to from its first alone, and that one is met first as the
       untaken side of a branch: no walk comes to it from the code ahead, which leaves by an
       indirect jump, nor from the group before, behind which STOPS lies. */
fall:                               /* 0 */
    OP      1
    LEAVE   both
    STOPS
side:
    OP      2
    LEAVE   both
    STOPS
f0: OP      3                       /* 0: each of the four leads to the next by falling through */
    IF      99, done
f1: OP      4                       /* 1 */
    IF      99, done
f2: OP      5                       /* 2 */
    IF      99, done
f3: OP      6                       /* 3 */
    GO      done
    STOPS
y1: OP      7                       /* 2, by x1 */
    GO      done
    STOPS
y2: OP      8                       /* 2, by x2 */
    GO      done
    STOPS
c3: OP     9                       /* 3: each of the four leads to the one above it by its jump */
    GO      done
c2: OP      10                      /* 2 */
    GO      c3
c1: OP      11                      /* 1 */
    GO      c2
c0: OP      12                      /* 0 */
    GO      c1
    STOPS
    /* x1 and x2 are led to at level 1 and again, by a longer way, at level 2: from the level they
       are at first, y1 and y2 are at 2. */
r1: OP      13                      /* 0 */
    IF      5, t1
x1: OP      14                      /* 1 */
    GO      y1
t1: OP      15                      /* 1 */
    GO      x1
    STOPS
r2: OP     16                      /* 0 */
    IF      6, x2
t2: OP      17                      /* 1 */
    GO      x2
x2: OP      18                      /* 1 */
    GO      y2
    STOPS
    /* p1 is on the untaken side of a branch behind the one that has p0 there.  Where the walk from
       p0 ends at p1, a template covers p1 by then, and nothing is followed from it: p2 is there
       from the depth that leads to it from p0.
       PLAN 03 §T8: "to `static_depth` levels, each subject to the same test" */
p0: OP      21                      /* 0 */
    GO      p1
    STOPS
p1: OP      22                      /* 0 */
    GO      p2
    STOPS
p2: OP      23                      /* 2 */
    GO      done
    STOPS

both:
    IF      2, c0
    IF      3, f0
    IF      4, r1
    IF      5, r1
    IF      6, r2
    IF      7, r2
    IF      8, after
    IF      10, p0
    IF      11, p1
#if defined(__riscv)
    IF      9, pages
#elif defined(__mips__)
    IF      9, patches
#endif
    CALLS   leaf
    GO      done
leaf:
    OP      19
    RETURN
after:                              /* 0: what follows a return */
    OP      20
    GO      done

done:
    GO      probe
probed:
    SYSTEM_CALL
    TURNS   TURNS_A
to_a:
    FAR     edge_a
back_a:
    AGAIN   to_a
    TURNS   TURNS_B
to_b:
    FAR     edge_b
back_b:
    AGAIN   to_b
    EXIT
ended:
    GO      ended

#if defined(__riscv)
    /* A block of a wrong path, `w_tail`, runs up to the end of its page, and the page behind may
       be executed only between its two executions.  Then a wrong path has `w_next`, that page's
       first block, on an untaken side: the block is minted, and executed by no path.  Both
       executions of `w_tail` are cut at the page's end all the same.
       PLAN 02 §9.2: "Its id comes from above the executed blocks', so the body is byte-identical
       with the option on or off" */
    .macro PROTECT bits
    li      a7, 226                 /* mprotect */
    la      a0, w_next
    li      a1, PAGE
    li      a2, \bits
    ecall
    .endm
pages:
    PROTECT 1                       /* read */
    jal     ra, w_cut
    PROTECT 5                       /* read, execute */
    jal     ra, w_look
    PROTECT 1
    jal     ra, w_cut
    j       done

    .section .edge_w, "ax"
w_cut:
    IF      99, w_tail
    ret
w_look:
    IF      99, w_beside
    ret
w_beside:
    IF      99, w_next
    jr      zero
    .org    PAGE - 8
w_tail:
    addi    a5, a5, 1
    addi    a5, a5, 2
w_next:
    addi    a5, a5, 3
    ret
    .org    2 * PAGE
#elif defined(__mips__)
    /* A block is minted; then the program writes over its branch and the branch's slot, and
       executes the longer block that is there now.
       PLAN 03 §T8: "an executed template at the same `start_pc` is written in its place." */
patches:
    IF      99, m_block
    lui     $t4, %hi(m_block)
    addiu   $t4, $t4, %lo(m_block)
    sw      $zero, 4($t4)
    sw      $zero, 8($t4)
    jal     m_block
    nop
    GO      done

    .section .cv_patched, "awx"
m_block:
    addiu   $v1, $v1, 1
    beq     $zero, $zero, m_block
    addiu   $v1, $v1, 2
    jr      $ra
    nop
#endif

    /* Every run comes by `probe`, whose branch is not taken.  On its untaken side `long` has
       more instructions ahead of its jump than a block is minted with: the minter's own bound
       on what one decode may hold (executable data decodes without end), which leaves the block
       out and counts it, once. */
    .text
probe:
    IF      99, long
    GO      probed
long:
    .rept   LONG
    OP      24
    .endr
    GO      probed

    .section .edge_a, "ax"
    .skip   PAGE - EDGE
edge_a:
    FAR_IF  99, beyond_a
    FAR     back_a
end_a:
    .set    beyond_a, end_a + 16

    .section .edge_b, "ax"
edge_b:
    FAR     back_b
tail_b:
    NOPS
end_b:
