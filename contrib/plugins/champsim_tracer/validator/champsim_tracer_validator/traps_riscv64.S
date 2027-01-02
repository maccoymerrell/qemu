/*
 * ChampSim Tracer validator: the RISC-V guests of the trap cells
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A machine with no firmware but this file.  Its program is marked and runs at user privilege
 * under Sv39 at PROGRAM, which no memory is behind while translation is off; what runs under
 * the program is, by the macro the file is built with:
 *   (none)       a supervisor kernel, translated, at addresses of the lower half, and machine
 *                firmware it calls;
 *   KERNEL_M     a machine-mode kernel;
 *   VIRTUAL      the supervisor kernel as a hypervisor's, each of its threads at the user
 *                privilege of a virtual machine: the kernel's root is not the threads';
 *   HYPER        a hypervisor, a supervisor in its virtual machine, and machine firmware;
 *   RESUMABLE    nothing: the marked program is the machine mode's own, and meets an encoding
 *                that is no instruction twice, the second time where an exception of machine
 *                mode is a double trap, which the resumable NMI's handler takes.
 * PLAN 04 §2.3: "RISC-V `riscv_cpu_do_interrupt` non-interrupt causes"
 * With SPLIT a kernel's two threads run under a root table each, and the hypervisor's own
 * tables do not map the program.  The guest prints the traps it counted and turns the machine
 * off.  traps.py holds the trace to the labels below and to ROUNDS.
 * A kernel switches its threads by loading the stack pointer with the frame the next one was
 * left at, and a thread that never ran begins on a frame the kernel made: nothing tells its
 * first run from work the first thread does on another stack until the two are told apart, by
 * the root the program is resumed under with SPLIT, and under one root by the load that goes
 * back to the stack the first was left on.
 * With CALLS the kernel switches inside a call, as a kernel written in functions does: a thread
 * waits in the call until a return takes it up again, and a thread that never waited begins by
 * a jump, whose first return to the program is told from the first thread's by the call the
 * first has not come back from.
 * With REBORN (and CALLS) the second thread ends where it waits in its call, and the kernel
 * gives its stack to a third, which begins on a frame the kernel made.  The third takes a trap
 * inside the kernel at the very stack pointer the second was left at, and the kernel's entry
 * from a trap of its own checks its stack with the stack pointer and loads it again, as Linux
 * does: the load comes back to where the trap was taken, on the stack of the thread that took
 * it, whatever thread was left there once.
 * With UNWOUND (and REBORN) the third takes no trap there: it keeps the stack pointer in
 * another register, makes a frame below, and takes the stack pointer back from the register,
 * as a function that realigns its frame gives its caller's back.  The load lands at the very
 * stack pointer the second was left at, among the third's own frames.
 * A kernel writes its report on a stack aside, as an interrupt's handler runs on one: it leaves
 * the thread's stack by a load and comes back to it by one, and is the same thread throughout.
 * PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
 * address space enter or leave the kernel at the same stack pointer"
 * PLAN 02 §5.2: "the tracer **alerts loudly** at the condition, continues, and counts it"
 * PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
 * calls, `hvc`/`smc`) is that thread's work one level deeper."
 */

    .include "markers.inc"

#define UART        0x10000000
#define POWER       0x100000
#define SATP_SV39   (8 << 60)
#define PTE_KERNEL  0xcf                /* valid, read, write, execute, accessed, dirty */
#define PTE_PROGRAM 0xdf                /* the same, and user */
#define FRAME       272                 /* x1..x31 at 8 * n, then the PC and the status */
#define F_PC        256
#define F_STATUS    264
#define T_KSP       0                   /* a thread: where its kernel stack begins */
#define T_SP        8                   /* the stack pointer a trap found */
#define T_FRAME     16                  /* its frame, while it is switched out */
#define T_NEXT      24                  /* the thread that runs after it */
#define T_SATP      32
#define T_WAITS     40                  /* whether it waits inside the call of a switch */
#define T_FRESH     48                  /* whether it has yet to take its trap in the kernel */
#define T_SAVE      64                  /* its frame, where the kernel has one stack */

#define CAUSE_BREAK 3
#define CAUSE_UCALL 8

#define CALL_YIELD  1
#define CALL_MOVE   2
#define CALL_FIRM   3
#define CALL_REPORT 4
#define CALL_OFF    5
#define CALL_REBORN 6

#ifdef KERNEL_M
#define SCRATCH     mscratch
#define TVEC        mtvec
#define EPC         mepc
#define CAUSE       mcause
#define STATUS      mstatus
#define TRAP_RET    mret
#define FROM_KERNEL (3 << 11)           /* mstatus.MPP */
#else
#define SCRATCH     sscratch
#define TVEC        stvec
#define EPC         sepc
#define CAUSE       scause
#define STATUS      sstatus
#define TRAP_RET    sret
#define FROM_KERNEL (1 << 8)            /* sstatus.SPP */
#endif

/* The register a kernel keeps its thread in, whose place in a trap's frame takes the program's
   value from the scratch register; and the second thread's tp. */
#define KP          tp
#define KP_SLOT     4
#define B_TLS       0x40290800
#define C_TLS       0x402b0800

    .option norvc
    .option nopic

    .macro count what
    la      t0, \what
    ld      t1, 0(t0)
    addi    t1, t1, 1
    sd      t1, 0(t0)
    .endm

    /* One digit of a count, after a space. */
    .macro digit what
    li      t0, UART
    li      t1, 0x20
    sb      t1, 0(t0)
    la      t1, \what
    ld      t1, 0(t1)
    addi    t1, t1, 0x30
    sb      t1, 0(t0)
    .endm

    /* TRAPS */
    .macro say
    li      t0, UART
    .irp    c, 0x54, 0x52, 0x41, 0x50, 0x53
    li      t1, \c
    sb      t1, 0(t0)
    .endr
    .endm

    .macro newline
    li      t0, UART
    li      t1, 10
    sb      t1, 0(t0)
    .endm

    .macro power_off
    li      t0, POWER
    li      t1, 0x5555
    sw      t1, 0(t0)
9:  wfi
    j       9b
    .endm

    /* A root table: devices and the kernel at their own addresses, the program's gigabyte. */
    .macro map root, program
    la      t0, \root
    li      t1, 0xc7
    sd      t1, 0(t0)
    .if \program
    la      t1, middle
    srli    t1, t1, 2
    ori     t1, t1, 1
    sd      t1, 8(t0)
    .endif
    li      t1, (0x80000000 >> 2) | PTE_KERNEL
    sd      t1, 16(t0)
    .endm

    .macro satp_of reg, root
    la      \reg, \root
    srli    \reg, \reg, 12
    li      t1, SATP_SV39
    or      \reg, \reg, t1
    .endm

/* ------------------------------------------------------------------ machine mode */

    .section .text.start, "ax"
    .globl _start
_start:
    li      t0, -1
    csrw    pmpaddr0, t0
    /* An RV64 pmpaddr holds bits 55:2 of an address in its bits 53:0, and the ten above them
       read zero whatever is written.  A machine that reads anything else back is refused:
       the guest ends by the finisher's failure, and says nothing. */
    csrr    t1, pmpaddr0
    li      t2, 0x003fffffffffffff
    beq     t1, t2, 1f
    li      t0, POWER
    li      t1, 0x13333
    sw      t1, 0(t0)
2:  j       2b
1:
    li      t0, 0x1f
    csrw    pmpcfg0, t0
#ifdef RESUMABLE
    /* PLAN 04 §2.3: "RISC-V `riscv_cpu_do_interrupt` non-interrupt causes" */
    j       r_start
#endif
    la      t0, middle
    li      t1, (0x80200000 >> 2) | PTE_PROGRAM
    sd      t1, 8(t0)
    map     root_a, 1
#if defined(HYPER) && defined(SPLIT)
    map     root_b, 0
#else
    map     root_b, 1
#endif
#ifdef KERNEL_M
    satp_of t0, root_a
    csrw    satp, t0
    sfence.vma
    j       k_start
#else
    la      t0, fw_trap
    csrw    mtvec, t0
    la      t0, fw_tp
    csrw    mscratch, t0
#ifdef HYPER
    li      t0, (1 << CAUSE_BREAK) | (1 << CAUSE_UCALL) | (1 << 10)
    la      t2, hs_start
#else
    li      t0, (1 << CAUSE_BREAK) | (1 << CAUSE_UCALL)
    la      t2, k_start
#endif
    csrw    medeleg, t0
    csrw    mepc, t2
    li      t0, 3 << 11
    csrc    mstatus, t0
    li      t0, 1 << 11
    csrs    mstatus, t0
    mret

/* The firmware: on a stack of its own by the swap of tp with its scratch register, it counts the
   call and goes on after it. */
    .balign 4
fw_trap:
    csrrw   tp, mscratch, tp
    sd      t0, 0(tp)
    sd      t1, 8(tp)
    count   fw_traps
    csrr    t0, mepc
    addi    t0, t0, 4
    csrw    mepc, t0
    ld      t0, 0(tp)
    ld      t1, 8(tp)
    csrrw   tp, mscratch, tp
    mret
#endif

#ifdef RESUMABLE
/* ------------------------------------------------------------------ machine mode alone */

/* mstatus.MDT is what makes the next exception a double trap: an exception sets it and mret
 * clears it, and here the program sets it.  mnstatus.NMIE lets the resumable NMI's handler take
 * one.  The exception is the instruction's own whichever of the two handlers it goes to.
 * PLAN 04 §2.3: "RISC-V `riscv_cpu_do_interrupt` non-interrupt causes"
 */
#define MDT         (1 << 42)
#define MNSTATUS    0x744
#define MNEPC       0x741
#define MNRET       .word 0x70200073

    .text
r_start:
    la      t0, r_trap
    csrw    mtvec, t0
    li      t0, 1 << 3
    csrs    MNSTATUS, t0
    li      t0, MDT
    csrc    mstatus, t0
    START_SEQ
    j       r_level
r_level:
    nop
    .word   0
r_between:
    li      t0, MDT
    csrs    mstatus, t0
    nop
    .word   0
r_after:
    say
    digit   breaks
    digit   fw_traps
    newline
r_end:
    END_SEQ
    j       1f
1:  power_off

    .balign 4
r_trap:
    count   breaks
    csrr    t0, mepc
    addi    t0, t0, 4
    csrw    mepc, t0
    mret

    /* where the machine's resumable NMI goes */
    .balign 4
r_again:
    count   fw_traps
    csrr    t0, MNEPC
    addi    t0, t0, 4
    csrw    MNEPC, t0
    MNRET
#endif

#ifndef HYPER
/* ------------------------------------------------------------------ the kernel */

/* A kernel with one stack (ONESTACK) does every thread's work on it: a thread's frame is kept
   in the thread's own memory while another runs, and copied to the stack in the other's place.
   Such a kernel loads the stack pointer nowhere to go from one thread to the next. */
    .macro frame_copy from, to
    li      t2, FRAME
1:  addi    t2, t2, -8
    add     t3, \from, t2
    ld      t4, 0(t3)
    add     t3, \to, t2
    sd      t4, 0(t3)
    bnez    t2, 1b
    .endm

#ifdef ONESTACK
#define STACK_B     stack_a
#else
#define STACK_B     stack_b
#endif

    .macro thread_of tcb, stack, root, entry, sp, tls
    la      s0, \tcb
    la      s1, \stack
    sd      s1, T_KSP(s0)
#ifdef ONESTACK
    addi    s1, s0, T_SAVE
#else
    addi    s1, s1, -FRAME
#endif
    sd      s1, T_FRAME(s0)
    satp_of s2, \root
    sd      s2, T_SATP(s0)
    la      s2, \entry
    sd      s2, F_PC(s1)
    li      s2, \sp
    sd      s2, 2 * 8(s1)
    li      s2, \tls
    sd      s2, 4 * 8(s1)
    .endm

    .text
k_start:
    la      t0, k_trap
    csrw    TVEC, t0
    csrw    SCRATCH, zero
    thread_of thread_b, STACK_B, root_b, prog_b, 0x40290000, B_TLS
    /* The first has no thread-local storage: its tp is 0. */
    thread_of thread_a, stack_a, root_a, prog_a, 0x40280000, 0
#ifdef VIRTUAL
    csrw    hgatp, zero
    satp_of t0, root_a
    csrw    vsatp, t0
    satp_of t0, root_b
    sd      t0, thread_a + T_SATP, t1
#endif
    la      t0, thread_a
    la      t1, thread_b
    sd      t1, T_NEXT(t0)
    sd      t0, T_NEXT(t1)
    ld      t1, T_SATP(t0)
    csrw    satp, t1
    sfence.vma
    mv      KP, t0
#ifdef ONESTACK
    ld      sp, T_KSP(KP)
    addi    sp, sp, -FRAME
    j       k_switched
#else
    ld      sp, T_FRAME(KP)
    j       k_exit
#endif

/* The scratch register holds the thread's pointer while the program runs and 0 while the kernel
   does: the swap leaves KP 0 in a trap taken in the kernel, which takes its own back. */
    .balign 4
k_trap:
    csrrw   KP, SCRATCH, KP
    bnez    KP, 1f
    csrr    KP, SCRATCH
    sd      sp, T_KSP(KP)
#ifdef REBORN
    /* The stack of a trap the kernel takes itself is checked with the stack pointer, which is
       loaded again behind the check. */
    sd      sp, T_SP(KP)
    srli    sp, sp, 31
    addi    sp, sp, -1
    bnez    sp, k_off                   /* a stack outside the machine's memory */
    j       2f
#endif
1:  sd      sp, T_SP(KP)
2:  ld      sp, T_KSP(KP)
    addi    sp, sp, -FRAME
    .irp    n, 1,3,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    sd      x\n, 8 * \n(sp)
    .endr
    ld      t0, T_SP(KP)
    sd      t0, 2 * 8(sp)
    csrr    t0, SCRATCH
    sd      t0, KP_SLOT * 8(sp)
    csrw    SCRATCH, zero
    csrr    t0, STATUS
    sd      t0, F_STATUS(sp)
    csrr    t0, EPC
    addi    t0, t0, 4
    sd      t0, F_PC(sp)
    csrr    t0, CAUSE
    li      t1, CAUSE_BREAK
    beq     t0, t1, k_broke
    li      t1, CAUSE_UCALL
    bne     t0, t1, k_off               /* no trap this guest means to take */
    li      t1, CALL_YIELD
    beq     a7, t1, k_yield
    li      t1, CALL_MOVE
    beq     a7, t1, k_move
    li      t1, CALL_FIRM
    beq     a7, t1, k_firm
    li      t1, CALL_REPORT
    beq     a7, t1, k_report
#ifdef REBORN
    li      t1, CALL_REBORN
    beq     a7, t1, k_reborn
#endif
k_off:
    power_off

/* The trap the kernel took goes on at the fixup, as a fault in a copy from the program does;
   the one a thread takes on the stack it was given goes on behind itself. */
k_broke:
    count   breaks
#ifdef REBORN
    ld      t0, F_PC(sp)
    la      t1, k_went_on
    beq     t0, t1, k_exit
#endif
    la      t0, k_fixed
    sd      t0, F_PC(sp)
    j       k_exit

/* The other thread runs: KP names it from k_switched on. */
k_yield:
    count   yields
#ifdef CALLS
    jal     ra, k_switch
k_back:
    j       k_exit
k_switch:
    addi    sp, sp, -16
    sd      ra, 0(sp)
#ifdef REBORN
    /* Once, the thread on the stack of one that ended: the stack pointer is where that one was
       left. */
    ld      t0, T_FRESH(KP)
    beqz    t0, k_went_on
    sd      zero, T_FRESH(KP)
k_stale:
#ifdef UNWOUND
    /* A frame below, and the stack pointer back from the register that kept it. */
    mv      t0, sp
    addi    sp, sp, -32
    mv      sp, t0
#else
    ebreak
#endif
k_went_on:
#endif
    li      t0, 1
    sd      t0, T_WAITS(KP)
#else
k_switch:
#endif
#ifdef ONESTACK
    addi    t1, KP, T_SAVE
    frame_copy sp, t1
#else
    sd      sp, T_FRAME(KP)
#endif
    ld      t0, T_NEXT(KP)
#ifdef SPLIT
    ld      t1, T_SATP(t0)
    csrw    satp, t1
    sfence.vma
#endif
    mv      KP, t0
k_switched:
#ifdef ONESTACK
    addi    t1, KP, T_SAVE
    frame_copy t1, sp
#else
    ld      sp, T_FRAME(KP)
#endif
#ifdef CALLS
    ld      t0, T_WAITS(KP)
    beqz    t0, k_exit                  /* it never waited: it begins, and nothing returns */
    ld      ra, 0(sp)
    addi    sp, sp, 16
    ret
#else
    j       k_exit
#endif

/* The program goes on elsewhere and on another stack, as a signal's delivery has it, once the
   kernel has taken a trap of its own. */
k_move:
    la      t0, prog_moved
    sd      t0, F_PC(sp)
    li      t0, 0x402a0000
    sd      t0, 2 * 8(sp)
k_nested:
    ebreak
    j       k_off
k_fixed:
    j       k_exit

k_firm:
    ecall
    j       k_exit

#ifdef REBORN
/* The second thread ends where it waits, and its block and its stack are a third's, which has
   a trap to take in the kernel. */
k_reborn:
    thread_of thread_b, STACK_B, root_b, prog_c, 0x402b0000, C_TLS
    sd      zero, T_WAITS(s0)
    li      t0, 1
    sd      t0, T_FRESH(s0)
    j       k_exit
#endif

/* The report is written on the stack aside: the load back is to the stack pointer the first
   load left. */
k_report:
    la      t0, aside
    sd      sp, 0(t0)
    la      t1, stack_i
    sd      t1, 8(t0)
    ld      sp, 8(t0)
k_aside:
    say
    digit   yields
    digit   breaks
    digit   fw_traps
    newline
    la      t0, aside
    ld      sp, 0(t0)
k_returned:
    j       k_exit

/* On the way to the program the pointer goes to the scratch register and KP takes the
   program's. */
k_exit:
    ld      t0, F_STATUS(sp)
    li      t1, FROM_KERNEL
    and     t1, t0, t1
    bnez    t1, 1f
    addi    t1, sp, FRAME
    sd      t1, T_KSP(KP)
    csrw    SCRATCH, KP
#ifdef VIRTUAL
    li      t1, 1 << 7                  /* hstatus.SPV: to the virtual machine */
    csrs    hstatus, t1
#endif
1:  csrw    STATUS, t0
    ld      t0, F_PC(sp)
    csrw    EPC, t0
    .irp    n, 1,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31
    ld      x\n, 8 * \n(sp)
    .endr
    ld      sp, 2 * 8(sp)
    TRAP_RET

/* ------------------------------------------------------------------ the kernels' program */

    .section .program, "ax"
prog_a:
    START_SEQ
    li      s0, ROUNDS
    j       1f
1:  li      a7, CALL_YIELD
a_yield:
    ecall
#ifndef KERNEL_M
    li      a7, CALL_FIRM
a_firm:
    ecall
#endif
    addi    s0, s0, -1
    bnez    s0, 1b
#ifdef REBORN
    li      a7, CALL_REBORN
a_reborn:
    ecall
#endif
    li      a7, CALL_MOVE
a_move:
    ecall
    ebreak
prog_moved:
    li      a7, CALL_YIELD
a_moved:
    ecall
    li      a7, CALL_REPORT
a_report:
    ecall
a_end:
    END_SEQ
    j       1f
1:  li      a7, CALL_OFF
    ecall

prog_b:
    li      a7, CALL_YIELD
b_yield:
    ecall
    j       prog_b

#ifdef REBORN
prog_c:
    li      a7, CALL_YIELD
c_yield:
    ecall
    j       prog_c
#endif

#else
/* ------------------------------------------------------------------ the hypervisor */

    .text
hs_start:
    satp_of t0, root_b
    csrw    satp, t0
    sfence.vma
    satp_of t0, root_a
    csrw    vsatp, t0
    csrw    hgatp, zero
    hfence.gvma
    li      t0, 1 << CAUSE_UCALL
    csrw    hedeleg, t0
    la      t0, hs_trap
    csrw    stvec, t0
    la      t0, vs_trap
    csrw    vstvec, t0
    li      t0, 1 << 7                  /* hstatus.SPV: sret enters the virtual machine */
    csrs    hstatus, t0
    li      t0, 1 << 8
    csrc    sstatus, t0
    la      t0, prog_v
    csrw    sepc, t0
    li      sp, 0x40280000
    sret

    .balign 4
hs_trap:
    count   hs_traps
    csrr    t0, sepc
    addi    t0, t0, 4
    csrw    sepc, t0
    li      t0, CALL_REPORT
    beq     a7, t0, hs_report
    li      t0, CALL_OFF
    beq     a7, t0, hs_off
    sret
hs_report:
    say
    digit   vs_traps
    digit   hs_traps
    digit   fw_traps
    newline
    sret
hs_off:
    power_off

/* The virtual machine's supervisor calls the hypervisor, then meets an encoding that is no
   instruction, which the machine keeps for its firmware. */
    .balign 4
vs_trap:
    count   vs_traps
vs_call:
    ecall
    .word   0
vs_after:
    csrr    t0, sepc
    addi    t0, t0, 4
    csrw    sepc, t0
    sret

    .section .program, "ax"
prog_v:
    START_SEQ
    li      s0, ROUNDS
    li      a7, CALL_YIELD
    j       1f
1:
v_call:
    ecall
v_break:
    ebreak
    addi    s0, s0, -1
    bnez    s0, 1b
    li      a7, CALL_REPORT
v_report:
    ecall
v_end:
    END_SEQ
    j       1f
1:  li      a7, CALL_OFF
    ecall
#endif

/* ------------------------------------------------------------------ data */

    .bss
    .balign 4096
root_a:     .skip 4096
root_b:     .skip 4096
middle:     .skip 4096
            .skip 4096
stack_a:
            .skip 4096
stack_b:
            .skip 4096
stack_i:
aside:      .skip 16                    /* the stack pointer left, and the stack aside */
thread_a:   .skip T_SAVE + FRAME
thread_b:   .skip T_SAVE + FRAME
fw_tp:      .skip 64
yields:     .skip 8
breaks:     .skip 8
fw_traps:   .skip 8
vs_traps:   .skip 8
hs_traps:   .skip 8
