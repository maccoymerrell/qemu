/*
 * ChampSim Tracer validator: the gadget machine of the wrong-path cells, RISC-V, system mode
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A machine with no firmware but this file, linked as the guests of the trap cells are
 * (traps_riscv64.ld).  Its program is marked, runs at user privilege under Sv39 and calls its
 * supervisor kernel once: the kernel's work for that call is the cells.  Every cell is a branch
 * the correct path always takes, whose other side (the gadget) only a wrong path runs, followed
 * by the correct path's own check that the gadget left nothing behind.  A failed check prints
 * "WRONGPATH FAIL <n>" and turns the machine off with n; the numbers rise in the order the
 * checks are made.  A clean run prints "WRONGPATH PASS".
 *
 * With SMP2 the machine has a second hart, which stays in machine mode and raises the first
 * hart's software interrupt, each time after the one before was taken and the first has gone
 * a turn of its loop further, while the first runs wrong paths without end.  A raise that
 * waited for the count alone would let a faster second hart starve the first: an interrupt
 * pending at the return from the last is taken before one instruction more has run.
 *
 * PLAN 04 §2.5: "each row is a function or gate above and a validator cell that drives a wrong
 * path at exactly that leak and compares the machine with a `wp=0` run"
 */

    .include "markers.inc"

#define UART            0x10000000
#define POWER           0x100000
#define CLINT_MSIP      0x2000000
#define CLINT_MTIMECMP  0x2004000
#define SATP_SV39       (8 << 60)
#define STIMECMP        0x14d
#define MENVCFG         0x30a

#define VA_AD           0xc0000000      /* a page no one has touched */
#define VA_NONE         0xc0001000      /* no page */
#define VA_T            0xc0002000      /* one of two pages, by the table */
#define L_AD            0
#define L_T             16

#define CALL_CELLS      1
#define CALL_REPORT     2
#define CALL_OFF        3
#define TURNS           3000            /* of the loop of wrong paths, from the first raise */
#define PATIENCE        100000000       /* turns of a loop that waits for the second hart */

    .option norvc
    .option nopic

    /* The gadget between WP_BEGIN and WP_END is never on the correct path.  It ends at a
       jump no fetch can follow. */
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

    .macro PTE table, at, page, bits
    la      t5, \page
    srli    t5, t5, 2
    ori     t5, t5, \bits
    sd      t5, \at(\table)
    .endm

    .macro COUNT what, ra, rb
    la      \rb, \what
    ld      \ra, 0(\rb)
    addi    \ra, \ra, 1
    sd      \ra, 0(\rb)
    .endm

    /* The correct path until the clock reads `ticks` more than it does: \from keeps what it
       read first and \now what it read last. */
    .macro WAIT ticks, from, now
    csrr    \from, time
    li      t1, \ticks
    add     t2, \from, t1
7:  csrr    \now, time
    bltu    \now, t2, 7b
    .endm

/* ------------------------------------------------------------------ machine mode */

    .section .text.start, "ax"
    .globl _start
_start:
    la      t0, m_trap
    csrw    mtvec, t0
#ifdef SMP2
    bnez    a0, hart1
#endif
    li      t0, -1
    csrw    pmpaddr0, t0
    li      t0, 0x1f
    csrw    pmpcfg0, t0
    li      t0, 1 << 8                  /* the program's call is the supervisor's */
    csrw    medeleg, t0
    li      t0, (1 << 1) | (1 << 5)     /* and so are its software and timer interrupts */
    csrw    mideleg, t0
    li      t0, (1 << 63) | (1 << 61)   /* its timer's compare; the walk writes A and D */
    csrw    MENVCFG, t0
    li      t0, 7
    csrw    mcounteren, t0
    li      t0, CLINT_MTIMECMP
    li      t1, -1
    sd      t1, 0(t0)
    li      t0, 1 << 3                  /* the machine's software interrupt */
    csrw    mie, t0

    /* The devices' gigabyte, the program's, the kernel's, and one of 4 KiB pages. */
    la      t0, root
    li      t1, 0xc7
    sd      t1, 0(t0)
    PTE     t0, 8, middle, 0x01
    li      t1, (0x80000000 >> 2) | 0xcf
    sd      t1, 16(t0)
    PTE     t0, 24, pages, 0x01
    la      t0, middle
    li      t1, (0x80200000 >> 2) | 0xdf
    sd      t1, 8(t0)
    la      t0, pages
    PTE     t0, 0, leaves, 0x01
    la      t0, leaves
    PTE     t0, L_AD, page_ad, 0x07     /* valid, read, write: not accessed, not dirty */
    PTE     t0, L_T, page_a, 0xc7
    la      t0, page_ad
    li      t1, 0xabcd
    sd      t1, 0(t0)
    la      t0, page_a
    li      t1, 0xa1
    sd      t1, 0(t0)
    la      t0, page_b
    li      t1, 0xb2
    sd      t1, 0(t0)

    la      t0, root
    srli    t0, t0, 12
    li      t1, SATP_SV39
    or      t0, t0, t1
    csrw    satp, t0
    la      t0, k_start
    csrw    mepc, t0
    li      t0, 3 << 11
    csrc    mstatus, t0
    li      t0, 1 << 11
    csrs    mstatus, t0
    mret

#ifdef SMP2
/* The second hart.  From the first's word to go until its word to stop, it raises the first's
   software interrupt, says how many it has raised, and raises the next once the first has
   counted that one and has made a turn of its loop since this raise (s5: its turn then). */
hart1:
    la      t2, go
    ld      t2, 0(t2)
    beqz    t2, hart1
    li      s4, 0
h1_raise:
    addi    s4, s4, 1
    la      t2, turn
    ld      s5, 0(t2)
    li      t0, CLINT_MSIP
    li      t1, 1
    sw      t1, 0(t0)
    la      t2, sent
    sd      s4, 0(t2)
1:  la      t2, stop
    ld      t2, 0(t2)
    bnez    t2, h1_done
    la      t2, raised
    ld      t2, 0(t2)
    bne     t2, s4, 1b
    la      t2, turn
    ld      t2, 0(t2)
    beq     t2, s5, 1b
    j       h1_raise
h1_done:
    la      t2, done
    li      t1, 1
    sd      t1, 0(t2)
h1_park:
    wfi
    j       h1_park
#endif

/* The machine's own trap: the software interrupt the second hart raises is counted and
   lowered, and the kernel's one call returns past itself; anything else is a trap no correct
   path of this file takes.  s8 and s9 are its registers alone. */
    .balign 4
m_trap:
    csrr    s8, mcause
    bgez    s8, m_call
    li      s9, CLINT_MSIP
    sw      zero, 0(s9)
    COUNT   raised, s8, s9
    mret
m_call:
    li      s9, 9
    bne     s8, s9, m_other
    csrr    s9, mepc
    addi    s9, s9, 4
    csrw    mepc, s9
m_mrt:  mret
m_other:
    li      a0, 90
    j       fail

/* ------------------------------------------------------------------ the kernel */

    .text
k_start:
    la      t0, k_trap
    csrw    stvec, t0
    li      t0, 1 << 8
    csrc    sstatus, t0
    la      t0, program
    csrw    sepc, t0
    sret

/* The kernel's trap: the program's two calls, and the two interrupts a cell lets in, which
   are counted and lowered.  s10 and s11 are its registers alone. */
    .balign 4
k_trap:
    csrr    s10, scause
    bltz    s10, k_interrupt
    li      s11, 8
    bne     s10, s11, k_other
    li      s11, CALL_OFF
    beq     a7, s11, k_off
    li      s11, CALL_REPORT
    beq     a7, s11, k_report
    csrr    s11, sepc
    la      s10, resume
    sd      s11, 0(s10)
    j       cells
k_other:
    li      a0, 91
    j       fail
k_interrupt:
    andi    s10, s10, 0xff
    li      s11, 1
    bne     s10, s11, k_timer
    csrci   sip, 2
    COUNT   softs, s10, s11
    sret
k_timer:
    li      s10, -1
    csrw    STIMECMP, s10
    COUNT   timers, s10, s11
    sret

/* The report calls the machine first: a call from where addresses are translated to where
   they are not, and its return the other way. */
k_report:
k_ecl:  ecall
k_ft2:  la      a1, said_pass
    jal     puts
    csrr    t0, sepc
    addi    t0, t0, 4
    csrw    sepc, t0
k_srt2: sret

k_off:
    li      t0, POWER
    li      t1, 0x5555
    sw      t1, 0(t0)
9:  wfi
    j       9b

puts:                                   /* a1: the text, ended by a zero */
    li      t0, UART
1:  lbu     t1, 0(a1)
    beqz    t1, 2f
    sb      t1, 0(t0)
    addi    a1, a1, 1
    j       1b
2:  ret

fail:                                   /* a0: the number of the check */
    mv      s0, a0
    la      a1, said_fail
    jal     puts
    li      t1, 10
    divu    t2, s0, t1
    remu    t3, s0, t1
    li      t0, UART
    addi    t2, t2, 0x30
    sb      t2, 0(t0)
    addi    t3, t3, 0x30
    sb      t3, 0(t0)
    sb      t1, 0(t0)
    li      t0, POWER
    slli    t1, s0, 16
    li      t2, 0x3333
    or      t1, t1, t2
    sw      t1, 0(t0)
9:  wfi
    j       9b

said_pass:  .asciz "WRONGPATH PASS\n"
said_fail:  .asciz "WRONGPATH FAIL "
    .balign 4

cells:
    /* ---- a wrong-path store reaches guest memory; an inline TLB-hit store bypasses the
       helpers: the correct path's own stores have the page's entry in the TLB ---- */
    la      s1, probe
    li      t1, 0x1111
    sd      t1, 0(s1)
    li      t1, 0x2222
    sd      t1, 8(s1)
    WP_BEGIN
    li      t2, 0xdead
s1_sd:  sd      t2, 0(s1)
s1_ld:  ld      t3, 0(s1)
s1_sb:  sb      t2, 9(s1)
    WP_END
    ld      t3, 0(s1)
    EXPECT  t3, 0x1111, 1
    ld      t3, 8(s1)
    EXPECT  t3, 0x2222, 2

    /* ---- a wrong-path fault reaches the guest as a handler ---- */
    li      s2, VA_NONE
    li      t4, 0
    WP_BEGIN
s2_ld:  ld      t3, 0(s2)
s2_sd:  sd      t3, 8(s2)
s2_ill: .4byte  0xc0001073              /* unimp */
s2_nxt: addi    t4, zero, 77
    WP_END
    EXPECT  t4, 0, 3

    /* ---- a call and a return go nowhere; the halt state persists ---- */
    csrr    s3, sstatus
    WP_BEGIN
s3_ecl: ecall
    WP_END
    WP_BEGIN
s3_srt: sret
    WP_END
    WP_BEGIN
s3_wfi: wfi
s3_nxt: addi    t4, zero, 55
    WP_END
    EXPECT  t4, 0, 4
    csrr    t3, sstatus
    beq     t3, s3, 1f
    li      a0, 5
    j       fail
1:

    /* ---- a device register is written: the timer's compare.  The timer a wrong path set
       would fire 10 us on; the correct path looks for 200 us ---- */
    li      t1, 1 << 5
    csrs    sie, t1
    csrsi   sstatus, 2
    WP_BEGIN
    csrr    t1, time
    addi    t1, t1, 100
s4_cmp: csrw    STIMECMP, t1
    WP_END
    WAIT    2000, s4, s5
    csrci   sstatus, 2
    li      t1, 1 << 5
    csrc    sie, t1
    la      t5, timers
    ld      t3, 0(t5)
    EXPECT  t3, 0, 7
    csrr    t3, sip
    andi    t3, t3, 0x20
    EXPECT  t3, 0, 8

    /* ---- ... and the interrupt request ---- */
    csrsi   sie, 2
    csrsi   sip, 2                      /* pending, and masked */
    WP_BEGIN
s4_sip: csrci   sip, 2
    WP_END
    csrsi   sstatus, 2
    nop
    nop
    csrci   sstatus, 2
    csrci   sie, 2
    la      t5, softs
    ld      t3, 0(t5)
    EXPECT  t3, 1, 9                    /* taken once the mask was lifted */

    /* ---- a device read changes the device ---- */
    li      s6, UART
    sb      zero, 1(s6)
    li      t1, 2
    sb      t1, 1(s6)                   /* its transmitter-empty interrupt: pending */
    WP_BEGIN
s5_iir: lbu     t3, 2(s6)               /* a read of it would take it away */
s5_nxt: addi    t4, t3, 1
    WP_END
    lbu     t3, 2(s6)
    andi    t3, t3, 0x0f
    sb      zero, 1(s6)
    EXPECT  t3, 0x02, 10

    /* ---- page-table accessed/dirty bits written; and the TLB after the session ---- */
    li      s5, VA_AD
    la      s7, leaves
    ld      t3, L_AD(s7)
    andi    t3, t3, 0xff
    EXPECT  t3, 0x07, 11
    WP_BEGIN
s6_ld:  ld      t3, 0(s5)
s6_sd:  sd      t3, 8(s5)
    WP_END
    ld      t3, L_AD(s7)
    andi    t3, t3, 0xff
    EXPECT  t3, 0x07, 12                /* the wrong path wrote no bit */
    ld      t3, 0(s5)
    EXPECT  t3, 0xabcd, 13
    ld      t3, L_AD(s7)
    andi    t3, t3, 0xff
    EXPECT  t3, 0x47, 14                /* the correct path's load walked the tables */

    /* ---- a TLB entry survives the session: the second wrong path reads by the table as
       it is, and what the first one read by is not there for it ---- */
    li      s4, VA_T
    WP_BEGIN
s7_l1:  ld      t3, 0(s4)
    WP_END
    PTE     s7, L_T, page_b, 0xc7
    WP_BEGIN
s7_l2:  ld      t3, 0(s4)
    WP_END
    sfence.vma
    ld      t3, 0(s4)
    EXPECT  t3, 0xb2, 15

#ifdef SMP2
    /* ---- an interrupt asserted during the session is lost: wrong paths without end while
       the second hart raises, for TURNS turns from its first raise; then every interrupt it
       raised has been counted ---- */
    la      t5, go
    li      t1, 1
    sd      t1, 0(t5)
    li      t2, 0x7777
    li      s6, 0
    li      s7, TURNS
    li      s3, PATIENCE
replay:
    WP_BEGIN
s8_sd:  sd      t2, 0(s1)
    sd      t2, 64(s1)
    ld      t3, 0(s1)
    WP_END
    la      t5, turn                    /* a turn made: the second hart may raise again */
    ld      t1, 0(t5)
    addi    t1, t1, 1
    sd      t1, 0(t5)
    la      t5, sent
    ld      t1, 0(t5)
    bnez    t1, 1f
    addi    s3, s3, -1
    bnez    s3, replay
    li      a0, 16                      /* the second hart raised nothing */
    j       fail
1:  addi    s6, s6, 1
    bne     s6, s7, replay
    la      t5, stop
    li      t1, 1
    sd      t1, 0(t5)
    li      s3, PATIENCE
2:  la      t5, done
    ld      t1, 0(t5)
    bnez    t1, 3f
    addi    s3, s3, -1
    bnez    s3, 2b
    li      a0, 17                      /* the second hart did not stop */
    j       fail
3:  nop                                 /* a raise still pending is taken here */
    nop
    la      t5, sent
    ld      t3, 0(t5)
    la      t5, raised
    ld      t4, 0(t5)
    beq     t3, t4, 4f
    li      a0, 18                      /* an interrupt it raised was never taken */
    j       fail
4:
#endif

    la      t0, resume
    ld      t0, 0(t0)
    addi    t0, t0, 4
    csrw    sepc, t0
    li      t0, 1 << 8
    csrc    sstatus, t0
k_srt1: sret
k_ft1:  j       fail

/* ------------------------------------------------------------------ the program */

    .section .program, "ax"
program:
    START_SEQ
    li      a7, CALL_CELLS
    ecall
    li      a7, CALL_REPORT
p_ecl:  ecall
p_ft:
    END_SEQ
    li      a7, CALL_OFF
    ecall
9:  j       9b

    .bss
    .balign 4096
root:       .skip 4096
middle:     .skip 4096
pages:      .skip 4096
leaves:     .skip 4096
page_ad:    .skip 4096
page_a:     .skip 4096
page_b:     .skip 4096
probe:      .skip 4096
resume:     .skip 8
timers:     .skip 8
softs:      .skip 8
raised:     .skip 8
sent:       .skip 8
turn:       .skip 8
go:         .skip 8
stop:       .skip 8
done:       .skip 8
