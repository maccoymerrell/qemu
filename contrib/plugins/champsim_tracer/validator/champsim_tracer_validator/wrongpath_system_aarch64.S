/*
 * ChampSim Tracer validator: the gadget machine of the wrong-path cells, AArch64, system mode
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A machine with no firmware but this file (wrongpath_system_aarch64.ld).  Its program is
 * marked, runs at EL0 under a 39-bit translation and calls its kernel at EL1 once: the
 * kernel's work for that call is the cells.  Every cell is a branch the correct path always
 * takes, whose other side (the gadget) only a wrong path runs, followed by the correct path's
 * own check that the gadget left nothing behind.  A failed check prints "WRONGPATH FAIL <n>"
 * and leaves the emulator with n; the numbers rise in the order the checks are made.  A clean
 * run prints "WRONGPATH PASS".
 *
 * With GICV3 the interrupt controller's CPU interface is system registers and the machine has
 * allocation tags.  With SMP2 the machine has a second core, which stays at EL1 with
 * translation off and raises a software-generated interrupt at the first, each time after the
 * one before was taken and the first has gone a turn of its loop further, while the first runs
 * wrong paths without end.  A raise that waited for the count alone would let a faster second
 * core starve the first: an interrupt pending at the return from the last is taken before one
 * instruction more has run.  With EL2 the machine starts at a hypervisor's level, which keeps
 * a translation of its own, gives the kernel the virtual interrupt and answers the kernel's
 * calls: the cells are the hypervisor's register's alone.
 *
 * PLAN 04 §2.5: "each row is a function or gate above and a validator cell that drives a wrong
 * path at exactly that leak and compares the machine with a `wp=0` run"
 */

    .include "markers.inc"

    .equ UART,          0x09000000
    .equ GICD,          0x08000000
    .equ GICC,          0x08010000      /* the CPU interface of a GICv2 */
    .equ GICR,          0x080a0000      /* the first core's redistributor of a GICv3 */
    .equ GICR_SGI,      0x080b0000

    .equ HCR,           0x80000010      /* a 64-bit level below, given the virtual interrupt */
    .equ HCR_AMO,       0x20
    .equ HCR_VI,        0x80
    .equ HCR_VSE,       0x100
    .equ CALL_LINE,     1               /* the kernel's calls of the hypervisor */
    .equ CALL_ERROR,    2

    .equ VA_AD,        0x80000000      /* a page no one has touched */
    .equ VA_NONE,       0x80001000      /* no page */
    .equ VA_T,          0x80002000      /* one of two pages, by the table */
    .equ VA_TAG,        0x80003000      /* a page with allocation tags */
    .equ L_AD,          0
    .equ L_T,           16
    .equ L_TAG,         24

    .equ PG_BITS,       0x0060000000000703  /* a page of the kernel's, accessed */
    .equ AD_BITS,       0x0068000000000383  /* read-only until dirtied, not accessed */
    .equ TAG_BITS,      0x006000000000070b  /* the kernel's, tagged normal memory */

    .equ CALL_CELLS,    1
    .equ CALL_REPORT,   2
    .equ CALL_OFF,      3
    .equ TURNS,         1000            /* of the loop of wrong paths, from the first raise */
    .equ PATIENCE,      100000000       /* turns of a loop that waits for the second core */

    .equ SGI,           1
    .equ IRQ_PMU,       23
    .equ IRQ_TIMER,     27
    .equ ENABLED,       (1 << SGI) | (1 << IRQ_PMU) | (1 << IRQ_TIMER) | (1 << IRQ_BACKSTOP)
    .equ IRQ_BACKSTOP,  30              /* the physical timer's: it ends a wait, taken never */
    .equ SOON,          3000            /* parts of a second: a third of a millisecond */
    .equ LONG,          20              /* a twentieth of a second */

    .arch   armv8.8-a+memtag

    /* The gadget between WP_BEGIN and WP_END is never on the correct path.  It ends at a
       jump no fetch can follow. */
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

    .macro PTE table, at, page, bits
    ldr     x5, =\page
    ldr     x6, =\bits
    orr     x5, x5, x6
    str     x5, [\table, #\at]
    .endm

    .macro COUNT what, ra, rb
    ldr     \rb, =\what
    ldr     \ra, [\rb]
    add     \ra, \ra, #1
    str     \ra, [\rb]
    .endm

    /* The timer set to fire the `part` of a second on, its interrupt not masked at the timer;
       x2 is left the ticks of the counter that is. */
    .macro ARM part
    mrs     x2, cntfrq_el0
    mov     x1, #\part
    udiv    x2, x2, x1
    mrs     x1, cntvct_el0
    add     x1, x1, x2
    msr     cntv_cval_el0, x1
    mov     x1, #1
    msr     cntv_ctl_el0, x1
    .endm

    /* The correct path waits, its interrupts masked, until one is pending: the timer's, or
       after LONG the physical timer's, which is then turned off and its line falls with it.
       A wait is by no loop on the counter: the emulator runs a timer on another thread, which
       a loop would have wait in its turn. */
    .macro SLEEP
    mrs     x2, cntfrq_el0
    mov     x1, #LONG
    udiv    x2, x2, x1
    mrs     x1, cntpct_el0
    add     x1, x1, x2
    msr     cntp_cval_el0, x1
    mov     x1, #1
    msr     cntp_ctl_el0, x1
    wfi
    msr     cntp_ctl_el0, xzr
    .endm

    /* The correct path with its interrupts let in for two instructions. */
    .macro WINDOW
    msr     daifclr, #2
    nop
    nop
    msr     daifset, #2
    .endm

    /* The count `what` must be the constant. */
    .macro COUNTED what, val, id
    ldr     x5, =\what
    ldr     x3, [x5]
    EXPECT  x3, \val, \id
    .endm

/* ------------------------------------------------------------------ from reset */

    .section .text.start, "ax"
    .globl _start
_start:
#ifdef SMP2
    mrs     x0, mpidr_el1
    and     x0, x0, #0xff
    cbnz    x0, core1
#endif
#ifdef EL2
    /* The hypervisor's level: its vectors, its translation (the devices' gigabyte, this text
       and the data, each where it is), its stack; and down to the kernel's. */
    ldr     x0, =h_vectors
    msr     vbar_el2, x0
    ldr     x0, =h_root
    ldr     x1, =0x0060000000000405
    str     x1, [x0]
    ldr     x1, =h_l2
    orr     x1, x1, #3
    str     x1, [x0, #8]
    ldr     x2, =h_l2
    ldr     x1, =0x0000000040200781     /* read and executed */
    str     x1, [x2, #8]
    ldr     x1, =0x0040000040400701     /* the data */
    str     x1, [x2, #16]
    msr     ttbr0_el2, x0
    ldr     x0, =0xf000ff
    msr     mair_el2, x0
    ldr     x0, =0x80823519             /* 39 bits */
    msr     tcr_el2, x0
    ldr     x0, =0x30c51835             /* M, C, I and RES1 */
    msr     sctlr_el2, x0
    isb
    ldr     x0, =HCR
    msr     hcr_el2, x0
    ldr     x0, =hstack_top
    mov     sp, x0
    mov     x0, #0x3c5                  /* the kernel's level and stack, every interrupt masked */
    msr     spsr_el2, x0
    adr     x0, 1f
    msr     elr_el2, x0
    eret
1:
#endif
    ldr     x0, =k_vectors
    msr     vbar_el1, x0
    mov     x0, #(3 << 20)              /* no trap of a floating-point register */
    msr     cpacr_el1, x0
    ldr     x0, =0xf000ff               /* normal memory, a device, tagged normal memory */
    msr     mair_el1, x0
    ldr     x0, =0x18100803519          /* 39 bits by TTBR0 alone; the walk writes the access
                                           flag and the dirty state */
    msr     tcr_el1, x0

    /* The devices' gigabyte; the kernel's text and its data; the 4 KiB pages; the program. */
    ldr     x0, =root
    ldr     x1, =0x0060000000000405
    str     x1, [x0]
    ldr     x1, =ram_l2
    orr     x1, x1, #3
    str     x1, [x0, #8]
    ldr     x1, =pages_l2
    orr     x1, x1, #3
    str     x1, [x0, #16]
    ldr     x1, =prog_l2
    orr     x1, x1, #3
    str     x1, [x0, #24]
    ldr     x0, =ram_l2
    ldr     x1, =0x0040000040200781     /* read by the kernel alone, and executed by it */
    str     x1, [x0, #8]
    ldr     x1, =0x0060000040400701     /* the kernel's data */
    str     x1, [x0, #16]
    ldr     x0, =prog_l2
    ldr     x1, =0x00200000406007c1     /* read by every level, executed by the program */
    str     x1, [x0]
    ldr     x0, =pages_l2
    ldr     x1, =leaves
    orr     x1, x1, #3
    str     x1, [x0]
    ldr     x0, =leaves
    PTE     x0, L_AD, page_ad, AD_BITS
    PTE     x0, L_T, page_a, PG_BITS
    PTE     x0, L_TAG, page_tag, TAG_BITS

    /* Another root: the same, but for the page of two, which it has as it first was. */
    ldr     x0, =root
    ldr     x7, =root_alt
    ldr     x1, [x0]
    str     x1, [x7]
    ldr     x1, [x0, #8]
    str     x1, [x7, #8]
    ldr     x1, [x0, #24]
    str     x1, [x7, #24]
    ldr     x1, =pages_alt
    orr     x1, x1, #3
    str     x1, [x7, #16]
    ldr     x0, =pages_alt
    ldr     x1, =leaves_alt
    orr     x1, x1, #3
    str     x1, [x0]
    ldr     x0, =leaves_alt
    PTE     x0, L_T, page_a, PG_BITS
    ldr     x0, =page_ad
    ldr     x1, =0xabcd
    str     x1, [x0]
    ldr     x0, =page_a
    mov     x1, #0xa1
    str     x1, [x0]
    ldr     x0, =page_b
    mov     x1, #0xb2
    str     x1, [x0]

    ldr     x0, =root
    msr     ttbr0_el1, x0
    ldr     x0, =0xc0030d51805          /* M, C, I, nTWI, nTWE, SPAN, the tags, and RES1 */
    msr     sctlr_el1, x0
    isb
    ldr     x0, =kstack_top
    mov     sp, x0

    /* The interrupt controller: the software-generated interrupt, the performance monitors'
       and the virtual timer's, each let through to this core. */
#ifdef GICV3
    ldr     x0, =GICR
    ldr     w1, [x0, #0x14]
    bic     w1, w1, #2
    str     w1, [x0, #0x14]
1:  ldr     w1, [x0, #0x14]
    tbnz    w1, #2, 1b
    ldr     x0, =GICD
    mov     w1, #3
    str     w1, [x0]
    ldr     x0, =GICR_SGI
    mov     w1, #-1
    str     w1, [x0, #0x80]
    ldr     w1, =ENABLED
    str     w1, [x0, #0x100]
    mov     x1, #0xff
    msr     S3_0_C4_C6_0, x1            /* ICC_PMR_EL1 */
    mov     x1, #1
    msr     S3_0_C12_C12_7, x1          /* ICC_IGRPEN1_EL1 */
    isb
#else
    ldr     x0, =GICD
    mov     w1, #1
    str     w1, [x0]
    ldr     w1, =ENABLED
    str     w1, [x0, #0x100]
    ldr     x0, =GICC
    mov     w1, #0xff
    str     w1, [x0, #4]
    mov     w1, #1
    str     w1, [x0]
#endif
    mrs     x0, pmcr_el0
    orr     x0, x0, #1
    msr     pmcr_el0, x0
    msr     oslar_el1, xzr              /* the breakpoints and watchpoints are let work */
    mov     x0, #(1 << 15)
    msr     mdscr_el1, x0

#ifdef SMP2
    ldr     x0, =0xc4000003             /* the firmware interface: this core on */
    mov     x1, #1
    ldr     x2, =_start
    mov     x3, #0
    hvc     #0
#endif

    ldr     x0, =program
    msr     elr_el1, x0
    mov     x0, #0x3c0                  /* EL0, every interrupt masked */
    msr     spsr_el1, x0
    ldr     x0, =ustack_top
    msr     sp_el0, x0
    eret

#ifdef SMP2
/* The second core.  From the first's word to go until its word to stop, it raises the first's
   software-generated interrupt, says how many it has raised, and raises the next once the
   first has counted that one and has made a turn of its loop since this raise (x13: its turn
   then). */
core1:
    ldr     x9, =go
    ldr     x10, [x9]
    cbz     x10, core1
    mov     x11, #0
c1_raise:
    add     x11, x11, #1
    ldr     x9, =turn
    ldr     x13, [x9]
    ldr     x9, =GICD
    ldr     w10, =((1 << 16) | SGI)
    str     w10, [x9, #0xf00]
    ldr     x9, =sent
    str     x11, [x9]
1:  ldr     x9, =stop
    ldr     x10, [x9]
    cbnz    x10, c1_done
    ldr     x9, =softs
    ldr     x10, [x9]
    ldr     x9, =base
    ldr     x12, [x9]
    sub     x10, x10, x12
    cmp     x10, x11
    b.ne    1b
    ldr     x9, =turn
    ldr     x10, [x9]
    cmp     x10, x13
    b.eq    1b
    b       c1_raise
c1_done:
    ldr     x9, =done
    mov     x10, #1
    str     x10, [x9]
c1_park:
    wfi
    b       c1_park
#endif
    .ltorg

/* ------------------------------------------------------------------ the kernel */

    .text
    .balign 2048
k_vectors:
    .skip   0x200
s3_vec:                                 /* a synchronous exception of the kernel's own: no
                                           correct path of this file takes one */
    b       k_own
    .balign 0x80
    b       k_irq
    .balign 0x80
    b       k_own                       /* an FIQ: there is none */
    .balign 0x80
    b       k_error
    .balign 0x80
    b       k_el0
    .balign 0x80
    b       k_irq
    .balign 0x200

k_own:
    mov     x0, #90
    b       fail

/* The error a hypervisor leaves pending for the kernel, counted. */
k_error:
    COUNT   errors, x24, x25
    eret

/* The program's calls.  x24 to x27 are the kernel's trap registers alone. */
k_el0:
    mrs     x24, esr_el1
    lsr     x24, x24, #26
    cmp     x24, #0x30
    b.eq    k_break
    cmp     x24, #0x34
    b.eq    k_watch
    cmp     x24, #0x15
    b.ne    k_other
    cmp     x8, #CALL_OFF
    b.eq    k_off
    cmp     x8, #CALL_REPORT
    b.eq    k_report
    mrs     x24, elr_el1
    ldr     x25, =resume
    str     x24, [x25]
    mrs     x24, spsr_el1
    str     x24, [x25, #8]
    b       cells
k_other:
    mov     x0, #91
    b       fail

/* The program's breakpoint and its watchpoint: each is counted and turned off, and the
   instruction it stopped is run again. */
k_break:
    msr     dbgbcr0_el1, xzr
    COUNT   bps, x24, x25
    eret
k_watch:
    msr     dbgwcr0_el1, xzr
    COUNT   wps, x24, x25
    eret

k_report:
#ifndef EL2
    COUNTED bps, 1, 35
    COUNTED wps, 1, 36
#endif
    ldr     x1, =said_pass
    bl      puts
    eret

k_off:
    mov     x0, #0
    b       off

#ifdef EL2
/* ------------------------------------------------------------------ the hypervisor */

    .balign 2048
h_vectors:
    .rept   8
    b       h_own
    .balign 0x80
    .endr
    b       h_call                      /* a synchronous exception of a 64-bit level below */
    .balign 0x80
    .rept   7
    b       h_own
    .balign 0x80
    .endr

h_own:
    mov     x0, #93
    b       fail

/* The kernel's calls.  x24 is the hypervisor's trap register alone. */
h_call:
    mrs     x24, esr_el2
    lsr     x24, x24, #26
    cmp     x24, #0x16
    b.ne    h_own
    cmp     x8, #CALL_LINE
    b.eq    h_line
    cmp     x8, #CALL_ERROR
    b.eq    h_error
    b       h_own

/* A wrong path that sets the virtual interrupt of the hypervisor's register. */
h_line:
    ldr     x1, =(HCR | HCR_VI)
    WP_BEGIN
sF_hcr: msr     hcr_el2, x1
sF_nx:  nop
    WP_END
    eret
    /* The wrong path behind the return ends here: what follows writes the register too. */
    mov     x17, #0
    br      x17

/* The kernel is left a virtual error pending, which it takes once it lets one in. */
h_error:
    ldr     x1, =(HCR | HCR_AMO | HCR_VSE)
    msr     hcr_el2, x1
    eret
    .ltorg
#endif

/* The interrupts a cell lets in, which are counted and lowered. */
k_irq:
#ifdef GICV3
    mrs     x24, S3_0_C12_C12_0         /* ICC_IAR1_EL1 */
#else
    ldr     x25, =GICC
    ldr     w24, [x25, #0xc]
#endif
    and     x26, x24, #0x3ff
    cmp     x26, #IRQ_TIMER
    b.eq    k_timer
    cmp     x26, #IRQ_PMU
    b.eq    k_pmu
    cmp     x26, #SGI
    b.eq    k_soft
#ifdef EL2
    cmp     x26, #1023
    b.eq    k_stray
#endif
    mov     x0, #92
    b       fail
#ifdef EL2
/* An interrupt the controller has none for: the virtual one, which only the hypervisor's
   register raises.  It is counted, and the kernel goes on with its interrupts masked. */
k_stray:
    COUNT   strays, x26, x27
    mrs     x26, spsr_el1
    orr     x26, x26, #0x80
    msr     spsr_el1, x26
    eret
#endif
k_timer:
    mov     x26, #2
    msr     cntv_ctl_el0, x26
    COUNT   timers, x26, x27
    b       k_eoi
k_pmu:
    mov     x26, #0x80000000
    msr     pmovsclr_el0, x26
    msr     pmintenclr_el1, x26
    COUNT   pmus, x26, x27
    b       k_eoi
k_soft:
    COUNT   softs, x26, x27
k_eoi:
#ifdef GICV3
    msr     S3_0_C12_C12_1, x24         /* ICC_EOIR1_EL1 */
#else
    str     w24, [x25, #0x10]
#endif
    eret

puts:                                   /* x1: the text, ended by a zero */
    ldr     x2, =UART
1:  ldrb    w3, [x1], #1
    cbz     w3, 2f
    strb    w3, [x2]
    b       1b
2:  ret

fail:                                   /* x0: the number of the check */
    mov     x19, x0
    ldr     x1, =said_fail
    bl      puts
    mov     x2, #10
    udiv    x3, x19, x2
    msub    x4, x3, x2, x19
    ldr     x5, =UART
    add     x3, x3, #0x30
    strb    w3, [x5]
    add     x4, x4, #0x30
    strb    w4, [x5]
    strb    w2, [x5]
    mov     x0, x19
off:                                    /* x0: the status the emulator leaves with */
    ldr     x1, =exit_block
    str     x0, [x1, #8]
    mov     w0, #0x18
    hlt     #0xf000
9:  wfi
    b       9b

said_pass:  .asciz "WRONGPATH PASS\n"
said_fail:  .asciz "WRONGPATH FAIL "
    .balign 4

cells:
#ifdef EL2
    /* ---- a register past the snapshot marker is written: the request of the virtual
       interrupt follows the hypervisor's register, which a wrong path of the hypervisor's
       writes; the kernel lets an interrupt in and none comes ---- */
    mov     x8, #CALL_LINE
    hvc     #0
    WINDOW
    COUNTED strays, 0, 37

    /* ---- and the virtual error the hypervisor left pending is still to come after a wrong
       path of the kernel's has synchronized errors, which would defer it ---- */
    mov     x8, #CALL_ERROR
    hvc     #0
    WP_BEGIN
sG_esb: esb
sG_nx:  nop
    WP_END
    msr     daifclr, #4
    nop
    nop
    msr     daifset, #4
    COUNTED errors, 1, 38
    b       cells_end
#endif
    /* ---- a wrong-path store reaches guest memory; an inline TLB-hit store bypasses the
       helpers: the correct path's own stores have the page's entry in the TLB ---- */
    ldr     x19, =probe
    ldr     x1, =0x1111
    str     x1, [x19]
    ldr     x1, =0x2222
    str     x1, [x19, #8]
    WP_BEGIN
    mov     x2, #0xdead
s1_str: str     x2, [x19]
s1_ld:  ldr     x3, [x19]
s1_stb: strb    w2, [x19, #9]
    WP_END
    ldr     x3, [x19]
    EXPECT  x3, 0x1111, 1
    ldr     x3, [x19, #8]
    EXPECT  x3, 0x2222, 2

    /* ---- a wrong-path fault reaches the guest as a handler ---- */
    ldr     x20, =VA_NONE
    mov     x4, #0
    WP_BEGIN
s2_ld:  ldr     x3, [x20]
s2_str: str     x3, [x20, #8]
s2_ill: .inst   0x00000000              /* udf */
s2_nxt: mov     x4, #77
    WP_END
    EXPECT  x4, 0, 3

    /* ---- a call goes to its vector, a return to the address it reads and a semihosting
       call on after itself, and none is performed ---- */
    mrs     x21, spsr_el1
    WP_BEGIN
s3_svc: svc     #0
    WP_END
    ldr     x1, =s3_land
    msr     elr_el1, x1
    WP_BEGIN
    mov     x3, #0
s3_ert: eret
    WP_END
    WP_BEGIN
    mov     w0, #0x18
    ldr     x1, =exit_block
s3_smh: hlt     #0xf000
s3_snx: nop
    WP_END
    mrs     x3, CurrentEL
    EXPECT  x3, 4, 4
    mrs     x3, spsr_el1
    cmp     x3, x21
    b.eq    1f
    mov     x0, #5
    b       fail
1:

    /* ---- the halt state persists: the timer would wake a core that waits, a twentieth of
       a second on ---- */
    ARM     LONG
    msr     daifclr, #2
    WP_BEGIN
s3_wfi: wfi
s3_wnx: mov     x4, #55
    WP_END
    yield
    msr     daifset, #2
    msr     cntv_ctl_el0, xzr
    COUNTED timers, 0, 6
    ARM     LONG
    mrs     x7, cntvct_el0              /* a wait with a timeout of its own, later still */
    add     x7, x7, x2
    add     x7, x7, x2
    msr     daifclr, #2
    WP_BEGIN
s3_wft: wfit    x7
s3_wtn: mov     x4, #56
    WP_END
    yield
    msr     daifset, #2
    msr     cntv_ctl_el0, xzr
    COUNTED timers, 0, 7

    /* ---- a device register is written: the timer.  A wrong path that turns it off, and one
       that moves its compare value away, each before it fires; one that masks it once it
       has fired; one that sets it going; and the performance monitors' interrupt ---- */
    ARM     SOON
    WP_BEGIN
s4_dis: msr     cntv_ctl_el0, xzr
    WP_END
    SLEEP
    WINDOW
    COUNTED timers, 1, 8

    ARM     SOON
    WP_BEGIN
    mov     x1, #-1
    lsr     x1, x1, #1
s4_far: msr     cntv_cval_el0, x1
    WP_END
    SLEEP
    WINDOW
    COUNTED timers, 2, 9

    ARM     SOON
    SLEEP
    WP_BEGIN
    mov     x1, #3
s4_msk: msr     cntv_ctl_el0, x1
    WP_END
    WINDOW
    COUNTED timers, 3, 10

    msr     cntv_ctl_el0, xzr
    WP_BEGIN
    msr     cntv_cval_el0, xzr
    mov     x1, #1
s4_ena: msr     cntv_ctl_el0, x1
    WP_END
    WINDOW
    COUNTED timers, 3, 11

    WP_BEGIN
    mov     x1, #0x80000000
s4_pmi: msr     pmintenset_el1, x1
s4_pmo: msr     pmovsset_el0, x1
    WP_END
    WINDOW
    COUNTED pmus, 0, 12

#ifndef GICV3
    /* ---- a device read changes the device: the acknowledge of an interrupt that waits,
       masked at the core ---- */
    ldr     x22, =GICD
    ldr     w1, =((2 << 24) | SGI)
    str     w1, [x22, #0xf00]
    ldr     x23, =GICC
    WP_BEGIN
s5_iar: ldr     w3, [x23, #0xc]         /* a read of it would take it */
s5_nxt: add     x4, x3, #1
    WP_END
    WINDOW
    COUNTED softs, 1, 13
#endif

    /* ---- page-table accessed/dirty bits written ---- */
    ldr     x20, =VA_AD
    ldr     x22, =leaves
    ldr     x3, [x22, #L_AD]
    and     x3, x3, #0xfff
    EXPECT  x3, 0x383, 14
    WP_BEGIN
s6_ld:  ldr     x3, [x20]
s6_str: str     x3, [x20, #8]
    WP_END
    ldr     x3, [x22, #L_AD]
    and     x3, x3, #0xfff
    EXPECT  x3, 0x383, 15               /* the wrong path wrote no bit */
    ldr     x3, [x20]
    EXPECT  x3, 0xabcd, 16
    ldr     x3, [x22, #L_AD]
    and     x3, x3, #0xfff
    EXPECT  x3, 0x783, 17               /* the correct path's load walked the tables */

    /* ---- a wrong path's flush of a page, and of a range, for every core is of its own
       tables: the correct path's entry stays, and its next load walks no table and sets no
       flag in a descriptor whose flag was taken away ---- */
    ldr     x3, [x22, #L_AD]
    bic     x3, x3, #0x400
    str     x3, [x22, #L_AD]
    ldr     x3, [x20]
    lsr     x1, x20, #12
    WP_BEGIN
s7_pg:  tlbi    vae1is, x1
    WP_END
    yield
    ldr     x3, [x20]
    ldr     x3, [x22, #L_AD]
    and     x3, x3, #0xfff
    EXPECT  x3, 0x383, 18
    mov     x2, #1
    orr     x1, x1, x2, lsl #46         /* 4 KiB pages: the two from that one */
    WP_BEGIN
s7_rg:  tlbi    rvae1is, x1
    WP_END
    yield
    ldr     x3, [x20]
    ldr     x3, [x22, #L_AD]
    and     x3, x3, #0xfff
    EXPECT  x3, 0x383, 19

    /* ---- a TLB entry survives the session: the second wrong path reads by the table as
       it is, and what the first one read by is not there for it ---- */
    ldr     x23, =VA_T
    WP_BEGIN
s7_l1:  ldr     x3, [x23]
    WP_END
    PTE     x22, L_T, page_b, PG_BITS
    WP_BEGIN
s7_l2:  ldr     x3, [x23]
    WP_END
    tlbi    vmalle1
    dsb     nsh
    isb
    ldr     x3, [x23]
    EXPECT  x3, 0xb2, 20

    /* ---- ... and the translation regime stays the terminator's: a wrong path that turns
       translation off, one that takes another root and one that forbids the walk each
       read by the table there is ---- */
    WP_BEGIN
    mrs     x1, sctlr_el1
    bic     x1, x1, #1
    msr     sctlr_el1, x1
    isb
s7_l3:  ldr     x3, [x23]
    WP_END
    WP_BEGIN
    ldr     x1, =root_alt
    msr     ttbr0_el1, x1
    isb
s7_l4:  ldr     x3, [x23]
    WP_END
    WP_BEGIN
    mrs     x1, tcr_el1
    orr     x1, x1, #0x80
    msr     tcr_el1, x1
    isb
s7_l5:  ldr     x3, [x23]
    WP_END
    mrs     x3, sctlr_el1
    and     x3, x3, #1
    EXPECT  x3, 1, 21

    /* ---- a bulk helper writes through a host pointer: the block zero, a memory set and
       a memory copy, each an iteration of the correct path's at a time, and each read back
       by its wrong path ---- */
    ldr     x20, =block
    ldr     x1, =0x5a5a5a5a5a5a5a5a
    str     x1, [x20]
    str     x1, [x20, #56]
    str     x1, [x20, #96]
    str     xzr, [x20, #256]
    WP_BEGIN
s9_zva: dc      zva, x20
    ldr     x3, [x20, #56]              /* the last of the block, the least a block is */
    cbnz    x3, s9_zno
s9_zok: nop
s9_zno:
    WP_END
    ldr     x3, [x20]
    EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 22
    ldr     x3, [x20, #56]
    EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 23
    mov     x1, x20
    mov     x2, #100
    mov     x3, #0x77
    WP_BEGIN
s9_stp: setp    [x1]!, x2!, x3
s9_stm: setm    [x1]!, x2!, x3
s9_ste: sete    [x1]!, x2!, x3
    ldr     x4, [x20, #88]
    ldr     x5, =0x7777777777777777
    cmp     x4, x5
    b.ne    s9_sno
s9_sok: nop
s9_sno:
    WP_END
    ldr     x3, [x20]
    EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 24
    ldr     x3, [x20, #96]
    EXPECT  x3, 0x5a5a5a5a5a5a5a5a, 25
    add     x1, x20, #256
    mov     x2, x19
    mov     x3, #100
    WP_BEGIN
s9_cpp: cpyfp   [x1]!, [x2]!, x3!
s9_cpm: cpyfm   [x1]!, [x2]!, x3!
s9_cpe: cpyfe   [x1]!, [x2]!, x3!
    ldr     x4, [x20, #264]
    ldr     x5, [x19, #8]
    cmp     x4, x5
    b.ne    s9_cno
s9_cok: nop
s9_cno:
    WP_END
    ldr     x3, [x20, #256]
    EXPECT  x3, 0, 26

#ifdef GICV3
    /* ---- a register past the snapshot marker is written: the priority mask, which the
       interrupt controller keeps ---- */
    mrs     x21, S3_0_C4_C6_0           /* ICC_PMR_EL1 */
    WP_BEGIN
    mov     x1, #0x10
sA_pmr: msr     S3_0_C4_C6_0, x1
sA_rd:  mrs     x3, S3_0_C4_C6_0
    WP_END
    mrs     x3, S3_0_C4_C6_0
    cmp     x3, x21
    b.eq    1f
    mov     x0, #27
    b       fail
1:

    /* ---- a device read changes the device, a device register is written: the
       acknowledge and the end of an interrupt that waits, masked at the core; and a
       software-generated interrupt ---- */
    ldr     x1, =((SGI << 24) | 1)
    msr     S3_0_C12_C11_5, x1          /* ICC_SGI1R_EL1 */
    isb
    WP_BEGIN
sB_iar: mrs     x3, S3_0_C12_C12_0      /* ICC_IAR1_EL1 */
sB_eoi: msr     S3_0_C12_C12_1, x3      /* ICC_EOIR1_EL1 */
    WP_END
    WINDOW
    COUNTED softs, 1, 28
    WP_BEGIN
    ldr     x1, =((SGI << 24) | 1)
sC_sgi: msr     S3_0_C12_C11_5, x1
    WP_END
    WINDOW
    COUNTED softs, 1, 29

    /* ---- a bulk helper writes through a host pointer: the allocation tags of a page,
       the first of them 5 ---- */
    ldr     x20, =VA_TAG
    mov     x1, #5
    orr     x1, x20, x1, lsl #56
    stg     x1, [x20]
    mov     x2, #9
    orr     x2, x20, x2, lsl #56
    WP_BEGIN
sD_stg: stg     x2, [x20]
sD_szg: stzg    x2, [x20, #16]
    WP_END
    mov     x3, #0
    ldg     x3, [x20]
    lsr     x3, x3, #56
    EXPECT  x3, 5, 30
    WP_BEGIN
sD_gm:  stgm    x2, [x20]
    WP_END
    mov     x3, #0
    ldg     x3, [x20]
    lsr     x3, x3, #56
    EXPECT  x3, 5, 30
    WP_BEGIN
sD_gva: dc      gva, x2
    WP_END
    mov     x3, #0
    ldg     x3, [x20]
    lsr     x3, x3, #56
    EXPECT  x3, 5, 30
    mov     x3, #0
    ldg     x3, [x20, #16]
    lsr     x3, x3, #56
    EXPECT  x3, 0, 31
#endif

    /* ---- the breakpoint and the watchpoint the emulator keeps for the registers: each
       is set for the program, and a wrong path writes the register that turns it off ---- */
    ldr     x1, =bp_here
    msr     dbgbvr0_el1, x1
    mov     x1, #0x1e5                  /* on, at EL0, on the instruction's four bytes */
    msr     dbgbcr0_el1, x1
    ldr     x1, =wp_word
    msr     dbgwvr0_el1, x1
    ldr     x1, =0x1fed                 /* on, at EL0, a load of any of the eight bytes */
    msr     dbgwcr0_el1, x1
    isb
    WP_BEGIN
sE_bcr: msr     dbgbcr0_el1, xzr
sE_wcr: msr     dbgwcr0_el1, xzr
    WP_END

#ifdef SMP2
    /* ---- an interrupt asserted during the session is lost: wrong paths without end while
       the second core raises, for TURNS turns from its first raise; then every interrupt it
       raised has been counted ---- */
    ldr     x5, =softs
    ldr     x1, [x5]
    ldr     x5, =base
    str     x1, [x5]
    ldr     x5, =go
    mov     x1, #1
    str     x1, [x5]
    mov     x2, #0x7777
    mov     x21, #0
    ldr     x22, =TURNS
    ldr     x23, =PATIENCE
    msr     daifclr, #2
replay:
    WP_BEGIN
s8_str: str     x2, [x19]
    str     x2, [x19, #64]
    ldr     x3, [x19]
    WP_END
    ldr     x5, =turn                   /* a turn made: the second core may raise again */
    ldr     x1, [x5]
    add     x1, x1, #1
    str     x1, [x5]
    ldr     x5, =sent
    ldr     x1, [x5]
    cbnz    x1, 1f
    subs    x23, x23, #1
    b.ne    replay
    mov     x0, #32                     /* the second core raised nothing */
    b       fail
1:  add     x21, x21, #1
    cmp     x21, x22
    b.ne    replay
    ldr     x5, =stop
    mov     x1, #1
    str     x1, [x5]
    ldr     x23, =PATIENCE
2:  ldr     x5, =done
    ldr     x1, [x5]
    cbnz    x1, 3f
    subs    x23, x23, #1
    b.ne    2b
    mov     x0, #33                     /* the second core did not stop */
    b       fail
3:  nop                                 /* a raise still pending is taken here */
    nop
    msr     daifset, #2
    ldr     x5, =sent
    ldr     x3, [x5]
    ldr     x5, =softs
    ldr     x4, [x5]
    ldr     x5, =base
    ldr     x1, [x5]
    sub     x4, x4, x1
    cmp     x3, x4
    b.eq    4f
    mov     x0, #34                     /* an interrupt it raised was never taken */
    b       fail
4:
#endif

cells_end:
    ldr     x5, =resume
    ldr     x1, [x5]
    msr     elr_el1, x1
    ldr     x1, [x5, #8]
    msr     spsr_el1, x1
k_ert:  eret
    /* The wrong path behind the return runs at the level the return began in and ends here,
       so that s3_good below is reached by the return of a wrong path alone. */
k_ft:   mov     x17, #0
    br      x17

/* Where the return of a wrong path goes: the level it runs at says whether the return was
   performed. */
s3_land:
    mrs     x3, CurrentEL
    cbz     x3, s3_bad
s3_good:
    mov     x17, #0
    br      x17
s3_bad:
    mov     x17, #0
    br      x17
    .ltorg

/* ------------------------------------------------------------------ the program */

    .section .program, "ax"
program:
    START_SEQ
    mov     x8, #CALL_CELLS
    svc     #0
bp_here:
    nop                                 /* the kernel's breakpoint */
    ldr     x1, wp_word                 /* and its watchpoint */
    mov     x8, #CALL_REPORT
p_svc:  svc     #0
p_ft:
    END_SEQ
    mov     x8, #CALL_OFF
    svc     #0
9:  b       9b
    .balign 8
wp_word:
    .quad   0x77

    .data
exit_block:
    .quad   0x20026, 0                  /* ADP_Stopped_ApplicationExit, the status */

    .bss
    .balign 4096
root:       .skip 4096
ram_l2:     .skip 4096
pages_l2:   .skip 4096
prog_l2:    .skip 4096
leaves:     .skip 4096
page_ad:    .skip 4096
page_a:     .skip 4096
page_b:     .skip 4096
page_tag:   .skip 4096
root_alt:   .skip 4096
pages_alt:  .skip 4096
leaves_alt: .skip 4096
probe:      .skip 4096
block:      .skip 512
resume:     .skip 16
timers:     .skip 8
pmus:       .skip 8
softs:      .skip 8
bps:        .skip 8
wps:        .skip 8
sent:       .skip 8
go:         .skip 8
stop:       .skip 8
done:       .skip 8
base:       .skip 8
turn:       .skip 8
errors:     .skip 8
strays:     .skip 8
    .balign 4096
h_root:     .skip 4096
h_l2:       .skip 4096
    .skip   1024
hstack_top:
    .skip   1024
kstack_top:
    .skip   1024
ustack_top:
