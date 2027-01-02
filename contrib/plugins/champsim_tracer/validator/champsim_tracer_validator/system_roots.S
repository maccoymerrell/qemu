/*
 * ChampSim Tracer validator: the machine whose page-table root changes under its code
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * All the software its machine runs, for each of the four targets.  It has three tables of its
 * own, table_a, table_b and table_c, each of which maps its code where it was loaded; the first
 * two map it once more at an alias, and START runs at the alias.  So a table maps the marker's
 * bytes at the marker's address exactly where it maps the alias.  Between START and END the
 * machine writes one table after another into the root register and runs a loop of TURNS turns
 * after each, whose label says what the loop runs under; a label at_* is at the instruction
 * after each write:
 *   in_a       table_a, START's own
 *   in_b       table_b, another root that maps the marker
 *   in_c       table_c, which does not
 *   in_back    table_a again
 *   in_out     table_c again
 *   in_middle  table_a, written in the middle of the block that begins at `middle`
 *              PLAN 02 §5.1: "The change happens inside a kernel block, so the verdict can turn
 *              mid-block; the block follows the entry rule (§0)"
 *   in_gone    table_b, its alias taken out before the change: the marker's page is unreadable
 *   in_still   table_b, its alias put back since, and no change of the address space
 *   in_last    table_a again, and END
 * PLAN 02 §5.1: "At every committed change of the address space governing execution, the bytes
 * at that address are read through the live context"
 * PLAN 02 §5.1: "An unreadable marker page gates the context off until the next address-space
 * event; residency of the marker page is the user's contract"
 * AArch64's machine may start at EL3.  It then has a monitor of a few instructions there, which
 * its code calls once (fw_called), with the marker's page aged under the call, and which one
 * interrupt enters (fw_taken), and the loop in_after follows.
 * PLAN 02 §5.6: "Work entered asynchronously (SMM, a firmware interrupt) is excluded like any
 * interrupt (§4)."
 */
        .include "markers.inc"

#if defined(__riscv)
/* ---- RISC-V: Sv39, a leaf a GiB; the alias is GiB 1, the code GiB 2 ---- */
        .option norvc
        .set    ALIAS, 0x40000000 - 0x80000000
        .macro  ROOT table, name
        lla     t0, \table
        srli    t0, t0, 12
        li      t1, 8 << 60
        or      t0, t0, t1
        csrw    satp, t0
        .globl  \name
\name:  sfence.vma
        .endm
        .macro  LEAF table, value
        lla     t0, \table
        li      t1, \value
        sd      t1, 8(t0)
        .endm
        .macro  LOOP name
        li      t2, TURNS
        j       \name
        .globl  \name
\name:  addi    t2, t2, -1
        bnez    t2, \name
        .endm
        .macro  AT_ALIAS label
        lla     t0, \label
        li      t1, ALIAS
        add     t0, t0, t1
        jr      t0
        .endm
        .macro  AT_HOME label
        lla     t0, \label
        li      t1, -ALIAS
        add     t0, t0, t1              /* lla is relative to the alias it runs at */
        jr      t0
        .endm
        .macro  GO label
        j       \label
        .endm
        .set    MAPPED, (0x80000000 >> 12) << 10 | 0xcf
        /* mapped, its accessed bit clear; the hart sets none by itself (menvcfg.ADUE is 0) */
        .set    AGED, (0x80000000 >> 12) << 10 | 0x8f

        .text
        .globl  _start
_start: li      t0, -1
        csrw    pmpaddr0, t0
        li      t0, 0x1f
        csrw    pmpcfg0, t0
        csrw    menvcfg, zero
        lla     t0, fw_called
        csrw    mtvec, t0
        li      t0, 0x800
        csrw    mstatus, t0
        lla     t0, lower
        csrw    mepc, t0
        mret
        /* What the level below enters machine mode by: its one call. */
        .balign 4
        .globl  fw_called
fw_called:
        csrr    t0, mepc
        addi    t0, t0, 4
        csrw    mepc, t0
        mret
        .balign 4
lower:

#elif defined(__aarch64__)
/* ---- AArch64: 39 bits of address, a block a GiB; the code is GiB 1, the alias GiB 2 ---- */
        .set    ALIAS, 0x40000000
        .set    GICD, 0x08000000
        .set    GICC, 0x08010000
        .macro  ROOT table, name
        ldr     x0, =\table
        msr     ttbr0_el1, x0
        .globl  \name
\name:  isb
        tlbi    vmalle1
        dsb     sy
        isb
        .endm
        .macro  LEAF table, value
        ldr     x0, =\table
        ldr     x1, =\value
        str     x1, [x0, #16]
        dsb     sy
        .endm
        .macro  LOOP name
        mov     x2, #TURNS
        b       \name
        .globl  \name
\name:  subs    x2, x2, #1
        b.ne    \name
        .endm
        .macro  AT_ALIAS label
        ldr     x0, =\label + ALIAS
        br      x0
        .endm
        .macro  AT_HOME label
        ldr     x0, =\label
        br      x0
        .endm
        /* PLAN 03 §1: "A **block start** is a PC that execution reaches by a redirect" */
        .macro  GO label
        b       \label
        .endm
        .set    MAPPED, 0x40000000 | 0x701
        /* mapped, its access flag clear; nothing but a handler sets one (TCR_EL1.HA is 0) */
        .set    AGED, 0x40000000 | 0x301

        .text
        .globl  _start
_start: mrs     x28, CurrentEL
        cmp     x28, #0xc
        b.ne    lower
        ldr     x0, =monitor
        msr     vbar_el3, x0
        mov     x0, #0x402              /* the level below is 64-bit and secure; IRQ comes here */
        msr     scr_el3, x0
        ldr     x0, =GICC
        mov     w1, #0xff
        str     w1, [x0, #4]
        mov     w1, #1
        str     w1, [x0]
        ldr     x0, =GICD
        str     w1, [x0]
        ldr     x0, =lower
        msr     elr_el3, x0
        mov     x0, #0x3c5              /* EL1h, every interrupt masked */
        msr     spsr_el3, x0
        eret

        /* What the lower level enters: a call at 0x400, an interrupt at 0x480. */
        .balign 2048
monitor:
        .rept   8
        .balign 128
        b       .
        .endr
        .balign 128
        .globl  fw_called
fw_called:
        nop
        eret
        .balign 128
        .globl  fw_taken
fw_taken:
        ldr     x3, =GICC
        ldr     w4, [x3, #0xc]
        str     w4, [x3, #0x10]
        eret
        .rept   6
        .balign 128
        b       .
        .endr
        .balign 128
        .globl  fw_end
fw_end: nop
        .ltorg

lower:  mov     x0, #0xff
        msr     mair_el1, x0
        ldr     x0, =0x803519           /* a 39-bit address below, 4 KiB, none above */
        msr     tcr_el1, x0
        isb
        b       set_up
        .ltorg
set_up:

#elif defined(__x86_64__)
/* ---- x86-64: a leaf a GiB; the code is GiB 0, the alias GiB 1 ---- */
        .set    ALIAS, 0x40000000
        .set    CODE, 0x08
        .set    DATA, 0x10
        .macro  ROOT table, name
        mov     $\table, %eax
        mov     %rax, %cr3
        .globl  \name
\name:
        .endm
        .macro  LEAF table, value
        movq    $\value, \table\()_leaves + 8
        .endm
        .macro  LOOP name
        mov     $TURNS, %ecx
        jmp     \name
        .globl  \name
\name:  dec     %ecx
        jnz     \name
        .endm
        .macro  AT_ALIAS label
        mov     $\label + ALIAS, %eax
        jmp     *%rax
        .endm
        .macro  AT_HOME label
        mov     $\label, %eax
        jmp     *%rax
        .endm
        /* PLAN 03 §1: "A **block start** is a PC that execution reaches by a redirect" */
        .macro  GO label
        jmp     \label
        .endm
        .set    MAPPED, 0x83

        .text
        .code32
        .balign 4
        .long   0x1badb002, 0, -0x1badb002
        .globl  _start
_start: cli
        lgdt    gdtr
        mov     $table_a, %eax
        mov     %eax, %cr3
        mov     $0x20, %eax             /* PAE */
        mov     %eax, %cr4
        mov     $0xc0000080, %ecx
        rdmsr
        or      $0x100, %eax            /* LME */
        wrmsr
        mov     $0x80000011, %eax
        mov     %eax, %cr0
        ljmp    $CODE, $long_mode
        .balign 8
gdt:    .quad   0, 0x00af9a000000ffff, 0x00cf92000000ffff
gdtr:   .word   gdtr - gdt - 1
        .long   gdt
        .code64
long_mode:
        mov     $DATA, %eax
        mov     %eax, %ds
        mov     %eax, %es
        mov     %eax, %ss

#else
/* ---- MIPS: a directory of 4 MiB entries and pages of 4 KiB, which the hardware walks; the code
 * is in kseg0, which no table maps, and the alias is the second entry's 4 MiB ---- */
        .set    noreorder
        .set    noat
        .set    ALIAS, 0x00400000 - 0x80000000
        /*
         * What the TLB keeps it translates whatever the root: nothing of the alias is left there.
         * `behind` is an instruction directly behind the write.
         * PLAN 02 §1: "each memory access with
         * effective address, size, direction"
         */
        .macro  ROOT table, name, behind=
        .word   0x42000004              /* tlbinvf */
        ehb
        la      $8, \table
        mtc0    $8, $5, 5
        .globl  \name
\name:  \behind
        ehb
        .endm
        .macro  LEAF table, value
        la      $8, \table
        la      $9, \value
        sw      $9, 4($8)
        .endm
        .macro  LOOP name
        li      $9, TURNS
        b       \name
        nop
        .globl  \name
\name:  addiu   $9, $9, -1
        bnez    $9, \name
        nop
        .endm
        .macro  AT_ALIAS label
        la      $8, \label
        li      $9, ALIAS
        addu    $8, $8, $9
        jr      $8
        nop
        .endm
        .macro  AT_HOME label
        la      $8, \label
        jr      $8
        nop
        .endm
        .macro  GO label
        b       \label
        nop
        .endm
        .set    MAPPED, pages

        .text
        .globl  _start, __start
_start:
__start:
        mtc0    $0, $12                 /* kernel mode, no level of an exception */
        ehb
        la      $8, pages
        li      $9, 0x7c                /* cached, may be written, valid, global */
        li      $10, 1024
1:      sw      $9, 0($8)
        addiu   $9, $9, 0x100
        addiu   $10, $10, -1
        bnez    $10, 1b
        addiu   $8, $8, 4
        mtc0    $0, $5, 0               /* PageMask */
        mtc0    $0, $10, 0              /* EntryHi */
        mtc0    $0, $6, 0               /* Wired */
        li      $8, 22 << 24 | 12 << 6 | 2
        mtc0    $8, $5, 6               /* PWField */
        li      $8, 10 << 24 | 10 << 6
        mtc0    $8, $5, 7               /* PWSize */
#endif

/* ---- the same for every target ---- */
        LEAF    table_a, MAPPED
        LEAF    table_b, MAPPED
        ROOT    table_a, at_first
#if defined(__aarch64__)
        mrs     x0, sctlr_el1
        orr     x0, x0, #1
        msr     sctlr_el1, x0
        isb
#elif defined(__mips__)
        li      $8, 0x80000000          /* PWCtl.PWEn */
        mtc0    $8, $6, 6
        ehb
#endif
        AT_ALIAS open
#if defined(__riscv)
        /*
         * RISC-V's machine calls machine mode directly behind START, where the tracer's look at
         * what was latched is still owed, with the marker's page aged: the tables map it, the
         * code runs on through the translation the hart holds, and an access that had to walk
         * the tables would fault for the bit.  Machine mode translates nothing.  All of it is
         * in one page.
         * PLAN 02a §4: "the guest bytes at a virtual address read
         * through the live context as a debugger reads them, unaffected by the guest's own access
         * restrictions (02 §5.1)"
         */
        .balign 128
open:   LEAF    table_a, AGED
        START_SEQ
        ecall
        LEAF    table_a, MAPPED
#else
open:   START_SEQ
#endif
        AT_HOME opened
        .globl  opened
opened: LOOP    in_a
        ROOT    table_b, at_b
        LOOP    in_b
        ROOT    table_c, at_c
        LOOP    in_c
#if defined(__mips__)
        /*
         * No translation ends behind MIPS's write of the root.
         * PLAN 02 §1: "each memory access with
         * effective address, size, direction"
         */
        ROOT    table_a, at_back, "lw $10, 0($8)"
#else
        ROOT    table_a, at_back
#endif
        LOOP    in_back
        /*
         * One block, `middle`, that begins under table_c and in its middle writes table_a.  It
         * runs over a page's end ahead of the write, where no translation goes on; AArch64's
         * writes a system register that is no root as well, behind which none does either.
         * PLAN 03 §T4: "if `!was && gated`: the next `after` opens an entry at its index (a
         * continuation of that block by the entry rule, `lo = i`)"
         */
        ROOT    table_c, at_out
        LOOP    in_out
        GO      middle
        .balign 4096
        .space  4096 - 16
        .globl  middle
middle: .rept   24
        nop
        .endr
#if defined(__aarch64__)
        msr     far_el1, xzr
#endif
#if defined(__mips__)
        ROOT    table_a, at_middle, "lw $10, 0($8)"
#else
        ROOT    table_a, at_middle
#endif
        LOOP    in_middle
        LEAF    table_b, 0
        ROOT    table_b, at_gone
        LOOP    in_gone
        LEAF    table_b, MAPPED
        LOOP    in_still
        ROOT    table_a, at_last
#if defined(__aarch64__)
        cmp     x28, #0xc
        b.ne    level
        /*
         * The monitor is called with the marker's page aged, as a kernel leaves a page it has
         * not seen used for a while: the tables still map it, and an access would fault for its
         * flag.  The monitor's own regime maps nothing there.
         * PLAN 02a §4: "the guest bytes at a virtual address read
         * through the live context as a debugger reads them, unaffected by the guest's own access
         * restrictions (02 §5.1)"
         */
        LEAF    table_a, AGED
        smc     #0
        LEAF    table_a, MAPPED
        ldr     x0, =GICD
        ldr     w1, =0x02000000         /* the first software interrupt, to itself */
        str     w1, [x0, #0xf00]
        dsb     sy
        isb
        LOOP    in_after
level:
#endif
        LOOP    in_last
        /* END's block ends at once: one that ran on into a wait would never be whole */
        END_SEQ
#if defined(__mips__)
        b       1f
        nop
1:      wait
        b       1b
        nop
#elif defined(__x86_64__)
        jmp     1f
1:      hlt
        jmp     1b
#elif defined(__riscv)
        j       1f
1:      wfi
        j       1b
#else
        b       1f
1:      wfi
        b       1b
        .ltorg
#endif

/* ---- the tables ---- */
        .data
        .globl  table_a, table_b, table_c
#if defined(__riscv)
        .macro  TABLE name
        .balign 4096
\name:  .quad   0, 0, (0x80000000 >> 12) << 10 | 0xcf
        .balign 4096
        .endm
#elif defined(__aarch64__)
        .macro  TABLE name              /* GiB 0 holds the interrupt controller: device memory */
        .balign 4096
\name:  .quad   0x0060000000000701 | 1 << 2, 0x40000000 | 0x701, 0
        .balign 4096
        .endm
#elif defined(__x86_64__)
        .macro  TABLE name
        .balign 4096
\name:  .quad   \name\()_leaves + 3
        .balign 4096
\name\()_leaves:
        .quad   0x83, 0
        .balign 4096
        .endm
#else
        .macro  TABLE name
        .balign 4096
\name:  .word   0, 0
        .balign 4096
        .endm
        .balign 4096
pages:  .space  4096
#endif
        TABLE   table_a
        TABLE   table_b
        TABLE   table_c
