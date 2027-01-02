/*
 * ChampSim Tracer validator: the MIPS guest of the page-table cells
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A machine's whole software, with no firmware below it and no kernel above: two processors, a
 * kernel-mode part that sets up the hardware page walker and serves calls, and a marked program
 * in user mode under tables this file states entry by entry.  The addresses come from the
 * command line (tables_mipsel.py's LAYOUT), so the cells and the guest name one layout.  The
 * walker is programmed in one of two ways: 4-byte entries in two levels, or, built with WIDE,
 * 8-byte entries in three.
 * PLAN 04 §2.4: "MIPS the walker's
 * tables) calling `cb(vaddr, size, perms, ppage)` per leaf"
 *
 * Every frame a page may be mapped to begins with its own address and a return.  Before START
 * the program loads from, stores to and calls into each page of its list, has the kernel do the
 * same, and prints what each load gave and which of the six were made: the guest's own witness
 * of what its pages allow, and to whom.  Between its markers it does it all again, has the
 * kernel change the root of its address space, and touches one page more.
 * PLAN 02 §9.6: "in system mode a page is present when the live page
 * tables translate it (an absent page faults, and that fault is a real event the trace records)"
 *
 * Two pages are in the TLB otherwise than in the tables, in wired entries, as a kernel has a
 * page between its write of an entry and its invalidation: ALONE_PAGE, which no table has, and
 * MOVED_PAGE, whose entry in the table names another frame.
 *
 * The second processor runs the same program.  It calls the kernel before START and is inside
 * it at error level, where the user's addresses are not translated, until the first has seen it
 * turn a thousand times under the latch; it then returns to the program and counts TURNS down.
 * PLAN 02 §5.1: "a context that maps
 * them is traced: concurrent instances, successors, fork children, and kernel work running in"
 *
 * One call of the program's has the kernel take a trap of its own at exception level, which
 * leaves EPC as it is: the program is gone back to by one return, from the trap's handler.
 * PLAN 02 §3.3: "a level
 * is entered where one is saved and left at the return that consumes it"
 *
 * Built with UNSET, the first processor runs START in kernel mode with the walker off instead.
 * PLAN 02 §5.4: "is refused at the START marker, before any window
 * opens"
 */
    .include "markers.inc"
    .set noreorder

    .equ KSEG0, 0x80000000
    .equ KSEG1, 0xa0000000
    .equ UART, 0xb80003f8
    .equ SOFTRES, 0xbf000500
    .equ GCR, 0xbfbf8000        /* the coherence manager, and where its power controller goes */
    .equ CPC, 0x1bde0000

    /* the words of SHARED the processors talk through */
    .equ INSIDE, 8              /* the turns the second made inside its call */
    .equ RELEASE, 16
    .equ DONE, 24

    .equ PUT, 1                 /* print a0 in hexadecimal and the byte a1 */
    .equ WAIT, 2                /* turn at error level until released */
    .equ PROBE, 3               /* probe a0 as the kernel */
    .equ OTHER, 4               /* govern the address space by ROOT_B */
    .equ OFF, 5
    .equ PARK, 6
    .equ NEST, 7                /* take a trap at exception level, whose handler returns here */

    .equ LIST, CODE + 0xc00     /* the program's pages, where it reads them */

    /* An entry is EntryLo behind PTEI - 2 bits of software's, RI and XI brought down to its
     * foot.  A directory's entry is a page itself where bit PSN of it is set. */
#ifdef WIDE
    .equ PTEI, 6
    .equ LEAF, 1                                        /* PSN 0: a bit of software's */
    .equ PWFIELD, 30 << 24 | 21 << 12 | 12 << 6 | PTEI
    .equ PWSIZE, 2 << 24 | 9 << 12 | 9 << 6 | 1
    .equ PWCTL, 1 << 31 | 1 << 6
#define ENTRY .quad
#define SIZE 8
#else
    .equ PTEI, 2
    .equ LEAF, 0                                        /* PSN 3: V, which a leaf has set */
    .equ PWFIELD, 22 << 24 | 12 << 6 | PTEI
    .equ PWSIZE, 10 << 24 | 10 << 6
    .equ PWCTL, 1 << 31 | 1 << 7 | 1 << 6 | 3           /* two entries make a pair of pages */
#define ENTRY .word
#define SIZE 4
#endif
    .equ XI, 1 << (PTEI - 2)
    .equ RI, 1 << (PTEI - 1)
    .equ G, 1 << PTEI
    .equ V, 2 << PTEI
    .equ D, 4 << PTEI
    .equ C, 3 << (PTEI + 3)
    .equ UC, 2 << (PTEI + 3)

    .macro pte frame, bits
    ENTRY ((\frame) >> 12 << (PTEI + 6)) | (\bits)
    .endm

    .macro table frame, segment=KSEG0
    ENTRY (\segment) | (\frame)
    .endm

    /* the entry of an address, or of a number, in the table at a frame */
    .macro at frame, k
    .org (\frame) - BASE + (\k) * SIZE
    .endm

    /* a wired TLB entry: the even page of the pair to the frame, the odd one invalid */
    .macro wire index, page, frame
    li $t0, \index
    mtc0 $t0, $0
    li $t0, \page
    mtc0 $t0, $10
    li $t0, (\frame) >> 12 << 6 | 3 << 3 | 7
    mtc0 $t0, $2
    li $t0, 1
    mtc0 $t0, $3
    ehb
    tlbwi
    .endm

    .macro call number
    li $a2, \number
    syscall
    .endm

    .macro say value, byte
    move $a0, \value
    li $a1, \byte
    call PUT
    .endm

    .text
    .globl _start
refill:                         /* the vector of a refill the walker did not make */
    b trap
    nop

    /* An access that faults is stepped over and a call into a page that does is returned from,
     * a3 one.  A call of the kernel clobbers a3 and the temporaries. */
    .org 0x180
trap:
    mfc0 $k0, $13
    srl $k0, $k0, 2
    andi $k0, $k0, 31
    li $k1, 8
    beq $k0, $k1, serve
    nop
    /* The kernel's own trap, which found EPC the program's and left it so.
     * PLAN 02 §3.3: "a level is entered where one is saved and left at the return that
     * consumes it" */
    li $k1, 9
    beq $k0, $k1, back
    nop
    /* Mod, TLBL, TLBS, AdEL, AdES, TLBRI, TLBXI: nothing else happens to this guest */
    li $k1, 1 << 1 | 1 << 2 | 1 << 3 | 1 << 4 | 1 << 5 | 1 << 19 | 1 << 20
    srlv $k1, $k1, $k0
    andi $k1, $k1, 1
    beqz $k1, off
    nop
    mfc0 $k0, $14
    mfc0 $k1, $8
    bne $k0, $k1, 1f
    addiu $k0, $k0, 4
    move $k0, $ra
1:  mtc0 $k0, $14
    li $a3, 1
    ehb
    eret

serve:
    mfc0 $t1, $14
    addiu $t1, $t1, 4
    mtc0 $t1, $14
    li $t2, PUT
    beq $a2, $t2, put
    li $t2, WAIT
    beq $a2, $t2, turning
    li $t2, PROBE
    beq $a2, $t2, kernel
    li $t2, OTHER
    beq $a2, $t2, other
    li $t2, PARK
    beq $a2, $t2, park
    li $t2, NEST
    beq $a2, $t2, nest
    nop
off:
    li $t1, SOFTRES
    li $t2, 0x42
    sw $t2, 0($t1)
park:
    wait
    b park
    nop

nest:
    break
    b off                       /* no return comes here */
    nop

put:
    li $t3, 28
1:  srlv $t4, $a0, $t3
    andi $t4, $t4, 15
    sltiu $t5, $t4, 10
    bnez $t5, 2f
    addiu $t6, $t4, '0'
    addiu $t6, $t4, 'a' - 10
2:  li $t7, UART
3:  lbu $t5, 5($t7)
    andi $t5, $t5, 0x20
    beqz $t5, 3b
    nop
    sb $t6, 0($t7)
    bltz $t3, back
    addiu $t3, $t3, -4
    bgez $t3, 1b
    nop
    b 2b
    move $t6, $a1

    /* at error level, whose return is ErrorEPC's and clears nothing but the level */
turning:
    mtc0 $t1, $30
    mfc0 $t2, $12
    ori $t2, $t2, 6
    xori $t2, $t2, 2
    mtc0 $t2, $12
    ehb
    li $t3, KSEG0 | SHARED
1:  lw $t4, INSIDE($t3)
    addiu $t4, $t4, 1
    sw $t4, INSIDE($t3)
    lw $t4, RELEASE($t3)
    beqz $t4, 1b
    nop
    b back
    nop

    /* in kernel mode with no exception pending, so that one may be taken */
kernel:
    mfc0 $t2, $12
    srl $t3, $t2, 5
    sll $t3, $t3, 5
    mtc0 $t3, $12
    ehb
    move $t9, $ra
    jal probe
    nop
    move $ra, $t9
    mtc0 $t2, $12
    ehb
    mtc0 $t1, $14
back:
    ehb
    eret

    /* a device is read on the way, whose access has no page of memory */
other:
    li $t3, UART
    lbu $t4, 5($t3)
    li $t3, KSEG0 | ROOT_B
    mtc0 $t3, $5, 5
    li $t3, 2
    mtc0 $t3, $10
    b back
    nop

    .org START_AT - BASE
_start:
    mfc0 $s0, $15, 1
    andi $s0, $s0, 0x3ff
    li $t0, KSEG0 | BASE
    mtc0 $t0, $15, 1
    mtc0 $zero, $13
    li $t0, 2
    mtc0 $t0, $12
    li $t0, 1 << 31 | 1 << 30 | 1 << 27                 /* RI, XI, and exceptions of their own */
    mtc0 $t0, $5, 1
    ehb

    /* the TLB: nothing in it but the two wired entries */
    li $t0, 1 << 10
    mtc0 $t0, $10
    mtc0 $zero, $5
    li $t1, 63
1:  mtc0 $t1, $0
    ehb
    tlbwi
    bnez $t1, 1b
    addiu $t1, $t1, -1
    li $t0, 2
    mtc0 $t0, $6
    wire 0, ALONE_PAGE, FIXED
    wire 1, MOVED_PAGE, OLD
    li $t0, 1
    mtc0 $t0, $10

    li $t0, PWFIELD
    mtc0 $t0, $5, 6
    li $t0, PWSIZE
    mtc0 $t0, $5, 7
    li $t0, KSEG0 | ROOT
    mtc0 $t0, $5, 5
#ifdef UNSET
    b unset
    nop
#endif
    li $t0, PWCTL
    mtc0 $t0, $6, 6
    addiu $t0, $s0, 1
    sll $t0, $t0, 12
    mtc0 $t0, $4, 2
    ehb
    la $t0, user1
    bnez $s0, 3f
    nop

    /* each frame begins with its address, and then a return */
    la $t0, stamped
    li $t3, 0x03e00008
    b 2f
    lw $t1, 0($t0)
1:  addiu $t0, $t0, 4
    li $t2, KSEG0
    or $t2, $t2, $t1
    sw $t1, 0($t2)
    sw $t3, 4($t2)
    sw $zero, 8($t2)
    synci 0($t2)
    lw $t1, 0($t0)
2:  bnez $t1, 1b
    nop
    sync

    /* the second processor begins where this one did */
    li $t0, GCR
    li $t1, CPC | 1
    sw $t1, 0x88($t0)
    li $t1, 1
    sw $t1, 0x2018($t0)
    la $t1, _start
    sw $t1, 0x4020($t0)
    sync
    li $t0, KSEG1 | CPC
    li $t1, 2
    sw $t1, 0x2028($t0)
    la $t0, user0
3:  li $t1, (KSEG0 | USER) - CODE
    subu $t0, $t0, $t1
    mtc0 $t0, $14
    li $sp, SHARED_PAGE + 0x800
    sll $t1, $s0, 8
    addu $sp, $sp, $t1
    li $t0, 0x12                /* user mode, once the exception level is left */
    mtc0 $t0, $12
    ehb
    eret

#ifdef UNSET
    .align 6
unset:
    START_SEQ
    b 1f
    nop
1:  END_SEQ
    b off
    nop
#endif

    .align 2
stamped:
    .word STAMPED
    .word 0

    /* The program: one page, run where CODE maps it, so that it branches and never jumps. */
    .org USER - BASE
user0:
    li $s0, LIST
1:  lw $s1, 0($s0)
    beqz $s1, 2f
    nop
    bal probe
    move $a0, $s1
    move $s2, $v0
    move $s3, $v1
    call PROBE
    move $s5, $v0
    sll $v1, $v1, 3
    or $s3, $s3, $v1
    say $s1, 32
    say $s2, 32
    say $s5, 32
    say $s3, 10
    b 1b
    addiu $s0, $s0, 4
2:  li $s4, SHARED_PAGE
3:  lw $t1, INSIDE($s4)
    beqz $t1, 3b
    nop
    b 4f
    nop
    .align 6
4:  START_SEQ
    lw $s3, INSIDE($s4)
    addiu $s3, $s3, 1000
5:  lw $t1, INSIDE($s4)
    subu $t1, $t1, $s3
    bltz $t1, 5b
    nop
    li $s0, LIST
6:  lw $s1, 0($s0)
    beqz $s1, 7f
    nop
    bal probe
    move $a0, $s1
    call PROBE
    b 6b
    addiu $s0, $s0, 4
7:
    /* PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts" */
nests:
    call NEST
nested:
    call OTHER
    .size moved, 4              /* the cells read the two labels with a size */
moved:
    li $s1, DATA_PAGE
    lw $t1, 0($s1)
    li $t1, 1
    sw $t1, RELEASE($s4)
8:  lw $t1, DONE($s4)
    beqz $t1, 8b
    nop
    b 9f
    nop
    .align 6
9:  END_SEQ
    b 1f
    nop
1:  say $zero, 10               /* a guest that runs on past END says so */
    call OFF

user1:
    li $s4, SHARED_PAGE
    call WAIT
    li $s5, TURNS
    b turn
    nop
    .size turn, 4
turn:
    addiu $s5, $s5, -1
    bnez $s5, turn
    nop
    li $t1, 1
    sw $t1, DONE($s4)
    call PARK

    /* Load from, store to and call into the page at a0, in the mode it is called in: v0 what
     * the load gave, all ones where it faulted, and v1 which of the three were made. */
probe:
    move $t8, $ra
    li $v0, -1
    li $v1, 0
    li $a3, 0
    lw $v0, 0($a0)
    nop
    bnez $a3, 1f
    li $a3, 0
    ori $v1, $v1, 1
1:  sw $zero, 0x100($a0)
    nop
    bnez $a3, 2f
    li $a3, 0
    ori $v1, $v1, 2
2:  addiu $t7, $a0, 4
    jalr $t7
    nop
    bnez $a3, 3f
    nop
    ori $v1, $v1, 4
3:  jr $t8
    nop

    .org USER - BASE + LIST - CODE
    .word PAGES
    .word 0

    /* The first level, twice.  The kernel's unmapped segments have entries too, which the
     * walker never comes to: no address there is translated.
     * PLAN 02 §9.6: "The member answers one question — which pages fault and which do not,
     * at the open" */
    .macro first
#ifdef WIDE
    table MIDDLE
    ENTRY 0
    table MIDDLE
    table KMIDDLE
#endif
    .endm

    /* What a directory's entries at `where` map the program's addresses to, STEP bytes each */
    .macro directory where
    at \where, 0
    table LAST
    table LAST + 2                                      /* a table not aligned to an entry */
    pte BIG, C | D | V | LEAF
    pte BIG_NEXT, C | D | V | LEAF
    pte BIG_LAST, C | V | LEAF
    ENTRY 0                                             /* a table at 0, which is not mapped */
    table BEHIND, KSEG1
    ENTRY 0
    .endm

    .macro kernels where, k2, k3, top
    at \where, \k2
    table KLAST
    at \where, \k3
    table KLAST
    at \where, \top
    table KLAST
    .endm

#ifdef WIDE
    at ROOT, 0
    first
    at ROOT_B, 0
    first
    directory MIDDLE
    kernels KMIDDLE, 0, 256, 511
#else
    directory ROOT
    at ROOT, 512
    table LAST
    at ROOT, 640
    table LAST
    kernels ROOT, 768, 896, 1023
    directory ROOT_B
    at ROOT_B, 512
    table LAST
    at ROOT_B, 640
    table LAST
    kernels ROOT_B, 768, 896, 1023
#endif

    at LAST, CODE >> 12
    pte USER, C | V
    at LAST, DATA_PAGE >> 12
    pte DATA, C | D | V | XI
    pte SHARED, C | D | V | XI
    at LAST, ODD_PAGE >> 12
    pte ODD, C | D | V
    pte ODD, C | V                                      /* not to be written */
    pte ODD, C | D | V | XI                             /* not to be run */
    pte ODD, C | D | V | RI                             /* not to be read */
    pte ODD, C | V | RI | XI                            /* valid, and nothing may be done there */
    pte ODD, C | D                                      /* not valid */
    pte ODD, C | D | V | RI | XI                        /* to be written alone */
    pte ODD, C | D | V | G                              /* global, and its pair is not */
    pte 0, 0
    pte ODD, UC | D | V                                 /* not cached */
    pte ODD, C | V | RI                                 /* to be run alone */
    at LAST, MOVED_PAGE >> 12
    pte NEW, C | D | V

    at KLAST, 1
    pte KDATA, C | D | V | XI
    pte KDATA, C | V
    at KLAST, (STEP >> 12) - 1
    pte KDATA, C | D | V

    at BEHIND, 5
    pte ODD, C | D | V
    .org FRAMES_END - BASE
