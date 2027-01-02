/*
 * ChampSim Tracer validator: the AArch64 machine of the bare cells
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * All the software its machine runs: a program at EL0 and a kernel at EL1, no address of either
 * translated.  Between its markers the program calls the kernel, which has it step: MDSCR_EL1.SS
 * is set, and PSTATE.SS by each return to the program, so three instructions run one at a time,
 * each with an exception behind it.  An encoding that is no instruction follows, whose
 * exception is a fault, and a load-exclusive of a doubleword that lies across a 16-byte line,
 * whose alignment fault is a read's: the kernel leaves a bit more where the syndrome says so.
 * Every exception goes to the block `where` names, whose symbol says what the architecture makes
 * of it: trap_* reports an instruction that completed, fault_* one that executes again.  Before
 * END the program prints the exceptions the kernel took, a bit each, on the serial port.
 * PLAN 02a §3: "**Synchronous exception entry**, with its kind (re-executing fault or
 * advance-past trap) and the PC it will resume at"
 */
        .include "markers.inc"
        .set    UART, 0x09000000
        .set    STEPPED, 1 << 21                /* PSTATE.SS, as SPSR_EL1 has it */

        /* the block an exception goes to: it leaves its bit, and the block the next one goes to;
         * `step` is whether the program goes on for one instruction */
        .macro  TAKEN block, bit, next, step
        .globl  \block
\block: ldr     x16, =where
        ldr     w17, [x16, #8]
        orr     w17, w17, #1 << \bit
        str     w17, [x16, #8]
        ldr     x17, =\next
        str     x17, [x16]
        mov     x17, #\step
        msr     mdscr_el1, x17
        mrs     x17, spsr_el1
        bic     x17, x17, #STEPPED
        .if     \step
        orr     x17, x17, #STEPPED
        .endif
        msr     spsr_el1, x17
        .endm

        .text
        .globl  _start
_start: ldr     x0, =vectors
        msr     vbar_el1, x0
        msr     oslar_el1, xzr                  /* the lock on debug exceptions */
        ldr     x0, =program
        msr     elr_el1, x0
        mov     x0, #0x3c0                      /* EL0, every interrupt masked */
        msr     spsr_el1, x0
        ldr     x0, =stack_top
        msr     sp_el0, x0
        isb
        eret
        .ltorg

/* ---- EL1 ---- */
        .balign 2048
vectors:
        .space  0x400
        .globl  exception
exception:
        ldr     x16, =where
        ldr     x16, [x16]
        br      x16
        .ltorg
        .balign 2048
        TAKEN   trap_call, 0, trap_step_first, 1
        eret
        TAKEN   trap_step_first, 1, trap_step_second, 1
        eret
        TAKEN   trap_step_second, 2, trap_step_third, 1
        eret
        TAKEN   trap_step_third, 3, fault_undefined_opcode, 0
        eret
        TAKEN   fault_undefined_opcode, 4, fault_unaligned_exclusive, 0
        mrs     x17, elr_el1
        add     x17, x17, #4
        msr     elr_el1, x17
        eret
        TAKEN   fault_unaligned_exclusive, 5, leave, 0
        mrs     x17, esr_el1
        tbnz    x17, #6, 4f                     /* ESR_EL1.WnR: the fault is a write's */
        ldr     w17, [x16, #8]
        orr     w17, w17, #1 << 6
        str     w17, [x16, #8]
4:      mrs     x17, elr_el1
        add     x17, x17, #4
        msr     elr_el1, x17
        eret

        /* the bare run's end, by semihosting */
leave:  mov     x0, #0x18
        ldr     x1, =exit_block
        hlt     #0xf000
        b       .
        .ltorg

/* ---- EL0 ---- */
program:
        START_SEQ
        b       level
        .globl  level
level:  nop
        svc     #0
once_first:
        mov     x9, #1
once_second:
        add     x9, x9, #1
once_third:
        add     x9, x9, #1
        udf     #0
        ldr     x10, =where + 12                /* its doubleword ends in the next 16 bytes */
        ldxr    x11, [x10]
        ldr     x10, =UART
        ldr     x11, =taken
        ldr     w11, [x11]
        mov     x12, #8
1:      ror     w11, w11, #28
        and     w13, w11, #15
        add     w14, w13, #'0'
        add     w15, w13, #'a' - 10
        cmp     w13, #10
        csel    w14, w14, w15, lo
        strb    w14, [x10]
        subs    x12, x12, #1
        b.ne    1b
        END_SEQ
        b       2f
2:      ldr     x12, =100000000                 /* a traced run ends at END, well before this */
3:      subs    x12, x12, #1
        b.ne    3b
        svc     #0
        b       .
        .ltorg

        .data
        .balign 16
where:  .quad   trap_call
taken:  .quad   0
exit_block:
        .quad   0x20026, 1                      /* ADP_Stopped_ApplicationExit, the status */
        .balign 16
        .space  1024
stack_top:
