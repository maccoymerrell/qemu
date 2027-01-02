/*
 * The instruction-count trigger (tdata1 type 3), as the RISC-V debug
 * specification's Sdtrig chapter defines it:
 *
 *   the trigger matches when an instruction retires after having been
 *   fetched in a privilege mode where the trigger is enabled (the RET
 *   instructions included), and when a trap is taken from such a mode
 *   (interrupts included); once per instruction;
 *   a match takes one off a count above 1; at 1 it sets pending and the
 *   count becomes 0, where it stays;
 *   a pending trigger fires, as a breakpoint exception whose tval is 0,
 *   just before the next instruction in a mode where it is enabled;
 *   the instruction that writes the trigger is not counted against what
 *   it wrote.
 *
 * The harness runs in M with interrupts off.  Each row of the table arms
 * the trigger, enters some code at one of M, S, U, VS and VU, and comes
 * back at the first trap with what tdata1, mcause, mepc and mtval then
 * hold.  Between the write that arms and the read that follows, M fetches
 * three instructions: the mret, and the two of the trap vector.
 *
 * A cell that expects a count not to move holds on a machine that counts
 * nothing.  Assembled with PLANT_ALL, every such cell arms all five enable
 * bits and still expects its one bit's count, and an instruction stands
 * between the write of the trigger and its read: every cell so changed must
 * then fail, but the loop in M under M's bit, where the five bits count
 * what the one does.
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

	.option	norvc

	.equ	TYPE3,	3 << 60
	.equ	T_U,	1 << 6
	.equ	T_S,	1 << 7
	.equ	T_PEND,	1 << 8
	.equ	T_M,	1 << 9
	.equ	T_VU,	1 << 25
	.equ	T_VS,	1 << 26
	.equ	ARMED,	1000
#ifdef PLANT_ALL
	.equ	T_PLANT, T_M | T_S | T_U | T_VS | T_VU
#else
	.equ	T_PLANT, 0
#endif

	/* mstatus.MPP and mstatus.MPV of each level */
	.equ	L_U,	0
	.equ	L_S,	1 << 11
	.equ	L_M,	3 << 11
	.equ	L_VU,	1 << 39
	.equ	L_VS,	(1 << 39) | (1 << 11)

	.equ	IRQ,	1 << 63
	.equ	NOWHERE, -8		/* no memory answers at this address */

	.text
	.global _start
_start:
	lla	t0, trap
	csrw	mtvec, t0
	li	t0, -1			/* all of memory, to every level */
	csrw	pmpaddr0, t0
	li	t0, 0x1f
	csrw	pmpcfg0, t0
	csrw	medeleg, zero
	csrw	mideleg, zero
	csrw	mie, zero
	csrw	tselect, zero
	li	s3, 0			/* the cell's number */
	li	s4, 0			/* whether any cell failed */

	/* The trigger is one of the types tinfo lists. */
	addi	s3, s3, 1
	csrr	t0, tinfo
	andi	t0, t0, 1 << 3
	bnez	t0, 1f
	jal	report
1:
	/* The table. */
	lla	s0, table
next:
	ld	a0, 0(s0)
	beqz	a0, written
	ld	a1, 8(s0)
	ld	a3, 16(s0)
	ld	a2, 24(s0)
	addi	s3, s3, 1
	jal	run
	ld	t0, 32(s0)
	bne	a0, t0, 1f
	ld	t0, 40(s0)
	bne	a1, t0, 1f
	csrr	t1, mepc
	ld	t0, 48(s0)
	bne	t1, t0, 1f
	csrr	t1, mtval
	ld	t0, 56(s0)
	beq	t1, t0, 2f
1:	jal	report
2:	addi	s0, s0, 64
	j	next

	/*
	 * The write of a trigger that is counting in M is not counted
	 * against the count it wrote, and the read sees no part of itself.
	 */
written:
	addi	s3, s3, 1
	li	t0, TYPE3 | (ARMED << 10) | T_M
	li	t2, TYPE3 | (77 << 10) | T_M
	csrw	tdata1, t0
	csrw	tdata1, t2
#ifdef PLANT_ALL
	nop
#endif
	csrr	t1, tdata1
	li	t0, TYPE3
	csrw	tdata1, t0
	beq	t1, t2, 1f
	jal	report
1:
	/*
	 * An interrupt is a trap from the level it interrupts: a pending
	 * supervisor software interrupt, not delegated, is taken as U is
	 * entered, before any instruction of U's.  It is one match of a
	 * trigger enabled in U, and none of one enabled in M, which has the
	 * mret and its vector's two instructions.
	 */
	li	t0, 2
	csrw	mie, t0
	csrs	mip, t0
	addi	s3, s3, 1
	li	a0, TYPE3 | (ARMED << 10) | T_U
	li	a1, L_U
	lla	a3, loop
	li	a2, 3
	jal	run
	li	t0, TYPE3 | ((ARMED - 1) << 10) | T_U
	bne	a0, t0, 1f
	li	t0, IRQ | 1
	bne	a1, t0, 1f
	csrr	t1, mepc
	lla	t0, loop
	beq	t1, t0, 2f
1:	jal	report
2:	addi	s3, s3, 1
	li	a0, TYPE3 | (ARMED << 10) | T_M
	li	a1, L_U
	lla	a3, loop
	li	a2, 3
	jal	run
	li	t0, TYPE3 | ((ARMED - 3) << 10) | T_M
	bne	a0, t0, 1f
	li	t0, IRQ | 1
	beq	a1, t0, 2f
1:	jal	report
2:	li	t0, 2
	csrc	mip, t0
	csrw	mie, zero

	/*
	 * A count that ends on the trap out of U is pending through the whole
	 * of M's handler, where the trigger is not enabled, and fires before
	 * the first instruction of U's that follows.
	 */
	addi	s3, s3, 1
	lla	s1, 3f
	lla	t0, loop
	csrw	mepc, t0
	li	t0, L_M | L_VS
	csrc	mstatus, t0
	li	a2, 3
	li	t0, TYPE3 | (7 << 10) | T_U
	csrw	tdata1, t0
	mret
3:	csrr	t1, tdata1
	li	t0, TYPE3 | T_PEND | T_U
	bne	t1, t0, 1f
	li	t0, 8
	bne	s2, t0, 1f
	lla	s1, 4f
	lla	t0, loop
	csrw	mepc, t0
	li	a2, 3
	mret
4:	csrr	t1, tdata1
	li	t0, TYPE3 | T_U
	bne	t1, t0, 1f
	li	t0, 3
	bne	s2, t0, 1f
	csrr	t1, mepc
	lla	t0, loop
	bne	t1, t0, 1f
	csrr	t1, mtval
	beqz	t1, 2f
1:	jal	report
2:	li	t0, TYPE3
	csrw	tdata1, t0

	/* Exit, with whether any cell failed. */
	lla	a1, semiargs
	li	t0, 0x20026		/* ADP_Stopped_ApplicationExit */
	sd	t0, 0(a1)
	sd	s4, 8(a1)
	li	a0, 0x20		/* TARGET_SYS_EXIT_EXTENDED */
	jal	semihost
	j	.

/*
 * Write a0 to tdata1, enter a3 at the level a1 with a2 in hand, and come
 * back at the first trap: tdata1 as it then reads in a0, mcause in a1.
 * The trigger is left counting nothing.
 */
run:
	lla	s1, 1f
	csrw	mepc, a3
	li	t0, L_M | L_VS
	csrc	mstatus, t0
	csrs	mstatus, a1
	csrw	tdata1, a0
	mret
1:	csrr	a0, tdata1
	li	t0, TYPE3
	csrw	tdata1, t0
	mv	a1, s2
	ret

	/* The trap vector: two instructions, and then where s1 says. */
	.balign	4
trap:
	csrr	s2, mcause
	jr	s1

/* What the levels run: 2 * a2 instructions and a trap out. */
loop:
	addi	a2, a2, -1
	bnez	a2, loop
	ecall

/* One instruction that retires and one that traps in its access. */
fault:
	addi	t3, zero, NOWHERE
	ld	t4, 0(t3)

/* Name the cell that failed, and go on. */
report:
	li	s4, 1
	lla	t3, digits
	li	t0, 10
	divu	t1, s3, t0
	remu	t2, s3, t0
	addi	t1, t1, '0'
	addi	t2, t2, '0'
	sb	t1, 0(t3)
	sb	t2, 1(t3)
	lla	a1, text
	li	a0, 0x04		/* TARGET_SYS_WRITE0 */
	j	semihost

	/* The semihosting call sequence, which no page boundary may cut. */
	.balign	16
semihost:
	slli	zero, zero, 0x1f
	ebreak
	srai	zero, zero, 0x7
	ret

	.data
	.balign	16
semiargs:
	.space	16
text:
	.ascii	"itrigger-priv: cell "
digits:
	.asciz	"00 failed\n"

	/*
	 * A row: what is written to tdata1, the level, where it enters, a2;
	 * and what tdata1, mcause, mepc and mtval hold at the trap.
	 */
	.macro	row tdata1, level, entry, n, left, cause, epc, tval
	.dword	\tdata1, \level, \entry, \n, \left, \cause, \epc, \tval
	.endm

	/*
	 * The loop at a level, under a trigger with one enable bit: the fall
	 * is M's three instructions where the bit is M's, and the loop's
	 * 2 * n instructions and its trap where the bit is the level's.
	 */
	.macro	visit enable, level, n, own, cause
	row	TYPE3 | (ARMED << 10) | \enable | T_PLANT, \level, loop, \n, \
		TYPE3 | ((ARMED - (((\enable) >> 9) & 1) * 3 - \
			  (\own) * (2 * (\n) + 1)) << 10) | \enable | T_PLANT, \
		\cause, loop + 8, 0
	.endm

	.balign	8
table:
	visit	T_M,  L_M,  7, 1, 11
	visit	T_M,  L_S,  7, 0, 9
	visit	T_M,  L_U,  7, 0, 8
	visit	T_M,  L_VS, 7, 0, 10
	visit	T_M,  L_VU, 7, 0, 8
	visit	T_S,  L_M,  7, 0, 11
	visit	T_S,  L_S,  7, 1, 9
	visit	T_S,  L_U,  7, 0, 8
	visit	T_S,  L_VS, 7, 0, 10
	visit	T_S,  L_VU, 7, 0, 8
	visit	T_U,  L_M,  7, 0, 11
	visit	T_U,  L_S,  7, 0, 9
	visit	T_U,  L_U,  7, 1, 8
	visit	T_U,  L_VS, 7, 0, 10
	visit	T_U,  L_VU, 7, 0, 8
	visit	T_VS, L_M,  7, 0, 11
	visit	T_VS, L_S,  7, 0, 9
	visit	T_VS, L_U,  7, 0, 8
	visit	T_VS, L_VS, 7, 1, 10
	visit	T_VS, L_VU, 7, 0, 8
	visit	T_VU, L_M,  7, 0, 11
	visit	T_VU, L_S,  7, 0, 9
	visit	T_VU, L_U,  7, 0, 8
	visit	T_VU, L_VS, 7, 0, 10
	visit	T_VU, L_VU, 7, 1, 8

	/* A second length, so that what is counted is the loop. */
	visit	T_M,  L_M,  20, 1, 11
	visit	T_S,  L_S,  20, 1, 9
	visit	T_U,  L_U,  20, 1, 8
	visit	T_VS, L_VS, 20, 1, 10
	visit	T_VU, L_VU, 20, 1, 8

	/*
	 * A trap is one match whether its instruction began or not: a load
	 * that faults after an instruction that retires, and a fetch that
	 * faults, each under U's bit and under M's.
	 */
	row	TYPE3 | (ARMED << 10) | T_U, L_U, fault, 0, \
		TYPE3 | ((ARMED - 2) << 10) | T_U, 5, fault + 4, NOWHERE
	row	TYPE3 | (ARMED << 10) | T_M, L_U, fault, 0, \
		TYPE3 | ((ARMED - 3) << 10) | T_M, 5, fault + 4, NOWHERE
	row	TYPE3 | (ARMED << 10) | T_U, L_U, NOWHERE, 0, \
		TYPE3 | ((ARMED - 1) << 10) | T_U, 1, NOWHERE, NOWHERE
	row	TYPE3 | (ARMED << 10) | T_M, L_U, NOWHERE, 0, \
		TYPE3 | ((ARMED - 3) << 10) | T_M, 1, NOWHERE, NOWHERE

	/*
	 * The trigger fires: a count of 5 in U and in VS ends on the loop's
	 * fifth instruction and the breakpoint is the sixth's; a count of 3
	 * in M ends on the loop's second, the mret being the first.  A count
	 * of 5 enabled in S only is whole after the loop has run in U.
	 */
	row	TYPE3 | (5 << 10) | T_U, L_U, loop, 10, \
		TYPE3 | T_U, 3, loop + 4, 0
	row	TYPE3 | (5 << 10) | T_VS, L_VS, loop, 10, \
		TYPE3 | T_VS, 3, loop + 4, 0
	row	TYPE3 | (3 << 10) | T_M, L_M, loop, 10, \
		TYPE3 | T_M, 3, loop, 0
	row	TYPE3 | (5 << 10) | T_S | T_PLANT, L_U, loop, 10, \
		TYPE3 | (5 << 10) | T_S | T_PLANT, 8, loop + 8, 0
	.dword	0
