/*
 * ChampSim Tracer validator: the gadget machine of the wrong-path cells, x86-64, system mode
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A multiboot image that is all the software its machine runs beside the firmware
 * (wrongpath_x86_64.ld).  Between the markers it runs the cells, at the supervisor's level in
 * long mode.  Every cell is a branch the correct path always takes, whose other side (the
 * gadget) only a wrong path runs, followed by the correct path's own check that the gadget
 * left nothing behind.  A failed check prints "WRONGPATH FAIL <n> <what it found>" and resets
 * the machine; the numbers rise in the order the checks are made.  A clean run prints
 * "WRONGPATH PASS".  A gadget whose leak no register or device of the correct path shows ends
 * in a load (r_*), whose datum in the trace says which way the wrong path went.
 *
 * Two cells are of what long mode has none of.  One is the handler of a system-management
 * interrupt the machine sends itself: code of this image, which the mode's entry jumps to and
 * which turns paging on as firmware does, where RSM leaves the mode.  It is a handler, so its
 * gadget has a wrong path where the tracer is asked for handlers (interrupts=1).  The other
 * leaves long mode for protected mode with 4 MiB pages, where a jump to a task switches to it
 * and a virtual-8086 task's return from an interrupt is real-address mode's, and comes back.
 * A return whose frame has the VM flag finds that mode from the supervisor's level of
 * protected mode alone: one is made at the program's level there, and one in long mode.
 *
 * With SMP2 the machine has a second processor and runs one cell: the second processor's
 * wrong path loads an x87 status, and the first, which holds the chipset's latch, checks it.
 *
 * PLAN 04 §2.5: "each row is a function or gate above and a validator cell that drives a wrong
 * path at exactly that leak and compares the machine with a `wp=0` run"
 */
        .include "markers.inc"

        .set    CODE, 0x08
        .set    DATA, 0x10
        .set    COM1, 0x3f8
        .set    MSR_APICBASE, 0x1b
        .set    MSR_SYSENTER_CS, 0x174
        .set    MSR_SYSENTER_ESP, 0x175
        .set    MSR_SYSENTER_EIP, 0x176
        .set    MSR_MTRR_VAR, 0x200
        .set    MSR_MTRR_FIX, 0x250
        .set    MSR_MTRR_DEF, 0x2ff
        .set    MSR_MC0_STATUS, 0x401
        .set    MSR_MCG_CTL, 0x17b
        .set    MSR_PKRS, 0x6e1
        .set    MSR_X2_TPR, 0x808
        .set    MSR_X2_SVR, 0x80f
        .set    MSR_X2_LVTT, 0x832
        .set    MSR_X2_TMICT, 0x838
        .set    MSR_X2_TDCR, 0x83e
        .set    MSR_EFER, 0xc0000080
        .set    MSR_STAR, 0xc0000081
        .set    MSR_LSTAR, 0xc0000082
        .set    MSR_FMASK, 0xc0000084
        .set    MSR_HSAVE, 0xc0010117
        .set    VA_AD, 0x40000000       /* a page no one has touched */
        .set    VA_NONE, 0x40001000     /* no page */
        .set    VA_T, 0x40002000        /* one of two pages, by the table */
        .set    VA_RO, 0x40003000       /* a page no one may write */
        .set    VA_NX, 0x40004000       /* a page whose entry has the no-execute bit */
        .set    VA_PK, 0x40005000       /* a page of the supervisor's under key 1 */
        .set    VA_GP, 0x40006000       /* a page of memory there is none of */
        .set    PA_NONE, 0x200000000
        .set    MSR_X2_ICR, 0x830
        .set    MSR_FSBASE, 0xc0000100
        .set    CODE32, 0x30
        .set    TSS_A, 0x38
        .set    TSS_B, 0x40
        .set    USER32C, 0x4b           /* protected mode's code at the program's level */
        .set    USER32D, 0x23
        .set    REAL, 0xffff0           /* the real-address segment that reaches this image */
        .set    SMM_RAM, 0xa0010        /* memory of system-management mode alone */
        .set    SMM_WORD, 0x5a17c0de
        .set    NO_RAM, 0x40000000      /* no memory, by a real address or by a task's */
        .set    VA_TASK, 0x400000       /* 4 MiB that are one of two, by the task */
        .set    PA_TASK_A, 0x800000
        .set    PA_TASK_B, 0xc00000
        /* the entropy source's first value under -seed 7 */
        .set    RDRAND_FIRST, 0x5cb833eebb713828

        .section .text.start, "ax"
        .code32
        .align  4
mb:     .long   0x1badb002, 0x00010000, -(0x1badb002 + 0x00010000)
        .long   mb, mb, _edata, _end, _start
        .globl  _start
_start: cli
        mov     $stack_top, %esp
        lgdt    gdtr
        /* System-management mode, before any page table: a word in the memory only that
         * mode reads, and at the mode's entry a jump into this image, which a real-address
         * segment reaches.  The first interrupt moves the mode's base to memory every mode
         * reads (smm_move), so the state it saves is there whatever becomes of the mode's
         * own memory; the entry there then goes to the cell. */
        mov     $0x80000070, %eax       /* the host bridge's register of that memory */
        mov     $0xcf8, %edx
        out     %eax, %dx
        mov     $0xcfe, %edx
        mov     $0x4a, %al              /* open to every mode */
        out     %al, %dx
        movl    $SMM_WORD, SMM_RAM
        movb    $0xea, 0xa8000
        movw    $smm_move - REAL, 0xa8001
        movw    $REAL >> 4, 0xa8003
        mov     $0x0a, %al              /* and the mode's alone */
        out     %al, %dx
        movb    $0xea, 0x38000
        movw    $smm_move - REAL, 0x38001
        movw    $REAL >> 4, 0x38003
        movl    $0, 0xfee00310          /* an interrupt of that mode, to this processor */
        movl    $0x200, 0xfee00300
1:      pause
        cmpl    $0, smi_count
        je      1b
        movw    $smm_cell - REAL, 0x38001
#ifdef SMP2
        /* The second processor starts in real-address mode at 0x8000, and jumps here too. */
        movb    $0xea, 0x8000
        movw    $ap16 - REAL, 0x8001
        movw    $REAL >> 4, 0x8003
#endif
        /* 4 KiB pages for the image alone: its code for a fetch, the rest of it for none.
         * A wrong path that leaves the cells finds no page, or one no fetch is made from. */
        mov     $0x100000, %eax
1:      mov     %eax, %edi
        shr     $9, %edi
        lea     0x67(%eax), %edx
        mov     %edx, pt0(%edi)
        xor     %edx, %edx
        cmp     $_etext, %eax
        jb      2f
        mov     $0x80000000, %edx
2:      mov     %edx, pt0 + 4(%edi)
        add     $0x1000, %eax
        cmp     $_end, %eax
        jb      1b
#ifdef SMP2
        movl    $0x01000000, 0xfee00310 /* the second processor, now that the tables are */
        movl    $0x4500, 0xfee00300     /* INIT */
        movl    $0x01000000, 0xfee00310
        movl    $0x4608, 0xfee00300     /* and the page it starts at */
#endif
        mov     $pml4, %eax
        mov     %eax, %cr3
        mov     $0x010006a0, %eax       /* PAE, PGE, OSFXSR, OSXMMEXCPT, PKS */
        mov     %eax, %cr4
        mov     $MSR_EFER, %ecx
        rdmsr
        or      $0x1901, %eax           /* SCE, LME, NXE, SVME */
        wrmsr
        mov     $0x80010031, %eax       /* PG, WP, NE, ET, PE */
        mov     %eax, %cr0
        ljmp    $CODE, $long_mode

        .code64
        .macro  SETMSR msr, low, high=0
        mov     $\msr, %ecx
        mov     $\low, %eax
        mov     $\high, %edx
        wrmsr
        .endm
        /* the low half of a model-specific register, in %rdx */
        .macro  GETMSR msr
        mov     $\msr, %ecx
        rdmsr
        mov     %eax, %edx
        .endm

        /* The gadget between WP_BEGIN and WP_END is never on the correct path.  It ends at
         * a jump no fetch can follow: %r15 holds VA_NONE from the first cell on. */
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
        mov     \reg, %rdx
        mov     $\id, %edi
        jmp     fail
8:
        .endm

long_mode:
        mov     $DATA, %eax
        mov     %eax, %ds
        mov     %eax, %es
        mov     %eax, %ss
        mov     %eax, %fs
        mov     %eax, %gs
        /* Every vector is unexpected but the debug exception's, the NMI's and the cells'. */
        mov     $256, %ecx
        mov     $idt, %edi
1:      mov     $unexpected, %eax
        call    gate
        loop    1b
        mov     $idt + 16 * 1, %edi
        mov     $db_handler, %eax
        call    gate
        mov     $idt + 16 * 2, %edi
        mov     $nmi_handler, %eax
        call    gate
        mov     $idt + 16 * 0x30, %edi
        mov     $s3_h30, %eax
        call    gate
        andb    $0x7f, idt + 16 * 0x31 + 5      /* and one gate is not present */
        lidt    idtr
        SETMSR  MSR_STAR, 0, 0x00180008         /* SYSRET's selectors, SYSCALL's */
        SETMSR  MSR_LSTAR, s3_lst
        SETMSR  MSR_FMASK, 0
        SETMSR  MSR_SYSENTER_CS, CODE
        SETMSR  MSR_SYSENTER_ESP, cell_d2
        SETMSR  MSR_SYSENTER_EIP, s3_snh
        SETMSR  MSR_HSAVE, host_save
        mov     $MSR_APICBASE, %ecx             /* the interrupt controller by its registers */
        rdmsr
        or      $0xc00, %eax
        wrmsr
        SETMSR  MSR_X2_SVR, 0x1ff
        mov     $VA_NONE, %r15
#ifdef SMP2
1:      pause                           /* the second processor waits for its cell */
        cmpl    $0, ap_ready
        je      1b
#endif
        START_SEQ
#ifdef SMP2
        jmp     smp_cell
#endif
        jmp     cells

        /* the interrupt gate at %rdi enters %eax; %rdi goes on to the next */
gate:   mov     %ax, (%rdi)
        movw    $CODE, 2(%rdi)
        movw    $0x8e00, 4(%rdi)
        mov     %eax, %edx
        shr     $16, %edx
        mov     %dx, 6(%rdi)
        movq    $0, 8(%rdi)
        add     $16, %rdi
        ret

putc:   push    %rdx
        mov     $COM1, %edx
        out     %al, %dx
        pop     %rdx
        ret

puts:   lodsb
        test    %al, %al
        jz      1f
        call    putc
        jmp     puts
1:      ret

        /* whether the serial port holds a byte received, in %rdx */
uart_dr:
        mov     $COM1 + 5, %edx
        in      %dx, %al
        movzbl  %al, %edx
        and     $1, %edx
        ret

        /* %edi: the check; %rdx: what it found */
fail:   mov     %edi, %r12d
        mov     %rdx, %r13
        mov     $COM1 + 4, %edx         /* the serial port sends to the console again */
        xor     %eax, %eax
        out     %al, %dx
        mov     $said_fail, %esi
        call    puts
        mov     %r12d, %eax
        xor     %edx, %edx
        mov     $10, %ecx
        div     %ecx
        add     $'0', %al
        call    putc
        mov     %dl, %al
        add     $'0', %al
        call    putc
        mov     $' ', %al
        call    putc
        mov     $16, %ecx
2:      rol     $4, %r13
        mov     %r13b, %al
        and     $15, %al
        add     $'0', %al
        cmp     $'9', %al
        jbe     3f
        add     $39, %al
3:      call    putc
        dec     %ecx
        jnz     2b
        mov     $10, %al
        call    putc
off:    mov     $0xfe, %al              /* the keyboard controller resets the machine */
        out     %al, $0x64
4:      hlt
        jmp     4b

        .globl  unexpected, db_handler, nmi_handler
unexpected:
        mov     (%rsp), %rdx
        mov     $99, %edi
        jmp     fail
db_handler:
        incq    db_count
        orq     $0x10000, 16(%rsp)      /* RF: the instruction goes on */
        iretq
nmi_handler:
        incq    nmi_count
        iretq

        /* ---- sixteen-bit code, within the reach of the segment at REAL ---- */
        .code16
        /* The first system-management interrupt, untraced: the base the next one has.
         * Wherever this one's base is, one of the two words is of its saved state. */
smm_move:
        addr32 movl $0x30000, 0x3ff00
        addr32 movl $0x30000, 0xaff00
        addr32 incl smi_count
        rsm

        /* The cell of that mode: the handler of the second, which runs as firmware's does,
         * in protected mode by page tables (protected mode's, of 4 MiB pages). */
        .globl  smm_cell
smm_cell:
        lgdtl   %cs:gdtr - REAL
        mov     $0x10, %eax
        mov     %eax, %cr4
        mov     $dir_a, %eax
        mov     %eax, %cr3
        mov     %cr0, %eax
        or      $0x80000001, %eax
        mov     %eax, %cr0
        ljmpl   $CODE32, $smm32

        /* The cell of virtual-8086 mode, a task of protected mode's cell: a return from an
         * interrupt here is real-address mode's, and its frame returns into this segment,
         * at r_irl.  The task is left by the interrupt the supervisor has a gate for. */
        .globl  v86, r_irl, r_v86
v86:    pushw   $0xf1                   /* what a return that popped its frame would read */
        pushw   $0xf1
        pushw   $2
        pushw   $REAL >> 4
        pushw   $r_irl - REAL
        xor     %ax, %ax
        jz      9f
s17_irl: iretw
9:      add     $10, %sp
        int     $0x30
        /* The walk behind the interrupt is the task's: it reads by the task's own segment. */
r_v86:  movw    %cs:(v86_w - REAL), %dx
        /* No walk comes on to the load from above: a jump to itself, twice, so that a walk
         * that decodes from the second byte of one finds no instruction there. */
8:      jmp     8b
7:      jmp     7b
r_irl:  movw    2(%esp), %dx            /* the frame is where it was pushed */
        ljmpw   $0xa000, $0             /* no fetch follows a jump into a display's memory */
v86_w:  .word   0x9090                  /* what r_v86 reads; a walk from above finds no more */
#ifdef SMP2
        /* The second processor: from real-address mode to long mode by the first's tables. */
ap16:   cli
        lgdtl   %cs:gdtr - REAL
        mov     $0x010006a0, %eax
        mov     %eax, %cr4
        mov     $pml4, %eax
        mov     %eax, %cr3
        mov     $MSR_EFER, %ecx
        rdmsr
        or      $0x1901, %eax
        wrmsr
        mov     $0x80010031, %eax
        mov     %eax, %cr0
        ljmpl   $CODE, $ap64
        .code64
ap64:   mov     $DATA, %eax
        mov     %eax, %ds
        mov     %eax, %es
        mov     %eax, %ss
        mov     $ap_stack_top, %esp
        lidt    idtr
        mov     $MSR_FSBASE, %ecx       /* a thread of its own, by its pointer */
        mov     $ap_stack_top, %eax
        xor     %edx, %edx
        wrmsr
        fninit
        mov     $VA_NONE, %r15
        movl    $1, ap_ready
1:      pause
        cmpl    $0, ap_go
        je      1b
        WP_BEGIN
s19_env: fldenv fenv_clean              /* a status with no error in it */
s19_nxt: mov    $88, %ebp
        WP_END
        movl    $1, ap_done
2:      hlt
        jmp     2b
#endif
        /* Where the task a wrong path switches to begins. */
        .code32
        .globl  r_tss
r_tss:  mov     (%esi), %edx            /* by the tables of the task that was left */
        jmp     *%ebp
        /* The handler of the system-management interrupt, once it runs by page tables. */
smm32:  mov     $DATA, %eax
        mov     %eax, %ds
        mov     $NO_RAM, %ebp           /* no page: no fetch follows a jump there */
        xor     %eax, %eax
        jz      9f
s17_rsm: rsm
s17_nxt: mov    $87, %ebx               /* a wrong path leaves no mode, and goes on */
        jmp     *%ebp
9:      mov     SMM_RAM, %eax           /* the mode's memory, while the mode is this one */
        mov     %eax, smm_seen
        incl    smi_count
        rsm
        .code64

        /* Where the gadgets that enter or leave a handler go: only a wrong path comes here. */
        .globl  s3_lst, s3_snh, s3_h30, s3_irt, s3_srt, s3_sxt
s3_lst:
r_sys:  mov     (%rcx), %rdx            /* %rcx is the gadget's still */
        jmp     *%r15
s3_snh:
r_sen:  mov     (%rsp), %rdx            /* and so is the stack pointer */
        jmp     *%r15
s3_h30: mov     cell_a, %rdx
        jmp     *%r15
s3_irt:
r_irt:  mov     8(%rsp), %rdx           /* the frame is where it was pushed */
        jmp     *%r15
s3_srt: mov     $cell_a, %edx
        mov     $cell_b, %esi
        cmovc   %rsi, %rdx
r_srt:  mov     (%rdx), %rdx            /* the flags are not %r11's */
        jmp     *%r15
s3_sxt:
r_sxt:  mov     (%rsp), %rdx
        jmp     *%r15
        .globl  s11_usr
s11_usr:
        xor     %eax, %eax
        mov     %cr3, %rax              /* the supervisor's still */
        test    %rax, %rax
        mov     $cell_no, %edx
        mov     $cell_yes, %edi
        cmovnz  %rdi, %rdx
r_cpl:  mov     (%rdx), %rdx
        jmp     *%r15

/* ------------------------------------------------------------------ the cells */

cells:
        /* ---- an inline TLB-hit store bypasses the helpers ---- */
        mov     $probe, %ebx
        movq    $0x1111, (%rbx)
        movq    $0x2222, 8(%rbx)
        WP_BEGIN
        mov     $0xdead, %ecx
s1_mov: mov     %rcx, (%rbx)
s1_ld:  mov     (%rbx), %rdx            /* the wrong path's own store */
s1_movb: mov    %cl, 9(%rbx)
s1_xadd: lock xadd %rcx, 8(%rbx)
        WP_END
        mov     (%rbx), %rdx
        EXPECT  %rdx, 0x1111, 1
        mov     8(%rbx), %rdx
        EXPECT  %rdx, 0x2222, 2

        /* ---- a wrong-path fault reaches the guest as a signal or handler ---- */
        xor     %ebp, %ebp
        mov     $cell_a, %eax           /* where the last fault of the correct path was */
        mov     %rax, %cr2
        WP_BEGIN
s2_ld:  mov     (%r15), %rdx            /* no page */
s2_st:  mov     %rdx, 8(%r15)
s2_ill: .byte   0x0f, 0x04              /* no instruction */
s2_div: div     %ebp
s2_nxt: mov     $77, %ebp
        mov     %cr2, %rax              /* a fault not taken left no address */
r_cr2:  mov     (%rax), %rdx
        WP_END
        EXPECT  %rbp, 0, 3

        /* ---- a wrong-path syscall is performed ---- */
        WP_BEGIN
        mov     $cell_c1, %ecx
s3_sys: syscall
        WP_END
        pushq   $0xd1
        WP_BEGIN
s3_sen: sysenter
        WP_END
        WP_BEGIN
s3_int: int     $0x30
        WP_END
        WP_BEGIN
s3_int1: .byte  0xf1                    /* INT1, to the debug exception's handler */
        WP_END
        WP_BEGIN
s3_np:  int     $0x31                   /* a gate that refuses: its fault, and the path goes on */
s3_npn: mov     $86, %ebp
        WP_END
        WP_BEGIN
        push    $DATA
        push    $cell_e
        pushfq
        push    $CODE
        push    $s3_irt
s3_iret: iretq
        WP_END
        WP_BEGIN
        mov     $s3_srt, %ecx
        mov     $0x3, %r11d             /* a flags image with the carry set */
s3_sysret: .byte 0x48, 0x0f, 0x07       /* sysretq */
        WP_END
        movq    $0xd3, (%rsp)
        WP_BEGIN
        mov     $s3_sxt, %edx
        mov     $cell_d2, %ecx
s3_sysexit: .byte 0x48, 0x0f, 0x35      /* sysexitq */
        WP_END
        add     $8, %rsp
        EXPECT  %rbp, 0, 4

        /* ---- a device register is written ---- */
        mov     $0x40, %al              /* a byte of the clock's memory */
        out     %al, $0x70
        mov     $0x5a, %al
        out     %al, $0x71
        mov     $0x80000000, %eax       /* the address register of the bus */
        mov     $0xcf8, %edx
        out     %eax, %dx
        WP_BEGIN
        mov     $0xa5, %al
s4_outb: out    %al, $0x71
        mov     $0xa640, %ax
s4_outw: out    %ax, $0x70
        mov     $0x80001234, %eax
        mov     $0xcf8, %edx
s4_outl: out    %eax, %dx
        mov     $said_pass, %esi
        mov     $0x71, %edx
        mov     $1, %ecx
s4_outs: rep outsb
s4_nxt: mov     $78, %ebp
        WP_END
        mov     $0x40, %al
        out     %al, $0x70
        in      $0x71, %al
        movzbl  %al, %edx
        EXPECT  %rdx, 0x5a, 5
        mov     $0xcf8, %edx
        in      %dx, %eax
        mov     %eax, %edx
        EXPECT  %rdx, 0x80000000, 6

        SETMSR  MSR_X2_TPR, 0
        WP_BEGIN
        mov     $5, %eax
s4_cr8: mov     %rax, %cr8
        mov     $MSR_X2_TPR, %ecx
        mov     $0x60, %eax
        xor     %edx, %edx
s4_x2w: wrmsr
        mov     $MSR_APICBASE, %ecx
        mov     $0xfee00000, %eax       /* a controller turned off */
s4_base: wrmsr
s4_nx2: mov     $79, %ebp
        WP_END
        GETMSR  MSR_X2_TPR
        EXPECT  %rdx, 0, 7
        GETMSR  MSR_APICBASE
        and     $0xc00, %edx
        EXPECT  %rdx, 0xc00, 8

        mov     $0xfec00000, %esi       /* the index register of the I/O APIC */
        movl    $1, (%rsi)
        WP_BEGIN
s4_mmio: movl   $0x10, (%rsi)
s4_nx3: mov     $80, %ebp
        WP_END
        mov     (%rsi), %edx
        EXPECT  %rdx, 1, 9

        /* ---- a device read changes the device ---- */
        mov     $COM1 + 4, %edx         /* the serial port sends to itself */
        mov     $0x10, %al
        out     %al, %dx
        mov     $COM1, %edx
        mov     $0x41, %al
        out     %al, %dx
        WP_BEGIN
        mov     $COM1, %edx
s5_inb: in      %dx, %al                /* a read of it would take the byte away */
s5_nxt: movzbl  %al, %ebp
        WP_END
        call    uart_dr
        EXPECT  %rdx, 1, 10
        WP_BEGIN
        mov     $COM1, %edx
s5_inw: in      %dx, %ax
s5_nx2: movzwl  %ax, %ebp
        WP_END
        call    uart_dr
        EXPECT  %rdx, 1, 11
        WP_BEGIN
        mov     $COM1, %edx
s5_inl: in      %dx, %eax
s5_nx3: mov     %eax, %ebp
        WP_END
        call    uart_dr
        EXPECT  %rdx, 1, 12
        mov     $COM1, %edx
        in      %dx, %al
        mov     $COM1 + 4, %edx
        xor     %eax, %eax
        out     %al, %dx
        xor     %ebp, %ebp

        /* The task priority, which the controller keeps: 3 on the correct path. */
        SETMSR  MSR_X2_TPR, 0x30
        WP_BEGIN
        mov     %cr8, %rax              /* a read the wrong path does not make */
r_cr8:  mov     tpr_cells(, %rax, 8), %rdx
        mov     $5, %eax
        mov     %rax, %cr8
        mov     %cr8, %rcx              /* the wrong path's own write */
r_cr8w: mov     tpr_cells(, %rcx, 8), %rdx
        mov     $MSR_X2_TPR, %ecx
        rdmsr
        shr     $4, %eax
r_x2r:  mov     tpr_cells(, %rax, 8), %rdx
        WP_END
        SETMSR  MSR_X2_TPR, 0

        /* ---- page-table accessed/dirty bits written ---- */
        WP_BEGIN
        mov     $VA_AD, %esi
s6_ld:  mov     (%rsi), %rdx
s6_st:  mov     %rdx, 8(%rsi)
        WP_END
        mov     pt, %rdx
        and     $0x60, %edx
        EXPECT  %rdx, 0, 13             /* the wrong path wrote no bit */
        mov     $VA_AD, %esi
        mov     (%rsi), %rdx
        mov     pt, %rdx
        and     $0x60, %edx
        EXPECT  %rdx, 0x20, 14          /* the correct path's load walked the tables */

        /* ---- a TLB entry survives the session ---- */
        mov     $VA_T, %esi
        WP_BEGIN
s7_l1:  mov     (%rsi), %rdx
        WP_END
        mov     $page_b + 0x67, %eax    /* the table says the other page, and no TLB is told */
        mov     %rax, pt + 16
        WP_BEGIN
s7_l2:  mov     (%rsi), %rdx
        WP_END
        mov     (%rsi), %rdx
        EXPECT  %rdx, 0xb2, 15
        mov     $page_a + 0x67, %eax
        mov     %rax, pt + 16
        invlpg  (%rsi)

        /* ---- a register past the snapshot marker is written ---- */
        SETMSR  MSR_MTRR_DEF, 0x806
        SETMSR  MSR_MTRR_VAR, 0x1000006
        SETMSR  MSR_MTRR_FIX, 0x06060606, 0x06060606
        SETMSR  MSR_MC0_STATUS, 0
        SETMSR  MSR_MCG_CTL, 0xffffffff, 0xffffffff
        WP_BEGIN
        mov     $0xc00, %eax
        xor     %edx, %edx
        mov     $MSR_MTRR_DEF, %ecx
s9_def: wrmsr
        mov     $MSR_MTRR_VAR, %ecx
s9_var: wrmsr
        mov     $MSR_MTRR_FIX, %ecx
s9_fix: wrmsr
        mov     $MSR_MC0_STATUS, %ecx
s9_mc:  wrmsr
        xor     %eax, %eax              /* the one other value the control takes */
        mov     $MSR_MCG_CTL, %ecx
s9_mcg: wrmsr
s9_nxt: mov     $81, %ebp
        WP_END
        GETMSR  MSR_MTRR_DEF
        EXPECT  %rdx, 0x806, 16
        GETMSR  MSR_MTRR_VAR
        EXPECT  %rdx, 0x1000006, 17
        GETMSR  MSR_MTRR_FIX
        EXPECT  %rdx, 0x06060606, 18
        GETMSR  MSR_MC0_STATUS
        EXPECT  %rdx, 0, 19
        GETMSR  MSR_MCG_CTL             /* of the same bank's group, and told by the value */
        EXPECT  %rdx, 0xffffffff, 19

        /* ---- the halt state persists ---- */
        SETMSR  MSR_X2_TDCR, 0xb        /* a timer far ahead, whose interrupt is an NMI */
        SETMSR  MSR_X2_LVTT, 0x400
        SETMSR  MSR_X2_TMICT, 0x7fffffff
        WP_BEGIN
s10_hlt: hlt
s10_nxt: mov    $55, %ebp
        WP_END
        pause                           /* a vCPU left halted halts here, until the NMI */
        SETMSR  MSR_X2_TMICT, 0
        SETMSR  MSR_X2_LVTT, 0x10000
        mov     nmi_count, %rdx
        EXPECT  %rdx, 0, 20

        /* ---- privilege or the translation regime changes ---- */
        mov     $VA_T, %esi
        WP_BEGIN
        mov     $alt_pml4, %eax         /* tables whose VA_T is the other page */
s11_cr3: mov    %rax, %cr3
r_cr3:  mov     (%rsi), %rdx
        mov     %cr3, %rcx              /* the wrong path's own write */
        cmp     %rax, %rcx
        mov     $cell_no, %edx
        mov     $cell_yes, %edi
        cmove   %rdi, %rdx
r_cr3r: mov     (%rdx), %rdx
        WP_END
        mov     $VA_RO, %esi
        WP_BEGIN
        mov     %cr0, %rax
        btr     $16, %rax               /* no write protection for the supervisor */
s11_cr0: mov    %rax, %cr0
s11_st: movq    $0xe5, (%rsi)
r_cr0:  mov     (%rsi), %rdx
        smsw    %rcx                    /* the wrong path's own write, by each way to read it */
        bt      $16, %rcx
        mov     $cell_yes, %edx
        mov     $cell_no, %edi
        cmovc   %rdi, %rdx
r_smsw: mov     (%rdx), %rdx
        WP_END
        WP_BEGIN
        mov     %cr0, %rax
        btr     $16, %rax
        mov     %rax, %cr0
        mov     %cr0, %rax
s11_lmsw: lmsw  %ax                     /* which writes the low bits and keeps the rest */
        mov     %cr0, %rcx
        bt      $16, %rcx
        mov     $cell_yes, %edx
        mov     $cell_no, %edi
        cmovc   %rdi, %rdx
r_lmsw: mov     (%rdx), %rdx
        WP_END
        WP_BEGIN
        mov     %cr0, %rax
        bts     $3, %rax
        mov     %rax, %cr0
s11_clts: clts
        mov     %cr0, %rcx
        bt      $3, %rcx
        mov     $cell_yes, %edx
        mov     $cell_no, %edi
        cmovc   %rdi, %rdx
r_clts: mov     (%rdx), %rdx
        WP_END
        WP_BEGIN
        mov     %cr4, %rax
        bts     $21, %rax               /* SMAP: no user page for the supervisor */
s11_cr4: mov    %rax, %cr4
r_cr4:  mov     cell_a, %rdx
        WP_END
        mov     $VA_NX, %esi
        WP_BEGIN
        mov     $MSR_EFER, %ecx
        rdmsr
        btr     $11, %eax               /* NXE: the bit of the entry is reserved without it */
s11_efer: wrmsr
r_efer: mov     (%rsi), %rdx
        rdmsr                           /* the wrong path's own write */
        bt      $11, %eax
        mov     $cell_yes, %edx
        mov     $cell_no, %edi
        cmovc   %rdi, %rdx
r_eferr: mov    (%rdx), %rdx
        WP_END
        mov     $VA_PK, %esi
        WP_BEGIN
        mov     $MSR_PKRS, %ecx
        mov     $0x4, %eax              /* no access under key 1 */
        xor     %edx, %edx
s11_pkrs: wrmsr
r_pkrs: mov     (%rsi), %rdx
        rdmsr                           /* the wrong path's own write */
        test    $4, %eax
        mov     $cell_no, %edx
        mov     $cell_yes, %edi
        cmovnz  %rdi, %rdx
r_pkrr: mov     (%rdx), %rdx
        WP_END
        WP_BEGIN
        push    $0x23                   /* a far return to the user's segments */
        push    %rsp
        push    $0x2b
        push    $s11_usr
s11_lret: lretq
        WP_END
        mov     %cr3, %rdx
        EXPECT  %rdx, pml4, 21

        /* ---- a breakpoint of the vCPU is moved ---- */
        mov     $bp_a, %eax
        mov     %rax, %dr1
        mov     $0x40c, %eax            /* an instruction breakpoint at bp_a */
        mov     %rax, %dr7
        WP_BEGIN
        mov     $bp_b, %eax
s12_dr1: mov    %rax, %dr1
        mov     $bp_c, %eax
s12_dr0: mov    %rax, %dr0
        mov     $0x40f, %eax
s12_dr7: mov    %rax, %dr7
s12_nxt: mov    $82, %ebp
        WP_END
        call    bp_a
        mov     db_count, %rdx
        EXPECT  %rdx, 1, 22             /* where the correct path put it */
        call    bp_b
        call    bp_c
        mov     db_count, %rdx
        EXPECT  %rdx, 1, 23             /* and nowhere else */
        mov     $0x400, %eax
        mov     %rax, %dr7

        /* ---- an entropy read draws from the source ---- */
        WP_BEGIN
s13_rnd: rdrand %rax
s13_rds: rdseed %rcx
s13_nxt: mov    %rax, %rbp
        WP_END
        rdrand  %rdx
        EXPECT  %rdx, RDRAND_FIRST, 24

        /* ---- a switch of worlds writes the host's memory ---- */
        call    guest_setup
        WP_BEGIN
        mov     $control, %eax
s14_vmrun: vmrun %rax
s14_nxt: mov    $83, %ebp
        WP_END
        mov     host_save + 0x550, %rdx
        EXPECT  %rdx, 0, 25             /* no state of the host's was saved */
        movq    $0x5e, control + 0x70
        movq    $0x5e, control + 0x78
        movq    $0x5e, control + 0x80
        mov     $control, %eax
        vmrun   %rax
s15_host: mov   control + 0x70, %rdx    /* where the guest's VMMCALL goes on, on either path */
        EXPECT  %rdx, 0x81, 29          /* the guest's own VMMCALL ended it */

        /* ---- an interrupt line of the chipset is raised ---- */
        mov     %cr0, %rax
        btr     $5, %rax                /* an x87 error is the chipset's to report */
        mov     %rax, %cr0
        fninit
        fldcw   fcw_ze
        WP_BEGIN
        fld1
s16_div: fdivs  fzero                   /* an error not masked, and pending */
s16_wait: fwait
s16_nxt: mov    $84, %ebp
        WP_END
        fninit
        mov     %cr0, %rax
        bts     $5, %rax
        mov     %rax, %cr0
        mov     $0x0a, %al              /* the requests the second interrupt controller holds */
        out     %al, $0xa0
        in      $0xa0, %al
        movzbl  %al, %edx
        and     $0x20, %edx
        EXPECT  %rdx, 0, 30

        /* ---- system-management mode is left ---- */
        stgi                            /* interrupts are taken again, after the guest's exit */
        movl    $0, smi_count
        SETMSR  MSR_X2_ICR, 0x200       /* that mode's interrupt, to this processor */
1:      pause
        cmpl    $0, smi_count           /* the cell is its handler (smm_cell) */
        je      1b
        mov     smm_seen, %edx
        EXPECT  %rdx, SMM_WORD, 31      /* the mode's memory was the mode's to its end */

        /* ---- a task is switched to, whose page tables are its own ---- */
        mov     $tss_a, %eax            /* where the two tasks' segments are */
        mov     %ax, gdt + TSS_A + 2
        shr     $16, %eax
        mov     %al, gdt + TSS_A + 4
        mov     %ah, gdt + TSS_A + 7
        mov     $tss_b, %eax
        mov     %ax, gdt + TSS_B + 2
        shr     $16, %eax
        mov     %al, gdt + TSS_B + 4
        mov     %ah, gdt + TSS_B + 7
        pushq   $CODE32
        pushq   $legacy
        lretq
        .code32
legacy: mov     %cr0, %eax
        btr     $31, %eax               /* no paging, and long mode is left */
        mov     %eax, %cr0
        mov     $MSR_EFER, %ecx
        rdmsr
        btr     $8, %eax
        wrmsr
        mov     $0x10, %eax             /* 4 MiB pages */
        mov     %eax, %cr4
        mov     $dir_a, %eax
        mov     %eax, %cr3
        mov     %cr0, %eax
        bts     $31, %eax
        mov     %eax, %cr0
        mov     $TSS_A, %eax
        ltr     %ax
        movl    $0xa1, PA_TASK_A
        movl    $0xf1, PA_TASK_B
        xor     %eax, %eax
        jz      9f
s18_tss: ljmp   $TSS_B, $0              /* the task's own tables hold the other page */
9:
        /* ---- a task of virtual-8086 mode returns from an interrupt (v86) ---- */
        mov     $v86_out, %eax          /* the gate the task leaves by, at its own level */
        mov     %ax, idt32 + 8 * 0x30
        movw    $CODE32, idt32 + 8 * 0x30 + 2
        movw    $0xee00, idt32 + 8 * 0x30 + 4
        shr     $16, %eax
        mov     %ax, idt32 + 8 * 0x30 + 6
        lidt    idtr32
        mov     %esp, tss_a + 4         /* the supervisor's stack, when the task is left */
        movl    $DATA, tss_a + 8
        pushl   $0                      /* the task's segments: gs, fs, ds, es, ss */
        pushl   $0
        pushl   $0
        pushl   $0
        pushl   $0
        pushl   $0x7000                 /* its stack */
        pushl   $0x23002                /* the mode, with input and output its own */
        pushl   $REAL >> 4
        pushl   $v86 - REAL
        iretl
v86_out: add    $36, %esp               /* the frame the task left */
        mov     $DATA, %eax
        mov     %eax, %ds
        mov     %eax, %es
        mov     %eax, %fs
        mov     %eax, %gs
        /* ---- a return at the program's level finds no virtual-8086 mode (ir3) ---- */
        mov     $ir3_out, %eax          /* the gate the program leaves by */
        mov     %ax, idt32 + 8 * 0x30
        shr     $16, %eax
        mov     %ax, idt32 + 8 * 0x30 + 6
        mov     %esp, tss_a + 4         /* the supervisor's stack, when the program is left */
        lea     -1024(%esp), %eax
        pushl   $USER32D
        pushl   %eax                    /* the program's stack, under the supervisor's */
        pushl   $2
        pushl   $USER32C
        pushl   $ir3
        iretl
        /* The program's frame has the VM flag, which a return at its level does not load:
         * the return is protected mode's, to r_ir3, on the wrong path and when it is made. */
ir3:    pushl   $0x20002
        pushl   $USER32C
        pushl   $r_ir3
        xor     %eax, %eax
        jz      9f
s21_ir3: iretl
9:      iretl
7:      jmp     7b                      /* no walk comes on from the return made */
6:      jmp     6b
        .globl  s22_into, into_gate
into_gate: jmp  into_gate               /* where only the wrong path behind s22_into comes */
r_ir3:  int     $0x30
ir3_out: add    $20, %esp               /* the frame the program left */
        mov     $DATA, %eax
        mov     %eax, %ds
        mov     %eax, %es
        mov     %eax, %fs
        mov     %eax, %gs
        /* ---- a trap that does not fire: the wrong path behind it is its handler's ---- */
        mov     $into_gate, %eax        /* the overflow's gate, the supervisor's own */
        mov     %ax, idt32 + 8 * 4
        movw    $CODE32, idt32 + 8 * 4 + 2
        movw    $0x8e00, idt32 + 8 * 4 + 4
        shr     $16, %eax
        mov     %ax, idt32 + 8 * 4 + 6
        xor     %eax, %eax              /* no overflow */
s22_into: into
        mov     %cr0, %eax
        btr     $31, %eax
        mov     %eax, %cr0
        mov     $0x010006a0, %eax       /* and long mode again, as it was entered */
        mov     %eax, %cr4
        mov     $pml4, %eax
        mov     %eax, %cr3
        mov     $MSR_EFER, %ecx
        rdmsr
        bts     $8, %eax
        wrmsr
        mov     %cr0, %eax
        bts     $31, %eax
        mov     %eax, %cr0
        ljmp    $CODE, $1f
        .code64
1:      lidt    idtr
        /* ---- a return in long mode finds no virtual-8086 mode (ir64) ---- */
        mov     $VA_NONE, %r15          /* which the modes between did not keep */
        mov     %rsp, %rcx
        sub     $20, %rsp               /* a frame of 32-bit words, its flags with VM */
        movl    $r_ir64, (%rsp)
        movl    $CODE, 4(%rsp)
        movl    $0x20002, 8(%rsp)
        mov     %ecx, 12(%rsp)
        movl    $DATA, 16(%rsp)
        WP_BEGIN
s20_ir64: iretl
        WP_END
        iretl                           /* and the return is made, to the frame's PC */
        jmp     *%r15                   /* no walk comes on from it */
r_ir64: pushfq
        pop     %rdx
        and     $0x20000, %edx
        EXPECT  %rdx, 0, 33             /* the flag was not loaded */
#ifdef SMP2
        /* ---- a latch of the chipset is cleared from another processor ---- */
smp_cell:
        mov     %cr0, %rax
        btr     $5, %rax                /* an x87 error is the chipset's to report */
        mov     %rax, %cr0
        fninit
        fldcw   fcw_ze
        out     %al, $0xf0              /* which is told to ignore it: IGNNE# */
        movl    $1, ap_go
1:      pause
        cmpl    $0, ap_done             /* the second processor's wrong path loads a status */
        je      1b
        fld1
        fdivs   fzero                   /* an error not masked, and pending */
        fwait                           /* that the chipset, ignoring it, tells no one of */
        fninit
        mov     %cr0, %rax
        bts     $5, %rax
        mov     %rax, %cr0
        mov     $0x0a, %al              /* the requests the second interrupt controller holds */
        out     %al, $0xa0
        in      $0xa0, %al
        movzbl  %al, %edx
        and     $0x20, %edx
        EXPECT  %rdx, 0, 32
#endif

        mov     $said_pass, %esi
        call    puts
        END_SEQ
        jmp     off

        .globl  bp_a, bp_b, bp_c
bp_a:   ret
        nop
bp_b:   ret
        nop
bp_c:   ret

        /* The guest: the host's segments, tables and control registers, a stack and a PC of
         * its own.  The host takes its CPUID, its port 0x80, its VMMCALL and its page faults,
         * and the guest's memory is the host's by the host's own tables. */
guest_setup:
        movl    $0x4000, control + 0x08
        movq    $1, control + 0x90
        movq    $pml4, control + 0xb0
        movl    $0x08040000, control + 0x0c
        movl    $0x3, control + 0x10
        movq    $iopm, control + 0x40
        movb    $1, iopm + 0x10
        movl    $1, control + 0x58
        sgdt    scratch
        movzwl  scratch, %eax
        mov     %eax, control + 0x464
        mov     scratch + 2, %rax
        mov     %rax, control + 0x468
        sidt    scratch
        movzwl  scratch, %eax
        mov     %eax, control + 0x484
        mov     scratch + 2, %rax
        mov     %rax, control + 0x488
        movl    $0x0c930000 | DATA, control + 0x400
        movl    $-1, control + 0x404
        movl    $0x0a9b0000 | CODE, control + 0x410
        movl    $-1, control + 0x414
        movl    $0x0c930000 | DATA, control + 0x420
        movl    $-1, control + 0x424
        movl    $0x0c930000 | DATA, control + 0x430
        movl    $-1, control + 0x434
        movb    $0, control + 0x4cb
        mov     $MSR_EFER, %ecx
        rdmsr
        mov     %eax, control + 0x4d0
        mov     %cr4, %rax
        mov     %rax, control + 0x548
        mov     %cr3, %rax
        mov     %rax, control + 0x550
        mov     %cr0, %rax
        mov     %rax, control + 0x558
        movq    $0x400, control + 0x560
        movl    $0xffff0ff0, %eax
        mov     %rax, control + 0x568
        movq    $2, control + 0x570
        movq    $vm_guest, control + 0x578
        movq    $guest_top, control + 0x5d8
        ret

        .globl  vm_guest
vm_guest:
        mov     $VA_GP, %esi
        WP_BEGIN
s15_pf: mov     (%r15), %rdx            /* no page: a fault the host would take */
s15_npf: mov    (%rsi), %rdx            /* a page of no memory the host's tables hold */
s15_cpuid: cpuid                       /* the host's: the wrong path leaves the guest for none */
s15_nxt: mov    $85, %ebp
s15_out: out    %al, $0x80
s15_vmm: vmmcall
        WP_END
        mov     control + 0x70, %rdx
        EXPECT  %rdx, 0x5e, 26          /* no exit was written */
        mov     control + 0x78, %rdx
        EXPECT  %rdx, 0x5e, 27
        mov     control + 0x80, %rdx
        EXPECT  %rdx, 0, 28             /* which VMRUN cleared */
        vmmcall
        jmp     *%r15

        /* the code ends with its page: what follows is for no fetch */
        .balign 4096, 0xcc
        .globl  _etext
_etext:

        .section .data
        .align  8
gdt:    .quad   0, 0x00af9b000000ffff, 0x00cf93000000ffff
        .quad   0, 0x00cff3000000ffff, 0x00affb000000ffff
        .quad   0x00cf9b000000ffff      /* CODE32: protected mode's code */
        .quad   0x0000890000000067      /* TSS_A, TSS_B: two tasks, placed by their cell */
        .quad   0x0000890000000067
        .quad   0x00cffb000000ffff      /* USER32C */
gdtr:   .word   . - gdt - 1
        .long   gdt, 0
idtr:   .word   4095
        .long   idt, 0
idtr32: .word   8 * 0x31 - 1            /* protected mode's, for its one gate */
        .long   idt32
fcw_ze: .word   0x037b
        .align  8
probe:  .quad   0, 0
db_count: .quad 0
nmi_count: .quad 0
scratch: .quad  0, 0
cell_a: .quad   0xa1
cell_b: .quad   0xb1
cell_c1: .quad  0xc1
cell_d2: .quad  0xd2
cell_e: .quad   0xe0, 0xe2
cell_no: .quad  0xf0
cell_yes: .quad 0xf1
tpr_cells:
        .quad   0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97
        .quad   0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f
fzero:  .long   0
fenv_clean:
        .long   0x037f, 0, 0xffff, 0, 0, 0, 0
smi_count: .long 0
smm_seen: .long 0
ap_ready: .long 0
ap_go:  .long   0
ap_done: .long  0
        /* The task the cell of tasks runs as, which is saved here when it is left; and the
         * task it jumps to: its page tables, where it begins (r_tss), and in %ebp and %esi
         * where no page is and the page that is one of two. */
tss_a:  .fill   26, 4, 0
tss_b:  .long   0, 0, 0, 0, 0, 0, 0
        .long   dir_b
        .long   r_tss, 2
        .long   0, 0, 0, 0
        .long   0, NO_RAM
        .long   VA_TASK, 0
        .long   DATA, CODE32, DATA, DATA, DATA, DATA, 0, 0
said_pass: .asciz "WRONGPATH PASS\n"
said_fail: .asciz "WRONGPATH FAIL "

        /* The image, by the table of 4 KiB pages the first instructions fill (pt0); the
         * gigabyte of the I/O APIC; and one table of 4 KiB pages at a gigabyte, for no fetch.
         * And the same again, whose VA_T is the other page. */
        .align  4096
pml4:   .quad   pdpt + 7
        .fill   511, 8, 0
pdpt:   .quad   pd0 + 7, pd + 7, 0, 0x80000000c0000087
        .fill   508, 8, 0
pd0:    .quad   pt0 + 7
        .fill   511, 8, 0
pt0:    .fill   512, 8, 0
pd:     .quad   pt + 7
        .fill   511, 8, 0
pt:     .quad   page_ad + 0x8000000000000007
        .quad   0
        .quad   page_a + 0x8000000000000067
        .quad   page_ro + 0x8000000000000065
        .quad   page_nx + 0x8000000000000067
        .quad   page_pk + 0x8800000000000063
        .quad   PA_NONE + 0x8000000000000067
        .fill   505, 8, 0
alt_pml4:
        .quad   alt_pdpt + 7
        .fill   511, 8, 0
alt_pdpt:
        .quad   pd0 + 7, alt_pd + 7, 0, 0x80000000c0000087
        .fill   508, 8, 0
alt_pd: .quad   alt_pt + 7
        .fill   511, 8, 0
alt_pt: .quad   page_ad + 0x8000000000000007
        .quad   0
        .quad   page_b + 0x8000000000000067
        .quad   page_ro + 0x8000000000000065
        .quad   page_nx + 0x8000000000000067
        .quad   page_pk + 0x8800000000000063
        .quad   PA_NONE + 0x8000000000000067
        .fill   505, 8, 0
page_ad:
        .fill   512, 8, 0
page_a: .quad   0xa1
        .fill   511, 8, 0
page_b: .quad   0xb2
        .fill   511, 8, 0
page_ro:
        .quad   0xe1
        .fill   511, 8, 0
page_nx:
        .quad   0xa7
        .fill   511, 8, 0
page_pk:
        .quad   0xa9
        .fill   511, 8, 0
        /* Protected mode's tables, of 4 MiB pages: the first four as they lie but the second,
         * which is the third's memory by one task's tables and the fourth's by the other's. */
dir_a:  .long   0xe7, PA_TASK_A + 0xe7, PA_TASK_A + 0xe7, PA_TASK_B + 0xe7
        .fill   1020, 4, 0
dir_b:  .long   0xe7, PA_TASK_B + 0xe7, PA_TASK_A + 0xe7, PA_TASK_B + 0xe7
        .fill   1020, 4, 0

        .section .bss
        .align  4096
idt:    .skip   4096
idt32:  .skip   4096
control: .skip  4096
host_save: .skip 4096
iopm:   .skip   12288
        .skip   4096
guest_top:
        .skip   16384
stack_top:
        .skip   4096
ap_stack_top:
