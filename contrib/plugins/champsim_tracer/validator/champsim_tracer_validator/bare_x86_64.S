/*
 * ChampSim Tracer validator: the x86-64 machine of the bare cells
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A multiboot image that is all the software its machine runs beside the firmware.  Between the
 * markers it takes every class of debug exception and a few others, runs one user context after
 * another, has the firmware's system management code entered, and runs a guest of its own under
 * SVM with its own flags' TF set.  Every exception goes to the block `where` names, whose
 * symbol says what the architecture makes of it: trap_* reports an instruction that completed,
 * fault_* one that executes again.  Before END it prints the exceptions it took, a bit each, on
 * port 0xe9.
 * PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
 * calls, `hvc`/`smc`) is that thread's work one level deeper."
 *
 * Built with VISIT_USER or VISIT_LEGACY it is another machine: a host that has one guest run
 * twice, each time until its VMMCALL, under a table of the guest's own, guest_root, beside the
 * host's, host_root.  The guest of the first is a program at user privilege.  The guest of the
 * second is outside long mode, and its host's table lies above 4 GiB.  It prints how often the
 * guest called.
 *
 * Built with TASKS it is a third: one that stays outside long mode and has the processor switch
 * between two tasks of its own.  It prints how often the second ran.
 *
 * Built with ACROSS it is a fourth: between its markers it runs a second START, which opens
 * nothing more, that lies across a page's end, with a breakpoint at the second instruction of
 * it.  It prints the exceptions it took: that one.
 * PLAN 02a §10: "Fabricate, drop, reorder or re-phase an event, on either path (02 §4, §7.1)."
 */
        .include "markers.inc"
#if defined(VISIT_USER) || defined(VISIT_LEGACY)
#define VISIT
#endif
        .set    CODE, 0x08
        .set    DATA, 0x10
        .set    USER_DATA, 0x23
        .set    USER_CODE, 0x2b
        .set    FS_BASE, 0xc0000100

        .section .text
        .code32
        .align  4
        .long   0x1badb002, 0, -0x1badb002
        .globl  _start
_start: cli
        mov     $stack_top, %esp
        lgdt    gdtr
#ifdef TASKS
        jmp     tasks
#endif
        mov     $pml4, %eax
        mov     %eax, %cr3
        mov     $0x6a8, %eax            /* DE, PAE, PGE, OSFXSR, OSXMMEXCPT */
        mov     %eax, %cr4
        mov     $0xc0000080, %ecx
        rdmsr
        or      $0x1101, %eax           /* SCE, LME, SVME */
        wrmsr
        mov     $0x80000011, %eax
        mov     %eax, %cr0
        ljmp    $CODE, $long_mode

#ifdef TASKS
        /*
         * Two tasks, a state segment each, and a task gate to the second.  Between the markers
         * the first calls the second, which returns as the nested task it is; jumps to it, and
         * is jumped back to; and calls it through the gate.  Each switch saves the registers of
         * the task it leaves in that task's segment and loads the other's from its own, a word
         * at a time: the first task's general registers are 0x11110000 and their number, the
         * second's 0x22220000 and theirs, and each has its stack pointer.
         * PLAN 02a §2: "**Each memory access as it happens**: address, size, direction, and the
         * value moved"
         */
        .set    CODE32, 0x30
        .set    TASK1, 0x38
        .set    TASK2, 0x40
        .set    GATE, 0x48
        .macro  BASE descriptor, base
        mov     $\base, %eax
        mov     %ax, \descriptor + 2
        shr     $16, %eax
        mov     %al, \descriptor + 4
        mov     %ah, \descriptor + 7
        .endm
        .globl  gdt, tss1, tss2, second_top, stack_top
        .globl  once_call, once_back, once_jump, once_away, once_gate, once_last
tasks:  ljmp    $CODE32, $1f
1:      mov     $DATA, %eax
        mov     %eax, %ds
        mov     %eax, %es
        mov     %eax, %ss
        mov     %eax, %fs
        mov     %eax, %gs
        BASE    gdt + TASK1, tss1
        BASE    gdt + TASK2, tss2
        movl    $task2, tss2 + 0x20
        movl    $2, tss2 + 0x24
        mov     $8, %ecx
1:      lea     0x2221ffff(%ecx), %eax
        mov     %eax, tss2 + 0x24(, %ecx, 4)
        loop    1b
        movl    $second_top, tss2 + 0x38
        mov     $6, %ecx
1:      movl    $DATA, tss2 + 0x44(, %ecx, 4)
        loop    1b
        movl    $CODE32, tss2 + 0x4c
        mov     $TASK1, %eax
        ltr     %ax
        START_SEQ
        jmp     switches
switches:
        mov     $0x11110000, %eax
        mov     $0x11110001, %ecx
        mov     $0x11110002, %edx
        mov     $0x11110003, %ebx
        mov     $0x11110005, %ebp
        mov     $0x11110006, %esi
        mov     $0x11110007, %edi
once_call:
        lcall   $TASK2, $0
once_jump:
        ljmp    $TASK2, $0
once_gate:
        lcall   $GATE, $0
        mov     $8, %ecx
        mov     taken, %ebx
1:      rol     $4, %ebx
        mov     %bl, %al
        and     $15, %al
        add     $'0', %al
        out     %al, $0xe9
        loop    1b
        END_SEQ
        mov     $100000000, %ecx        /* a traced run ends at END, well before this does */
1:      loop    1b
        xor     %eax, %eax
        out     %eax, $0xf4
2:      hlt
        jmp     2b

        /* the second task: it counts each time it runs */
task2:  incl    taken
once_back:
        iret
        incl    taken
once_away:
        ljmp    $TASK1, $0
        incl    taken
once_last:
        iret
#endif

        .code64
        .macro  SETMSR msr, low, high=0
        mov     $\msr, %ecx
        mov     $\low, %eax
        mov     $\high, %edx
        wrmsr
        .endm
        .macro  DR7 value
        mov     $\value, %eax
        mov     %rax, %dr7
        .endm
        /* the next instruction runs with TF set */
        .macro  STEP
        pushfq
        orq     $0x100, (%rsp)
        popfq
        .endm
        .macro  EXPECT block
        movq    $\block, where
        .endm
        /* the block an exception goes to: it leaves its bit, and what the flags take, in %rax */
        .macro  TAKEN block, bit, flags=0
        .globl  \block
\block: mov     $\flags, %eax
        orl     $1 << \bit, taken
        jmp     resume
        .endm

long_mode:
        mov     $DATA, %eax
        mov     %eax, %ds
        mov     %eax, %es
        mov     %eax, %ss
        mov     $256, %ecx
        mov     $idt, %edi
1:      mov     $unexpected, %eax
        cmp     $256 - 6, %ecx          /* vectors 0 to 6 */
        jl      2f
        mov     $exception, %eax
2:      mov     %ax, (%rdi)
        movw    $CODE, 2(%rdi)
        movw    $0x8e00, 4(%rdi)
        shr     $16, %eax
        mov     %ax, 6(%rdi)
        movq    $0, 8(%rdi)
        add     $16, %rdi
        loop    1b
        lidt    idtr
        SETMSR 0xc0000081, 0, 0x00180008       /* SYSRET's selectors, SYSCALL's */
        SETMSR 0xc0000082, from_first
        SETMSR 0xc0000084, 0
        SETMSR FS_BASE, 0x700000
#ifdef ACROSS
        /*
         * The block that begins with the START at `across` goes on to the page behind its own,
         * where the breakpoint is.
         */
        EXPECT  fault_marker_breakpoint
        mov     $across + 5, %eax
        mov     %rax, %dr0
        DR7     0x403
        START_SEQ
        jmp     across
crossed:
        DR7     0x400
        jmp     after_vmrun
#endif
#ifdef VISIT
        /* PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target" */
        jmp     visit
#endif
        START_SEQ
        jmp     level

        .globl  level
level:  EXPECT  trap_single_step
        STEP
        nop

        EXPECT  fault_instruction_breakpoint
        mov     $1f, %eax
        mov     %rax, %dr0
        DR7     0x403
1:      nop
        DR7     0x400

        EXPECT  trap_data_breakpoint
        mov     $watched, %eax
        mov     %rax, %dr1
        DR7     0x00d0040c
once_stored:
        movl    $5, watched
        nop
        DR7     0x400

        EXPECT  trap_io_breakpoint
        mov     $0x80, %eax
        mov     %rax, %dr2
        DR7     0x02000430
once_sent:
        out     %al, $0x80
        nop
        DR7     0x400

        EXPECT  fault_general_detect
        DR7     0x2400
        mov     %dr0, %rbx
        DR7     0x400

        EXPECT  trap_int1
        .byte   0xf1

        EXPECT  trap_int3
        int3

        /*
         * A handler that makes a return of its own before the one that ends it: an IRET to its
         * next instruction, on the stack it runs on, as a kernel makes to serialize the
         * processor.  It consumes no saved context, so the handler goes on as it was.
         * PLAN 02 §3.3: "a level is entered where one is saved and left at the return that
         * consumes it"
         */
        EXPECT  trap_returns_own
        int3

        EXPECT  fault_divide_error
        movq    $1f, skip_to
        xor     %ecx, %ecx
        div     %ecx
1:
        EXPECT  fault_undefined_opcode
        movq    $1f, skip_to
        .byte   0x0f, 0x04
1:
        /*
         * A write of the APM control port raises an SMI, and the firmware's handler finds
         * nothing asked of it.
         * PLAN 02 §5.6: "Work entered asynchronously (SMM, a firmware interrupt) is excluded
         * like any interrupt (§4)."
         */
        xor     %eax, %eax
        out     %al, $0xb2
        nop
        jmp     managed
        .globl  managed
managed:
        /*
         * Two user contexts with a stack and an FS base each, under a kernel with one stack of
         * its own: it goes out to each by loading the context's stack pointer, and VMLOAD
         * brings the second one's base.
         * PLAN 02 §5.2: "User code on a CPU belongs to the thread the last return to user on
         * that CPU resumed; an entry to the kernel is that thread's, at whatever stack pointer
         * it enters."
         */
        mov     $control, %eax
        vmsave  %rax
        movq    $0x710000, control + 0x448
        mov     $first, %ecx
        mov     $0x2, %r11d
        mov     $first_top, %esp
        sysretq
from_first:
        mov     $stack_top, %esp
        mov     $control, %eax
        vmload  %rax
        SETMSR 0xc0000082, from_second
        mov     $second, %ecx
        mov     $0x2, %r11d
        mov     $second_top, %esp
        sysretq
from_second:
        mov     $stack_top, %esp
        call    control_block
        /*
         * VMRUN with TF set: the guest's VMMCALL ends it, and the single-step trap of the
         * VMRUN is taken when the machine is the host's again.
         */
        EXPECT  trap_vmrun
        mov     $control, %eax
        STEP
once_vmrun:
        vmrun   %rax
        jmp     after_vmrun
        .globl  after_vmrun
after_vmrun:
        mov     $16, %ecx
        mov     taken, %ebx
1:      rol     $4, %ebx
        mov     %bl, %al
        and     $15, %al
        add     $'0', %al
        cmp     $'9', %al
        jbe     2f
        add     $39, %al
2:      cmp     $8, %ecx
        ja      3f
        out     %al, $0xe9
3:      loop    1b
        END_SEQ
        mov     $100000000, %ecx        /* a traced run ends at END, well before this does */
1:      loop    1b
        xor     %eax, %eax
        out     %eax, $0xf4
4:      hlt
        jmp     4b

        .globl  first, second, vm_guest
first:  nop
        syscall
second: nop
        syscall
vm_guest:
        nop
        vmmcall
        jmp     vm_guest

        /* The guest's state: the host's segments, tables and control registers, a stack and a
         * PC of its own; its VMRUN and VMMCALL leave it. */
control_block:
        SETMSR 0xc0010117, host_save
        movl    $0x3, control + 0x10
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
        mov     $0xc0000080, %ecx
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

#ifdef VISIT
        /*
         * PLAN 02 §5.2: "A thread is named by its user stack pointer at the true endpoints of
         * its kernel excursions, in its address space."
         * PLAN 02a §3: "**A committed change of the address space governing execution** (the
         * root register write that takes effect), with the new value"
         */
        .globl  host_root, guest_root, host, exited, vm_once, vm_again
visit:
#ifdef VISIT_LEGACY
        .set    host_root, 0x140000000
        movabs  $host_root, %rdi
        mov     pml4, %rax
        mov     %rax, (%rdi)
        mov     %rdi, %cr3
#else
        .set    host_root, pml4
#endif
        call    control_block
        movq    $guest_root, control + 0x550
        movq    $vm_once, control + 0x578
#ifdef VISIT_LEGACY
        movl    $0x0c9b0000 | CODE, control + 0x410     /* 32 bits, no paging, SVME alone */
        movq    $0x11, control + 0x558
        movl    $0x1000, control + 0x4d0
#else
        movl    $0x0cf30000 | USER_DATA, control + 0x400
        movl    $0x0afb0000 | USER_CODE, control + 0x410
        movl    $0x0cf30000 | USER_DATA, control + 0x420
        movl    $0x0cf30000 | USER_DATA, control + 0x430
        movb    $3, control + 0x4cb
#endif
        START_SEQ
        jmp     host
host:   mov     $control, %eax
        vmrun   %rax
        jmp     exited
exited: addq    $3, control + 0x578                     /* the guest goes on behind its call */
        incl    taken
        cmpl    $2, taken
        jb      host
        jmp     after_vmrun

        /* the same bytes are the same instructions in both modes */
vm_once:
        nop
        vmmcall
vm_again:
        nop
        vmmcall
        jmp     vm_again
#endif

        .globl  exception
exception:
        push    %rax
        jmp     *where
        TAKEN   trap_single_step, 0
        TAKEN   fault_instruction_breakpoint, 1, 0x10000
        TAKEN   trap_data_breakpoint, 2
        TAKEN   trap_io_breakpoint, 3
        TAKEN   fault_general_detect, 4
        TAKEN   trap_int1, 5
        TAKEN   trap_int3, 6
        TAKEN   fault_divide_error, 7
        TAKEN   fault_undefined_opcode, 8
        TAKEN   trap_vmrun, 9
        /* the frame of a return to own_return, at the stack pointer the handler has now */
        .globl  trap_returns_own, own_return
trap_returns_own:
        mov     %rsp, %rax
        pushq   $DATA
        push    %rax
        pushfq
        pushq   $CODE
        pushq   $own_return
        iretq
own_return:
        xor     %eax, %eax
        orl     $1 << 10, taken
        jmp     resume
resume:andq    $~0x100, 24(%rsp)
        or      %rax, 24(%rsp)
        mov     skip_to, %rax
        test    %rax, %rax
        jz      1f
        mov     %rax, 8(%rsp)
        movq    $0, skip_to
1:      pop     %rax
        iretq

unexpected:
        mov     $'!', %al
        out     %al, $0xe9
        mov     $1, %eax
        out     %eax, $0xf4
1:      hlt
        jmp     1b

#ifdef ACROSS
        TAKEN   fault_marker_breakpoint, 11, 0x10000
        /* the first instruction of the sequence, of 5 bytes, is the last of its page */
        .balign 4096
        .skip   4096 - 5
across: START_SEQ
        jmp     crossed
#endif

        .section .data
        .align  8
gdt:    .quad   0, 0x00af9b000000ffff, 0x00cf93000000ffff
        .quad   0, 0x00cff3000000ffff, 0x00affb000000ffff
#ifdef TASKS
        /* code of 32 bits; the two tasks' state segments, their bases set as the machine
         * starts; the task gate to the second */
        .quad   0x00cf9b000000ffff, 0x0000890000000067, 0x0000890000000067
        .quad   0x0000850000400000
#endif
gdtr:   .word   . - gdt - 1
        .long   gdt, 0
idtr:   .word   4095
        .long   idt, 0
        .align  8
where:  .quad   0
skip_to: .quad  0
taken:  .quad   0
watched: .quad  0
scratch: .quad  0, 0
        /* the first 4 GiB, identity-mapped, for both privileges, and 2 more where the host's
         * table is among them
         * PLAN 02 §5.4: "Every record carries its address space, as 01 §3.6 states it: the
         * page-table root." */
        .align  4096
pml4:   .long   pdpt + 7, 0
        .fill   511, 8, 0
pdpt:   .quad   0x87, 0x40000087, 0x80000087, 0xc0000087
#ifdef VISIT_LEGACY
        .quad   0x100000087, 0x140000087
        .fill   506, 8, 0
#else
        .fill   508, 8, 0
#endif
#ifdef VISIT
guest_root:
        .long   pdpt + 7, 0
        .fill   511, 8, 0
#endif

        .section .bss
        .align  4096
control: .skip  4096
#ifdef TASKS
tss1:   .skip   104
        .align  8
tss2:   .skip   104
        .align  4096
#endif
host_save: .skip 4096
idt:    .skip   4096
        .skip   4096
first_top:
        .skip   4096
second_top:
        .skip   4096
guest_top:
        .skip   16384
stack_top:
