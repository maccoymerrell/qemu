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
 */
        .include "markers.inc"
        .set    CODE, 0x08
        .set    DATA, 0x10
        .set    FS_BASE, 0xc0000100

        .section .text
        .code32
        .align  4
        .long   0x1badb002, 0, -0x1badb002
        .globl  _start
_start: cli
        mov     $stack_top, %esp
        lgdt    gdtr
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
         * Two user contexts with a stack and an FS base each.  VMLOAD brings the second one's
         * base, the one write of the register between them.
         * PLAN 02 §5.2: "Where the kernel writes the per-thread pointer register to a different
         * value, a switch happened there"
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
resume: andq    $~0x100, 24(%rsp)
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

        .section .data
        .align  8
gdt:    .quad   0, 0x00af9b000000ffff, 0x00cf93000000ffff
        .quad   0, 0x00cff3000000ffff, 0x00affb000000ffff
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
        /* the first 4 GiB, identity-mapped, for both privileges */
        .align  4096
pml4:   .long   pdpt + 7, 0
        .fill   511, 8, 0
pdpt:   .quad   0x87, 0x40000087, 0x80000087, 0xc0000087
        .fill   508, 8, 0

        .section .bss
        .align  4096
control: .skip  4096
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
