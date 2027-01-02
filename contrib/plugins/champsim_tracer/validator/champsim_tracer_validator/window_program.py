#
# ChampSim Tracer validator: the programs of the window cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# `assembly` is one thread's program: START in its first block, then TURNS turns of a loop, each
# through every shape a window's edge can lie in: a call of `probe`, whose code is two blocks; a
# block of more instructions than the emulator translates at once; and, where the ISA has one, a
# bulk-memory instruction, whose every iteration is a block.  END is behind the loop, then the line
# the program prints and its exit.  `pair` is two threads, each in a loop of its own.
# PLAN 02 §8.1: "`icount` (start/stop), `symbol` (Nth occurrence), `simpoint` (a schedule file),
# all user mode; and `marker`, in both modes"

from . import build
from .markers import Text

TURNS = 28
LONG = 600                              # a translation block holds at most 512 instructions
LINE = 'the program ran to its end'
OWN_EXIT = 7                            # its exit status, which no run of the tracer's ends with

# Where the program lies: apart from the first pages, which a kernel lets no program map, and laid
# out for pages of any size a guest's kernel may have.
PLACE = ['-nostdlib', '-static', '-Wl,--no-relax', '-Wl,--build-id=none',
         '-Wl,-Ttext-segment=0x400000', '-Wl,-Tdata=0x500000', '-Wl,-z,max-page-size=65536']

# exit_group: the program's end, whichever of its threads makes the call
EXIT = {
    'riscv64': 'li a7, 94\n    li a0, %d\n    ecall',
    'aarch64': 'mov x8, 94\n    mov x0, %d\n    svc 0',
    'x86_64': 'mov $231, %%eax\n    mov $%d, %%edi\n    syscall',
    'mipsel': 'li $2, 4246\n    li $4, %d\n    syscall',
}

# sched_yield: a call the kernel answers alike wherever the program runs, and behind which the
# program goes on.  What the kernel runs for it is none of the program's instructions.
# PLAN 03 §T7: "system mode: if `gated && ctx.priv == PRIV_USER`: `clock += n`"
YIELD = {
    'riscv64': 'li a7, 124\n    ecall',
    'aarch64': 'mov x8, 124\n    svc 0',
    'x86_64': 'mov $24, %eax\n    syscall',
    'mipsel': 'li $2, 4158\n    syscall',
}

# nanosleep: a call behind which the kernel gives the processor to a thread of its own and
# comes back to the program's from inside itself, so a stretch of the kernel's instructions in
# every turn is another thread's.
# PLAN 02 §5.1: "kernel work running in that address space, including kernel threads that borrow
# it, each as its own thread"
NAP = 200000                            # nanoseconds
SLEEP = {
    'riscv64': 'la a0, nap\n    li a1, 0\n    li a7, 101\n    ecall',
    'aarch64': 'adrp x0, nap\n    add x0, x0, :lo12:nap\n    mov x1, 0\n    mov x8, 101\n'
               '    svc 0',
    'x86_64': 'lea nap(%rip), %rdi\n    xor %esi, %esi\n    mov $35, %eax\n    syscall',
    'mipsel': 'lui $4, %hi(nap)\n    addiu $4, $4, %lo(nap)\n    li $5, 0\n    li $2, 4166\n'
              '    syscall',
}

# The calls a program's turn makes, by the program's name.
CALLS = {'calls': YIELD, 'sleeps': SLEEP}

# The program's pages are touched ahead of START, so that no fault of a guest's kernel makes the
# emulator enter a block twice behind it: a block entered again is counted again.
# PLAN 02 §8.2: "The position counts correct-path instructions exactly as the BBV plugin counts
# them, never wrong-path ones"
TOUCH = {
    'riscv64': 'la t0, buffer\n    sw zero, 0(t0)\n    la t0, said\n    lw t1, 0(t0)',
    'aarch64': 'adrp x9, buffer\n    str xzr, [x9]\n    adrp x9, said\n    ldr x10, [x9]',
    'x86_64': 'movl $0, buffer(%rip)\n    mov said(%rip), %eax\n    push %rax\n    pop %rax',
    'mipsel': 'lui $8, %hi(buffer)\n    sw $0, %lo(buffer)($8)\n    lui $8, %hi(said)\n'
              '    lw $9, %lo(said)($8)',
}

# PLAN 02 §1.4: "These instructions iterate and are interruptible between iterations"
BULK = {
    'x86_64': 'lea buffer(%rip), %rdi\n    mov $40, %ecx\n    xor %eax, %eax\n    rep stosb',
    'aarch64': 'adrp x5, buffer\n    mov x7, #300\n    setp [x5]!, x7!, xzr\n'
               '    setm [x5]!, x7!, xzr\n    sete [x5]!, x7!, xzr',
}


# A trap on a condition that never holds, at the label `never`.  The handler it would enter is
# the kernel's, which no program fetches: no wrong path lies behind it where a program runs it.
# PLAN 02 §6.2: "fired: the fall-through; not fired: the handler from kernel code, none from
# user code"
NEVER = {
    'mipsel': 'never: tne $0, $0',
}


def link(isa, text, elf):
    """Assemble and link a program, its text in elf.S."""
    with open(elf + '.S', 'w') as f:
        f.write(isa.PROLOGUE + '    .text\n    .globl _start, __start\n' + text)
    done = build.tool([isa.TOOL + 'gcc'] + isa.CC_FLAGS + PLACE + [elf + '.S', '-o', elf])
    if done.returncode != 0:
        raise build.Failure('the program does not build: %s'
                            % done.stderr.decode(errors='replace')[-600:])


def assembly(isa, ends=True, turns=TURNS, calls=None):
    """The program; with `ends` false it exits with no END run, and with `calls` (YIELD or
    SLEEP) every turn of its loop makes that call of the kernel."""
    t = Text(isa)
    t.at('_start', '__start')
    t.lines.append('    ' + TOUCH[isa.NAME])
    t.mark('START_SEQ')
    t.put(isa.number(isa.COUNTER, turns))
    t.end(isa.jump('turn'))
    t.at('turn')
    if calls:
        t.lines.append('    ' + calls[isa.NAME])
    t.small()
    t.end(isa.call('probe'))
    t.at('long')
    t.lines.append('    .rept %d' % LONG)
    t.small()
    t.lines.append('    .endr')
    t.end(isa.jump('bulk'))
    t.at('bulk')
    if isa.NAME in BULK:
        t.lines.append('    ' + BULK[isa.NAME])
    if isa.NAME in NEVER:
        t.lines.append('    ' + NEVER[isa.NAME])
    t.small()
    t.end(isa.count_down(isa.COUNTER, 'turn'))
    if ends:
        # END's block ends with a jump, which is no event of the machine's
        t.mark('END_SEQ')
        t.end(isa.jump('behind'))
        t.at('behind')
    t.put(isa.write_call('said', len(LINE)))
    t.lines += ['    ' + EXIT[isa.NAME] % OWN_EXIT, '    .type probe, %function', 'probe:']
    t.small()
    t.end(isa.jump('within'))
    t.lines.append('within:')
    for _ in range(5):
        t.small()
    t.end(isa.ret())
    t.lines += ['    .size probe, . - probe', 'probe_end:']
    t.small()
    # PLAN 02 §6.2: "The wrong path is carried by the entry that retires the terminator"
    # the time a sleeping turn asks for, as a kernel of the ISA's word reads it
    word = '.long' if isa.NAME == 'mipsel' else '.quad'
    t.lines += ['    .data', '    .balign 4096', 'buffer:', '    .zero 4096', 'said:',
                '    .ascii "%s"' % LINE, '    .balign 16', 'nap:',
                '    %s 0, %d' % (word, NAP)]
    return '\n'.join(t.lines) + '\n'


# Of the two threads' loops: the label, the instructions of a turn, and the turns.  The first
# thread's end is the program's, so the second's loop is still turning there; and the first turns
# long enough for the second to have started, without which the BBV plugin has no count of it to
# write and fails.
LOOPS = (('mine', 23, 40000), ('theirs', 31, 400000))


def pair(isa, second=True):
    """The program of two threads, or of the first alone, and {label of a thread's loop: (a
    turn's instructions, the turns)}."""
    t = Text(isa)
    turning = {}

    def loop(label, size, turns):
        t.put(isa.number(isa.COUNTER, turns))
        t.end(isa.jump(label))
        t.at(label)
        last = isa.count_down(isa.COUNTER, label)
        for _ in range(size - len(last)):
            t.small()
        t.end(last)
        turning[label] = (size, turns)
    t.at('_start', '__start')
    if second:
        t.put(isa.spawn('child', 'stack', 'tid'))
    loop(*LOOPS[0])
    t.lines += ['    ' + EXIT[isa.NAME] % OWN_EXIT, 'child:']
    t.small()
    loop(*LOOPS[1])
    t.put(isa.exit_thread())
    t.lines += ['    .data', '    .balign 16', 'tid:', '    .quad 0', '    .zero 4096', 'stack:',
                '    .quad 0, 0']
    return '\n'.join(t.lines) + '\n', turning
