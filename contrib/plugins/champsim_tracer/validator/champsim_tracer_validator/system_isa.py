#
# ChampSim Tracer validator: what the system-mode cells know of each target
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# One row a target (TARGETS), and the functions its row names, each written from the target's
# architecture manual: which side of the kernel/user split an address is on, where the processor
# enters the kernel, what a system call leaves in the registers it writes, and what the plain
# loads and stores address.  Nothing here is read from a trace.
# PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target: content gate, thread naming
# across `clone`/`exec`/signals, fault continuations, `interrupts=0/1`"

import bisect
import collections
import re

MASK = (1 << 64) - 1

# What the kernel is entered by at a vector: an exception of the instruction, an interrupt, or
# either (the handler says which).
SYNC, ASYNC, EITHER = 'exception', 'interrupt', 'either'

# A plain access of an instruction: whether it stores, its base register, what is added to it,
# and how many accesses the instruction makes.
Plain = collections.namedtuple('Plain', 'store base offset count')

# machine:    qemu-system and its machine options, the processors aside
# console:    the kernel's console; append: the rest of its command line
# tool:       the guest toolchain's prefix; clobber: the register the markers write
# irq:        the kernel's functions an interrupt alone runs
# stack:      the bits of the stack the kernel gives each task
# privileged: whether an address is on the kernel's side
# vector:     (kernel symbols, address, where the processor was or None) -> how the processor
#             enters the kernel there, or None
# registers:  the generic names of the general registers, by number
# plain:      instruction bytes -> Plain, or None
# call:       a program's call of the system by its bytes, and what it leaves in the registers
#             it writes: the generic name, the bits looked at, and what they hold for a call at pc
# restrict:   the instructions by which the kernel permits itself the program's pages or refuses
#             them, as system_witness.cc takes them; none where the architecture has no such
#             restriction
# cause:      the bytes of the instructions that read why a vector shared by exceptions and
#             interrupts was entered, whose result's top bit says an interrupt
# firmware:   the range of the firmware the kernel calls, or none
# apart:      the command line under which the kernel keeps page tables of its own apart from the
#             program's, and the bit of the root the trace carries that tells the two (none where
#             the kernel's are behind another register, and that root stays); or none
# processors: how many processors a guest can be given
# file:       the generic names of a whole register file, the general registers and the PC aside
# kept:       the register the guest gives KEPT ahead of START: its generic name, the bits looked
#             at, and what they hold then
# epc:        where the address an exception was taken at is read, as system_witness.cc takes it:
#             system registers by their numbers (each with the privilege whose exceptions it
#             records and where that privilege's handler begins, where the processor keeps one
#             a privilege: a function of the kernel then), the stack, or the register the
#             kernel's own instruction puts it in
# taken:      kernel symbols -> the addresses an interrupt taken runs once
# shown:      the kernel's pages a program may use, by the kernel's own interface
# unmapped:   the addresses the architecture gives the kernel through no page table, and so with
#             no permissions of the kernel's making
Target = collections.namedtuple('Target', 'qemu machine console append tool clobber irq stack '
                                'privileged vector registers plain call restrict '
                                'cause firmware apart processors file kept epc taken shown '
                                'unmapped', defaults=((), (0, 0)))

# What the guest leaves in a floating-point or vector register ahead of START.
KEPT = 0x5ca1ab1e0ddba115

# The time a kernel puts ahead of each message of its own on the console.
KERNEL_SAYS = re.compile(r'\[ *\d+\.\d{6}\] ')


# PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target: content gate, thread naming"
def console(path):
    """The program's own lines of the console a boot left at path.  The kernel and the program
    write one console, and a message of the kernel's goes out whole wherever the program's line
    then stands: it is taken out, and the program's line goes on behind it.  What stands ahead
    of the kernel's first message is the firmware's, which ends no line of its own before the
    kernel speaks, and is no part of a program's line."""
    cut, booted = '', False
    with open(path, errors='replace') as lines:
        for line in lines:
            said = KERNEL_SAYS.search(line)
            if said:
                cut = cut + line[:said.start()] if booted else ''
                booted = True
            else:
                yield cut + line
                cut = ''
    if cut:
        yield cut


# PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
def bank(name, n):
    return tuple('%s%d' % (name, k) for k in range(n))


class Kernel:
    """The kernel's System.map: every symbol's addresses, and the function an address is in."""

    def __init__(self, path):
        self.at = collections.defaultdict(list)
        with open(path) as f:
            for line in f:
                row = line.split()
                if len(row) >= 3:
                    self.at[row[2]].append(int(row[0], 16))
        self.starts = sorted({a for addresses in self.at.values() for a in addresses})
        self.names = {a: symbol.split('.')[0] for symbol, addresses in self.at.items()
                      for a in addresses}

    def function(self, pc):
        """The name of the function the address is in, a specialised copy's suffix aside."""
        at = bisect.bisect_right(self.starts, pc) - 1
        return self.names[self.starts[at]] if at >= 0 else None

    def named(self, name):
        """The addresses of every function of the name; a copy the compiler specialised keeps
        the name before a suffix of its own."""
        return {a for symbol, addresses in self.at.items() if symbol.split('.')[0] == name
                for a in addresses}


def signed(value, bits):
    return value - (1 << bits) if value >> (bits - 1) & 1 else value


def names(special):
    return tuple(special.get(n, 'REG_GPR%d' % n) for n in range(32))


# ---- RISC-V ----

RISCV_REGISTERS = names({0: 'REG_ZERO', 1: 'REG_LR', 2: 'REG_SP', 8: 'REG_FP_REG'})


def riscv_privileged(pc):
    """The kernel's half (the sign of the address) and the firmware below the kernel's image."""
    return pc >> 63 == 1 or 0x80000000 <= pc < 0x80200000


# PLAN 03 §1: "an exception or interrupt vector, an exception return's target"
def riscv_vector(kernel, pc, _was):
    """stvec in its direct mode: one entry for every cause."""
    return EITHER if pc in kernel.at['handle_exception'] else None


# PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it"
def riscv_epc(kernel):
    """mepc is the record of an exception taken to M-mode and sepc of one taken to S-mode, whose
    handler begins at the kernel's one entry."""
    entry, = kernel.at['handle_exception']
    return 'regs:%d@3:%d@1@%x' % (0x341, 0x141, entry)


def riscv_csr(csr, funct3, rd, rs1):
    """The bytes of a CSR instruction, as a trace writes them."""
    return (csr << 20 | rs1 << 15 | funct3 << 12 | rd << 7 | 0x73).to_bytes(4, 'little').hex()


# csrs and csrc of sstatus with a register that holds SUM, and the same by which the kernel's
# entry keeps the old value in s1.
RISCV_SUM = tuple('%d:%s:%d:%x' % (funct3 == 2, riscv_csr(0x100, funct3, rd, rs1), rs1, 1 << 18)
                  for funct3, rd in ((2, 0), (3, 0), (3, 9)) for rs1 in range(1, 32))
# csrr of scause and of mcause.
RISCV_CAUSE = frozenset(riscv_csr(csr, 2, rd, 0) for csr in (0x142, 0x342) for rd in range(1, 32))


def riscv_plain(raw):
    word = int.from_bytes(raw, 'little')
    reg = RISCV_REGISTERS
    if len(raw) == 4:
        op, funct3, base = word & 0x7f, word >> 12 & 7, reg[word >> 15 & 31]
        if op == 0x03 or (op == 0x07 and funct3 in (2, 3)):
            return Plain(False, base, signed(word >> 20, 12), 1)
        if op == 0x23 or (op == 0x27 and funct3 in (2, 3)):
            return Plain(True, base, signed(word >> 25 << 5 | word >> 7 & 31, 12), 1)
        return None
    quadrant, funct3 = word & 3, word >> 13
    if quadrant == 0 and funct3 & 3:
        wide = funct3 & 3 != 2
        offset = (word >> 10 & 7) << 3 | ((word >> 5 & 3) << 6 if wide else
                                          (word >> 6 & 1) << 2 | (word >> 5 & 1) << 6)
        return Plain(funct3 >= 5, reg[8 + (word >> 7 & 7)], offset, 1) if funct3 != 4 else None
    if quadrant == 2 and funct3 in (1, 2, 3):
        low = word >> 2 & 31
        offset = (word >> 12 & 1) << 5 | ((low & 0x18) | (low & 7) << 6 if funct3 != 2 else
                                          (low & 0x1c) | (low & 3) << 6)
        return Plain(False, 'REG_SP', offset, 1)
    if quadrant == 2 and funct3 in (5, 6, 7):
        field = word >> 7 & 63
        offset = (field & 0x38) | (field & 7) << 6 if funct3 != 6 else \
            (field & 0x3c) | (field & 3) << 6
        return Plain(True, 'REG_SP', offset, 1)
    return None


# ---- AArch64 ----

AARCH64_REGISTERS = names({29: 'REG_FP_REG', 30: 'REG_LR', 31: 'REG_SP'})


def aarch64_privileged(pc):
    """The upper range, the one TTBR1 translates."""
    return (pc >> 55) & 1 == 1


# PLAN 02 §5.1: "With KPTI on, the kernel's own tables still map the process's user pages, so
# kernel work is traced"
def aarch64_vector(kernel, pc, was):
    """The table VBAR_EL1 names: sixteen entries of 0x80 bytes, in each group of four a
    synchronous exception, an IRQ, an FIQ and an SError.  The kernel's own is `vectors`.  With
    its tables apart from the program's it names another while the program runs, a copy of
    `tramp_vectors` at an address the map does not say; that one is told by the architecture:
    the processor leaves the program's privilege at an entry of the table's upper half, and
    nowhere else."""
    left = kernel.at['tramp_vectors'] and was is not None and pc & 0x400 and \
        aarch64_privileged(pc) and not aarch64_privileged(was)
    if pc % 0x80 == 0 and (left or any(0 <= pc - base < 0x800 for base in kernel.at['vectors'])):
        return ASYNC if pc >> 7 & 3 else SYNC
    return None


# PLAN 02 §1: "each memory access with effective address, size, direction"
def aarch64_plain(raw):
    """The general registers' loads and stores of an immediate offset: LDR and STR of a scaled
    or an unscaled one, and pairs of a signed one."""
    word = int.from_bytes(raw, 'little')
    base, size = AARCH64_REGISTERS[word >> 5 & 31], word >> 30
    if word & 0x3f000000 == 0x39000000 and word & 0xffc00000 != 0xf9800000:
        return Plain(word >> 22 & 3 == 0, base, (word >> 10 & 0xfff) << size, 1)
    if word & 0x3f200c00 == 0x38000000 and word & 0xffe00c00 != 0xf8800000:
        return Plain(word >> 22 & 3 == 0, base, signed(word >> 12 & 0x1ff, 9), 1)
    if word & 0x3e000000 == 0x28000000 and word >> 23 & 3 in (1, 2, 3) and size in (0, 2):
        after = word >> 23 & 3 == 1             # post-indexed: the access is at the base
        offset = signed(word >> 15 & 0x7f, 7) << (3 if size == 2 else 2)
        return Plain(word >> 22 & 1 == 0, base, 0 if after else offset, None)
    return None


# ---- x86-64 ----

X86_REGISTERS = names({4: 'REG_SP', 5: 'REG_FP_REG'})[:16]


def x86_64_privileged(pc):
    """The upper canonical half."""
    return pc >> 63 == 1


def x86_64_vector(kernel, pc, _was):
    """The gates of the IDT, by the kernel's names for the entries it writes there: eight bytes
    of a table for each device interrupt, and a function for every other vector."""
    if 0 <= pc - kernel.at['irq_entries_start'][0] < 0xcb0 or \
            0 <= pc - kernel.at['spurious_entries_start'][0] < 0x140:
        return ASYNC
    if not hasattr(kernel, 'gates'):
        kernel.gates = {a: ASYNC if name.startswith('asm_sysvec_') else SYNC
                        for name, at in kernel.at.items() for a in at
                        if name.startswith(('asm_exc_', 'asm_sysvec_', 'asm_int'))}
    return kernel.gates.get(pc)


def x86_64_plain(raw):
    """PUSH, POP, CALL and RET, which address the stack, and MOV of a general register and a
    memory operand of a base and a displacement."""
    rex = raw[0] if raw[0] & 0xf0 == 0x40 else 0
    code = raw[1:] if rex else raw
    if 0x50 <= code[0] < 0x58 or code[0] in (0x68, 0x6a, 0xe8):
        return Plain(True, 'REG_SP', -8, 1)
    if 0x58 <= code[0] < 0x60 or code[0] in (0xc2, 0xc3):
        return Plain(False, 'REG_SP', 0, 1)
    if code[0] not in (0x88, 0x89, 0x8a, 0x8b) or code[1] >> 6 == 3:
        return None
    mod, rm, at = code[1] >> 6, code[1] & 7, 2
    if rm == 4:
        if code[2] & 0x38 != 0x20 or rex & 2:   # a SIB byte with an index
            return None
        rm, at = code[2] & 7, 3
    if mod == 0 and rm == 5:                    # no base: RIP, or a displacement alone
        return None
    width = (0, 1, 4)[mod]
    offset = signed(int.from_bytes(code[at:at + width], 'little'), 8 * width) if width else 0
    return Plain(code[0] < 0x8a, X86_REGISTERS[rm | (rex & 1) << 3], offset, 1)


# ---- MIPS ----

MIPS_REGISTERS = names({0: 'REG_ZERO', 29: 'REG_SP', 30: 'REG_FP_REG', 31: 'REG_LR'})


def mipsel_privileged(pc):
    """kseg0 and above: every address useg does not hold."""
    return pc >= 0x80000000


# PLAN 03 §1: "an exception or interrupt vector, an exception return's target"
def mipsel_vector(kernel, pc, _was):
    """The offsets the architecture adds to EBase, which is a page's start in kseg0: a TLB
    refill, any other exception, and with Cause.IV an interrupt, from 0x200 on, each line's
    IntCtl.VS bytes after the last's, which is a multiple of 0x20.  The kernel puts its vectors
    in a page no symbol names, and outside its own text."""
    if not 0x80000000 <= pc < 0xa0000000 or \
            kernel.at['_stext'][0] <= pc < kernel.at['_etext'][0]:
        return None
    if pc & 0xfff in (0, 0x180):
        return SYNC
    return ASYNC if pc & 0xfff >= 0x200 and not pc & 0x1f else None


def mipsel_plain(raw):
    """LB to LHU and SB to SW, of an aligned word or less, and the FPU's own."""
    word = int.from_bytes(raw, 'little')
    op, base, offset = word >> 26, MIPS_REGISTERS[word >> 21 & 31], signed(word & 0xffff, 16)
    if op in (0x20, 0x21, 0x23, 0x24, 0x25, 0x31, 0x35):
        return Plain(False, base, offset, 1)
    if op in (0x28, 0x29, 0x2b, 0x39, 0x3d):
        return Plain(True, base, offset, 1)
    return None


# Where each kernel is once for an interrupt taken.  RISC-V's and MIPS's have one function every
# interrupt goes to; AArch64's table has entries of an interrupt's alone, and x86-64's kernel a
# function for the device interrupts and a gate for each other.
# PLAN 02 §4: "No interrupt or event is ever fabricated or lost `[01 §3.8]`."
def function_taken(name):
    return lambda kernel: kernel.named(name)


def aarch64_taken(kernel):
    return {base + (n << 7) for base in kernel.at['vectors'] for n in range(16) if n & 3}


def x86_64_taken(kernel):
    return kernel.named('common_interrupt') | {
        a for name, at in kernel.at.items() for a in at if name.startswith('asm_sysvec_')}


# RFLAGS as a program holds it: bit 1 is always set, interrupts are on, and the bits the
# architecture reserves are clear.
RFLAGS_BITS = (MASK ^ 0x3fffff) | 0x822a

# A kernel that places itself at random is told not to: its functions are found where System.map
# has them.  A kernel that would isolate its page tables from the process's is told not to
# either.
# PLAN 02 §5.1: "so kernel work is traced; KPTI off is the canonical"
# PLAN 02 §3.2: "its own architectural writes (x86 `SYSCALL` writes RCX and R11) are its
# destinations in either mode"
TARGETS = {
    'riscv64': Target(
        'qemu-system-riscv64', ['-M', 'virt', '-m', '512M'], 'ttyS0', '', 'riscv64-linux-gnu-',
        't1', ('handle_riscv_irq', 'do_irq'), 14, riscv_privileged, riscv_vector,
        RISCV_REGISTERS, riscv_plain,
        ('73000000', (('REG_SYS', MASK, lambda pc: pc), ('REG_SYS', MASK, lambda pc: 8))),
        RISCV_SUM, RISCV_CAUSE, (0x80000000, 0x80200000), None, 2,
        bank('REG_FPR', 32) + ('REG_FCSR',), ('REG_FPR27', MASK, KEPT),
        riscv_epc, function_taken('do_irq')),
    'aarch64': Target(
        'qemu-system-aarch64', ['-M', 'virt', '-cpu', 'max', '-m', '512M'], 'ttyAMA0',
        'nokaslr', 'aarch64-linux-gnu-', 'x9', ('gic_handle_irq',), 14, aarch64_privileged,
        aarch64_vector, AARCH64_REGISTERS, aarch64_plain,
        ('010000d4', (('REG_SYS', MASK, lambda pc: pc + 4),
                      ('REG_SYS', 0x3f << 26, lambda pc: 0x15 << 26))),
        # msr pan, #0; msr pan, #1.  With its tables apart the kernel swaps TTBR1_EL1 and the
        # address-space tag there at every entry and return; TTBR0_EL1 stays the program's.
        # PLAN 02a §3: "A transient write that does not change what governs execution is not an
        # event."
        ('1:9f4000d5', '0:9f4100d5'), (), None, ('nokaslr kpti=on', 0), 2,
        bank('REG_VEC', 32) + bank('REG_PRED', 16) + ('REG_FLAGS', 'REG_FCSR', 'REG_TLS'),
        ('REG_VEC31', (1 << 128) - 1, KEPT << 64 | KEPT),
        'insn:d5384020:ffffffe0:0', aarch64_taken),         # mrs xN, elr_el1
    'x86_64': Target(
        'qemu-system-x86_64', ['-M', 'pc', '-cpu', 'max', '-m', '512M'], 'ttyS0',
        'nokaslr nopti', 'x86_64-linux-gnu-', 'rax',
        ('sysvec_apic_timer_interrupt', 'common_interrupt'), 14, x86_64_privileged,
        x86_64_vector, X86_REGISTERS, x86_64_plain,
        ('0f05', (('REG_GPR1', MASK, lambda pc: pc + 2),
                  ('REG_GPR11', RFLAGS_BITS, lambda pc: 0x202),
                  # the privilege level, the selector (Linux's __KERNEL_CS) and the base
                  ('REG_SEG0', 0x60ffff << 96 | MASK, lambda pc: 0x10 << 96))),
        # stac; clac.  The kernel's tables and the program's are two pages in a row.
        # PLAN 02 §5.4: "Kernel work a thread does under KPTI's kernel tables stays that thread's."
        ('1:0f01cb', '0:0f01ca'), (), None, ('nokaslr pti=on', 0x1000), 2,
        bank('REG_VEC', 16) + bank('REG_FPR', 8) + bank('REG_SEG', 6) + ('REG_FLAGS', 'REG_FCSR'),
        ('REG_VEC15', (1 << 128) - 1, KEPT), 'stack', x86_64_taken,
        (0xffffffffff600000,)),                         # the vsyscall page
    # The P5600 has the hardware page walker; its FPU keeps the 2008 NaN encoding alone, so the
    # kernel is told to run the root's programs, built for the legacy one.  It is the one 32-bit
    # core before Release 6 with the walker, it has one virtual processor, and the machine's
    # coherence manager says it is the only core (GCR_CONFIG.PCORES is 0): whatever -smp says, a
    # guest finds one processor.
    'mipsel': Target(
        'qemu-system-mipsel', ['-M', 'malta', '-cpu', 'P5600', '-m', '256M'], 'ttyS0',
        'ieee754=relaxed', 'mipsel-linux-gnu-', '$8', ('plat_irq_dispatch',), 13,
        mipsel_privileged, mipsel_vector, MIPS_REGISTERS, mipsel_plain,
        ('0c000000', (('REG_SYS', MASK, lambda pc: pc),
                      ('REG_SYS', 0x1f << 2, lambda pc: 8 << 2))),
        (), (), None, None, 1,
        # the core has the vector extension, whose register of a number is the FPU's and more
        # PLAN 01 §3.4: "two architectural registers share one generic ID **exactly when a consumer
        # ordering one against the other is right"
        bank('REG_VEC', 32) + ('REG_ACC0', 'REG_ACCHI0', 'REG_FCSR', 'REG_TLS'),
        # the low word of the pair, whichever way the unit lays doubles out
        ('REG_VEC30', 0xffffffff, KEPT & 0xffffffff),
        'insn:40007000:ffe0ffff:16', function_taken('plat_irq_dispatch'),       # mfc0 $N, $14
        unmapped=(0x80000000, 0xc0000000)),                                     # kseg0 and kseg1
}
