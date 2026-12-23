#
# ChampSim Tracer validator: the system-mode cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.system --isa ISA --build-dir DIR --kernel IMAGE \
#          --root DIR --system-map MAP -o OUT
#
# A marked process (system_guest.cc) is the one marked program a Linux guest runs; its init
# starts a program with no marker (system_other.cc) beside it.  The guest boots three times
# under the build's qemu-system: bare, traced with asynchronous interrupts excluded, and traced
# with them recorded.  The build's cst_decode reads both traces, and the cells judge them
# against the guest's own symbols, the kernel's System.map and what the bare run printed.  OUT
# must not exist.  Exit status: 0 every cell held; 1 a cell failed; 2 the cells could not run.
# PLAN 04 §7: "system cells: marked process traced whole; fault continuation ranges; thread ids
# stable across a `clone`-heavy guest; `interrupts=0` excludes handlers; PAN read passes"

import argparse
import collections
import os
import shutil
import stat
import subprocess
import sys

from .build import Failure, tool
from .run import CODECS, capped

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_SOURCE = os.path.dirname(os.path.dirname(HERE))
MASK = (1 << 64) - 1
WIDE = 512                  # the bits of a field cell as cst_decode prints one: a negative
                            # delta is its two's complement at this width

# What the guest program does between its markers; it is built with these counts.
COUNTS = (('PAGES', 8), ('SIGNALS', 3), ('TURNS', 6), ('WAVES', 2), ('WORKERS', 2),
          ('ITERATIONS', 50), ('STACKS', 2), ('SPREAD', 4096), ('BARE', 4))
COUNT = dict(COUNTS)
# The bytes the guest's START marker is alone in: a multiple of every target's page size, so
# nothing the guest runs after the marker is on the marker's page.
# PLAN 02 §5.1: "An unreadable marker page gates the context off until the next address-space
# event; residency of the marker page is the user's contract"
MARKER_PAGE = 65536
# The program's threads: its first, the workers of every wave, the threads that hold the first
# one's per-thread pointer, the thread that signals the first on the stack it leaves, and the
# threads that stack is handed to.
THREADS = 1 + COUNT['WAVES'] * COUNT['WORKERS'] + COUNT['BARE'] + 1 + COUNT['STACKS']
# What the tracer says where a thread first runs after one that holds its per-thread pointer
# value: the kernel's switch wrote the register to the value it had.
# PLAN 02 §5.2: "**Where the architecture cannot tell threads apart** (equal thread-pointer
# values switched in the"
UNSEEN = ('champsim_tracer: ALERT: a return to user resumes a different thread with no switch '
          'seen: the architecture cannot tell the threads apart there')
# The signals its first thread takes: those it raises itself, and one the first worker of each
# wave sends it while it waits inside the kernel, switched out.
# PLAN 02 §5.2: "A stack-pointer change the kernel makes (a signal frame, `sigaltstack`,
# `sigreturn`) is never a new thread"
SIGNALLED = COUNT['SIGNALS'] + COUNT['WAVES']

# The clock a traced boot keeps is the one an untraced boot keeps, the host-derived clock: what
# the tracer costs the host is none of the guest's time (P6), so the guest the cells judge is
# the guest a user traces.  A guest that ran on under it would be a defect to find.
# PLAN 02 §7.2: "Time is never offered as the cause of a guest that stops progressing; that is
# a state defect"

# What one target's guest needs: its qemu-system and machine, the kernel's console and the
# rest of its command line, the guest toolchain's prefix, the register the markers clobber,
# the kernel's handler of asynchronous interrupts (every function of the name), the bits of
# the stack it gives each of its tasks, whether an address is on the privileged side, and
# whether the kernel keeps a pointer of its own in the per-thread pointer register while it
# runs, so that every switch of its tasks writes the register to another value (RISC-V's `tp`
# names the kernel's task).
# A kernel that places itself at random is told not to: its handler is found where System.map
# has it.
# A kernel that would isolate its page tables from the process's is told not to either.
# PLAN 02 §5.1: "so kernel work is traced; KPTI off is the canonical"
# PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
Target = collections.namedtuple('Target',
                                'qemu machine console append tool clobber irq stack privileged '
                                'own_pointer')


def riscv_privileged(pc):
    """The kernel's half (the sign of the address) and the firmware below the kernel's image."""
    return pc >> 63 == 1 or 0x80000000 <= pc < 0x80200000


def aarch64_privileged(pc):
    """The upper range, the one TTBR1 translates."""
    return (pc >> 55) & 1 == 1


def x86_64_privileged(pc):
    """The upper canonical half."""
    return pc >> 63 == 1


def mipsel_privileged(pc):
    """kseg0 and above: every address useg does not hold."""
    return pc >= 0x80000000


TARGETS = {
    'riscv64': Target('qemu-system-riscv64', ['-M', 'virt', '-m', '512M', '-smp', '1'],
                      'ttyS0', '', 'riscv64-linux-gnu-', 't1', 'handle_riscv_irq', 14,
                      riscv_privileged, True),
    'aarch64': Target('qemu-system-aarch64',
                      ['-M', 'virt', '-cpu', 'max', '-m', '512M', '-smp', '1'], 'ttyAMA0',
                      'nokaslr', 'aarch64-linux-gnu-', 'x9', 'gic_handle_irq', 14,
                      aarch64_privileged, False),
    'x86_64': Target('qemu-system-x86_64', ['-M', 'pc', '-cpu', 'max', '-m', '512M', '-smp', '1'],
                     'ttyS0', 'nokaslr nopti', 'x86_64-linux-gnu-', 'rax',
                     'sysvec_apic_timer_interrupt', 14, x86_64_privileged, False),
    # The P5600 has the hardware page walker; its FPU keeps the 2008 NaN encoding alone, so the
    # kernel is told to run the root's programs, built for the legacy one.
    'mipsel': Target('qemu-system-mipsel',
                     ['-M', 'malta', '-cpu', 'P5600', '-m', '256M', '-smp', '1'], 'ttyS0',
                     'ieee754=relaxed', 'mipsel-linux-gnu-', '$8', 'plat_irq_dispatch', 13,
                     mipsel_privileged, False),
}

# A program's call of the system, by its bytes, and what the architecture makes of the registers
# it writes: of one of them the bits looked at and, the call being at pc, what they hold.
# PLAN 02a §1: "Each destination's value after the instruction"
CALLS = {
    'riscv64': ('73000000', (('sepc', MASK, lambda pc: pc), ('scause', MASK, lambda pc: 8))),
    'aarch64': ('010000d4', (('ELR_EL1', MASK, lambda pc: pc + 4),
                             ('ESR_EL1.EC', 0x3f << 26, lambda pc: 0x15 << 26))),
    'x86_64': ('0f05', (('RCX', MASK, lambda pc: pc + 2),
                        # the privilege level, the selector (Linux's __KERNEL_CS) and the base
                        ('CS', 0x60ffff << 96 | MASK, lambda pc: 0x10 << 96))),
    'mipsel': ('0c000000', (('EPC', MASK, lambda pc: pc),
                            ('Cause.ExcCode', 0x1f << 2, lambda pc: 8 << 2))),
}

INIT = ('#!/bin/sh\n/bin/mount -t proc proc /proc\n/bin/mount -t devtmpfs devtmpfs /dev\n'
        'exec < /dev/console > /dev/console 2>&1\n/system_other /ask /answer &\n'
        '/system_guest /ask /answer\n'
        'echo "SYSTEM_GUEST_EXIT=$?"\n/bin/busybox poweroff -f\n')

# Where the program with no marker is linked: no code of the guest's own is there.
OTHER_TEXT = 0x30000000


def must(done, what):
    if done.returncode != 0:
        raise Failure('%s: %s' % (what, done.stderr.decode(errors='replace')[-600:]))
    return done.stdout.decode(errors='replace') if done.stdout is not None else ''


def write(path, text, mode=None):
    with open(path, 'w') as f:
        f.write(text)
    if mode is not None:
        os.chmod(path, mode)


def symbols_of(target, program):
    """A program's {symbol: (start, end)}, by its own symbol table: a function by its name
    before its parameter list."""
    symbols = {}
    for line in must(tool([target.tool + 'nm', '-S', '-C', '--defined-only', program]),
                     'nm').split('\n'):
        row = line.split(None, 3)
        if len(row) == 4:
            name = row[3].split('(')[0]
            symbols[name] = (int(row[0], 16), int(row[0], 16) + int(row[1], 16))
    return symbols


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def write_markers(isa, out):
    """The target's two marker sequences as assembler macros, in the file markers.inc of out."""
    generator = os.path.join(out, 'system_markers')
    must(tool(['c++', '-O1', '-std=c++17', '-I' + PLUGIN_SOURCE, '-o', generator,
               os.path.join(HERE, 'system_markers.cc')]), 'the marker generator does not build')
    write(os.path.join(out, 'markers.inc'), must(tool([generator, isa]), 'no marker'))


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def build_guest(isa, target, out):
    """The marker macros, the guest program and the program with no marker; the guest's
    {function: (start, end)} and the [start, end) of the other program's code.  The cells
    cannot run on a guest whose START marker shares its MARKER_PAGE bytes with anything."""
    write_markers(isa, out)
    guest, other = os.path.join(out, 'system_guest'), os.path.join(out, 'system_other')
    defines = ['-D%s=%d' % count for count in COUNTS + (('MARKER_PAGE', MARKER_PAGE),)]
    cxx = [target.tool + 'g++', '-O1', '-std=c++17', '-static']
    must(tool(cxx + ['-pthread', '-Wa,-I' + out, '-DMARK_CLOBBER="%s"' % target.clobber] +
              defines + [os.path.join(HERE, 'system_guest.cc'), '-o', guest]),
         'the guest does not build')
    must(tool(cxx + ['-Wl,-Ttext-segment=0x%x' % OTHER_TEXT,
                     os.path.join(HERE, 'system_other.cc'), '-o', other]),
         'the program with no marker does not build')
    symbols = symbols_of(target, guest)
    code = [span for span in symbols_of(target, other).values() if span[0] >= OTHER_TEXT]
    if not code or any(OTHER_TEXT <= lo < max(e for _, e in code) for lo, _ in symbols.values()):
        raise Failure('the program with no marker is not apart from the guest')
    start = symbols.get('start_marker', (1, 1))[0]
    if start % MARKER_PAGE or any(start < lo < start + MARKER_PAGE for lo, _ in symbols.values()):
        raise Failure('the START marker is not alone on its page')
    return guest, other, symbols, (min(s for s, _ in code), max(e for _, e in code))


def pack(root, programs, out):
    """The guest's initial RAM disk: the root directory, the programs and the init that starts
    the program with no marker and runs the guest beside it."""
    tree = os.path.join(out, 'rootfs')
    os.makedirs(tree)
    must(tool(['cp', '-a', os.path.join(root, '.'), tree]), 'the root directory')
    for program in programs:
        shutil.copy(program, os.path.join(tree, os.path.basename(program)))
    write(os.path.join(tree, 'cstinit'), INIT, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP)
    initrd = os.path.join(out, 'initrd.gz')
    with open(initrd, 'wb') as f:
        done = subprocess.run(['bash', '-c', 'set -o pipefail; find . | cpio -o -H newc --quiet'
                               ' | gzip -1'], cwd=tree, stdout=f, stderr=subprocess.PIPE)
    must(done, 'the RAM disk')
    return initrd


# PLAN 02a §10: "Let a plugin setting reach the guest: the environment the guest sees is the
# user's, not the harness's (02 §9.5)."
def boot(args, target, initrd, name, option=None):
    """One boot of the guest, traced where `option` names the plugin; its exit status and the
    lines its program printed."""
    command = [os.path.join(args.build_dir, target.qemu)] + target.machine + [
        '-nographic', '-kernel', args.kernel, '-initrd', initrd,
        '-append', ('console=%s rdinit=/cstinit panic=-1 %s' % (target.console,
                                                                 target.append)).strip()]
    if option:
        command += ['-plugin', option]
    base = os.path.join(args.out, name)
    # What the boot prints goes to its files, and the program's lines are read from there: a
    # console has no bound to hold it under.
    try:
        with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
            status = subprocess.run(command, env={}, timeout=args.timeout, preexec_fn=capped,
                                    stdin=subprocess.DEVNULL, stdout=out, stderr=err).returncode
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise Failure('%s: %s' % (command[0], problem))
    with open(base + '.out', errors='replace') as console:
        lines = [line.strip() for line in console if line.startswith('SYSTEM_GUEST')]
    return status, lines


def traced(args, target, initrd, name, interrupts):
    """A traced boot whose window the guest's markers open and close, decoded to TSV."""
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    base = os.path.join(args.out, name)
    option = ('%s,outfile=%s,trace_window=marker,wp=0,memdata=0,regdata=1,interrupts=%d'
              % (os.path.join(plugins, 'libchampsim_tracer.so'), base, interrupts))
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    status, lines = boot(args, target, initrd, name, option)
    with open(base + '.tsv', 'wb') as rows, open(base + '.decode', 'wb') as err:
        failed = subprocess.run([os.path.join(plugins, 'cst_decode'), '--format=tsv',
                                 base + '.cst'], stdout=rows, stderr=err, timeout=args.timeout,
                                preexec_fn=capped).returncode
    with open(base + '.decode', 'rb') as err:
        err.seek(max(0, os.path.getsize(base + '.decode') - 300))
        problem = err.read().decode(errors='replace') if failed else None
    return status, lines, base + '.tsv', problem


def kernel_ranges(path, name):
    """[start, end) of every kernel function of the name by its System.map: each to the next
    higher symbol.  A copy the compiler specialised keeps the name before a suffix of its
    own."""
    addresses, ranges = [], []
    for line in open(path):
        row = line.split()
        if len(row) >= 3:
            addresses.append((int(row[0], 16), row[2]))
    addresses.sort()
    for k, (address, symbol) in enumerate(addresses):
        if symbol.split('.')[0] == name:
            higher = [a for a, _ in addresses[k + 1:] if a > address]
            ranges.append((address, higher[0] if higher else address + 1))
    if not ranges:
        raise Failure('%s is not in %s' % (name, path))
    return ranges


# PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel taking
# over a thread never changes its id"
class Census:
    """The kernel's own record of the task that runs, to judge the trace's thread ids against.
    Every switch of tasks reaches the scheduler's finish_task_switch on the stack of the task
    switched in, so the first store of an entry that begins the function names that task by
    its stack; a stack met again after schedule_tail ran, or after the task it named reached
    do_task_dead, is a new task's, begun on a stack a dead one left.  The entry's thread id is
    the id the trace gives the task there.  A thread that enters the kernel from program code
    has its registers stored on the stack of the task whose code it was, so the first store on
    a task's stack after an id's program code names that task: the one last switched in under
    the id, or the id holds the code of two.  What the kernel gives the stack pointer says whose
    stack it works on between those two places.

    A task born under an id that has run the program's code is a second task under that id,
    begun where nothing in the per-thread pointer register told the switch to it: the birth is
    counted, and the id keeps its task.

    The trace orders the records of a thread and claims none across threads: a thread's
    entries wait where a block of its own is not whole yet, while another's are written.  Each
    id's records are therefore read as a stream of their own, a task being an id's from the
    switch that brought it in under the id."""

    # PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is
    # claimed."
    def __init__(self, switched, born, ended, bits, privileged):
        self.switched, self.born, self.ended = switched, born, ended
        self.bits, self.privileged = bits, privileged
        self.pending = self.now = None              # an entry's id: of a switch; of any entry
        self.fresh, self.task = set(), {}           # ids: a birth seen; the task switched in
        self.dead, self.shared = set(), 0           # stacks of ended tasks; births under another
        self.entering = {}                          # id: False in program code, True past it
        self.generation = collections.Counter()
        self.ids = collections.defaultdict(set)     # task: the ids it was switched in under
        self.astray = []                            # (id, its task's stack, the stack entered)
        self.worked = collections.defaultdict(list)     # id: the stacks it was on, in order
        self.program, self.every = set(), set()     # ids: of program code, of any entry
        self.switches = self.unread = 0
        self.linked = self.unjudged = self.silent = 0   # entries to the kernel, by what they name

    def begin(self, pc, lo, thread):
        """An entry of the thread begins, at index lo of the block that starts at pc."""
        self.unread += self.pending is not None     # a switch whose entry stored nothing
        self.pending, self.now = None, thread
        self.every.add(thread)
        if pc is None:
            return
        if not self.privileged(pc):
            self.left(thread)
            self.entering[thread] = False
        elif thread in self.entering:
            self.entering[thread] = True
        if lo:
            return
        if not self.privileged(pc):
            self.program.add(thread)
        elif pc in self.born:
            self.fresh.add(thread)
        elif pc in self.ended and thread in self.task:
            self.dead.add(self.task[thread][0])
        elif pc in self.switched:
            self.pending = thread

    def left(self, thread):
        """The id is back in program code.  A stretch of the kernel it came through with no
        store on the stack of a task some switch has shown names no task: the id's own is not
        shown before its first switch, and a handler may save no register."""
        if self.entering.pop(thread, False):
            self.silent += thread in self.task
            self.unjudged += thread not in self.task

    # PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
    # taking over a thread never changes its id"
    def store(self, address):
        """The address of a store of the entry begun last."""
        stack = address >> self.bits
        if self.entering.get(self.now) and stack in self.generation:
            del self.entering[self.now]
            if self.now not in self.task:
                self.unjudged += 1
            elif self.task[self.now][0] != stack:
                self.astray.append((self.now, self.task[self.now][0], stack))
            else:
                self.linked += 1
        if self.pending is None:
            return
        self.generation[stack] += self.pending in self.fresh or stack in self.dead
        self.dead.discard(stack)
        if self.pending in self.fresh and self.pending in self.program:
            self.shared += 1
        else:
            task = self.task[self.pending] = (stack, self.generation[stack])
            self.ids[task].add(self.pending)
        self.switches += 1
        self.fresh.discard(self.pending)
        self.pending = None

    def stands(self, address):
        """The address an instruction of the entry begun last left in the stack pointer."""
        stack, worked = address >> self.bits, self.worked[self.now]
        if not worked or worked[-1] != stack:
            worked.append(stack)

    # PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
    # taking over a thread never changes its id"
    def away(self):
        """The other tasks' stacks each id was on before each of its stretches on the stack of
        its own task, and after the last: (how many, the id, the stacks)."""
        own = collections.defaultdict(set)
        for (stack, _), ids in self.ids.items():
            for thread in ids:
                own[thread].add(stack)
        found = []
        for thread, stacks in own.items():
            others = []
            for stack in self.worked[thread]:
                if stack in stacks:
                    found.append((len(others), thread, others))
                    others = []
                elif stack in self.generation and others[-1:] != [stack]:
                    others.append(stack)
            found.append((len(others), thread, others))
        return found


# PLAN 02 §0: "If the block resumes at that PC, the rest is a **continuation entry** of the
# same template at the next index; a stretch that executed nothing is not an entry."
class Reading:
    """One pass over a decoded trace.  Each thread's entries are followed in the order the body
    gives them: an entry starts where the thread's previous one went, continues the previous
    one's cut, resumes after an excursion at a cut of the thread's, or follows a register file
    of the thread; anything else is a gap.  A register file that states its thread's PC is of
    the instant the thread's next entry begins at."""

    def __init__(self, guest, irq, other, tasks, call):
        self.guest, self.irq, self.other = guest, irq, other
        self.census = Census(*tasks)
        self.start, self.pcs = {}, {}
        self.system = collections.defaultdict(set)
        self.last, self.regfile, self.file_pc = {}, set(), {}
        self.cuts = collections.defaultdict(dict)
        self.irq_since = collections.defaultdict(bool)  # thread: an interrupt taken from
        self.touch_depth = {}                           # sg_touch, at the depth it ran there
        self.faulted = {}       # thread: the depth of a fault's handler that returned there
        self.count = collections.Counter()
        self.worker = collections.Counter()
        self.bare = collections.Counter()           # thread: blocks begun in sg_bare
        self.main = set()                           # threads that ran main's code
        self.stack = collections.Counter()          # thread: its handlers begun on the stack
        self.user = set()                           # threads the stack was handed to
        self.gaps, self.files = [], []
        self.stated, self.over = {}, []     # an instruction's positions; counts beyond them
        self.written, self.blank = {}, []   # an instruction's bytes and destinations; no value
        self.system_values = 0              # destinations that are system registers
        self.call, self.calls = call, {}    # the system call; an entry's: (pc, index): values
        self.unlike = []                    # a register a call made otherwise than it does
        self.entry = None
        self.ended = None
        self.ends = {}                      # thread: whether its last entry so far ends it

    def inside(self, name, pc):
        lo, hi = self.guest.get(name, (0, 0))
        return pc is not None and lo <= pc < hi

    def row(self, f):
        kind = f[0]
        if kind == 'cell':
            if self.entry and f[2] == '-1' and f[5] == 'BRANCH_TARGET':
                delta = int(f[7], 16)
                delta -= (1 << WIDE) if delta >> (WIDE - 1) else 0
                self.entry[4] = (int(f[4], 16) + delta) & MASK
            elif self.entry and f[2] == '-1' and f[5] in ('N_LOADS', 'N_STORES'):
                self.counted(f)
            elif self.entry and f[2] == '-1' and f[5] == 'STORE_ADDR':
                self.census.store(int(f[7], 16))
            elif self.entry and f[2] == '-1' and f[5] == 'DST_REG_WIDTH':
                self.valued(f)
            elif self.entry and f[2] == '-1' and f[5] == 'DST_REG':
                raw, names = self.written.get((self.entry[0], int(f[3])), ('', []))
                if raw == self.call[0]:
                    self.calls.setdefault(int(f[4], 16), []).append(int(f[7], 16))
                if names[int(f[6]):][:1] == ['REG_SP']:
                    self.census.stands(int(f[7], 16))
            return
        if kind not in ('template', 'insn'):
            self.close()
        if kind == 'entry':
            self.entry = [int(f[2]), int(f[3]), int(f[5]), int(f[6]), None, int(f[8])]
            # PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
            self.ended_by(int(f[3]), 'CST_BB_FLAG_THREAD_END' in f[7].split(','))
            self.census.begin(self.start.get(int(f[2])), int(f[5]), int(f[3]))
        elif kind == 'regfile':
            self.regfile.add(int(f[1]))
            if f[3] == 'REG_PC':
                self.file_pc[int(f[1])] = int(f[5], 16)
        elif kind == 'end':
            self.ended = int(f[1])
        elif kind == 'template':
            self.start[int(f[1])] = int(f[2], 16)
        elif kind == 'insn':
            self.pcs[(int(f[1]), int(f[2]))] = int(f[3], 16)
            self.stated[(int(f[1]), int(f[2]))] = (int(f[10]), int(f[11]))
            # its opcode and its destinations, in the order their values are stated
            # PLAN 02a §1: "Each destination's value after the instruction"
            self.written[(int(f[1]), int(f[2]))] = (f[14], [x for x in f[9].split(',') if x])
            self.system[int(f[1])].add('CST_INSN_FLAG_SYSTEM' in f[7].split(','))

    # PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
    def ended_by(self, thread, ends):
        """An entry of a thread, against the ones that end their thread: nothing of a thread
        follows its end."""
        if self.ends.get(thread):
            self.count['past_end'] += 1
        self.ends[thread] = ends

    # PLAN format §5.1: "``CST_FID_N_LOADS`` — count of valid load slots for this insn"
    def counted(self, f):
        """An entry's count of an instruction's loads or stores, against the positions the
        instruction states: a template's count is the most any execution performs."""
        stated = self.stated.get((self.entry[0], int(f[3])), (0, 0))[f[5] == 'N_STORES']
        self.count['counts'] += 1
        if int(f[7], 16) > stated:
            self.count['overcount'] += 1
            if len(self.over) < 3:
                self.over.append((f[4], f[5], int(f[7], 16), stated))

    # PLAN 04 §2.2: "the current value of `facts->dst[i]` read from `env` at its declared offset"
    def valued(self, f):
        """The bytes of a destination an entry has the value of: with none of them the trace
        says the register changed and not what it holds."""
        raw, names = self.written.get((self.entry[0], int(f[3])), ('', []))
        name = names[int(f[6])] if int(f[6]) < len(names) else ''
        self.count['valued'] += 1
        self.system_values += name == 'REG_SYS'
        if not int(f[7], 16):
            self.count['blank'] += 1
            if len(self.blank) < 3:
                self.blank.append((f[4], raw, name))

    # PLAN 02 §3.2: "The instruction retires and ends its block; its own architectural writes"
    def called(self):
        """The system call of the entry that ends, against the values the architecture gives the
        registers it writes: where it came from, why, and where that is a register the
        privilege it runs at."""
        for pc, values in self.calls.items():
            if self.census.privileged(pc):
                continue                        # the kernel's own, of the firmware
            self.count['calls'] += 1
            wrong = [name for name, bits, want in self.call[1]
                     if not any(value & bits == want(pc) for value in values)]
            self.count['unlike'] += bool(wrong)
            if wrong and len(self.unlike) < 3:
                self.unlike.append(('%x' % pc, wrong))
        self.calls = {}

    # PLAN 02 §3.1: "the stretch before the fault is emitted at the fault, the handler's blocks
    # follow at depth +1 under the same thread, and the resumption is a continuation."
    def close(self):
        e, self.entry = self.entry, None
        if e is None:
            return
        self.called()
        template, thread, lo, hi, target, depth = e
        here, prev = self.pcs.get((template, lo)), self.last.get(thread)
        cut = self.cuts[thread].pop((template, lo), None) if lo else None
        # PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment
        # and wherever its registers change with no instruction to show it"
        if thread in self.file_pc:
            named = self.file_pc.pop(thread)
            self.count['file_ok' if named == here else 'file_bad'] += 1
            if named != here and len(self.files) < 3:
                self.files.append((thread, template, lo, here, named))
        # A handler ends where it returns to sg_touch, whether or not anything of sg_touch runs
        # before the next one: the write it returns to may fault at once, or an interrupt be
        # taken there.  It ends too where its thread is next in sg_touch after a register file:
        # an excluded handler inside it was left for another thread, and what brought this one
        # back to the write is not among its entries.  It was a fault's unless interrupt-handler
        # code ran in it.
        # PLAN 02 §4: "The handler's return can go elsewhere (a signal, a thread change): the
        # thread continues at the actual target"
        elsewhere = thread in self.regfile and self.inside('sg_touch', here)
        if prev is not None and (elsewhere or self.inside('sg_touch', prev[4])) and \
                prev[5] > self.touch_depth.get(thread, prev[5]):
            if not self.irq_since[thread]:
                self.faulted[thread] = prev[5]
            self.irq_since[thread] = False
        resumes = lo == 0 or cut is not None
        if prev is None or thread in self.regfile:
            self.count['first' if prev is None else 'after_regfile'] += 1
            self.count['unfiled'] += thread not in self.regfile
        elif prev[4] is None and prev[0] == template and prev[3] == lo:
            self.count['continued'] += 1
            resumes = False
        elif prev[4] is not None and here == prev[4] and resumes:
            self.count['resumed' if lo else 'by_target'] += 1
        else:
            self.count['gap'] += 1
            self.gaps.append((thread, prev[0], prev[2], prev[3], template, lo, here))
            resumes = False
        # A write's fault: the handler, one level deeper, came back to the write, whether the
        # write began its block (nothing before it ran: the block from its start) or not (the
        # rest of the block the fault cut).  A handler of an interrupt is no fault's.
        if resumes and self.inside('sg_touch', here) and thread in self.faulted:
            self.count['fault_ok' if self.faulted[thread] == depth + 1 else 'fault_bad'] += 1
        self.regfile.discard(thread)
        self.last[thread] = e
        if target is None:
            self.cuts[thread][(template, hi)] = depth
        self.note(template, thread, lo, depth)

    def note(self, template, thread, lo, depth):
        pc = self.start.get(template)
        if lo == 0 and pc == self.guest.get('sg_on_signal', (None,))[0]:
            self.count['signals'] += 1
        if lo == 0 and pc == self.guest.get('sg_took', (None,))[0]:
            self.count['turns'] += 1
        if lo == 0 and pc == self.guest.get('sg_aged', (None,))[0]:
            self.count['aged'] += 1
        if lo == 0 and self.inside('sg_worker', pc):
            self.worker[thread] += 1
        if lo == 0 and self.inside('sg_bare', pc):
            self.bare[thread] += 1
        if self.inside('main', pc):
            self.main.add(thread)
        if lo == 0 and pc == self.guest.get('sg_on_stack', (None,))[0]:
            self.stack[thread] += 1
        if self.inside('sg_stack_user', pc):
            self.user.add(thread)
        if pc is not None and self.other[0] <= pc < self.other[1]:
            self.count['other'] += 1
        if pc is not None and any(lo <= pc < hi for lo, hi in self.irq):
            self.count['irq'] += 1
            # an interrupt taken from sg_touch itself, not one inside a fault's handler
            if depth == self.touch_depth.get(thread, -2) + 1:
                self.irq_since[thread] = True
        elif self.inside('sg_touch', pc):
            self.irq_since[thread] = False
            self.faulted.pop(thread, None)
            self.touch_depth[thread] = depth

    def sides(self, privileged):
        """Templates whose SYSTEM flag is not one value, or not the side of their start."""
        bad = [t for t, flags in self.system.items()
               if len(flags) != 1 or flags != {privileged(self.start[t])}]
        return len(self.system), bad


# PLAN 04 §7: "system cells: marked process traced whole; fault continuation ranges; thread ids
# stable across a `clone`-heavy guest; `interrupts=0` excludes handlers; PAN read passes"
def read(path, guest, irq, other, tasks, call):
    reading = Reading(guest, irq, other, tasks, call)
    with open(path) as f:
        for line in f:
            reading.row(line.rstrip('\n').split('\t'))
    reading.close()
    return reading


# PLAN 02 §4: "The handler and everything it runs are excluded, from delivery to the return to
# the interrupted PC"
def judged(name, r, target, interrupts):
    """The cells of one traced run: (name, held, what was found)."""
    c = r.count
    workers, main = set(r.worker), r.main
    checked, bad = r.sides(target.privileged)
    return [
        (name + ' traced whole', c['gap'] == 0 and c['by_target'] > 0 and c['resumed'] > 0,
         'gaps %d %s, by target %d, continued %d, resumed %d, threads %d'
         % (c['gap'], r.gaps[:3], c['by_target'], c['continued'], c['resumed'], c['first'])),
        (name + ' register files', c['file_ok'] and not c['file_bad'],
         '%d entries begin at the PC their thread\'s file names, %d at another %s'
         % (c['file_ok'], c['file_bad'], r.files)),
        (name + ' first files', c['first'] > 0 and c['unfiled'] == 0,
         '%d threads, %d of them with an entry ahead of their register file'
         % (c['first'], c['unfiled'])),
        # The thread that runs END ends with its block; one asleep then had its last entry
        # on the wire already, and the mark is no part of it.
        # PLAN format §4.2a: "a positive marker, not an exhaustive one"
        (name + ' thread ends', len(main) == 1 and all(r.ends[thread] for thread in main) and
         c['past_end'] == 0,
         'the last entries of %s end their threads, main %s; %d entries follow their thread\'s '
         'end' % (sorted(thread for thread in r.ends if r.ends[thread]), sorted(main),
                  c['past_end'])),
        (name + ' fault continuations',c['fault_ok'] == COUNT['PAGES'] and c['fault_bad'] == 0,
         'in sg_touch: %d at depth+1, %d not, of %d pages'
         % (c['fault_ok'], c['fault_bad'], COUNT['PAGES'])),
        (name + ' signals', c['signals'] == SIGNALLED,
         'handler entered %d times of %d' % (c['signals'], SIGNALLED)),
        (name + ' thread ids', len(workers) == COUNT['WAVES'] * COUNT['WORKERS'] and
         len(main) == 1 and not workers & main and len(set(r.worker.values())) == 1,
         'workers %s, main %s' % (dict(r.worker), sorted(main))),
        handed(name, r),
        bare(name, r),
        census(name, r.census),
        stood(name, r.census),
        (name + ' interrupts', (c['irq'] > 0) == bool(interrupts),
         '%d entries in the interrupt handler' % c['irq']),
        (name + ' memop counts', c['counts'] > 0 and c['overcount'] == 0,
         '%d counts of loads and stores, %d beyond the positions their instruction states %s'
         % (c['counts'], c['overcount'], r.over)),
        (name + ' values', r.system_values and c['blank'] == 0,
         '%d destinations, %d of them system registers; %d with no value %s'
         % (c['valued'], r.system_values, c['blank'], r.blank)),
        (name + ' system calls', c['calls'] > 0 and c['unlike'] == 0,
         '%d by a program\'s code, %d that leave other values than %s %s'
         % (c['calls'], c['unlike'], ', '.join(n for n, _, _ in r.call[1]), r.unlike)),
        sided(name, checked, bad),
    ]


# PLAN 02 §5.2: "So a stack switch in user mode (user-level threads, fibers, `longjmp`) changes
# no thread, and a thread whose stack migrated is simply resumed at its new stack pointer"
def handed(name, r):
    """The cell of the stack the guest hands from thread to thread.  Its first thread enters the
    kernel at the stack pointer its handler spins at and never returns there; each thread the
    stack is handed to then returns to user at that stack pointer, having entered elsewhere.
    The handler begins once under each of them, under the id the thread's own code has, and the
    threads handed the stack are no other thread of the program."""
    rest = r.main | set(r.worker)
    return (name + ' a stack handed on',
            len(r.main) == 1 and len(r.user) == COUNT['STACKS'] and not r.user & rest and
            set(r.stack) == r.main | r.user and set(r.stack.values()) == {1},
            'the handler on the stack began under %s; the threads handed the stack %s, main %s'
            % (dict(r.stack), sorted(r.user), sorted(r.main)))


# PLAN 02 §5.2: "shared by a `clone` without a new TLS, absent on MIPS without `UserLocal`"
def bare(name, r):
    """The cell of the threads that hold their maker's per-thread pointer: each runs its code
    under an id of its own, no other thread's of the program, and as much of it as any other."""
    rest = r.main | set(r.worker) | r.user
    return (name + ' threads of one pointer',
            len(r.bare) == COUNT['BARE'] and not set(r.bare) & rest and
            len(set(r.bare.values())) == 1,
            'their code began under %s; the program\'s other threads %s'
            % (dict(r.bare), sorted(rest)))


# PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
# taking over a thread never changes its id"
def census(name, k):
    """The thread-census cell: the program's threads are its tasks, one id each and no other
    id; a task is switched in under one id every time, from its birth to its end, whether or
    not it reaches the program's code before it is switched out; no task of the kernel's own
    shares a program thread's id, one begun where a thread of the program ended among them; and
    an id's program code is its task's, which the stack the id next enters the kernel on names,
    with handlers recorded or left out.  An id no task was switched in under yet has no task to
    be judged against, and a handler that saves no register stores on no task's stack: those
    entries are counted.  No task is born under the id of a thread of the program: the work of
    a task the kernel begins is that task's from its first, whatever the per-thread pointer
    register holds for it.

    An id no switch shows is a task's that is never switched in under the gate: another
    program's, whose work comes into the traced address space where it switches to a thread of
    the program.  It comes there on its own stack, which no switch names, and is on the stack
    of the thread it switches to in the switch alone.  So an id no switch shows that the stack
    pointer puts on stacks the switches name, and on none of its own, is a piece split off a
    task of those stacks; and two such ids on one stack no switch names are pieces of one task.
    One whose work gives the stack pointer nothing is on no stack to judge it by: it is
    counted."""
    threads = THREADS
    split = sorted((task, sorted(ids)) for task, ids in k.ids.items() if len(ids) != 1)
    owned = {task: min(ids & k.program) for task, ids in k.ids.items() if ids & k.program}
    kernel = [ids for task, ids in k.ids.items() if task not in owned]
    unseen = k.every - k.program - set().union(*k.ids.values())
    own = {i: {s for s in k.worked[i] if s not in k.generation} for i in unseen}
    pieces = sorted(i for i in unseen if k.worked[i] and not own[i])
    nowhere = sum(not k.worked[i] for i in unseen)
    on = collections.Counter(s for stacks in own.values() for s in stacks)
    crowded = sorted(hex(s) for s, n in on.items() if n > 1)
    held = (k.switches > 0 and not k.unread and len(k.program) == threads and not split and
            len(owned) == threads and set(owned.values()) == k.program and
            k.linked > 0 and not k.astray and k.shared == 0 and not pieces and not crowded)
    return (name + ' thread census', held,
            '%d switches read, %d not; program code under %d ids of %d threads, %d tasks of the '
            'program; %d tasks under more than one id %s; %d entries to the kernel from program '
            'code on the stack of their id\'s task, %d on another\'s %s, %d under an id with no '
            'task yet, %d of an id with one that stored on no task\'s stack; '
            '%d kernel tasks under %d ids; %d ids no switch showed %s, %d of them on other '
            'tasks\' stacks and none of their own %s, %d on no stack, %d of their stacks under '
            'more than one %s; %d tasks born under the id of a thread of the program'
            % (k.switches, k.unread, len(k.program), threads, len(owned), len(split),
               [(hex(t[0]), t[1], len(ids)) for t, ids in split[:4]], k.linked, len(k.astray),
               [(i, hex(a), hex(b)) for i, a, b in k.astray[:4]], k.unjudged, k.silent,
               len(kernel), len(set().union(*kernel)), len(unseen), sorted(unseen)[:6],
               len(pieces), pieces[:6], nowhere, len(crowded), crowded[:4], k.shared))


# PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
# taking over a thread never changes its id"
def stood(name, k):
    """The cell of the stacks the kernel works on.  An id's work is on the stack of its own task.
    A switch writes the per-thread pointer at one instruction and the stack pointer at another,
    and what runs between the two is on the stack of the other thread of the switch.  So between
    two stretches on its own stack an id is on two others at most: the one of the thread it was
    switched out for, and the one of the thread it was switched in after.  A third is the work
    of a thread it is not."""
    away = k.away()
    counts = collections.Counter(n for n, _, _ in away)
    wrong = sorted((x for x in away if x[0] > 2), reverse=True)
    return (name + ' kernel stacks', len(away) > k.switches > 0 and not wrong,
            '%d stretches of an id on the stack of its task, with other tasks\' stacks between '
            'them: %s; %d with more than two %s'
            % (len(away), ', '.join('%d on %d' % (counts[n], n) for n in sorted(counts)),
               len(wrong), [(i, n, [hex(s) for s in on[:3]]) for n, i, on in wrong[:3]]))


def sided(name, checked, bad):
    return (name + ' SYSTEM', checked > 0 and not bad,
            '%d templates, %d not uniform or on the wrong side %s' % (checked, len(bad), bad[:3]))


# PLAN 02 §5.1: "At every committed change of the address space governing execution, the bytes
# at that address are read through the live context, as the tracer's own read and not the
# guest's (so the guest's access restrictions, PAN or SMAP, never apply to it)"
def judged_turns(name, r):
    """The cells of the turns the guest takes with the program with no marker.  The guest
    cannot go on from a turn until that program has answered it, so at each the kernel changes
    the address space to that program's and back, at kernel privilege, where the guest's own
    reads of user pages are restricted (PAN, SUM): the guest is traced on after a turn only if
    the gate's read is the tracer's own.  The program that answered maps no marker and has no
    entry.  The guest takes its last turn once the kernel has aged its pages, the marker's
    among them, and no translation of the marker's page is left in a TLB: the page is resident
    and its leaf is one the guest's own access would fault on, or have the processor mark, so
    the guest is traced on after that turn only if the tracer's read looks through the leaf."""
    c = r.count
    return [
        (name + ' PAN read passes', c['turns'] == COUNT['TURNS'],
         'the guest is traced on after %d of the %d turns the other program took'
         % (c['turns'], COUNT['TURNS'])),
        (name + ' content gate', c['other'] == 0 and c['turns'] == COUNT['TURNS'],
         '%d entries in the program with no marker, which took %d turns'
         % (c['other'], c['turns'])),
        # PLAN 02 §5.1: "An unreadable marker page gates the context off until the next
        # address-space event; residency of the marker page is the user's contract"
        (name + ' marker page aged', c['aged'] == 1,
         'the guest is traced on after %d of the 1 turn it took with its pages aged'
         % c['aged']),
    ]


def window_ns(lines):
    """The guest time the program's window took by its own clock: the line it prints before
    END, the first a run prints."""
    said = lines[0].split('SYSTEM_GUEST_WINDOW ns=') if lines else []
    return int(said[1]) if len(said) == 2 and said[1].isdigit() else None


def bare_run(name, status, lines, said):
    return (name, status == 0 and len(lines) == 3 and window_ns(lines) is not None and
            lines[2] == 'SYSTEM_GUEST_EXIT=0' and said in lines[1],
            'exit %d %s' % (status, lines))


# PLAN 02 §7.2: "The tracer's own cost, instrumentation and excursions alike, shifts
# guest-visible time as little as possible, and the remaining shift is measured and reported"
# The shift a cell can measure is the guest's own: the time its window took by its clock,
# traced, against the same boot untraced.  A guest stops doing anything but take ticks where a
# tick's handler takes a tick: the handler is some thousands of instructions and these
# kernels' tick 4 ms, so where the guest's time for an instruction is some two hundred times
# what it is untraced.  The window is in part waits of a fixed guest time, which a slow clock
# does not lengthen, so TIMES, the most a traced window may take of the untraced one's time,
# is a tenth of that.
TIMES = 20


def guest_time(name, traced, untraced):
    held = bool(traced and untraced) and traced <= TIMES * untraced
    return (name + ' guest time', held,
            'the window took %s ns of the guest\'s time traced and %s untraced: %s times, of %d'
            % (traced, untraced, '%.1f' % (traced / untraced) if traced and untraced else '?',
               TIMES))


# PLAN 02 §5.2: "**Where the architecture cannot tell threads apart** (equal thread-pointer
# values switched in the"
def alerts(name, log, target):
    """The alerts of the run whose standard error is `log`.  The guest's threads run on one
    processor, each with a stack of its own but for the one stack the program hands from thread
    to thread, and each with a per-thread pointer of its own but for the threads the program
    makes to hold their maker's.  A kernel that keeps a pointer of its own in the register
    writes it at every switch: the architecture tells every thread apart and an alert is the
    tracer's mistake.  Under any other kernel the threads that hold one pointer are switched
    between with nothing in the register to tell it, and a return to user resumes another
    thread than the one that entered the kernel: the one alert raised, once a run."""
    with open(log) as f:
        raised = [line.strip() for line in f if 'ALERT' in line]
    want = [] if target.own_pointer else [UNSEEN]
    return (name + ' alerts', raised == want,
            '%d raised %s, of %d' % (len(raised), raised[:2], len(want)))


# PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program ending in
# user mode would"
def traced_cells(args, target, initrd, name, file, interrupts, readers, untraced):
    """A traced run's decode, END, guest-time and alert cells, and its reading where it
    decodes.  `untraced` is the guest time the bare run's window took."""
    status, lines, tsv, problem = traced(args, target, initrd, file, interrupts)
    cells = [(name + ' decodes', problem is None, problem or 'read whole')]
    if problem:
        return cells, None
    reading = read(tsv, *readers)
    cells.append((name + ' ended at END', status == 0 and reading.ended is not None and
                  not lines[1:], 'exit %d, %s entries, after END the guest printed %s'
                  % (status, reading.ended, lines[1:])))
    cells.append(guest_time(name, window_ns(lines), untraced))
    cells.append(alerts(name, os.path.join(args.out, file + '.err'), target))
    return cells, reading


def run_all(args):
    target = TARGETS[args.isa]
    os.makedirs(args.out)
    guest, other, symbols, other_code = build_guest(args.isa, target, args.out)
    initrd = pack(args.root, [guest, other], args.out)
    tasks = [{lo for lo, _ in kernel_ranges(args.system_map, name)}
             for name in ('finish_task_switch', 'schedule_tail', 'do_task_dead')]
    readers = (symbols, kernel_ranges(args.system_map, target.irq), other_code,
               (*tasks, target.stack, target.privileged), CALLS[args.isa])
    status, lines = boot(args, target, initrd, 'bare')
    results = [bare_run('bare run', status, lines,
                        'signals=%d mapped=1 turns=%d stacks=%d aged=1 bares=%d '
                        % (SIGNALLED, COUNT['TURNS'], 1 + COUNT['STACKS'], COUNT['BARE']))]
    for interrupts in (0, 1):
        name = 'interrupts=%d' % interrupts
        cells, reading = traced_cells(args, target, initrd, name, 'i%d' % interrupts,
                                      interrupts, readers, window_ns(lines))
        if reading:
            cells += judged(name, reading, target, interrupts) + judged_turns(name, reading)
        results += cells
    return results


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.system')
    parser.add_argument('--isa', required=True, choices=sorted(TARGETS))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('--kernel', required=True)
    parser.add_argument('--root', required=True, help='the root directory the program joins')
    parser.add_argument('--system-map', required=True, help='the kernel\'s System.map')
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(CODECS))
    parser.add_argument('--timeout', type=int, default=1800, help='seconds a run may take')
    args = parser.parse_args()
    try:
        results = run_all(args)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[system] cannot run: %s' % problem, file=sys.stderr)
        return 2
    for name, held, found in results:
        print('%s %s: %s' % ('HOLD' if held else 'FAIL', name, found))
    failed = sum(not held for _, held, _ in results)
    print('[system] %s: %d held, %d failed' % (args.isa, len(results) - failed, failed))
    return 1 if failed or not results else 0


if __name__ == '__main__':
    sys.exit(main())
