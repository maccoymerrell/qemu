#
# ChampSim Tracer validator: the bare-machine cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.bare --isa ISA --build-dir DIR -o OUT
#
# A machine with no operating system (bare_<isa>.S) enters what a Linux guest does not: every
# class of the architecture's debug exceptions, the firmware's management mode, a guest of its
# own under the virtualization extension, and a switch of user contexts by the instruction that
# loads a virtual machine's state.  Built otherwise it is a host whose guest, in an address space
# and at a privilege of its own, leaves it and is entered again; or a machine outside long mode
# whose processor switches between two tasks, each switch's accesses its instruction's own.
# PLAN 02a §2: "**Each memory access as it happens**: address, size, direction, and the value
# moved"
# PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
# calls, `hvc`/`smc`) is that thread's work one level deeper."
#
# AArch64's machine steps a program an instruction at a time: each step's exception is taken
# behind an instruction that retired.
# PLAN 02 §3.2: "The instruction retires and the handler runs one level deeper; control returns
# after the instruction."
# It then takes two faults, an undefined encoding's and that of a load-exclusive whose doubleword
# lies across a 16-byte line; its kernel counts the second once more where the syndrome reports
# the access as the read it is.
# PLAN 02a §2: "An instruction that raises reports the attempt it made (the faulting access) and
# that it did not retire"
#
# Each runs under the build's qemu-system bare, traced with every handler recorded, and traced
# with those of faults and of interrupts left out.  The cells judge
# the build's own decode against the machine's symbols, whose names say what the architecture
# makes of each exception.  OUT must not exist.  Exit status: 0 every cell held; 1 a cell failed;
# 2 the cells could not run.
# PLAN 04 §2.3: "each target's synchronous exception delivery (x86 `do_interrupt_all` for
# faults/traps,"
# PLAN 02 §4: "**`faults=0`.** A synchronous handler is excluded the same way an asynchronous one
# is."

import argparse
import collections
import os
import subprocess
import sys

from .build import Failure, tool
from .run import CODECS, capped
from .system import HERE, PLUGIN_SOURCE, must, write
from .system_cells import raised_in

# One machine: its qemu-system and options, the toolchain's prefix, the flags the image is
# built with and the format it is loaded in, where that is not the linker's, the option that sends
# its debug port to a file, the exceptions it prints that it took, the status it leaves the
# emulator with by itself, the addresses its management code runs at, where it has any, the
# hosts it is when it is built otherwise, what it prints built as the machine that switches
# tasks, where the architecture has the processor do that, and what it prints built as the one
# with a breakpoint in a marker's sequence, where it is built so.
# PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target"
Machine = collections.namedtuple('Machine', 'qemu options tool flags format port took left '
                                            'management hosts tasks across')

# A machine that is a host with a guest: its name, its files' name, the macro it is built with,
# its memory, and what it prints: how often its guest left it.
# PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
# calls, `hvc`/`smc`) is that thread's work one level deeper."
Host = collections.namedtuple('Host', 'name file macro memory took')
HOSTS = (Host('a guest at user privilege', 'user', 'VISIT_USER', '256M', '00000002'),
         Host('a host\'s table above 4 GiB', 'high', 'VISIT_LEGACY', '6G', '00000002'))

MACHINES = {
    'x86_64': Machine('qemu-system-x86_64',
                      ['-M', 'pc', '-cpu', 'max', '-m', '256M', '-display', 'none', '-nodefaults',
                       '-no-reboot', '-device', 'isa-debug-exit,iobase=0xf4,iosize=4'],
                      'x86_64-linux-gnu-',
                      ['-nostdlib', '-static', '-no-pie', '-Wl,--build-id=none',
                       '-Wl,-Ttext=0x100000', '-Wl,-N'],
                      # a multiboot loader takes the image as a 32-bit one
                      'elf32-i386', '-debugcon', '000007ff', 1, (0xa0000, 0xc0000), HOSTS,
                      '00000003', '00000800'),
    'aarch64': Machine('qemu-system-aarch64',
                       ['-M', 'virt', '-cpu', 'max', '-m', '128M', '-display', 'none', '-monitor',
                        'none', '-semihosting-config', 'enable=on,target=native'],
                       'aarch64-linux-gnu-',
                       ['-nostdlib', '-static', '-Wl,--build-id=none', '-Wl,-Ttext=0x40080000',
                        '-Wl,-N'], None, '-serial', '0000007f', 1, None, (), None, None),
}

# The machine that switches tasks: the selectors of its tasks' state segments, of the task gate
# to the second, and of the code and the data segment every task has; what each task's general
# registers hold beside its stack pointer, and where that is; and each switch it makes between
# its markers: the instruction, the task left, the one entered, and how.
# PLAN 02a §2: "**Each memory access as it happens**: address, size, direction, and the value
# moved"
TASK = {'tss1': 0x38, 'tss2': 0x40}
GATE, CODE32, DATA = 0x48, 0x30, 0x10
HOLDS = {'tss1': (0x11110000, 'stack_top'), 'tss2': (0x22220000, 'second_top')}
SWITCHES = (('once_call', 'tss1', 'tss2', 'call'), ('once_back', 'tss2', 'tss1', 'iret'),
            ('once_jump', 'tss1', 'tss2', 'jump'), ('once_away', 'tss2', 'tss1', 'jump'),
            ('once_gate', 'tss1', 'tss2', 'gate'), ('once_last', 'tss2', 'tss1', 'iret'))

# The options of the two traced runs: the handlers of faults and of interrupts, in or out.
RUNS = (('handlers recorded', 'h1', 1), ('handlers left out', 'h0', 0))

# The blocks the cells look for beside the exceptions'.
PLACES = ('level', 'managed', 'first', 'second', 'vm_guest', 'after_vmrun', 'host', 'exited',
          'vm_once', 'vm_again', 'own_return')
MOST = 1000                 # the entries kept of a block: the cells ask for one, or for none


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def write_markers(isa, out):
    """The marker macros the machines are assembled with."""
    generator = os.path.join(out, 'system_markers')
    must(tool(['c++', '-O1', '-std=c++17', '-I' + PLUGIN_SOURCE, '-o', generator,
               os.path.join(HERE, 'system_markers.cc')]), 'the marker generator does not build')
    write(os.path.join(out, 'markers.inc'), must(tool([generator, isa]), 'no marker'))


def build_machine(isa, machine, out, name, macros):
    """The image, and its {symbol: address}."""
    linked, image = os.path.join(out, name + '.elf'), os.path.join(out, name + '.img')
    must(tool([machine.tool + 'gcc'] + machine.flags + ['-D%s=1' % macro for macro in macros] +
              ['-Wa,-I' + out, os.path.join(HERE, 'bare_%s.S' % isa), '-o', linked]),
         'the machine does not build')
    if machine.format:
        must(tool([machine.tool + 'objcopy', '-O', machine.format, linked, image]), 'objcopy')
    names = must(tool([machine.tool + 'nm', linked]), 'nm').split('\n')
    return (image if machine.format else linked,
            {row[2]: int(row[0], 16) for row in map(str.split, names) if len(row) == 3})


def start(args, machine, image, name, option=None):
    """One run of the machine; its exit status and what it printed."""
    base = os.path.join(args.out, name)
    command = [os.path.join(args.build_dir, machine.qemu)] + machine.options + [
        '-kernel', image, machine.port, 'file:%s.port' % base]
    if option:
        command += ['-plugin', option]
    with open(base + '.err', 'wb') as err:
        status = subprocess.run(command, env={}, timeout=args.timeout, preexec_fn=capped,
                                stdin=subprocess.DEVNULL, stdout=err, stderr=err).returncode
    with open(base + '.port', errors='replace') as port:
        return status, port.read(4096)


# PLAN 02a §2: "**Each memory access as it happens**: address, size, direction, and the value
# moved"
def traced(args, machine, image, name, handlers, memdata=0):
    """A traced run between the machine's markers, decoded to TSV: its exit status, what it
    printed, the rows' path and what the decoder says where it fails."""
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    base = os.path.join(args.out, name)
    option = ('%s,outfile=%s,trace_window=marker,wp=0,memdata=%d,regdata=1,faults=%d,interrupts=%d'
              % (os.path.join(plugins, 'libchampsim_tracer.so'), base, memdata, handlers,
                 handlers))
    if CODECS[args.compress][0]:
        option += ',compress=' + CODECS[args.compress][0]
    status, said = start(args, machine, image, name, option)
    with open(base + '.tsv', 'wb') as rows, open(base + '.decode', 'wb') as err:
        failed = subprocess.run([os.path.join(plugins, 'cst_decode'), '--format=tsv',
                                 base + '.cst'], stdout=rows, stderr=err, timeout=args.timeout,
                                preexec_fn=capped).returncode
    return status, said, base + '.tsv', failed


# PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts: a
# level is entered where one is saved and left at the return that consumes it."
def read(path, symbols, management):
    """{block: [(thread, depth) of each entry that begins it]} for the blocks the cells look
    for, with the management code's entries under 'management'; {block: [root of each of them]};
    {once_* symbol: how many times the entries hold its instruction}; and whether the trace
    ends."""
    # PLAN 02 §5.4: "Every record carries its address space, as 01 §3.6 states it: the page-table
    # root."
    spaces, roots = {}, collections.defaultdict(list)
    wanted = {at: name for name, at in symbols.items()
              if name in PLACES or name.startswith(('trap_', 'fault_'))}
    single = {at: name for name, at in symbols.items() if name.startswith('once_')}
    begins, holds = {}, collections.defaultdict(list)
    found, ran, ended = collections.defaultdict(list), collections.Counter(), False
    with open(path) as rows:
        for line in rows:
            f = line.rstrip('\n').split('\t')
            if f[0] == 'template':
                pc = int(f[2], 16)
                begins[f[1]] = ('management' if management and management[0] <= pc < management[1]
                                else wanted.get(pc))
            elif f[0] == 'space' and f[2]:
                spaces[f[1]] = int(f[2], 16)
            elif f[0] == 'insn' and int(f[3], 16) in single:
                holds[f[1]].append((int(f[2]), single[int(f[3], 16)]))
            elif f[0] == 'entry':
                ran.update(name for at, name in holds[f[2]] if int(f[5]) <= at < int(f[6]))
                seen = found[begins.get(f[2])]
                if f[5] == '0' and len(seen) < MOST:
                    seen.append((int(f[3]), int(f[8])))
                    roots[begins.get(f[2])].append(spaces.get(f[4]))
            ended = ended or f[0] == 'end'
    return found, roots, ran, ended


def once(found, name):
    """The (thread, depth) of the one entry that begins the block; None where it is not one."""
    return found[name][0] if len(found[name]) == 1 else None


# PLAN 02a §3: "**Synchronous exception entry**, with its kind (re-executing fault or
# advance-past trap) and the PC it will resume at"
def exceptions(name, found, symbols, handlers):
    """A cell for each exception: its handler runs one level deeper than what it was taken
    from, once, and is left out with the faults' where it is a fault's."""
    cells, level = [], once(found, 'level')
    for block in sorted(symbols):
        if not block.startswith(('trap_', 'fault_')) or block == 'trap_vmrun':
            continue
        if block.startswith('fault_') and not handlers:
            held, want = not found[block], 'none'
        else:
            held = level and found[block] == [(level[0], level[1] + 1)]
            want = 'one a level under %s' % (level,)
        cells.append(('%s %s' % (name, block), held,
                      'its handler begins at (thread, depth) %s; expected %s'
                      % (found[block][:3], want)))
    return cells


# PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts: a
# level is entered where one is saved and left at the return that consumes it."
def returned_own(name, found):
    """A handler that makes an exception return of its own, to its next instruction on the stack
    it runs on, before the return that ends it.  That return consumes no saved context: what it
    goes to is the handler's still, the same thread at the same depth, begun once."""
    handler, after = once(found, 'trap_returns_own'), once(found, 'own_return')
    return (name + ' a return of the handler\'s own', handler and after == handler,
            'the handler begins at (thread, depth) %s and goes on behind its return at %s'
            % (found['trap_returns_own'][:3], found['own_return'][:3]))


# PLAN 02 §0: "Entries are recorded in commit order within each thread"
def retired(name, ran, symbols):
    """An instruction a trap is taken behind has completed: the trace holds it, once."""
    marked = sorted(symbol for symbol in symbols if symbol.startswith('once_'))
    return (name + ' what a trap follows', marked and all(ran[symbol] == 1 for symbol in marked),
            'the instructions are held %s times' % {symbol: ran[symbol] for symbol in marked})


# PLAN 02 §5.6: "Work entered asynchronously (SMM, a firmware interrupt) is excluded like any
# interrupt (§4)."
def managed(name, found, handlers):
    level, after, work = once(found, 'level'), once(found, 'managed'), found['management']
    held = level and after == level and bool(work) == bool(handlers) and \
        all(thread == level[0] and depth > level[1] for thread, depth in work)
    return (name + ' management mode', held,
            '%d entries of its code %s; before it %s, after it %s'
            % (len(work), sorted(set(work))[:3], level, after))


# PLAN 02 §5.2: "User code on a CPU belongs to the thread the last return to user on that CPU
# resumed; an entry to the kernel is that thread's, at whatever stack pointer it enters."
def switched(name, found, log):
    """Two user contexts with a stack each, under a kernel with one stack of its own that goes
    out to each by loading the context's stack pointer.  The load is the switch: the second
    context is a thread of its own from its first instruction, the kernel's work up to the
    return is the thread's that entered, and no alert is raised."""
    first, second = once(found, 'first'), once(found, 'second')
    raised = raised_in(log)
    held = first and second and first[0] != second[0] and first[1] == second[1] == 0
    return (name + ' a switch on one kernel stack', bool(held) and not raised,
            'the first context runs at (thread, depth) %s, the second at %s; %d alerts %s'
            % (first, second, len(raised), raised[:1]))


# PLAN 02 §5.6: "Firmware or hypervisor work entered synchronously from a traced thread (SBI
# calls, `hvc`/`smc`) is that thread's work one level deeper."
def hosted(name, found):
    """The guest's exit is one level and the single-step trap taken behind it another: the trap's
    return leaves the exit's level, which the host's next VMRUN would.  The guest calls the host
    by VMMCALL, a trap and no fault, so neither goes with the faults' handlers."""
    guest, trap, after = (once(found, block) for block in ('vm_guest', 'trap_vmrun',
                                                           'after_vmrun'))
    held = guest and trap == (guest[0], guest[1] + 2) and after == (guest[0], guest[1] + 1)
    return (name + ' a guest left by a stepped VMRUN', held,
            '(thread, depth) of the guest %s, of the trap\'s handler %s, of the host behind it %s'
            % (guest, trap, after))


# PLAN 02 §5.2: "The return to user at stack pointer S resumes the thread that most recently
# entered the kernel at S."
def visited(name, found):
    """A guest that leaves its host by a call and is entered again behind it is one thread, and
    what the host does for it that thread's work a level deeper."""
    once_, again, exits = once(found, 'vm_once'), once(found, 'vm_again'), found['exited']
    held = once_ and again == once_ and exits == [(once_[0], once_[1] + 1)] * 2
    return (name + ' whose the guest and the host\'s work are', held,
            '(thread, depth) of the guest %s, entered again %s, of its two exits %s'
            % (once_, again, exits[:3]))


# PLAN 02a §3: "**A committed change of the address space governing execution** (the root register
# write that takes effect), with the new value"
def spaced(name, roots, symbols):
    """The host's work is under the host's root, ahead of each entry of the guest and behind each
    exit, and the guest's under its own."""
    want = {'host': [symbols['host_root']] * 2, 'exited': [symbols['host_root']] * 2,
            'vm_once': [symbols['guest_root']], 'vm_again': [symbols['guest_root']]}
    seen = {block: roots[block] for block in want}
    return (name + ' address spaces', seen == want, 'under roots %s; expected %s' % tuple(
        {block: [root if root is None else hex(root) for root in under[:3]]
         for block, under in rows.items()} for rows in (seen, want)))


# PLAN 02a §2: "**Each memory access as it happens**: address, size, direction, and the value
# moved"
def accesses(path, places):
    """{block: ({slot: {'ADDR', 'SIZE', 'DATA'}} of its loads, the same of its stores)} for the
    instructions at `places`, as the trace holds them on the correct path."""
    found = {block: ({}, {}) for block in places.values()}
    with open(path) as rows:
        for line in rows:
            f = line.rstrip('\n').split('\t')
            if f[0] != 'cell' or f[2] != '-1' or int(f[4], 16) not in places:
                continue
            side, _, field = f[5].partition('_')
            if side in ('LOAD', 'STORE') and field in ('ADDR', 'SIZE', 'DATA'):
                held = found[places[int(f[4], 16)]][side == 'STORE']
                held.setdefault(int(f[6]), {})[field] = int(f[7], 16)
    return found


# PLAN 02a §2: "**Each memory access as it happens**: address, size, direction, and the value
# moved"
def switch_moves(symbols, left, entered, how):
    """What the architecture has a task switch move: the sorted (address, size) of its loads and
    of its stores.  It saves the instruction pointer, the flags, the eight general registers and
    the six selectors in the segment of the task left, and loads from the other's those, the
    page tables' root, the local table's selector and the trap bit; it reads the descriptor of
    the task entered, through the gate's where a gate names it or behind the link back where a
    nested task returns, and those of the six segments; a jump and a return clear the busy bit of
    the task left, a call writes the link back, and all but a return set the bit of the task
    entered."""
    gdt, old, new = symbols['gdt'], symbols[left], symbols[entered]
    words = [(0x20, 4), (0x24, 4)] + [(0x28 + 4 * i, 4) for i in range(8)] + \
        [(0x48 + 4 * i, 2) for i in range(6)]
    loads = [(gdt + TASK[entered], 8), (gdt + CODE32, 8)] + [(gdt + DATA, 8)] * 5 + \
        [(new + at, size) for at, size in words + [(0x1c, 4), (0x60, 2), (0x64, 4)]]
    stores = [(old + at, size) for at, size in words]
    busy = {task: (gdt + TASK[task] + 4, 4) for task in TASK}
    if how == 'gate':
        loads.append((gdt + GATE, 8))
    if how == 'iret':
        loads.append((old, 2))
    if how in ('jump', 'iret'):
        loads.append(busy[left])
        stores.append(busy[left])
    if how in ('call', 'gate'):
        stores.append((new, 2))
    if how != 'iret':
        stores.append(busy[entered])
    return sorted(loads), sorted(stores)


# PLAN 02a §2: "**Each memory access as it happens**: address, size, direction, and the value
# moved"
def task_switch(name, symbols, seen, block, left, entered, how):
    """A switch's accesses are the architecture's, each with its address and size, and the words
    of the general registers hold the registers: those of the task left as it saves them, those
    of the task entered as it loads them."""
    want = switch_moves(symbols, left, entered, how)
    got = tuple(sorted((a.get('ADDR'), a.get('SIZE')) for a in side.values())
                for side in seen[block])
    values = []
    for side, task in zip(seen[block], (entered, left)):
        first, stack = HOLDS[task]
        moved = {a.get('ADDR'): a.get('DATA') for a in side.values()}
        values += [moved.get(symbols[task] + 0x28 + 4 * i) ==
                   (symbols[stack] if i == 4 else first + i) for i in range(8)]
    apart = [sorted(set(a) ^ set(b))[:3] for a, b in zip(got, want)]
    return ('%s %s, a task switch by %s' % (name, block, how),
            got == tuple(want) and all(values),
            '%d loads and %d stores, expected %d and %d; apart at %s; %d of 16 register words '
            'hold their register' % (len(got[0]), len(got[1]), len(want[0]), len(want[1]),
                                     [[(hex(at or 0), size) for at, size in side]
                                      for side in apart], sum(values)))


def whole(name, machine, status, said, failed, ended):
    return (name + ' whole', status == 0 and said == machine.took and not failed and ended,
            'exit %d, decoder %d, it counted %r of %r, end %s'
            % (status, failed, said, machine.took, ended))


def run_machine(args, machine, image, symbols):
    """The cells of the machine itself."""
    status, said = start(args, machine, image, 'bare')
    cells = [('bare run', status == machine.left and said == machine.took,
              'exit %d, exceptions taken %r of %r' % (status, said, machine.took))]
    for name, file, handlers in RUNS:
        status, said, tsv, failed = traced(args, machine, image, file, handlers)
        found, _, ran, ended = read(tsv, symbols, machine.management)
        cells.append(whole(name, machine, status, said, failed, ended))
        cells += exceptions(name, found, symbols, handlers)
        cells.append(retired(name, ran, symbols))
        if 'own_return' in symbols:
            cells.append(returned_own(name, found))
        if machine.management:
            cells += [managed(name, found, handlers),
                      switched(name, found, os.path.join(args.out, file + '.err')),
                      hosted(name, found)]
    return cells


# PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target"
def run_host(args, machine, host):
    """The cells of the machine built as a host: `machine` with that host's memory and count."""
    options = [host.memory if behind == '-m' else option
               for behind, option in zip([None] + machine.options, machine.options)]
    machine = machine._replace(options=options, took=host.took)
    image, symbols = build_machine(args.isa, machine, args.out, host.file, [host.macro])
    status, said = start(args, machine, image, host.file)
    cells = [(host.name + ', bare run', status == machine.left and said == machine.took,
              'exit %d, the guest\'s calls %r of %r' % (status, said, machine.took))]
    for run, file, handlers in RUNS:
        name = '%s, %s' % (host.name, run)
        status, said, tsv, failed = traced(args, machine, image, host.file + '_' + file, handlers)
        found, roots, _, ended = read(tsv, symbols, machine.management)
        cells += [whole(name, machine, status, said, failed, ended), visited(name, found),
                  spaced(name, roots, symbols)]
    return cells


# PLAN 02a §2: "**Each memory access as it happens**: address, size, direction, and the value
# moved"
def run_tasks(args, machine):
    """The cells of the machine built as the one that switches tasks: `machine` with that one's
    count.  Its trace holds the values memory moves."""
    name, machine = 'task switches', machine._replace(took=machine.tasks)
    image, symbols = build_machine(args.isa, machine, args.out, 'tasks', ['TASKS'])
    status, said = start(args, machine, image, 'tasks')
    cells = [(name + ', bare run', status == machine.left and said == machine.took,
              'exit %d, the second task ran %r of %r' % (status, said, machine.took))]
    status, said, tsv, failed = traced(args, machine, image, 'tasks_h1', 1, memdata=1)
    _, _, ran, ended = read(tsv, symbols, None)
    seen = accesses(tsv, {symbols[block]: block for block, _, _, _ in SWITCHES})
    cells.append(whole(name, machine, status, said, failed, ended))
    cells.append((name + ' retired', all(ran[block] == 1 for block, _, _, _ in SWITCHES),
                  'the instructions are held %s times' % {s[0]: ran[s[0]] for s in SWITCHES}))
    return cells + [task_switch(name, symbols, seen, *switch) for switch in SWITCHES]


# PLAN 02a §10: "Fabricate, drop, reorder or re-phase an event, on either path (02 §4, §7.1)."
# PLAN 03 §P7: "a translation block never ends inside a registered byte pattern"
def run_across(args, machine):
    """The cells of the machine built as the one with a breakpoint in a sequence that lies across
    a page's end: `machine` with that one's count.  The block that begins with the sequence goes
    on to the page the breakpoint is on, and the machine takes its exception there all the same."""
    name, machine = 'a breakpoint in a sequence', machine._replace(took=machine.across)
    image, symbols = build_machine(args.isa, machine, args.out, 'across', ['ACROSS'])
    status, said = start(args, machine, image, 'across')
    cells = [(name + ', bare run', status == machine.left and said == machine.took,
              'exit %d, exceptions taken %r of %r' % (status, said, machine.took))]
    status, said, tsv, failed = traced(args, machine, image, 'across_h1', 1)
    _, _, _, ended = read(tsv, symbols, None)
    return cells + [whole(name, machine, status, said, failed, ended)]


def run_all(args):
    machine = MACHINES[args.isa]
    os.makedirs(args.out)
    write_markers(args.isa, args.out)
    cells = run_machine(args, machine, *build_machine(args.isa, machine, args.out, 'bare', []))
    for host in machine.hosts:
        cells += run_host(args, machine, host)
    if machine.tasks:
        cells += run_tasks(args, machine)
    if machine.across:
        cells += run_across(args, machine)
    return cells


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.bare')
    parser.add_argument('--isa', required=True, choices=sorted(MACHINES))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(CODECS))
    parser.add_argument('--timeout', type=int, default=600, help='seconds a run may take')
    args = parser.parse_args()
    try:
        cells = run_all(args)
    except (Failure, OSError, subprocess.SubprocessError) as problem:
        print('[bare] cannot run: %s' % problem, file=sys.stderr)
        return 2
    for name, held, found in cells:
        print('%s %s: %s' % ('HOLD' if held else 'FAIL', name, found))
    failed = sum(not held for _, held, _ in cells)
    print('[bare] %s: %d held, %d failed' % (args.isa, len(cells) - failed, failed))
    return 1 if failed or not cells else 0


if __name__ == '__main__':
    sys.exit(main())
