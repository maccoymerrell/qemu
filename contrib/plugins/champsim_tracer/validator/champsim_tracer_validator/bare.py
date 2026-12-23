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
# loads a virtual machine's state.  It runs under the build's qemu-system bare, traced with every
# handler recorded, and traced with those of faults and of interrupts left out.  The cells judge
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

# One machine: its qemu-system and options, the toolchain's prefix, the flags the image is
# built with and the format it is loaded in, the option that sends its debug port to a file, the
# exceptions it prints that it took, the status it leaves the emulator with by itself, and the
# addresses its management code runs at.
# PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target"
Machine = collections.namedtuple('Machine', 'qemu options tool flags format port took left '
                                            'management')
MACHINES = {
    'x86_64': Machine('qemu-system-x86_64',
                      ['-M', 'pc', '-cpu', 'max', '-m', '256M', '-display', 'none', '-nodefaults',
                       '-no-reboot', '-device', 'isa-debug-exit,iobase=0xf4,iosize=4'],
                      'x86_64-linux-gnu-',
                      ['-nostdlib', '-static', '-no-pie', '-Wl,--build-id=none',
                       '-Wl,-Ttext=0x100000', '-Wl,-N'],
                      # a multiboot loader takes the image as a 32-bit one
                      'elf32-i386', '-debugcon', '000003ff', 1, (0xa0000, 0xc0000)),
}

# The options of the two traced runs: the handlers of faults and of interrupts, in or out.
RUNS = (('handlers recorded', 'h1', 1), ('handlers left out', 'h0', 0))

# The blocks the cells look for beside the exceptions'.
PLACES = ('level', 'managed', 'first', 'second', 'vm_guest', 'after_vmrun')
MOST = 1000                 # the entries kept of a block: the cells ask for one, or for none


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def build_machine(isa, machine, out):
    """The image, and its {symbol: address}."""
    generator = os.path.join(out, 'system_markers')
    must(tool(['c++', '-O1', '-std=c++17', '-I' + PLUGIN_SOURCE, '-o', generator,
               os.path.join(HERE, 'system_markers.cc')]), 'the marker generator does not build')
    write(os.path.join(out, 'markers.inc'), must(tool([generator, isa]), 'no marker'))
    linked, image = os.path.join(out, 'bare.elf'), os.path.join(out, 'bare.img')
    must(tool([machine.tool + 'gcc'] + machine.flags +
              ['-Wa,-I' + out, os.path.join(HERE, 'bare_%s.S' % isa), '-o', linked]),
         'the machine does not build')
    must(tool([machine.tool + 'objcopy', '-O', machine.format, linked, image]), 'objcopy')
    names = must(tool([machine.tool + 'nm', linked]), 'nm').split('\n')
    return image, {row[2]: int(row[0], 16) for row in map(str.split, names) if len(row) == 3}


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


def traced(args, machine, image, name, handlers):
    """A traced run between the machine's markers, decoded to TSV: its exit status, what it
    printed, the rows' path and what the decoder says where it fails."""
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    base = os.path.join(args.out, name)
    option = ('%s,outfile=%s,trace_window=marker,wp=0,memdata=0,regdata=1,faults=%d,interrupts=%d'
              % (os.path.join(plugins, 'libchampsim_tracer.so'), base, handlers, handlers))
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
    for, with the management code's entries under 'management'; {once_* symbol: how many times
    the entries hold its instruction}; and whether the trace ends."""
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
                begins[f[1]] = ('management' if management[0] <= pc < management[1]
                                else wanted.get(pc))
            elif f[0] == 'insn' and int(f[3], 16) in single:
                holds[f[1]].append((int(f[2]), single[int(f[3], 16)]))
            elif f[0] == 'entry':
                ran.update(name for at, name in holds[f[2]] if int(f[5]) <= at < int(f[6]))
                seen = found[begins.get(f[2])]
                if f[5] == '0' and len(seen) < MOST:
                    seen.append((int(f[3]), int(f[8])))
            ended = ended or f[0] == 'end'
    return found, ran, ended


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


# PLAN 02 §5.2: "Where the kernel writes the per-thread pointer register to a different value, a
# switch happened there"
def switched(name, found):
    first, second = once(found, 'first'), once(found, 'second')
    held = first and second and first[0] != second[0] and first[1] == second[1] == 0
    return (name + ' a switch by VMLOAD', held,
            'the first context runs at (thread, depth) %s, the second at %s' % (first, second))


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


def run_all(args):
    machine = MACHINES[args.isa]
    os.makedirs(args.out)
    image, symbols = build_machine(args.isa, machine, args.out)
    status, said = start(args, machine, image, 'bare')
    cells = [('bare run', status == machine.left and said == machine.took,
              'exit %d, exceptions taken %r of %r' % (status, said, machine.took))]
    for name, file, handlers in RUNS:
        status, said, tsv, failed = traced(args, machine, image, file, handlers)
        found, ran, ended = read(tsv, symbols, machine.management)
        cells.append((name + ' whole', status == 0 and said == machine.took and not failed and
                      ended, 'exit %d, decoder %d, exceptions taken %r of %r, end %s'
                      % (status, failed, said, machine.took, ended)))
        cells += exceptions(name, found, symbols, handlers)
        cells += [retired(name, ran, symbols), managed(name, found, handlers),
                  switched(name, found), hosted(name, found)]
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
