#
# ChampSim Tracer validator: the cells of the markers themselves
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# What a marker window does wherever its two sequences lie, and when it is refused, needs no
# kernel.  Each case is a few instructions of the target and runs in a moment: under the build's
# qemu-user where the program has an address space, and on the bare machine, under qemu-system,
# where the case is that it has none.  A program runs a loop inside its window and one after it,
# so what the window held is counted.
# PLAN 02 §8.4: "START latches the marker's virtual address and opens the window there for the
# process that ran it"

import collections
import os
import resource
import subprocess

from .build import Failure, tool

HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN_SOURCE = os.path.dirname(os.path.dirname(HERE))
# The address space, in bytes, of a boot and of a program that reads a trace: a trace has no
# bound, and is only ever read as a stream.
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."
BOOT_SPACE, READ_SPACE = 8 << 30, 2 << 30
TURNS = 1000                # of each loop
SECONDS = 60                # a program that has not ended by then does not end

# One target's few instructions: one that does nothing much, a jump, the start of a loop's count
# and its turn, the program's exit, the bytes of START that lie ahead of a page's end in the case
# that puts one inside it (inside an instruction where they differ in length), and the bytes from
# its start to its second instruction.
Words = collections.namedtuple('Words', 'head step jump count turn leave ahead second')

WORDS = {
    'riscv64': Words(
        '.option norvc', 'addi a0, a0, 1', 'j {}', 'li t2, {}',
        '{0}: addi t2, t2, -1\n bnez t2, {0}', 'li a7, 93\n li a0, 0\n ecall', 12, 4),
    'aarch64': Words(
        '', 'add x0, x0, 1', 'b {}', 'mov x3, {}', '{0}: subs x3, x3, 1\n b.ne {0}',
        'mov x8, 93\n mov x0, 0\n svc 0', 12, 4),
    'x86_64': Words(
        '', 'inc %ebx', 'jmp {}', 'mov ${}, %ecx', '{0}: dec %ecx\n jnz {0}',
        'mov $60, %eax\n xor %edi, %edi\n syscall', 7, 5),
    'mipsel': Words(
        '.set noreorder', 'addiu $4, $4, 1', 'b {}\n nop', 'li $9, {}',
        '{0}: addiu $9, $9, -1\n bnez $9, {0}\n nop', 'li $2, 4001\n li $4, 0\n syscall', 12, 4),
}

# The two targets whose root register can stand unprogrammed, and on each a program of the bare
# machine that leaves it so: where it is linked, the machine's flags, the instruction it waits on
# after START, which a tracer that does not refuse it would leave it at, and how it begins.
# RISC-V leaves M-mode, which runs on physical addresses whatever satp holds, for S-mode with satp
# zero; a MIPS core comes out of reset in kseg0 with its walker off.
# PLAN 04 §2.4: "programmed = `satp.MODE != 0` or `priv == M`, paging = `satp.MODE != 0 && priv
# != M`; MIPS `KSU`, `PWBase` when `Config3.PW && PWCtl.PWEn` (else not programmed)"
BARE = {
    'riscv64': ('0x80000000', ['-bios', 'none'], 'wfi',
                'li t0, -1\n csrw pmpaddr0, t0\n li t0, 0x1f\n csrw pmpcfg0, t0\n'
                ' li t0, 0x800\n csrw mstatus, t0\n la t0, lower\n csrw mepc, t0\n mret\n'
                '.balign 4\nlower:'),
    'mipsel': ('0x80100000', [], 'wait', ''),
}

# A case: how the program reaches START, the emulator's flags, the window's policy, and whether
# the window opens.
Case = collections.namedtuple('Case', 'name flags policy lead opens')
CASES = (
    Case('START and END', [], '', 'plain', True),
    # PLAN 02a §7: "The translator never ends a translation block inside a registered byte
    # sequence, so the plugin sees a marker whole at translation"
    Case('a marker over a page\'s end', [], '', 'page', True),
    Case('a marker over a block\'s limit', [], '', 'limit', True),
    Case('a marker an instruction a block', ['-one-insn-per-tb'], '', 'plain', True),
    # PLAN 02 §8.4: "The segment closes when every latched window is closed."
    Case('two addresses latched', [], '', 'twice', True),
    Case('policy=trace-all', [], ':policy=trace-all', 'plain', True),
    # PLAN 02 §8.4: "a jump into the middle of the sequence is not a marker"
    Case('a jump into START', [], '', 'inside', False),
)


def must(done, what):
    if done.returncode != 0:
        raise Failure('%s: %s' % (what, done.stderr.decode(errors='replace')[-600:]))
    return done.stdout.decode(errors='replace') if done.stdout is not None else ''


def within(space):
    """What a child process does first: it takes its address-space cap."""
    return lambda: resource.setrlimit(resource.RLIMIT_AS, (space, space))


def write(path, text, mode=None):
    with open(path, 'w') as f:
        f.write(text)
    if mode is not None:
        os.chmod(path, mode)


# PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
def write_markers(isa, out):
    """The target's two marker sequences as assembler macros, in the file markers.inc of out;
    and the bytes of START and of END in hexadecimal."""
    generator = os.path.join(out, 'system_markers')
    must(tool(['c++', '-O1', '-std=c++17', '-I' + PLUGIN_SOURCE, '-o', generator,
               os.path.join(HERE, 'system_markers.cc')]), 'the marker generator does not build')
    text = must(tool([generator, isa]), 'no marker')
    write(os.path.join(out, 'markers.inc'), text)
    return [bytes(int(line.split()[1], 16) for line in part.split('\n') if '.byte' in line).hex()
            for part in text.split('.endm')[:2]]


def lead(words, how):
    """How a case's program comes to START."""
    into = words.jump.format('start') + '\n'
    if how == 'page':
        return into + '.balign 4096\n .space 4096 - %d\n start: START_SEQ\n' % words.ahead
    if how == 'limit':                          # a translation block holds 512 instructions
        return '.rept 510\n %s\n .endr\n start: START_SEQ\n' % words.step
    if how == 'twice':
        return 'START_SEQ\n' + into + words.step + '\n start: START_SEQ\n'
    if how == 'inside':
        return words.jump.format('start + %d' % words.second) + '\n start: START_SEQ\n'
    return 'start: START_SEQ\n'


def program(words, case):
    """A case's program: START, a loop, END, a loop, exit; the first loop and END begin blocks
    of their own.  Where no window opens there is no END, which would have none to close."""
    lines = ['.include "markers.inc"', words.head, '.text', '.globl _start, __start',
             '_start: __start:', words.step, lead(words, case.lead), words.step,
             words.jump.format('first'), 'first:', words.count.format(TURNS),
             words.jump.format('inner'), words.turn.format('inner')]
    if case.opens:
        lines += [words.jump.format('close'), 'close: END_SEQ', words.step]
    lines += [words.jump.format('after'), 'after:', words.count.format(TURNS),
              words.jump.format('outer'), words.turn.format('outer'), words.leave]
    return '\n'.join(lines) + '\n'


def build(args, target, name, text, flags):
    """The program linked with nothing of a library's, and its symbols."""
    source, path = (os.path.join(args.out, name + end) for end in ('.S', ''))
    write(source, text)
    must(tool([target.tool + 'gcc', '-nostdlib', '-static', '-Wl,--build-id=none',
               '-Wa,-I' + args.out] + flags + [source, '-o', path]), name + ' does not build')
    rows = (line.split() for line in must(tool([target.tool + 'nm', path]), 'nm').split('\n'))
    return path, {row[2]: int(row[0], 16) for row in rows if len(row) == 3}


def emulated(args, name, command, option):
    """One traced run; its exit status, or None where it did not end, and what it said."""
    base = os.path.join(args.out, name)
    plugin = '%s,outfile=%s,wp=0,trace_window=marker%s' % (
        os.path.join(args.build_dir, 'contrib', 'plugins', 'libchampsim_tracer.so'), base, option)
    with open(base + '.out', 'wb') as out, open(base + '.err', 'wb') as err:
        try:
            status = subprocess.run(command(plugin), env={}, stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err, timeout=SECONDS,
                                    preexec_fn=within(BOOT_SPACE)).returncode
        except subprocess.TimeoutExpired:
            status = None
    with open(base + '.err', errors='replace') as err:
        return status, err.read(400).replace('\n', ' ')


def held(args, name):
    """What the trace holds: {address: times retired}, the first entry's index, and the
    addresses of the last entry's instructions; nothing where there is no trace."""
    path = os.path.join(args.out, name + '.cst')
    if not os.path.exists(path):
        return collections.Counter(), None, []
    code, times, first, last = collections.defaultdict(list), collections.Counter(), None, []
    child = subprocess.Popen([os.path.join(args.build_dir, 'contrib', 'plugins', 'cst_decode'),
                              '--format=tsv', path], stdout=subprocess.PIPE, text=True,
                             stderr=subprocess.DEVNULL, preexec_fn=within(READ_SPACE))
    with child.stdout:
        for line in child.stdout:
            f = line.rstrip('\n').split('\t')
            if f[0] == 'insn':
                code[f[1]].append(int(f[3], 16))
            elif f[0] == 'entry':
                last = code[f[2]][int(f[5]):int(f[6])]
                times.update(last)
                first = int(f[5]) if first is None else first
    if child.wait() != 0:
        raise Failure('%s does not decode' % path)
    return times, first, last


# PLAN 02 §8.5: "END closes on the whole block it fired in"
# PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its start, so
# a window's first entry is a whole block (§8.5)."
def windows(args, target, words):
    """The cases of a window: what it holds is the first loop, every turn of it, and nothing of
    the second; it begins with a block from its start and ends with END's, whole."""
    cells = []
    for number, case in enumerate(CASES):
        name = 'mark%d' % number
        path, at = build(args, target, name, program(words, case), [])
        user = os.path.join(args.build_dir, target.qemu.replace('-system', ''))
        status, said = emulated(args, name, lambda plugin: [user] + case.flags +
                                ['-plugin', plugin, path], case.policy)
        times, first, last = held(args, name)
        inner, outer = times[at['inner']], times[at['outer']]
        good = status == 0 and outer == 0 and inner == (TURNS if case.opens else 0) and \
            (not case.opens or (first == 0 and at['close'] in last))
        cells.append(('marker: ' + case.name, good,
                      'exit %s; of %d turns the trace holds %d of the loop inside and %d of the '
                      'one after; the first entry begins at index %s, the last %s END; %s'
                      % (status, TURNS, inner, outer, first,
                         'holds' if at.get('close') in last else 'does not hold', said)))
    return cells


def closed_at_once(args, target, words):
    """START and END in one block, and END with no START.  END ends the run in the first; in the
    second there is no window to close, which is the program's error and no silent end."""
    # PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program ending
    # in user mode would"
    cells, end = [], [words.jump.format('after'), 'after:', words.count.format(TURNS),
                      words.jump.format('outer'), words.turn.format('outer'), words.leave]
    user = os.path.join(args.build_dir, target.qemu.replace('-system', ''))
    for name, title, body in (
            ('markboth', 'START and END in one block', ['START_SEQ', words.step, 'END_SEQ']),
            ('markend', 'END alone', [words.step, 'END_SEQ'])):
        text = '\n'.join(['.include "markers.inc"', words.head, '.text',
                          '.globl _start, __start', '_start: __start:'] + body + end) + '\n'
        path, at = build(args, target, name, text, [])
        status, said = emulated(args, name, lambda plugin: [user, '-plugin', plugin, path], '')
        times, _, _ = held(args, name) if name == 'markboth' else (collections.Counter(), 0, 0)
        good = status == 0 if name == 'markboth' else status not in (0, None) and 'END' in said
        cells.append(('marker: ' + title, good and times[at['outer']] == 0,
                      'exit %s; the trace holds %d turns of the loop after; %s'
                      % (status, times[at['outer']], said)))
    return cells


# PLAN 02 §5.4: "A core that has the register while the guest left it unprogrammed (a MIPS kernel
# booted without its walker enabled) is refused at the START marker, before any window opens."
def refusals(args, target, words, isa):
    """START on the bare machine, where nothing has set a page-table root, and a MIPS core with
    no register for one: each ends the run with the cause, and with no trace.  The root of the
    other two targets is programmed whenever they run."""
    if isa not in BARE:
        return []
    at, flags, wait, begin = BARE[isa]
    text = '\n'.join(['.include "markers.inc"', words.head, '.text', '.globl _start, __start',
                      '_start: __start:', begin, words.step, 'START_SEQ',
                      words.jump.format('idle'), 'idle: ' + wait, words.jump.format('idle')]) + '\n'
    path, _ = build(args, target, 'markbare', text, ['-Wl,-Ttext=' + at])
    system = [os.path.join(args.build_dir, target.qemu)]
    runs = [('markbare', 'START with no root set', lambda plugin: system + target.machine +
             ['-nographic', '-monitor', 'none'] + flags +
             ['-kernel', path, '-plugin', plugin])]
    # PLAN 02 §5.4: "such cores are refused at install `[ruling 2026-11-04]`"
    if isa == 'mipsel':
        runs.append(('markcore', 'a core with no root register', lambda plugin: system + [
            '-M', 'malta', '-cpu', '24Kf', '-nographic', '-monitor', 'none', '-kernel',
            args.kernel, '-plugin', plugin]))
    cells = []
    for name, title, command in runs:
        status, said = emulated(args, name, command, '')
        traced = os.path.exists(os.path.join(args.out, name + '.cst'))
        cells.append(('refused: ' + title, status not in (0, None) and 'root' in said and
                      not traced, 'exit %s, %s trace: %s'
                      % (status, 'a' if traced else 'no', said)))
    return cells


def marked(args, target):
    """Every cell of the markers, for the target `args` names."""
    words = WORDS[args.isa]
    return (windows(args, target, words) + closed_at_once(args, target, words) +
            refusals(args, target, words, args.isa))
