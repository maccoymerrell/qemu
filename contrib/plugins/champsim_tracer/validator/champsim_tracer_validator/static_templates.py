#
# ChampSim Tracer validator: the static-template cells
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator.static_templates --isa ISA --seed N --build-dir DIR -o OUT
#
# Three guests are traced with static_templates=1 and, by command lines of one length, without.
# The seed's one-thread program is judged for what the option must not change.  The guest
# program (static_guest.S) executes under one argument count what it leaves out under another,
# so what a run minted is judged by the run that executed it.  The guest machine, on the targets
# that have one here, is the same with a kernel: it boots under the build's qemu-system.
# Exit status: 0 every cell held; 1 a cell failed; 2 the validator could not run.
# PLAN 04 §7: "`static_templates=1` leaves the body byte-identical"

import argparse
import collections
import os
import subprocess
import sys

from . import build, program, run
from .program import PID
from .trace import rows
from .traps import markers
from .wrongpath import GADGETS, emulated, option, read_back

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = 4096

# PLAN 03 §T2: "STATIC templates: from a high base, written at close (02 §9.2)"
STATIC = 0x80000000

# The guest program: how often each edge is run, what one pass of each skips, the argument
# counts that between them execute every block, and the level of each block one argument leaves
# out.
# PLAN 02 §9.2: "its statically known successors (the fall-through, a direct branch's target)
# are followed `static_depth` blocks deep"
TURNS_A, TURNS_B, SKIPS_A, SKIPS_B, SKIPS_LONG = 5, 3, 2, 1, 1
ARMS = (1, 2, 3, 4, 5, 6, 7, 8, 10, 11)
PAGED = PATCHED = 9                     # a target's own case (static_guest.S)
LEVELS = {'fall': 0, 'f0': 0, 'f1': 1, 'f2': 2, 'f3': 3, 'c0': 0, 'c1': 1, 'c2': 2, 'c3': 3,
          'r1': 0, 'x1': 1, 't1': 1, 'y1': 2, 'r2': 0, 't2': 1, 'x2': 1, 'y2': 2, 'p0': 0,
          'p1': 0, 'p2': 2, 'after': 0}
LINK = ['-Wl,-z,max-page-size=4096', '-Wl,--section-start=.edge_a=0x40000',
        '-Wl,--section-start=.edge_b=0x50000', '-Wl,--section-start=.edge_w=0x60000']

# A target's guest machine: how it is built and booted, the calls its program makes, the blocks
# only one setting of its switch executes, by how far above its link address each runs, and where
# a page follows its code that no fetch reaches, one skip a call at each.
Machine = collections.namedtuple('Machine', 'source script cc qemu board switch turns blocks '
                                 'refused')
MACHINES = {
    'riscv64': Machine('static_system_riscv64.S', 'traps_riscv64.ld',
                       ['-march=rv64gc', '-mabi=lp64d'], 'qemu-system-riscv64',
                       ['-M', 'virt', '-cpu', 'rv64', '-m', '128M', '-smp', '1', '-bios', 'none',
                        '-icount', 'shift=1,sleep=off'],
                       'loader,addr=0x84000000,data=%d,data-len=8', 6,
                       {'u_skip': 0, 'k_after': 0xffffffff00000000,
                        'k_side': 0xffffffff00000000},
                       (0xc0001000, 0xc0003000, 0xc0005000)),
}

# One template as a trace states it: where it starts, and everything it says of the block but
# its id, what the run counted of it, and the symbol, which only a translation brings.
Block = collections.namedtuple('Block', 'start text')


def dictionary(path):
    """{id: Block} of a decoded trace."""
    start, text = {}, collections.defaultdict(list)
    for row in rows(path):
        if row[0] == 'template':
            start[int(row[1])] = int(row[2], 16)
            text[int(row[1])].append('\t'.join(row[2:5]))
        elif row[0] in ('insn', 'dep'):
            text[int(row[1])].append('\t'.join([row[0]] + row[2:]))
        elif row[0] == 'entry':
            break
    return {tid: Block(start[tid], '\n'.join(text[tid])) for tid in start}


def minted(blocks):
    return {tid: block for tid, block in blocks.items() if tid >= STATIC}


def executed(blocks):
    return {tid: block for tid, block in blocks.items() if tid < STATIC}


def skips(base):
    """The addresses the run at `base` counted as skipped."""
    with open(base + '.stats.log', encoding='utf-8') as f:
        told = dict(line.split(None, 1) for line in f if ' ' in line)
    return int(told['static_skips'])


def settings(static, depth, wrong_path=0, more=''):
    return '%smemdata=1,regdata=1,wp=%d,static_templates=%d,static_depth=%d' % (
        more, wrong_path, static, depth)


def traced(cfg, elf, base, chosen, arm=1):
    """One user-mode run into base.cst, decoded; its dictionary."""
    command = [cfg.qemu, '-seed', str(cfg.seed), '-pid', str(PID), '-plugin',
               option(cfg, base, chosen), elf] + ['x'] * (arm - 1)
    status = emulated(cfg, command, base)
    read_back(cfg, base)
    if status != 0:
        raise build.Failure('the run at %s left with status %d' % (base, status))
    return dictionary(base + '.tsv')


# PLAN 02 §9.2: "Its id comes from above the executed blocks', so the body is byte-identical
# with the option on or off, and one template exists per start PC."
def unchanged(cfg, name, off, on):
    """The cells of a run without the option and one with it, by their bases: the body's bytes,
    the executed templates, and that a start PC has one template where it has a minted one."""
    bodies = [run.members(cfg, base + '.cst')['body'] for base in (off, on)]
    before, after = (dictionary(base + '.tsv') for base in (off, on))
    static = minted(after)
    starts = collections.Counter(block.start for block in after.values())
    twice = [hex(block.start) for block in static.values() if starts[block.start] != 1]
    return [
        ('%s: static_templates=1 leaves the body byte-identical' % name,
         bodies[0] == bodies[1] and bool(static) and not minted(before),
         '%d bytes %s, with it %d bytes %s; %d templates minted'
         % (bodies[0][0], bodies[0][1][:16], bodies[1][0], bodies[1][1][:16], len(static))),
        ('%s: and the executed templates as they are' % name,
         executed(before) == executed(after) and bool(before),
         '%d executed, with it %d' % (len(executed(before)), len(executed(after)))),
        ('%s: one template exists per start PC' % name, not twice and bool(static),
         '%d minted, not alone at their start: %s' % (len(static), twice[:5] or 'none')),
    ]


# PLAN 02 §9.2: "Nothing is executed: a minted template is exactly a block that never ran, with
# no entry and no flag."
def judged(name, runs, labels, wanted):
    """The cell of minted templates against executions of their blocks.  `runs` are the
    dictionaries of one program; every block of `wanted` must be among those judged."""
    ran = collections.defaultdict(set)
    for blocks in runs:
        for block in executed(blocks).values():
            ran[block.start].add(block.text)
    seen, wrong = set(), set()
    for blocks in runs:
        for block in minted(blocks).values():
            if block.start in ran:
                seen.add(block.start)
                if {block.text} != ran[block.start]:
                    wrong.add(hex(block.start))
    missing = [label for label in wanted if labels[label] not in seen]
    return ('%s: a minted template is the block an execution at its start ran' % name,
            not wrong and not missing, '%d judged, differing: %s, not judged: %s'
            % (len(seen), sorted(wrong)[:5] or 'none', missing or 'none'))


def seed_cells(cfg, out):
    """The seed's one-thread program, with a wrong path where the target has one.  The wrong
    path is one block deep and pruned at a conditional seen going only one way: in a program this
    small a full one executes every block the minter would add, and a run that mints nothing
    shows nothing."""
    base = os.path.join(out, 'seed')
    with open(base + '.S', 'w') as f:
        f.write(program.assembly(program.generate(cfg.isa, cfg.seed, False)))
    build.link(cfg.isa, base + '.S', base + '.elf')
    cells = []
    # PLAN 02 §9.2: "added to the dictionary if no template covers it yet"
    for wrong_path in (0, 1) if cfg.isa.__name__.rsplit('.', 1)[-1] in GADGETS else (0,):
        pair = ['%s.%d%d' % (base, wrong_path, static) for static in (0, 1)]
        for static, at in enumerate(pair):
            traced(cfg, base + '.elf', at,
                   settings(static, 4, wrong_path, 'wpdepth=1,wpprune=2,' if wrong_path else ''))
        cells += unchanged(cfg, 'the seed, wp=%d' % wrong_path, *pair)
    return cells


def guest(cfg, out):
    """The guest program, built; its ELF file and its labels."""
    elf = os.path.join(out, 'guest.elf')
    done = build.tool([cfg.isa.TOOL + 'gcc'] + build.LINK + cfg.isa.CC_FLAGS + LINK +
                      ['-DTURNS_A=%d' % TURNS_A, '-DTURNS_B=%d' % TURNS_B,
                       os.path.join(HERE, 'static_guest.S'), '-o', elf])
    if done.returncode != 0:
        raise build.Failure('the guest does not build: %s'
                            % done.stderr.decode(errors='replace')[-600:])
    labels, image = build.symbols(cfg.isa, elf), build.image(elf)
    for end in ('end_a', 'end_b'):
        if labels[end] % PAGE or labels[end] in image or labels[end] - 1 not in image:
            raise build.Failure('%s is not the end of a page with none behind it' % end)
    return elf, labels


# PLAN 04 §3.8: "recursion to `static_depth` with a visited set per call; a `fetchable` false →
# counter"
def depth_cells(cfg, out, elf, labels):
    """What each depth mints of the blocks one argument leaves out, and what it skips."""
    cells = []
    for depth in range(5):
        base = os.path.join(out, 'depth%d' % depth)
        starts = {b.start for b in minted(traced(cfg, elf, base, settings(1, depth))).values()}
        have = {label for label in LEVELS if labels[label] in starts}
        want = {label for label, level in LEVELS.items() if level <= depth}
        cells.append(('static_depth=%d mints the blocks at levels 0 to %d and no other'
                      % (depth, depth), have == want, '%d blocks; missing: %s, beyond: %s'
                      % (len(have), sorted(want - have) or 'none', sorted(have - want) or 'none')))
        # An address no fetch reaches is counted at every seal that asks for it; a block that
        # was decoded and did not end before one (`tail_b`), or within what a minted block may
        # hold (`long`), is counted once, and is not decoded again in the trace.
        # PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an address that would
        # fault is skipped and counted."
        if depth == 0:
            stopped = [labels[at] for at in ('end_a', 'beyond_a', 'tail_b', 'end_b', 'long')]
            count, expected = skips(base), TURNS_A * SKIPS_A + SKIPS_B + SKIPS_LONG
            cells.append(('an address that would fault is skipped and counted',
                          count == expected and not starts & set(stopped),
                          '%d counted of %d; minted there: %s' % (
                              count, expected, sorted(map(hex, starts & set(stopped))) or 'none')))
    return cells


# PLAN 02 §9.2: "at every branch the correct path or a wrong path evaluates, the untaken side's
# true block is decoded and added to the dictionary if no template covers it yet"
def wrong_path_cells(cfg, out, elf, labels):
    """The guest with a wrong path: it runs r1, whose branch then has t1 on its untaken side,
    a block that at depth 0 no correct-path branch leads to.  Where the guest has a page that
    opens and closes (static_guest.S, a target's own case), a wrong path runs w_tail up to it."""
    cases = [('the guest, wp=1', 'wrong', 1, 'r1', 't1',
              'the untaken side of a wrong path\'s branch is minted')]
    if 'w_tail' in labels:
        cases.append(('a page that opens and closes, wp=1', 'paged', PAGED, 'w_tail', 'w_next',
                      'and so is one in the page that opens'))
    cells = []
    for title, stem, arguments, ran, left, name in cases:
        pair = [os.path.join(out, '%s%d' % (stem, static)) for static in (0, 1)]
        for static, base in enumerate(pair):
            traced(cfg, elf, base, settings(static, 0, 1), arguments)
        cells += unchanged(cfg, title, *pair)
        blocks = dictionary(pair[1] + '.tsv')
        has = labels[ran] in {block.start for block in executed(blocks).values()}
        made = labels[left] in {block.start for block in minted(blocks).values()}
        cells.append((name, has and made, 'a wrong path ran %s: %s; %s minted: %s'
                      % (ran, has, left, made)))
    return cells


# PLAN 03 §T8: "an executed template at the same `start_pc` is written in its place."
def patched_cells(cfg, out, elf, labels):
    """MIPS: a minted block whose bytes are written over before the block at its start executes.
    That it is minted, the run one level deep shows, which leaves it unwritten."""
    pair = [os.path.join(out, 'patch%d' % static) for static in (0, 1)]
    title = 'a minted block written over, then executed'
    try:
        blocks = [traced(cfg, elf, base, settings(static, 0), PATCHED)
                  for static, base in enumerate(pair)]
    except build.Failure as problem:
        return [(title, False, str(problem))]
    ran = labels['m_block'] in {block.start for block in executed(blocks[1]).values()}
    left = minted(dictionary(os.path.join(out, 'depth1.tsv')))
    made = labels['m_block'] in {block.start for block in left.values()}
    return unchanged(cfg, title, *pair) + [
        (title + ', is there as it executed', ran and made,
         'executed: %s, minted where it did not: %s' % (ran, made))]


def guest_cells(cfg, out):
    """The guest program under every argument count."""
    elf, labels = guest(cfg, out)
    pair = [os.path.join(out, 'plain%d' % static) for static in (0, 1)]
    for static, base in enumerate(pair):
        traced(cfg, elf, base, settings(static, 4))
    runs = [traced(cfg, elf, os.path.join(out, 'arm%d' % arm), settings(1, 4), arm)
            for arm in ARMS]
    cells = unchanged(cfg, 'the guest', *pair) + [judged('the guest', runs, labels, LEVELS)]
    cells += depth_cells(cfg, out, elf, labels)
    if cfg.isa.__name__.rsplit('.', 1)[-1] in GADGETS:
        cells += wrong_path_cells(cfg, out, elf, labels)
    if 'm_block' in labels:
        cells += patched_cells(cfg, out, elf, labels)
    return cells


def boot(cfg, machine, emulator, elf, base, static, switch, wrong_path=0, depth=0):
    """One traced boot of the guest machine; its dictionary."""
    chosen = settings(static, depth, wrong_path, 'trace_window=marker,')
    command = [emulator] + machine.board + [
        '-nographic', '-kernel', elf, '-device', machine.switch % switch, '-plugin',
        option(cfg, base, chosen)]
    status = emulated(cfg, command, base)
    read_back(cfg, base)
    if status != 0:
        raise build.Failure('the boot at %s left with status %d' % (base, status))
    return dictionary(base + '.tsv')


# PLAN 02 §9.2: "In both modes, at every branch the correct path or a wrong path evaluates"
# PLAN 03 §T8: "If no template at `u` exists in `by_start` and `fetchable(u, ctx.priv)`"
def machine_cells(cfg, build_dir, out, machine):
    """The guest machine, its counts under instruction-count time, where a boot is a function of
    its inputs."""
    markers(cfg.isa.__name__.rsplit('.', 1)[-1], out)
    elf, emulator = os.path.join(out, 'machine.elf'), os.path.join(build_dir, machine.qemu)
    done = build.tool([cfg.isa.TOOL + 'gcc', '-nostdlib', '-static', '-Wl,--no-relax',
                       '-Wl,--build-id=none', '-Wl,--no-warn-rwx-segments', '-Wa,-I' + out,
                       '-T', os.path.join(HERE, machine.script), '-DTURNS=%d' % machine.turns] +
                      machine.cc + [os.path.join(HERE, machine.source), '-o', elf])
    if done.returncode != 0:
        raise build.Failure('the guest machine does not build: %s'
                            % done.stderr.decode(errors='replace')[-600:])
    labels, cells = build.symbols(cfg.isa, elf), []
    for wrong_path in (0, 1):
        pair = [os.path.join(out, 'machine%d%d' % (wrong_path, static)) for static in (0, 1)]
        for static, base in enumerate(pair):
            boot(cfg, machine, emulator, elf, base, static, 0, wrong_path, 4)
        cells += unchanged(cfg, 'system, wp=%d' % wrong_path, *pair)
    base = os.path.join(out, 'switch%d')
    left, taken = (boot(cfg, machine, emulator, elf, base % at, 1, at) for at in (0, 1))
    starts = {block.start for block in minted(left).values()}
    count, expected = skips(base % 0), machine.turns * len(machine.refused)
    there = sorted(hex(pc) for pc in starts & set(machine.refused))
    runs_at = {label: labels[label] + above for label, above in machine.blocks.items()}
    cells.append(judged('system', [left, taken], runs_at, machine.blocks))
    # PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
    kernel = {b.start for b in minted(left).values() if 'CST_INSN_FLAG_SYSTEM' in b.text}
    marked = [label for label, above in machine.blocks.items() if above and
              runs_at[label] not in kernel]
    cells.append(('system: a minted block of the kernel is marked as the kernel\'s', not marked,
                  '%d marked, missing: %s' % (len(kernel), marked or 'none')))
    cells.append(('system: a page no fetch reaches is skipped and counted',
                  count == expected and not there,
                  '%d counted of %d; minted there: %s' % (count, expected, there or 'none')))
    bare, ran = labels['m_side'] in starts, {block.start for block in executed(left).values()}
    cells.append(('system: with translation off nothing is minted',
                  labels['m_trap'] in ran and not bare,
                  'm_trap ran: %s, m_side minted: %s' % (labels['m_trap'] in ran, bare)))
    return cells


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator.static_templates')
    parser.add_argument('--isa', required=True, choices=('riscv64', 'x86_64', 'aarch64', 'mipsel'))
    parser.add_argument('--seed', required=True, type=lambda text: int(text, 0))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=900, help='seconds a run may take')
    args = parser.parse_args()
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    isa = __import__(__package__ + '.' + args.isa, fromlist=['isa'])
    cfg = run.Config(isa, args.seed, os.path.join(args.build_dir, 'qemu-' + args.isa),
                     os.path.join(plugins, 'libchampsim_tracer.so'),
                     os.path.join(plugins, 'cst_decode'), os.path.join(plugins, 'cst_audit'),
                     args.compress, args.timeout)
    try:
        os.makedirs(args.out, exist_ok=True)
        cells = seed_cells(cfg, args.out) + guest_cells(cfg, args.out)
        if args.isa in MACHINES:
            cells += machine_cells(cfg, args.build_dir, args.out, MACHINES[args.isa])
    except (build.Failure, run.Failure, OSError, KeyError,
            subprocess.SubprocessError) as problem:
        print('[static] cannot run: %r' % problem, file=sys.stderr)
        return 2
    for name, held, found in cells:
        print('%s %s: %s' % ('HOLD' if held else 'FAIL', name, found))
    failed = sum(not held for _, held, _ in cells)
    print('[static] %s seed %d: %d held, %d failed'
          % (args.isa, args.seed, len(cells) - failed, failed))
    return 1 if failed or not cells else 0


if __name__ == '__main__':
    sys.exit(main())
