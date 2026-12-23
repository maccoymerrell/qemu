#
# ChampSim Tracer validator: the command line
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
#   python -m champsim_tracer_validator all   --isa ISA --seed N --build-dir DIR -o OUT
#   python -m champsim_tracer_validator check --isa ISA --seed N --build-dir DIR -o OUT
#
# `all` generates the two programs of the seed, builds them, traces them under the build's
# qemu, has the build's cst_decode and cst_audit read the containers, and runs the cells.
# `check` runs the cells again over what `all` left in OUT.  Exit status: 0 every cell held;
# 1 a cell failed; 2 the validator could not run.
# PLAN 04 §4.2: "**Validator** (new, `validator/`): the seed-driven generator and checks of the
# golden's `validator.rst`, written to 02"

import argparse
import importlib
import json
import os
import sys

from . import build, cells, program, run
from .machine import Unmodelled
from .trace import Trace

ISAS = ('riscv64', 'x86_64', 'aarch64', 'mipsel')

# The programs of a seed: its name, whether it starts a second thread, and how often it is
# traced.  The one-thread program is traced twice, by the same command line to the letter.
# PLAN 04 §4.2: "determinism (two seeded single-vCPU runs byte-identical, wrong path included,
# 02 §9.5)"
# A seed's programs: its name, whether it has a second thread, whether it takes signals, and
# how many times it is traced.  The first two are the binaries the offline sources run as well,
# so the system does nothing to them that a proxy kernel does not do; the other two are the
# same two with handlers installed and the regions that take a signal.
# PLAN validation §3: "PIN (x86), Spike (RISC-V), gem5 (all four) on the same binaries"
PROGRAMS = (('solo', False, False, 2), ('duo', True, False, 1),
            ('signalled', False, True, 2), ('signalled-duo', True, True, 1))


def config(args):
    """The tools of the build under test.  The decoder is the build's own: one of another
    build reads the trace with another reader."""
    plugins = os.path.join(args.build_dir, 'contrib', 'plugins')
    decode = args.cst_decode or os.path.join(plugins, 'cst_decode')
    inside = os.path.realpath(decode).startswith(os.path.realpath(args.build_dir) + os.sep)
    print('[%s] decoder=%s' % (args.command, decode))
    if not inside:
        raise build.Failure('the decoder is not the build under test\'s')
    isa = importlib.import_module('.' + args.isa, __package__)
    return run.Config(isa, args.seed, os.path.join(args.build_dir, 'qemu-' + args.isa),
                      os.path.join(plugins, 'libchampsim_tracer.so'), decode,
                      os.path.join(plugins, 'cst_audit'), args.compress, args.timeout)


# What a run leaves is read from its files, and no file of a trace's size is read whole: the
# decoded rows are streamed (`Trace`), a container's members are measured a piece at a time
# (`run.members`), and of what the tools print only what has a bound is held.  cst_audit's
# report is a table of the format's record kinds, so one over REPORT bytes is refused.
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."
REPORT = 1 << 20


def write(path, text):
    with open(path, 'w') as f:
        f.write(text)


def said(path, most, end=False):
    """At most `most` bytes of what a run printed into `path`: its first, or its last."""
    with open(path, 'rb') as f:
        if end:
            f.seek(max(0, os.path.getsize(path) - most))
        return f.read(most)


def trace_once(cfg, base, which, stages):
    """One traced run of the program at `base`; its container is moved aside under `which`, so
    that the next run is the same command line."""
    stages['exit'].append(run.trace(cfg, base + '.elf', base, which))
    if not os.path.exists(base + '.cst'):
        problem = said('%s.%s.stderr' % (base, which), 300, end=True)
        raise build.Failure('the run wrote no container: %s' % problem.decode(errors='replace'))
    os.replace(base + '.cst', '%s.%s.cst' % (base, which))
    stages['decode'].append(run.decode(cfg, '%s.%s.cst' % (base, which),
                                       '%s.%s.tsv' % (base, which)))


def produce(cfg, base, threads, signalled, runs):
    """Generate, build, trace, decode and audit one program; everything is left beside `base`."""
    stages = {'exit': [], 'decode': []}
    write(base + '.S',
          program.assembly(program.generate(cfg.isa, cfg.seed, threads, signalled)))
    build.link(cfg.isa, base + '.S', base + '.elf')
    for which in 'ab'[:runs]:
        trace_once(cfg, base, which, stages)
    stages['audit'] = run.audit(cfg, base + '.a.cst', base + '.audit')
    write(base + '.stages', json.dumps(stages))


def context(cfg, base, threads, signalled, runs):
    """What the cells read of one program, from the files beside `base`.  The program's own
    output is read one byte past what the model says it prints: more than that differs."""
    generated = program.generate(cfg.isa, cfg.seed, threads, signalled)
    model = program.model(generated, build.symbols(cfg.isa, base + '.elf'),
                          build.image(base + '.elf'))
    with open(base + '.stages') as f:
        stages = json.load(f)
    if os.path.getsize(base + '.audit') > REPORT:
        raise build.Failure('cst_audit printed %d bytes, over the %d a report is read under'
                            % (os.path.getsize(base + '.audit'), REPORT))
    stages['audit_text'] = said(base + '.audit', REPORT).decode(errors='replace')
    stages['stdout'] = [said('%s.%s.stdout' % (base, which), len(model.output) + 1)
                        for which in 'ab'[:runs]]
    traces = [Trace('%s.%s.tsv' % (base, which)) for which in 'ab'[:runs]]
    members = [run.members(cfg, '%s.%s.cst' % (base, which)) for which in 'ab'[:runs]]
    return cells.Context(cfg.isa, model, traces, members, stages, signalled)


def main():
    parser = argparse.ArgumentParser(prog='champsim_tracer_validator')
    parser.add_argument('command', choices=('all', 'check'))
    parser.add_argument('--isa', required=True, choices=ISAS)
    parser.add_argument('--seed', required=True, type=lambda text: int(text, 0))
    parser.add_argument('--build-dir', required=True)
    parser.add_argument('-o', dest='out', required=True)
    parser.add_argument('--cst-decode', help='the cst_decode of the build under test')
    parser.add_argument('--compress', default='zstd', choices=sorted(run.CODECS))
    parser.add_argument('--timeout', type=int, default=600, help='seconds a run may take')
    args = parser.parse_args()
    report = cells.Report()
    try:
        cfg = config(args)
        os.makedirs(args.out, exist_ok=True)
        # Each of the seed's programs is generated, traced and judged by every cell.
        # PLAN 04 §4.2: "the seed-driven generator and checks of the golden's `validator.rst`,
        # written to 02"
        for name, threads, signalled, runs in PROGRAMS:
            base = os.path.join(args.out, '%s-%d-%s' % (args.isa, args.seed, name))
            if args.command == 'all':
                produce(cfg, base, threads, signalled, runs)
            report.program = name
            cells.run(context(cfg, base, threads, signalled, runs), report)
    except (build.Failure, Unmodelled, OSError) as problem:
        print('[%s] cannot run: %s' % (args.command, problem), file=sys.stderr)
        return 2
    print('[%s] %s seed %d: %d held, %d failed, %d n/a'
          % (args.command, args.isa, args.seed, report.held, report.failed, report.absent))
    return 1 if report.failed or not report.held else 0


if __name__ == '__main__':
    sys.exit(main())
