#!/usr/bin/env python3
#
# ChampSim Tracer: the vocabulary gate
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The plugin maps each generic word a decode site states to an opcode through one table, the
# rows of champsim_tracer_vocab.cc.  A word with no row there cannot be classified, so the build
# stops on it instead of a trace run.
# PLAN 04 §3.2: "diffs every target's `insn-facts-words.tsv` against the table and exits
# non-zero on a missing row"
#
# It fails, too, whenever it has nothing to check: no vocabulary row, no words file, a words
# file with no row.
# PLAN 04 §3.2: "the script also fails when a words file is missing"

import argparse
import re
import sys

from sites_check import TARGETS, WORDS, Failure, read_table

# One row of the vocabulary table as champsim_tracer_vocab.cc writes it: { "word", GEN_OP_X }.
ROW = re.compile(r'\{\s*"([^"]+)"\s*,\s*GEN_OP_\w+\s*\}')


def vocabulary(path):
    """The words that have a row in the vocabulary table of the source file `path`.  The
    plugin finds a word's row by bisection over the table in byte order, so a row that does
    not follow the row before it leaves a word without the row it has: that fails here."""
    try:
        with open(path, encoding='utf-8') as handle:
            words = ROW.findall(handle.read())
    except OSError as err:
        raise Failure(f'{path}: cannot read ({err.strerror})') from err
    if not words:
        raise Failure(f'{path}: no vocabulary row')
    # PLAN 03 §T1: "one sorted static table; a word with no row is a build error"
    for before, word in zip(words, words[1:]):
        if word.encode() <= before.encode():
            raise Failure(f'{path}: the row of `{word}` does not follow that of `{before}`: '
                          'the table is searched by bisection')
    return set(words)


def check_target(root, target, known):
    """Every word of the target's words table that has no vocabulary row."""
    rel = f'{TARGETS[target][0]}/{WORDS}'
    rows = read_table(root, rel)
    if not rows:
        raise Failure(f'{rel}: no row')
    # PLAN 04 §3.2: "diffs every target's `insn-facts-words.tsv` against the table and exits
    # non-zero on a missing row"
    # A site whose word depends on the encoding gives a list of words, each with its
    # tests behind a `?`: every one of them is a stated word.
    return [f'{rel}: word `{word}` of site {site} has no row in the vocabulary'
            for site, fields in sorted(rows.items())
            for word in sorted({cell.split('?')[0].strip() for cell in fields[0].split(',')})
            if word not in known]


def main():
    parser = argparse.ArgumentParser(description='Check every stated word has an opcode.')
    parser.add_argument('--vocab', required=True, help='champsim_tracer_vocab.cc')
    parser.add_argument('--source-root', required=True, help='the QEMU source tree')
    parser.add_argument('--target', action='append', required=True, choices=sorted(TARGETS),
                        help='a target to check; give it once per target')
    args = parser.parse_args()
    problems = []
    try:
        known = vocabulary(args.vocab)
        for target in args.target:
            problems += check_target(args.source_root, target, known)
    except Failure as failure:
        problems.append(str(failure))
    for problem in problems:
        print(f'vocab_check: {problem}', file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
