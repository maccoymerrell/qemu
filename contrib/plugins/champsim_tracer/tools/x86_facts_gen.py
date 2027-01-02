#!/usr/bin/env python3
#
# ChampSim Tracer: the decode statements of the x86 tables
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# PLAN 04 §2.1: "the rows a site needs live in two tables per target: `insn-facts-words.tsv`
# (site → word) and `insn-facts-implicit.tsv` (site → implicit reads, implicit writes, and for
# each system register the writability decision with its reason; a site with none says `none`
# explicitly)."
#
# The x86 translator decodes through tables and two opcode switches, not through decodetree, so
# its statements are generated here: one C fragment, included by target/i386/tcg/translate.c,
# that gives every decode site a number, finds a site's number from the source line of its
# table row or of its switch arm, and states the row's word and implicit operands.
#
#   insn-facts-words.tsv:     SITE <tab> WORD[?TESTS][,WORD[?TESTS]]...
#   insn-facts-implicit.tsv:  SITE <tab> READS <tab> WRITES <tab> DECISIONS
#
# The word is the first one whose tests hold.  The word `undefined`, alone, is the row of a
# site that only hands the encoding on (an escape, a group, an arm around a switch): it states
# nothing, and an encoding that gets no further is an undefined one.
# PLAN 04 §2.1: "An instruction whose decode produced no ops but an exception raise (an
# undefined encoding) gets `word = UNDEFINED` with its length and no operands."
#
# READS and WRITES are `none` or comma-separated cells
#   ROLE:NAME[/BYTES|/o][=const][?TESTS]
# as scripts/decodetree.py --help describes them for the decodetree targets, with `/o` for the
# extent of the instruction's operand size, of its vector operands for a vector register.
# TESTS is TEST[&TEST]..., and a TEST is
#   gen==NAME   the decode chose the code generator gen_NAME
#   user        the build is the user-mode emulator
#   OUTCOME     the translator's own code took the branch of that name: a table tests no field
#               of the encoding.  Where the emulator decides further inside a site (a LOCK
#               prefix it accepts, the scalar helper it picks, the count it finds to be CL),
#               the branch that decides raises the outcome, x86_facts_outcome(s, X86_OUT_NAME),
#               and the cells and words under that name are the site's from there on.
# PLAN 02a §1: "the emulator states, from its own decode rule, the facts that do not change
# between executions"
# A cell names at most one outcome.  DECISIONS is as for the decodetree targets: none,
# `as SITE`, or NAME=source|fixed: REASON entries joined by `;`.

import argparse
import re
import sys

from sites_check import (IMPLICIT, WORDS, Failure, active_lines, code_lines, read, read_table,
                         x86_site_lines)

ROLES = ('GPR', 'FPR', 'VEC', 'PRED', 'FLAGS', 'FPCTRL', 'VECCTRL', 'THREADPTR', 'SP', 'PC',
         'LR', 'SYS')
TEST = r'(?:gen==\w+|[a-z]\w*)'
TESTS = rf'(?:\?(?P<tests>{TEST}(?:&{TEST})*))?$'
CELL = re.compile(r'(?P<role>[A-Z]+):(?P<name>[A-Za-z_]\w*)(?:/(?P<bytes>\d+|o))?'
                  r'(?P<const>=const)?' + TESTS)
WORD = re.compile(r'(?P<word>[a-z]+(?:\.[a-z]+)?)' + TESTS)
DECISION = re.compile(r'[A-Za-z_]\w*=(?:source|fixed):\s*\S')
ARM = re.compile(r'\bX86_FACTS_ARM\(\)')
LEGACY = 'target/i386/tcg/translate.c'
# the outcomes the translator reads itself, whether or not a cell names them: the element a
# code generator chose, which the lanes of its instruction have (x86_facts_el)
# PLAN 02a §1: "the element width and lane count of each vector operand"
CHOSEN = ('e8', 'e16', 'e32', 'e64')
# where a branch of the translator may raise an outcome
RAISERS = (LEGACY, 'target/i386/tcg/emit.c.inc', 'target/i386/tcg/decode-new.c.inc')
# PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB maintenance
# operation by address carry a synthesized effective address"
ADDRESS_ONLY = ('mem.prefetch', 'vec.prefetch', 'cache.clean', 'cache.flush', 'cache.inval',
                'tlb.flush')


def split_tests(where, tests):
    """(the outcome a cell's tests name or None, its other tests as C conditions)."""
    outcomes, rest = [], []
    for test in tests.split('&') if tests else ():
        if test.startswith('gen=='):
            rest.append(f'decode->e.gen == gen_{test[5:]}')
        elif test == 'user':
            rest.append('X86_FACTS_USER')
        else:
            outcomes.append(test)
    if len(outcomes) > 1:
        raise Failure(f'{where}: a cell under two outcomes, {" and ".join(outcomes)}')
    return (outcomes[0] if outcomes else None), rest


def word_cells(site, text):
    """A row's word cells as (word, outcome, conditions); None for a row that states nothing."""
    cells = [WORD.match(cell.strip()) for cell in text.split(',')]
    if not all(cells):
        raise Failure(f'{WORDS}: {site}: malformed word cell in "{text}"')
    if [c.group('word') for c in cells] == ['undefined'] and not cells[0].group('tests'):
        return None
    return [(c.group('word'),) + split_tests(f'{WORDS}: {site}', c.group('tests'))
            for c in cells]


def word_lines(cells):
    """The body of a site's case of x86_site_word()."""
    out = []
    for word, outcome, rest in cells:
        tests = ([f'(s->facts_out & X86_OUT_{outcome})'] if outcome else []) + rest
        # the only memory an address-only word names is the one whose address is its operand
        value = [f'*address_only = {str(word in ADDRESS_ONLY).lower()};', f'return "{word}";']
        if not tests:
            return out + value
        out += ['if (%s) {' % ' && '.join(tests)] + ['    ' + line for line in value] + ['}']
    return out + ['g_assert_not_reached();']


def implicit_cells(site, text, write):
    """One column of implicit cells as (outcome, conditions, statement)."""
    out = []
    for cell in [] if text == 'none' else text.split(','):
        m = CELL.match(cell.strip())
        if not m or m.group('role') not in ROLES or (m.group('const') and not write):
            raise Failure(f'{IMPLICIT}: {site}: malformed cell "{cell.strip()}"')
        extent = {'o': 'X86_FACTS_OSIZE', None: '0'}.get(m.group('bytes'), m.group('bytes'))
        call = (f'x86_facts_cell(s, decode, {str(write).lower()}, REG_ROLE_{m.group("role")}, '
                f'INSN_FACTS_REG_{m.group("name")}, {extent}, '
                f'{str(bool(m.group("const"))).lower()});')
        outcome, rest = split_tests(f'{IMPLICIT}: {site}', m.group('tests'))
        out.append((outcome, rest, call))
    return out


def cell_lines(cells):
    """The body of a site's case of x86_site_cells(): the cells with no outcome under
    `out == 0`, the cells of each outcome under that outcome."""
    by_outcome = {}
    for outcome, rest, call in cells:
        lines = ['if (%s) {' % ' && '.join(rest), '    ' + call, '}'] if rest else [call]
        by_outcome.setdefault(outcome, []).extend(lines)
    out = []
    for outcome, lines in by_outcome.items():
        test = f'out == X86_OUT_{outcome}' if outcome else 'out == 0'
        out += [f'if ({test}) {{'] + ['    ' + line for line in lines] + ['}']
    return out


def check_decisions(implicit):
    """Every DECISIONS cell is well formed, and `as SITE` names a row with entries."""
    for site, fields in implicit.items():
        text = fields[2]
        if text == 'none':
            continue
        if text.startswith('as '):
            other = implicit.get(text[3:].strip(), [None, None, 'none'])[2]
            if other == 'none' or other.startswith('as '):
                raise Failure(f'{IMPLICIT}: {site}: "{text}" names no row with decisions')
        elif not all(DECISION.match(entry.strip()) for entry in text.split(';')):
            raise Failure(f'{IMPLICIT}: {site}: malformed decision in "{text[:60]}"')


def arm_numbers(root, sites):
    """The line of each arm's X86_FACTS_ARM() to the arm's number.

    The statement stands first in its arm, so it belongs to the arm whose labels are the last
    before it; an arm with none, or with two, stops the build.
    PLAN 04 §2.1: "plus the legacy `disas_insn` opcode cases still in `translate.c`"
    """
    arms = sorted((line, number) for number, (_, rel, line) in enumerate(sites, 1)
                  if rel == LEGACY)
    lines = code_lines(active_lines(read(root, LEGACY), {'TARGET_X86_64': True}))
    found = {}
    for at, text in enumerate(lines, 1):
        if not ARM.search(text) or text.lstrip().startswith('#'):
            continue
        before = [number for line, number in arms if line <= at]
        if not before or before[-1] in found.values():
            raise Failure(f'{LEGACY}:{at}: X86_FACTS_ARM() is not the first of its arm')
        found[at] = before[-1]
    missing = [sites[number - 1][0] for _, number in arms if number not in found.values()]
    if missing:
        raise Failure(f'{LEGACY}: no X86_FACTS_ARM() in the arm of {missing[0]} '
                      f'(and {len(missing) - 1} more)')
    return found


def statements(sites, words, implicit):
    """Each site's (word cells, implicit cells); None for a site that states nothing."""
    rows = []
    for site, _, _ in sites:
        if site not in words or site not in implicit:
            raise Failure(f'{site}: no row in {WORDS} or in {IMPLICIT}')
        word = word_cells(site, words[site][0])
        reads, writes = implicit[site][0], implicit[site][1]
        if word is None:
            if (reads, writes) != ('none', 'none'):
                raise Failure(f'{IMPLICIT}: {site}: a site that states no word has operands')
            rows.append(None)
        else:
            rows.append((word, implicit_cells(site, reads, False)
                         + implicit_cells(site, writes, True)))
    return rows


def outcome_names(root, rows):
    """The outcomes the tables name, in the order that numbers them.

    Each is raised somewhere: a name no branch of the translator raises is a cell nothing
    can ever state, and stops the build.  (A branch that raises a name no table has does
    not compile.)
    PLAN 04 §2.1: "fails the build when a site has no row in either table, or a row names a
    site that does not exist"
    """
    named = set(CHOSEN)
    for row in rows:
        if row:
            named |= {outcome for _, outcome, _ in row[0]}
            named |= {outcome for outcome, _, _ in row[1]}
    names = sorted(named - {None})
    if len(names) > 64:
        raise Failure(f'{len(names)} outcomes: more than the 64 a mask holds')
    source = ''.join(read(root, rel) for rel in RAISERS)
    idle = [name for name in names if not re.search(rf'\bX86_OUT_{name}\b', source)]
    if idle:
        raise Failure(f'no branch of the translator raises the outcome {idle[0]} '
                      f'(and {len(idle) - 1} more): x86_facts_outcome(s, X86_OUT_{idle[0]})')
    return names


def switch_lines(head, sites, bodies, absent):
    """A function that switches on the site: the sites that share a body share its case."""
    cases = {}
    for number, body in enumerate(bodies, 1):
        cases.setdefault(body, []).append(number)
    out = head + ['{', '    switch (site) {']
    for body, numbers in cases.items():
        out += [f'    case {n}: /* {sites[n - 1][0]} */' for n in numbers]
        out += ['        ' + line for line in (absent if body is None else body)]
    return out + ['    default:', '        g_assert_not_reached();', '    }', '}']


def generate(root):
    """The text of the fragment: its names under X86_FACTS_NAMES, its statements without."""
    sites = x86_site_lines(root)
    words = read_table(root, 'target/i386/' + WORDS)
    implicit = read_table(root, 'target/i386/' + IMPLICIT)
    check_decisions(implicit)
    arms = arm_numbers(root, sites)
    rows = statements(sites, words, implicit)
    out = ['/* Generated by x86_facts_gen.py from the two tables of target/i386. */', '',
           '#ifdef X86_FACTS_NAMES', '']
    out += [f'#define X86_OUT_{name} (UINT64_C(1) << {bit})'
            for bit, name in enumerate(outcome_names(root, rows))]
    out += [f'#define X86_SITE_AT_{line} {number}'
            for number, (_, rel, line) in enumerate(sites, 1) if rel != LEGACY]
    out += [f'#define X86_ARM_AT_{line} {number}' for line, number in sorted(arms.items())]
    out += ['', '#else', '', 'static const char *const x86_site_name[] = {', '    NULL,']
    out += ['    "%s",' % site for site, _, _ in sites]
    out += ['};', '']
    out += switch_lines(
        ['static bool x86_site_cells(DisasContext *s, X86DecodedInsn *decode,',
         '                           unsigned int site, uint64_t out)'], sites,
        [None if row is None else tuple(cell_lines(row[1]) + ['return true;'])
         for row in rows], ['return false;'])
    out += ['']
    out += switch_lines(
        ['static const char *x86_site_word(DisasContext *s, X86DecodedInsn *decode,',
         '                                 unsigned int site, bool *address_only)'], sites,
        [None if row is None else tuple(word_lines(row[0])) for row in rows],
        ['return NULL;'])
    return '\n'.join(out + ['', '#endif']) + '\n'


def main():
    parser = argparse.ArgumentParser(description='Generate the x86 decode statements.')
    parser.add_argument('--source-root', required=True, help='the QEMU source tree')
    parser.add_argument('-o', '--output', required=True, help='the C fragment to write')
    args = parser.parse_args()
    try:
        text = generate(args.source_root)
    except Failure as failure:
        print(f'x86_facts_gen: {failure}', file=sys.stderr)
        return 1
    with open(args.output, 'w', encoding='utf-8') as handle:
        handle.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
