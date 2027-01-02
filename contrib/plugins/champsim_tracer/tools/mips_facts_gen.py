#!/usr/bin/env python3
#
# ChampSim Tracer: the decode statements of the MIPS opcode-switch arms
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the companion `*_translate.c*`
# files, plus the `.decode` files (`rel6`, `msa`, `octeon`, …) the 32-bit little-endian build
# reaches"
#
# The statements of the decodetree files are scripts/decodetree.py's.  The arms of the opcode
# switches are stated here, from the same three tables of target/mips: one C fragment that
# defines, for the MIPS_FACTS_ARM() of each arm, the statements of the arm's row.  A row is
# written as scripts/decodetree.py --help describes, with the arm's own names where a
# decodetree row has the fields of its pattern:
#
#   @NAME       a variable in scope where the arm's MIPS_FACTS_ARM() stands
#   NAME        the target's INSN_FACTS_REG_NAME: a register no variable names, or a field of
#               the encoding the arm keeps in no variable
#   FN(@NAME)   INSN_FACTS_FN_FN(NAME)
#   TEST        NAME==VALUE, NAME!=VALUE or NAME<VALUE; the value is a number or a C name
#   STATE       INSN_FACTS_HAS_STATE, joined to the tests of a cell by `&` as a test is
#   =into(R+R)  the mark of a source that goes into some of the destinations and not into all:
#               the ones it goes into, each ROLE:operand
#               PLAN 02a §1: "for each destination, which sources and which loads it depends on"
#   =own        =into() the register itself: the high half of an accumulator added to, or the
#               fields of a register that the instruction does not write
#               PLAN 02a §1: "A read-modify-write that keeps part of a register (a merge)
#               names the old value as a read"
#
# The word `undefined`, alone, is the row of an arm that only hands the encoding on (to another
# switch, or to the function that states it): it states nothing and has no cell.  An arm that
# states does so unless the instruction has its word already, because the arm above fell
# through to it or a decoder's arm stated the whole instruction before it called this one.
# PLAN 04 §2.1: "At run time a translated instruction whose site never stated a word is a
# statement gap and aborts the translation naming the site"

import argparse
import os
import re
import sys

from sites_check import (IMPLICIT, LANES, WORDS, Failure, active_lines, code_lines,
                         mips_site_lines, read, read_table)

ROLES = ('GPR', 'FPR', 'VEC', 'PRED', 'FLAGS', 'FPCTRL', 'VECCTRL', 'THREADPTR', 'SP', 'PC',
         'LR', 'SYS')
NAME = r'[A-Za-z_]\w*'
TERM = rf'(?:{NAME}(?:==|!=|<)(?:-?\d+|{NAME})|{NAME})'
TESTS = rf'(?:\?(?P<tests>{TERM}(?:&{TERM})*))?$'
OPERAND = rf'(?:@(?P<var>{NAME})|(?P<fn>{NAME})\(@(?P<arg>{NAME})\)|(?P<fixed>{NAME}))'
REGISTER = re.compile(rf'(?P<role>[A-Z]+):{OPERAND}$')
CELL = re.compile(rf'(?P<role>[A-Z]+):{OPERAND}(?:/(?P<bytes>[^=?]+))?'
                  r'(?P<mark>=const|=addr|=dst|=own|=into\((?P<into>[^=?]+)\))?' + TESTS)
WORD = re.compile(r'(?P<word>[a-z]+(?:\.[a-z]+)?)' + TESTS)
TOKEN = re.compile(rf'\s*(\d+|@{NAME}|{NAME}\(|\)|<<|>>)')
DECISION = re.compile(rf'{NAME}=(?:source|fixed):\s*\S')
ARM = re.compile(r'\bMIPS_FACTS_(ARM|OUTER)\(\)')
# PLAN 02 §1.1: "a real register the architecture names, so a read or write of it is recorded"
NOP = re.compile(r'\bMIPS_FACTS_NOP\(')
BASE = 'target/mips/'
# PLAN 02 §1.2: "A software prefetch, a cache operation by address and a TLB maintenance
# operation by address carry a synthesized effective address"
# No MIPS TLB instruction names an address: none is in the list.
ADDRESS_ONLY = ('mem.prefetch', 'cache.clean', 'cache.flush', 'cache.inval')
MARKS = {None: 'MIPS_FACTS_PLAIN', '=const': 'MIPS_FACTS_CONST', '=addr': 'MIPS_FACTS_ADDR',
         '=dst': 'MIPS_FACTS_DST'}
# the marks of a register a row reads, of one it writes, and of an immediate
READ_MARKS, WRITE_MARKS, IMM_MARKS = (None, '=addr', '=own', '=into'), (None, '=const'), \
    (None, '=addr', '=dst')


def expression(where, text):
    """An element or extent expression as C: numbers, @NAME and FN(@NAME), shifted."""
    out, at = [], 0
    while at < len(text):
        token = TOKEN.match(text, at)
        if not token:
            raise Failure(f'{where}: malformed expression "{text}"')
        at = token.end()
        part = token.group(1)
        out.append(part[1:] if part[0] == '@' else
                   'INSN_FACTS_FN_' + part if part.endswith('(') else part)
    return ' '.join(out)


def condition(tests):
    """The tests and states of a cell as one C condition, None for a cell with none."""
    terms = []
    for term in tests.split('&') if tests else ():
        test = re.fullmatch(rf'({NAME})(==|!=|<)(.+)', term)
        terms.append(' '.join(test.groups()) if test else 'INSN_FACTS_HAS_' + term)
    return ' && '.join(terms) or None


def under(tests, statement):
    test = condition(tests)
    return f'if ({test}) {{ {statement} }}' if test else statement


def operand(m):
    if m.group('var'):
        return m.group('var')
    if m.group('fn'):
        return f'INSN_FACTS_FN_{m.group("fn")}({m.group("arg")})'
    return 'INSN_FACTS_REG_' + m.group('fixed')


def goes_into(where, m):
    """The statements of the destinations the source of a cell marked =own or =into() goes into."""
    out = []
    for text in m.group('into').split('+') if m.group('into') else [None]:
        to = REGISTER.match(text) if text else m
        if not to or to.group('role') not in ROLES:
            raise Failure(f'{where}: malformed destination "{text}"')
        out.append(f' mips_facts_into(REG_ROLE_{m.group("role")}, {operand(m)}, '
                   f'REG_ROLE_{to.group("role")}, {operand(to)});')
    return ''.join(out)


# PLAN 02a §1: "every architectural register the instruction may read and every one it may write"
def column(site, text, write):
    """One column of the implicit table as (role, statement, how a vector cell's own is made).

    The last is None for a cell that is no vector register a datum moves to or from.
    """
    out = []
    for cell in [] if text == 'none' else text.split(','):
        where = f'{IMPLICIT}: {site}'
        m = CELL.match(cell.strip())
        role, mark = (m.group('role'), m.group('mark')) if m else (None, None)
        mark = '=into' if m and m.group('into') else mark
        if role == 'IMM' and not write and not m.group('bytes') and mark in IMM_MARKS:
            call = f'mips_facts_imm(ctx, {operand(m)}, {MARKS[mark]});'
        elif role in ROLES and mark in (WRITE_MARKS if write else READ_MARKS):
            extent = expression(where, m.group('bytes')) if m.group('bytes') else '0'
            call = (f'mips_facts_reg(ctx, {str(write).lower()}, REG_ROLE_{role}, '
                    f'{operand(m)}, {extent}, {MARKS.get(mark, MARKS[None])});')
            call += goes_into(where, m) if mark in ('=own', '=into') else ''
        else:
            raise Failure(f'{where}: malformed cell "{cell.strip()}"')
        moved = (lambda call, m=m: under(m.group('tests'), call.format(operand(m)))) \
            if role == 'VEC' and mark is None else None
        out.append((role, under(m.group('tests'), call), moved))
    return out


def word_lines(site, text):
    """The statements of a row's word; None for the row of an arm that states nothing."""
    cells = [WORD.match(cell.strip()) for cell in text.split(',')]
    if not all(cells) or cells[-1].group('tests'):
        raise Failure(f'{WORDS}: {site}: malformed word cell in "{text}"')
    if len(cells) == 1 and cells[0].group('word') == 'undefined':
        return None
    out = []
    for cell in cells:
        word = cell.group('word')
        call = f'mips_facts_word(ctx, "{word}", {str(word in ADDRESS_ONLY).lower()});'
        test = condition(cell.group('tests'))
        # the first word whose tests hold; the last has none
        out.append(f'{"else " if out else ""}if ({test}) {{ {call} }}' if test else
                   f'else {{ {call} }}' if out else call)
    return out


def lane_lines(site, row):
    where = f'{LANES}: {site}'
    source, destination, parallel, own = row
    if parallel not in ('0', '1'):
        raise Failure(f'{where}: PARALLEL is 0 or 1')
    # `x`: the operand is one element
    element = ['0' if text == 'x' else expression(where, text)
               for text in (source, destination)]
    out = [f'mips_facts_lanes(ctx, {element[0]}, {element[1]}, {parallel});']
    for entry in [] if own == 'none' else own.split(','):
        m = re.fullmatch(rf'{OPERAND}=(?P<el>.+)', entry.strip())
        if not m:
            raise Failure(f'{where}: malformed OWN entry "{entry}"')
        out.append(f'mips_facts_src_el(ctx, {operand(m)}, {expression(where, m.group("el"))});')
    return out


def statements(site, words, implicit, lanes):
    """The statements of an arm's row, None for an arm that states nothing."""
    if site not in words or site not in implicit:
        raise Failure(f'{site}: no row in {WORDS} or in {IMPLICIT}')
    word = word_lines(site, words[site][0])
    reads, writes, decisions = implicit[site]
    if decisions != 'none' and not decisions.startswith('as ') and not all(
            DECISION.match(entry.strip()) for entry in decisions.split(';')):
        raise Failure(f'{IMPLICIT}: {site}: malformed decision in "{decisions[:60]}"')
    other = implicit.get(decisions[3:].strip(), [0, 0, 'none'])[2]
    if decisions.startswith('as ') and (other == 'none' or other.startswith('as ')):
        raise Failure(f'{IMPLICIT}: {site}: "{decisions}" names no row with decisions')
    if word is None:
        if (reads, writes) != ('none', 'none') or site in lanes:
            raise Failure(f'{IMPLICIT}: {site}: an arm that states no word has operands')
        return None
    sources, destinations = column(site, reads, False), column(site, writes, True)
    cells = sources + destinations
    if any(role in ('VEC', 'PRED') for role, _, _ in cells) != (site in lanes):
        raise Failure(f'{LANES}: {site}: a row exactly where the arm names a VEC or PRED')
    # the immediate is stated once the operands are, as decodetree states a field
    out = [call for role, call, _ in cells if role != 'IMM']
    out += [call for role, call, _ in cells if role == 'IMM']
    return out + position_lines(site, words[site][0], sources, destinations) + \
        (lane_lines(site, lanes[site]) if site in lanes else []) + word


# PLAN 03 §P1: "pos_operand[]: load/store position → operand index"
FILLS = ('mem.load', 'vec.load')
DRAINS = ('mem.store', 'vec.store')


def position_lines(site, text, sources, destinations):
    """The vector register the memory position of a load fills, or of a store drains: under the
    tests of the register's cell, which an encoding of the arm that does nothing fails."""
    stated = {cell.split('?')[0].strip() for cell in text.split(',')} - {'nop'}
    if not stated & set(FILLS + DRAINS):
        return []
    load = bool(stated & set(FILLS))
    moved = [make for _, _, make in (destinations if load else sources) if make]
    if len(stated) > 1 or len(moved) > 1:
        raise Failure(f'{WORDS}: {site}: one word and one vector register to a memory position')
    return [make(f'mips_facts_pos(ctx, {{}}, {str(load).lower()});') for make in moved]


def arm_lines(root, sites):
    """The (tag of its file, line) of each arm's MIPS_FACTS_ARM(), by the arm's site.

    A statement belongs to the arm whose labels are the last before it in its file, and
    MIPS_FACTS_OUTER() to the arm around that one; an arm with none, or with two, stops the
    build.
    """
    found = {}
    for rel in sorted({rel for _, rel, _ in sites}):
        arms = sorted((line, site) for site, file, line in sites if file == rel)
        tag = os.path.basename(rel).split('_translate')[0].split('.')[0]
        lines = code_lines(active_lines(read(root, rel), {'TARGET_MIPS64': False}))
        for at, text in enumerate(lines, 1):
            form = ARM.search(text)
            if not form or text.lstrip().startswith('#'):
                continue
            site = ([site for line, site in arms if line <= at] or [None])[-1]
            if site and form.group(1) == 'OUTER':
                # the statement of the arm around a switch, where it stands after that switch
                site = site.rsplit('/', 1)[0] if '/' in site.split(':', 2)[2] else None
            if not site or site in found:
                raise Failure(f'{rel}:{at}: {form.group(0)} is not the one of its arm')
            found[site] = (tag, at)
    missing = [site for site, _, _ in sites if site not in found]
    if missing:
        raise Failure(f'no MIPS_FACTS_ARM() in the arm {missing[0]} '
                      f'(and {len(missing) - 1} more)')
    return found


def levels(text, start):
    """How many arguments the call whose parenthesis opens at @start has."""
    depth, count = 0, 1
    for char in text[start:]:
        depth += (char == '(') - (char == ')')
        if depth == 0:
            return count
        count += char == ',' and depth == 1
    raise Failure(f'a MIPS_FACTS_NOP() that does not close on its line: {text.strip()}')


def labels(step):
    """The case labels of one step of an arm's path."""
    out, depth = [''], 0
    for char in step:
        depth += (char == '(') - (char == ')')
        if char == ',' and depth == 0:
            out.append('')
        else:
            out[-1] += char
    return out


def steps(site):
    return site.split(':', 2)[2].split('/')


def switch_lines(names, under, group, places, indent):
    """The switches on names[0] over the arms of @group directly under the path @under.

    An arm with a label an arm before it has is an arm of the function's next switch.
    """
    out, used = [], None
    for site in group:
        path = steps(site)
        if path[:-1] != under:
            continue
        mine = set(labels(path[-1]))
        if used is None or used & mine:
            out += ([] if used is None else [f'{indent}}}']) + [f'{indent}switch ({names[0]}) {{']
            used = set()
        used |= mine
        out += [f'{indent}default:' if label == 'default' else f'{indent}case {label}:'
                for label in labels(path[-1])]
        out.append('%s    MIPS_FACTS_AT_%s_%d;' % ((indent,) + places[site]))
        if len(names) > 1 and any(steps(other)[:-1] == path for other in group):
            out += switch_lines(names[1:], path, group, places, indent + '    ')
        out.append(f'{indent}    break;')
    return out + ([] if used is None else [f'{indent}}}'])


def nop_lines(root, sites, places):
    """The definition of each MIPS_FACTS_NOP(): the arm the switches below it come to.

    Where the translator drops an instruction before it comes to the arm that states it,
    MIPS_FACTS_NOP(EXPRESSION, ...) stands at that exit and states the instruction: it is the
    statements of the arms of the switches that follow it, selected as those switches select
    them, by one expression a level.  The arms are those of the function after the statement
    that share the path of the first of them; a later switch over the same labels (#N) is
    none of them.
    """
    out = []
    for rel in sorted({rel for _, rel, _ in sites}):
        arms = sorted((line, site) for site, file, line in sites if file == rel)
        tag = os.path.basename(rel).split('_translate')[0].split('.')[0]
        lines = code_lines(active_lines(read(root, rel), {'TARGET_MIPS64': False}))
        for at, text in enumerate(lines, 1):
            form = NOP.search(text)
            if not form or text.lstrip().startswith('#'):
                continue
            names = ['L%d' % level for level in range(levels(text, form.end() - 1))]
            after = [site for line, site in arms if line > at]
            if not after:
                raise Failure(f'{rel}:{at}: MIPS_FACTS_NOP() with no arm after it')
            function, under = after[0].split(':', 2)[1], steps(after[0])[:-1]
            group = [site for site in after if site.split(':', 2)[1] == function and
                     steps(site)[:len(under)] == under and '#' not in site and
                     len(under) < len(steps(site)) <= len(under) + len(names)]
            body = ['#define MIPS_FACTS_NOP_%s_%d(%s) do {' % (tag, at, ', '.join(names))]
            body += switch_lines(names, under, group, places, '    ')
            out += [line + ' \\' for line in body] + ['} while (0)']
    return out


def generate(root):
    sites = mips_site_lines(root)
    words = read_table(root, BASE + WORDS)
    implicit = read_table(root, BASE + IMPLICIT)
    lanes = read_table(root, BASE + LANES)
    names = {site for site, _, _ in sites}
    stray = [site for site in lanes if ':' in site and site not in names]
    if stray:
        raise Failure(f'{LANES}: the row for {stray[0]} names an arm that does not exist')
    places = arm_lines(root, sites)
    out = ['/* Generated by mips_facts_gen.py from the three tables of target/mips. */', '']
    for site, _, _ in sites:
        row = statements(site, words, implicit, lanes)
        quoted = site.replace('\\', '\\\\').replace('"', '\\"')
        head = '#define MIPS_FACTS_AT_%s_%d' % places[site]
        if row is None:
            out.append(f'{head} mips_facts_arm(ctx, "{quoted}", false)')
            continue
        body = [f'{head} do {{', f'    if (mips_facts_arm(ctx, "{quoted}", true)) {{']
        body += ['        ' + line for line in row] + ['    }']
        out += [line + ' \\' for line in body] + ['} while (0)']
    return '\n'.join(out + nop_lines(root, sites, places)) + '\n'


def main():
    parser = argparse.ArgumentParser(description='Generate the MIPS arms\' decode statements.')
    parser.add_argument('--source-root', required=True, help='the QEMU source tree')
    parser.add_argument('-o', '--output', required=True, help='the C fragment to write')
    args = parser.parse_args()
    try:
        text = generate(args.source_root)
    except Failure as failure:
        print(f'mips_facts_gen: {failure}', file=sys.stderr)
        return 1
    with open(args.output, 'w', encoding='utf-8') as handle:
        handle.write(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())
