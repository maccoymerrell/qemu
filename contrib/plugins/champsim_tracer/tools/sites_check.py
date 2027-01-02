#!/usr/bin/env python3
#
# ChampSim Tracer: the decode-site gate
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# PLAN 04 §2.1: "A decode site is the unit that states facts; the set of sites per target is
# closed and enumerable from the base's own sources"
#
# Every decode site of a target has one row in each of the target's two tables,
# insn-facts-words.tsv and insn-facts-implicit.tsv.  This script enumerates the sites from the
# translator's own sources and compares them with the first column of both tables.
# PLAN 04 §2.1: "enumerates the sites per target as the table says and fails the build when a
# site has no row in either table, or a row names a site that does not exist"
#
# It reads nothing outside the source tree it is pointed at, and it fails whenever it has
# nothing to check: a missing table, a source file that is not there, a target with no sites.

import argparse
import os
import re
import sys

WORDS = 'insn-facts-words.tsv'
IMPLICIT = 'insn-facts-implicit.tsv'

# The columns of each table, tab-separated: the site, then the word; the site, then its
# implicit reads, its implicit writes and its system-register decisions.
# PLAN 04 §2.1: "for each system register the writability decision with its reason; a site with
# none says `none` explicitly"
# PLAN 02a §1: "the element width and lane count of each vector operand, and which operand
# each load or store position in the dependency map fills or drains"
LANES = 'insn-facts-lanes.tsv'
COLUMNS = {WORDS: 2, IMPLICIT: 4, LANES: 5}


class Failure(Exception):
    """The check cannot pass: a subject is missing or a table is malformed."""


def read(root, rel):
    """The text of the file `rel` under `root`."""
    try:
        with open(os.path.join(root, rel), encoding='utf-8') as handle:
            return handle.read()
    except OSError as err:
        raise Failure(f'{rel}: cannot read ({err.strerror})') from err


def unique(names):
    """`names` with the second and later copies of a name numbered #2, #3, ..."""
    seen = {}
    out = []
    for name in names:
        seen[name] = seen.get(name, 0) + 1
        out.append(name if seen[name] == 1 else f'{name}#{seen[name]}')
    return out


# ---- C sources: the lines one build compiles ----

def not3(value):
    return None if value is None else not value


def and3(left, right):
    if left is False or right is False:
        return False
    return None if left is None or right is None else True


def or3(left, right):
    return not3(and3(not3(left), not3(right)))


class Expr:
    """A preprocessor condition, evaluated to True, False, or None when it cannot be told."""

    TOKEN = re.compile(r'\s*(\w+|&&|\|\||\S)')

    def __init__(self, text, macros):
        self.tokens = Expr.TOKEN.findall(text)
        self.macros = macros
        self.pos = 0
        self.sound = True

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        token = self.peek()
        self.pos += 1
        return token

    def value(self):
        result = self.either()
        return result if self.sound and self.peek() is None else None

    def either(self):
        left = self.both()
        while self.peek() == '||':
            self.take()
            left = or3(left, self.both())
        return left

    def both(self):
        left = self.unary()
        while self.peek() == '&&':
            self.take()
            left = and3(left, self.unary())
        return left

    def unary(self):
        token = self.take()
        if token == '!':
            return not3(self.unary())
        if token == '(':
            inner = self.either()
            self.sound = self.sound and self.take() == ')'
            return inner
        if token == 'defined':
            return self.defined()
        if token is None or not re.fullmatch(r'\w+', token):
            self.sound = False
        return None

    def defined(self):
        bracketed = self.peek() == '('
        if bracketed:
            self.take()
        name = self.take()
        if bracketed:
            self.sound = self.sound and self.take() == ')'
        return self.macros.get(name)


def strip_comments(text):
    """`text` with C comments blanked; every newline stays, so line numbers hold."""
    def blank(match):
        return re.sub(r'[^\n]', ' ', match.group(0))
    text = re.sub(r'/\*.*?\*/', blank, text, flags=re.S)
    return re.sub(r'//[^\n]*', blank, text)


def join_continuations(text):
    """Each backslash-continued line folded into its first line, blank lines left behind."""
    out = []
    first = None        # index in `out` of the line being continued
    for line in text.split('\n'):
        more = line.endswith('\\')
        body = line[:-1] if more else line
        if first is None:
            out.append(body)
        else:
            out[first] += ' ' + body
            out.append('')
        if not more:
            first = None
        elif first is None:
            first = len(out) - 1
    return '\n'.join(out)


CONDITIONAL = re.compile(r'\s*#\s*(ifdef|ifndef|if|elif|else|endif)\b(.*)')


def step(stack, word, rest, macros):
    """Apply one conditional directive to the stack of open conditionals."""
    if word in ('if', 'ifdef', 'ifndef'):
        if word == 'if':
            value = Expr(rest, macros).value()
        else:
            known = macros.get(rest.strip())
            value = known if word == 'ifdef' else not3(known)
        stack.append([value, False])
        return
    if not stack:
        raise Failure(f'#{word} with no open conditional')
    if word == 'endif':
        stack.pop()
        return
    level = stack[-1]
    level[1] = or3(level[1], level[0])
    fresh = True if word == 'else' else Expr(rest, macros).value()
    level[0] = and3(not3(level[1]), fresh)


def active_lines(text, macros):
    """The lines of `text` a build with `macros` compiles; every other line is blanked.

    `macros` maps a macro name to whether it is defined.  A condition that cannot be decided
    from it keeps its lines, so the result covers every build the known macros allow.
    """
    stack = []          # one [value of the open branch, value of the earlier branches] each
    out = []
    for line in join_continuations(strip_comments(text)).split('\n'):
        match = CONDITIONAL.match(line)
        if match:
            step(stack, match.group(1), match.group(2), macros)
            out.append('')
        elif any(level[0] is False for level in stack):
            out.append('')
        else:
            out.append(line)
    return out


def code_lines(lines):
    """`lines` with the remaining preprocessor lines blanked."""
    return ['' if line.lstrip().startswith('#') else line for line in lines]


INCLUDE = re.compile(r'\s*#\s*include\s+"([^"]+)"')


def includes(lines):
    """The files `lines` include by name."""
    return [match.group(1) for match in map(INCLUDE.match, lines) if match]


# ---- C sources: case arms ----

FUNCTION = re.compile(r'[A-Za-z_][\w \t\*]*?\b(\w+)[ \t]*\([^;]*$')
LABEL = re.compile(r'\s*(?:case\s+([^:]+?)\s*:|(default)\s*:|CASE_(MODRM_\w+\(\d+\))\s*:)')


def split_labels(line):
    """The case labels that open `line`, and what follows them on the line."""
    labels = []
    while True:
        match = LABEL.match(line)
        if not match:
            return labels, line
        labels.append(re.sub(r'\s+', '', match.group(1) or match.group(2) or match.group(3)))
        line = line[match.end():]


# PLAN 04 §2.1: "parse the table macros and the `case` labels"
# An arm is found with the line of its first label: the x86 statements are bound to their
# arms by line (x86_facts_gen.py).
def switch_arms(lines):
    """Every case arm of `lines` in source order: (function, enclosing arms, labels, line).

    The line is that of the arm's first label, counted from 1.

    An arm is a run of case labels with no statement between them; an enclosing arm is given
    as its own list of labels.  Function and nesting are found by the tree's own layout: a
    definition and the braces of its body start in column 0, the labels of a switch sit at
    the indent of its closing brace, and a nested switch is indented further.
    """
    arms = []
    stack = []          # (indent, labels) of the arms whose switch is still open
    function = pending = None
    reading = False     # the newest arm is still collecting labels
    for number, line in enumerate(lines, 1):
        indent = len(line) - len(line.lstrip())
        labels, rest = split_labels(line)
        if FUNCTION.match(line):
            pending = FUNCTION.match(line).group(1)
        elif line.startswith('{'):
            function, pending, stack = pending, None, []
        elif line.lstrip().startswith('}'):
            function = None if indent == 0 else function
            while stack and stack[-1][0] >= indent:
                stack.pop()
        if labels and not (reading and stack and stack[-1][0] == indent):
            while stack and stack[-1][0] >= indent:
                stack.pop()
            stack.append((indent, []))
            arms.append((function, [outer for _, outer in stack[:-1]], stack[-1][1],
                         number))
        if labels:
            stack[-1][1].extend(labels)
        if rest.strip():
            reading = False
        elif labels:
            reading = True
    return arms


def arm_site_lines(rel, lines, wanted, functions=None):
    """One site per case arm with a label `wanted` accepts: (site, line of its first label).

    A site is named by its file, its function and its labels, behind the first label of each
    arm that encloses it.  `functions`, when given, limits the search to those functions.
    """
    sites = []
    for function, enclosing, labels, number in switch_arms(lines):
        if functions is not None and function not in functions:
            continue
        if any(wanted(label) for label in labels):
            path = [outer[0] for outer in enclosing] + [','.join(labels)]
            name = f'{os.path.basename(rel)}:{function}:' + '/'.join(path)
            sites.append((name, number))
    return sites


def arm_sites(rel, lines, wanted, functions=None):
    """The sites of `arm_site_lines`, without their lines."""
    return [site for site, _ in arm_site_lines(rel, lines, wanted, functions)]


# ---- decodetree sources ----

def decode_sites(root, rel):
    """The `trans_*` function of every pattern of the decodetree file `rel`."""
    sites = set()
    for line in join_continuations(read(root, rel)).split('\n'):
        line = line.split('#', 1)[0].strip()
        if not line or line[0] in '%&@{}[]':
            continue
        name = line.split()[0]
        if not re.fullmatch(r'\w+', name):
            raise Failure(f'{rel}: `{name}` is not a pattern name')
        sites.add('trans_' + name)
    if not sites:
        raise Failure(f'{rel}: no decode pattern')
    return sites


# ---- the four targets ----

# PLAN 04 §2.1: "the `trans_*` functions decodetree generates calls to, from `a64.decode`,
# `sve.decode`, `sme.decode`"
# Nothing of the VFP and NEON tables is reached in 64-bit mode: the A64 translator decodes
# through these three files alone.
def sites_aarch64(root):
    sites = set()
    for name in ('a64.decode', 'sve.decode', 'sme.decode'):
        sites |= decode_sites(root, 'target/arm/tcg/' + name)
    return sites


# PLAN 04 §2.1: "the `trans_*` functions from `insn32.decode`, `insn16.decode` and the vendor
# `.decode` files the build enables"
# The build's own list, target/riscv/meson.build, says which files those are.
def sites_riscv64(root):
    meson = read(root, 'target/riscv/meson.build')
    names = re.findall(r"decodetree\.process\(\s*'([^']+\.decode)'", meson)
    # the decoders built as custom_targets, one ['<name>', [<decodetree options>]] each
    names += [n + '.decode' for n in
              re.findall(r"\['([A-Za-z0-9_]+)', \['--static-decode=", meson)]
    if not names:
        raise Failure('target/riscv/meson.build: no decodetree file')
    sites = set()
    for name in names:
        sites |= decode_sites(root, 'target/riscv/' + name)
    return sites


X86_EVENT = re.compile(
    r'^(?P<open>\{)|^(?P<close>\})'
    r'|^[A-Za-z_][\w \t\*]*?\b(?P<function>\w+)[ \t]*\([^;\n]*$'
    r'|\bX86OpEntry\s+(?P<table>\w+)'
    r'|\bX86_OP_(?:ENTRY|GROUP)\w*\(\s*(?P<row>\w+)', re.M)


def x86_rows(lines):
    """One site per row of the decode tables: (site, line of the row's macro).

    A row is named by the table it sits in (behind the function, for a table local to one),
    its position in that table, and the name the row gives.
    PLAN 04 §2.1: "the rows of `decode-new.c.inc` (`X86_OP_ENTRY*`, `X86_OP_GROUP*`)"
    """
    sites = []
    counts = {}
    function = pending = table = None
    text = '\n'.join(lines)
    for match in X86_EVENT.finditer(text):
        if match.group('function'):
            pending = match.group('function')
        elif match.group('open'):
            function, pending, table = pending, None, None
        elif match.group('close'):
            function = table = None
        elif match.group('table'):
            table = match.group('table')
        else:
            where = '.'.join(part for part in (function, table) if part)
            if not where:
                raise Failure(f'decode-new.c.inc: row {match.group("row")} is in no table')
            counts[where] = counts.get(where, 0) + 1
            sites.append((f'{where}#{counts[where] - 1}:{match.group("row")}',
                          text.count('\n', 0, match.start()) + 1))
    return sites


# The functions of translate.c that still decode by opcode switch in this base.
X86_LEGACY = ('gen_x87', 'gen_multi0F')


# PLAN 04 §2.1: "the rows of `decode-new.c.inc` (`X86_OP_ENTRY*`, `X86_OP_GROUP*`) plus the
# legacy `disas_insn` opcode cases still in `translate.c`"
def x86_site_lines(root):
    """Every x86 site, in the order that numbers them: (site, file, line).

    The line is where the site stands in its file: a table row's macro, a switch arm's
    first label.  The x86 statements are found from it (x86_facts_gen.py), so no line holds
    two rows.
    """
    macros = {'TARGET_X86_64': True}
    table = 'target/i386/tcg/decode-new.c.inc'
    rows = x86_rows(code_lines(active_lines(read(root, table), macros)))
    if not rows:
        raise Failure(f'{table}: no table row')
    if len({line for _, line in rows}) != len(rows):
        raise Failure(f'{table}: two table rows on one line')
    legacy = 'target/i386/tcg/translate.c'
    lines = code_lines(active_lines(read(root, legacy), macros))
    arms = arm_site_lines(legacy, lines, lambda label: label != 'default', X86_LEGACY)
    for name in X86_LEGACY:
        if not any(site.startswith(f'translate.c:{name}:') for site, _ in arms):
            raise Failure(f'{legacy}: no case arm in {name}')
    names = unique([site for site, _ in rows + arms])
    files = [table] * len(rows) + [legacy] * len(arms)
    return [(name, rel, line) for name, rel, (_, line) in zip(names, files, rows + arms)]


def sites_x86_64(root):
    return {site for site, _, _ in x86_site_lines(root)}


def mips_compiled(root):
    """The files of target/mips/tcg the 32-bit build compiles, from the build's own list."""
    meson = read(root, 'target/mips/tcg/meson.build')
    for condition in re.findall(r"when:\s*'([^']+)'", meson):
        if condition != 'TARGET_MIPS64':
            raise Failure(f'target/mips/tcg/meson.build: unknown condition {condition}')
    names = []
    for match in re.finditer(r'(if_true:\s*)?files\(([^)]*)\)', meson, flags=re.S):
        if not match.group(1):
            names += re.findall(r"'([^']+)'", match.group(2))
    return names


# PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the companion `*_translate.c*`
# files, plus the `.decode` files (`rel6`, `msa`, `octeon`, …) the 32-bit little-endian build
# reaches"
#
# An arm is one that translates an encoding.  The microMIPS, MIPS16e and nanoMIPS decoders name
# their encodings without the prefix, so every arm of theirs is a site; translate.c names
# Release 6's and the R5900's own R6_OPC_* and MMI_OPC_*.
MIPS_BASE = 'target/mips/tcg/'
MIPS_EVERY_LABEL = ('micromips_translate.c.inc', 'mips16e_translate.c.inc',
                    'nanomips_translate.c.inc')
MIPS_PREFIXES = ('OPC_', 'R6_OPC_', 'MMI_OPC_')


def mips_sources(root):
    """The arms of the 32-bit build as (site, file, first label line); its .decode files."""
    macros = {'TARGET_MIPS64': False}
    queue = [name for name in mips_compiled(root) if re.search(r'(^|_)translate\.c$', name)]
    seen = set(queue)
    arms = []
    decodes = set()
    while queue:
        name = queue.pop(0)
        lines = active_lines(read(root, MIPS_BASE + name), macros)
        wanted = ((lambda label: True) if name in MIPS_EVERY_LABEL else
                  (lambda label: label.startswith(MIPS_PREFIXES)))
        arms += [(site, MIPS_BASE + name, line) for site, line in
                 arm_site_lines(MIPS_BASE + name, code_lines(lines), wanted)]
        for included in includes(lines):
            generated = re.fullmatch(r'decode-(.+)\.c\.inc', included)
            if generated:
                decodes.add(generated.group(1) + '.decode')
            elif included.endswith('_translate.c.inc') and included not in seen:
                seen.add(included)
                queue.append(included)
    if not arms or not decodes:
        raise Failure(f'{MIPS_BASE}: no case arm or no decodetree file found')
    names = unique([site for site, _, _ in arms])
    return [(name, rel, line) for name, (_, rel, line) in zip(names, arms)], sorted(decodes)


def mips_site_lines(root):
    return mips_sources(root)[0]


def sites_mipsel(root):
    arms, decodes = mips_sources(root)
    sites = {site for site, _, _ in arms}
    for name in decodes:
        sites |= decode_sites(root, MIPS_BASE + name)
    return sites


# Each target: the directory that holds its two tables, and how its sites are enumerated.
TARGETS = {
    'aarch64': ('target/arm', sites_aarch64),
    'mipsel': ('target/mips', sites_mipsel),
    'riscv64': ('target/riscv', sites_riscv64),
    'x86_64': ('target/i386', sites_x86_64),
}


# ---- the tables and the comparison ----

def read_table(root, rel):
    """The rows of the table `rel`: site to the fields after it.

    A line is one row of tab-separated fields; a blank line or one starting with `#` is not a
    row.  Every field is filled in, and a site has exactly one row.
    """
    width = COLUMNS[os.path.basename(rel)]
    rows = {}
    for number, line in enumerate(read(root, rel).split('\n'), 1):
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.split('\t')
        if len(fields) != width or not all(field.strip() for field in fields):
            raise Failure(f'{rel}:{number}: a row is {width} filled, tab-separated fields')
        if fields[0] in rows:
            raise Failure(f'{rel}:{number}: a second row for site {fields[0]}')
        rows[fields[0]] = fields[1:]
    return rows


def enumerate_sites(root, target):
    sites = TARGETS[target][1](root)
    if not sites:
        raise Failure(f'{target}: no decode site found')
    return sites


# PLAN 04 §2.1: "a system register only when the architecture lets software write it at any
# time (the implicit table records that decision per register, with its reason)"
# On riscv64 the registers are the CSRs of target/riscv/csr.c's csr_ops table, and the decisions
# are the entries of trans_csrrw's row (the other Zicsr rows say `as trans_csrrw`): every CSR
# the base can execute has exactly one, and none names a CSR the table does not have.
CSR_OP = re.compile(r'^\s*\[(CSR_\w+)\]', re.M)
CSR_DECISION = re.compile(r'^(CSR_\w+)=(source|fixed):\s*\S')


def check_riscv64_csrs(root, implicit):
    rel = 'target/riscv/csr.c'
    csrs = set(CSR_OP.findall(read(root, rel)))
    if not csrs:
        raise Failure(f'{rel}: no csr_ops entry found')
    cell = implicit.get('trans_csrrw', [None, None, 'none'])[2]
    decided = []
    for entry in cell.split(';'):
        m = CSR_DECISION.match(entry.strip())
        if not m:
            return [f'trans_csrrw: malformed decision "{entry.strip()}"']
        decided.append(m.group(1))
    problems = [f'{name}: decided twice' for name in sorted(set(decided))
                if decided.count(name) > 1]
    problems += [f'{rel}: {name} has no decision on trans_csrrw\'s row'
                 for name in sorted(csrs - set(decided))]
    problems += [f'trans_csrrw: the decision on {name} names no CSR of {rel}'
                 for name in sorted(set(decided) - csrs)]
    return problems


EXTRA_CHECKS = {
    'riscv64': check_riscv64_csrs,
}


def check_target(root, target):
    """Every disagreement between the sites of `target` and its two tables."""
    sites = enumerate_sites(root, target)
    problems = []
    for name in (WORDS, IMPLICIT):
        rel = f'{TARGETS[target][0]}/{name}'
        rows = read_table(root, rel)
        problems += [f'{rel}: site {site} has no row' for site in sorted(sites - set(rows))]
        problems += [f'{rel}: the row for {site} names a site that does not exist'
                     for site in sorted(set(rows) - sites)]
        if name == IMPLICIT and target in EXTRA_CHECKS:
            problems += EXTRA_CHECKS[target](root, rows)
    return problems


def run(args):
    problems = []
    for target in args.target:
        if args.list:
            print('\n'.join(sorted(enumerate_sites(args.source_root, target))))
        else:
            problems += check_target(args.source_root, target)
    return problems


def main():
    parser = argparse.ArgumentParser(description='Check the decode-site tables of a target.')
    parser.add_argument('--source-root', required=True, help='the QEMU source tree')
    parser.add_argument('--target', action='append', required=True, choices=sorted(TARGETS),
                        help='a target to check; give it once per target')
    parser.add_argument('--list', action='store_true',
                        help='print the sites of each target and check no table')
    args = parser.parse_args()
    try:
        problems = run(args)
    except Failure as failure:
        problems = [str(failure)]
    for problem in problems:
        print(f'sites_check: {problem}', file=sys.stderr)
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
