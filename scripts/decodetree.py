#!/usr/bin/env python3
# Copyright (c) 2018 Linaro Limited
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, see <http://www.gnu.org/licenses/>.
#

#
# Generate a decoding tree from a specification file.
# See the syntax and semantics in docs/devel/decodetree.rst.
#

import io
import os
import re
import sys
import getopt

insnwidth = 32
bitop_width = 32
insnmask = 0xffffffff
variablewidth = False
fields = {}
arguments = {}
formats = {}
allpatterns = []
anyextern = False
testforerror = False

translate_prefix = 'trans'
translate_scope = 'static '
input_file = ''
output_file = None
output_fd = None
output_null = False
insntype = 'uint32_t'
decode_function = 'decode'
# PLAN 04 §2.1: "The table is the source of the `insn_facts_word` strings
# and of T1's build gate (§3.2)."
# The decode statements, when --insn-facts-words is given (class InsnFacts).
insn_facts = None

# An identifier for C.
re_C_ident = '[a-zA-Z][a-zA-Z0-9_]*'

# Identifiers for Arguments, Fields, Formats and Patterns.
re_arg_ident = '&[a-zA-Z0-9_]*'
re_fld_ident = '%[a-zA-Z0-9_]*'
re_fmt_ident = '@[a-zA-Z0-9_]*'
re_pat_ident = '[a-zA-Z0-9_]*'

# Local implementation of a topological sort. We use the same API that
# the Python graphlib does, so that when QEMU moves forward to a
# baseline of Python 3.9 or newer this code can all be dropped and
# replaced with:
#    from graphlib import TopologicalSorter, CycleError
#
# https://docs.python.org/3.9/library/graphlib.html#graphlib.TopologicalSorter
#
# We only implement the parts of TopologicalSorter we care about:
#  ts = TopologicalSorter(graph=None)
#    create the sorter. graph is a dictionary whose keys are
#    nodes and whose values are lists of the predecessors of that node.
#    (That is, if graph contains "A" -> ["B", "C"] then we must output
#    B and C before A.)
#  ts.static_order()
#    returns a list of all the nodes in sorted order, or raises CycleError
#  CycleError
#    exception raised if there are cycles in the graph. The second
#    element in the args attribute is a list of nodes which form a
#    cycle; the first and last element are the same, eg [a, b, c, a]
#    (Our implementation doesn't give the order correctly.)
#
# For our purposes we can assume that the data set is always small
# (typically 10 nodes or less, actual links in the graph very rare),
# so we don't need to worry about efficiency of implementation.
#
# The core of this implementation is from
# https://code.activestate.com/recipes/578272-topological-sort/
# (but updated to Python 3), and is under the MIT license.

class CycleError(ValueError):
    """Subclass of ValueError raised if cycles exist in the graph"""
    pass

class TopologicalSorter:
    """Topologically sort a graph"""
    def __init__(self, graph=None):
        self.graph = graph

    def static_order(self):
        # We do the sort right here, unlike the stdlib version
        from functools import reduce
        data = {}
        r = []

        if not self.graph:
            return []

        # This code wants the values in the dict to be specifically sets
        for k, v in self.graph.items():
            data[k] = set(v)

        # Find all items that don't depend on anything.
        extra_items_in_deps = (reduce(set.union, data.values())
                               - set(data.keys()))
        # Add empty dependencies where needed
        data.update({item:{} for item in extra_items_in_deps})
        while True:
            ordered = set(item for item, dep in data.items() if not dep)
            if not ordered:
                break
            r.extend(ordered)
            data = {item: (dep - ordered)
                    for item, dep in data.items()
                        if item not in ordered}
        if data:
            # This doesn't give as nice results as the stdlib, which
            # gives you the cycle by listing the nodes in order. Here
            # we only know the nodes in the cycle but not their order.
            raise CycleError(f'nodes are in a cycle', list(data.keys()))

        return r
# end TopologicalSorter

def error_with_file(file, lineno, *args):
    """Print an error message from file:line and args and exit."""
    global output_file
    global output_fd

    # For the test suite expected-errors case, don't print the
    # string "error: ", so they don't turn up as false positives
    # if you grep the meson logs for strings like that.
    end = 'error: ' if not testforerror else 'detected: '
    prefix = ''
    if file:
        prefix += f'{file}:'
    if lineno:
        prefix += f'{lineno}:'
    if prefix:
        prefix += ' '
    print(prefix, end=end, file=sys.stderr)
    print(*args, file=sys.stderr)

    if output_file and output_fd:
        output_fd.close()
        os.remove(output_file)
    exit(0 if testforerror else 1)
# end error_with_file


def error(lineno, *args):
    error_with_file(input_file, lineno, *args)
# end error


def output(*args):
    global output_fd
    for a in args:
        output_fd.write(a)


def output_autogen():
    output('/* This file is autogenerated by scripts/decodetree.py.  */\n\n')


def str_indent(c):
    """Return a string with C spaces"""
    return ' ' * c


def str_fields(fields):
    """Return a string uniquely identifying FIELDS"""
    r = ''
    for n in sorted(fields.keys()):
        r += '_' + n
    return r[1:]


def whex(val):
    """Return a hex string for val padded for insnwidth"""
    global insnwidth
    return f'0x{val:0{insnwidth // 4}x}'


def whexC(val):
    """Return a hex string for val padded for insnwidth,
       and with the proper suffix for a C constant."""
    suffix = ''
    if val >= 0x100000000:
        suffix = 'ull'
    elif val >= 0x80000000:
        suffix = 'u'
    return whex(val) + suffix


def str_match_bits(bits, mask):
    """Return a string pretty-printing BITS/MASK"""
    global insnwidth

    i = 1 << (insnwidth - 1)
    space = 0x01010100
    r = ''
    while i != 0:
        if i & mask:
            if i & bits:
                r += '1'
            else:
                r += '0'
        else:
            r += '.'
        if i & space:
            r += ' '
        i >>= 1
    return r


def is_pow2(x):
    """Return true iff X is equal to a power of 2."""
    return (x & (x - 1)) == 0


def ctz(x):
    """Return the number of times 2 factors into X."""
    assert x != 0
    r = 0
    while ((x >> r) & 1) == 0:
        r += 1
    return r


def is_contiguous(bits):
    if bits == 0:
        return -1
    shift = ctz(bits)
    if is_pow2((bits >> shift) + 1):
        return shift
    else:
        return -1


def eq_fields_for_args(flds_a, arg):
    if len(flds_a) != len(arg.fields):
        return False
    # Only allow inference on default types
    for t in arg.types:
        if t != 'int':
            return False
    for k, a in flds_a.items():
        if k not in arg.fields:
            return False
    return True


def eq_fields_for_fmts(flds_a, flds_b):
    if len(flds_a) != len(flds_b):
        return False
    for k, a in flds_a.items():
        if k not in flds_b:
            return False
        b = flds_b[k]
        if a.__class__ != b.__class__ or a != b:
            return False
    return True


class Field:
    """Class representing a simple instruction field"""
    def __init__(self, sign, pos, len):
        self.sign = sign
        self.pos = pos
        self.len = len
        self.mask = ((1 << len) - 1) << pos

    def __str__(self):
        if self.sign:
            s = 's'
        else:
            s = ''
        return str(self.pos) + ':' + s + str(self.len)

    def str_extract(self, lvalue_formatter):
        global bitop_width
        s = 's' if self.sign else ''
        return f'{s}extract{bitop_width}(insn, {self.pos}, {self.len})'

    def referenced_fields(self):
        return []

    def __eq__(self, other):
        return self.sign == other.sign and self.mask == other.mask

    def __ne__(self, other):
        return not self.__eq__(other)
# end Field


class MultiField:
    """Class representing a compound instruction field"""
    def __init__(self, subs, mask):
        self.subs = subs
        self.sign = subs[0].sign
        self.mask = mask

    def __str__(self):
        return str(self.subs)

    def str_extract(self, lvalue_formatter):
        global bitop_width
        ret = '0'
        pos = 0
        for f in reversed(self.subs):
            ext = f.str_extract(lvalue_formatter)
            if pos == 0:
                ret = ext
            else:
                ret = f'deposit{bitop_width}({ret}, {pos}, {bitop_width - pos}, {ext})'
            pos += f.len
        return ret

    def referenced_fields(self):
        l = []
        for f in self.subs:
            l.extend(f.referenced_fields())
        return l

    def __ne__(self, other):
        if len(self.subs) != len(other.subs):
            return True
        for a, b in zip(self.subs, other.subs):
            if a.__class__ != b.__class__ or a != b:
                return True
        return False

    def __eq__(self, other):
        return not self.__ne__(other)
# end MultiField


class ConstField:
    """Class representing an argument field with constant value"""
    def __init__(self, value):
        self.value = value
        self.mask = 0
        self.sign = value < 0

    def __str__(self):
        return str(self.value)

    def str_extract(self, lvalue_formatter):
        return str(self.value)

    def referenced_fields(self):
        return []

    def __cmp__(self, other):
        return self.value - other.value
# end ConstField


class FunctionField:
    """Class representing a field passed through a function"""
    def __init__(self, func, base):
        self.mask = base.mask
        self.sign = base.sign
        self.base = base
        self.func = func

    def __str__(self):
        return self.func + '(' + str(self.base) + ')'

    def str_extract(self, lvalue_formatter):
        return (self.func + '(ctx, '
                + self.base.str_extract(lvalue_formatter) + ')')

    def referenced_fields(self):
        return self.base.referenced_fields()

    def __eq__(self, other):
        return self.func == other.func and self.base == other.base

    def __ne__(self, other):
        return not self.__eq__(other)
# end FunctionField


class ParameterField:
    """Class representing a pseudo-field read from a function"""
    def __init__(self, func):
        self.mask = 0
        self.sign = 0
        self.func = func

    def __str__(self):
        return self.func

    def str_extract(self, lvalue_formatter):
        return self.func + '(ctx)'

    def referenced_fields(self):
        return []

    def __eq__(self, other):
        return self.func == other.func

    def __ne__(self, other):
        return not self.__eq__(other)
# end ParameterField

class NamedField:
    """Class representing a field already named in the pattern"""
    def __init__(self, name, sign, len):
        self.mask = 0
        self.sign = sign
        self.len = len
        self.name = name

    def __str__(self):
        return self.name

    def str_extract(self, lvalue_formatter):
        global bitop_width
        s = 's' if self.sign else ''
        lvalue = lvalue_formatter(self.name)
        return f'{s}extract{bitop_width}({lvalue}, 0, {self.len})'

    def referenced_fields(self):
        return [self.name]

    def __eq__(self, other):
        return self.name == other.name

    def __ne__(self, other):
        return not self.__eq__(other)
# end NamedField

class Arguments:
    """Class representing the extracted fields of a format"""
    def __init__(self, nm, flds, types, extern):
        self.name = nm
        self.extern = extern
        self.fields = flds
        self.types = types

    def __str__(self):
        return self.name + ' ' + str(self.fields)

    def struct_name(self):
        return 'arg_' + self.name

    def output_def(self):
        if not self.extern:
            output('typedef struct {\n')
            for (n, t) in zip(self.fields, self.types):
                output(f'    {t} {n};\n')
            output('} ', self.struct_name(), ';\n\n')
# end Arguments

class General:
    """Common code between instruction formats and instruction patterns"""
    def __init__(self, name, lineno, base, fixb, fixm, udfm, fldm, flds, w):
        self.name = name
        self.file = input_file
        self.lineno = lineno
        self.base = base
        self.fixedbits = fixb
        self.fixedmask = fixm
        self.undefmask = udfm
        self.fieldmask = fldm
        self.fields = flds
        self.width = w
        self.dangling = None

    def __str__(self):
        return self.name + ' ' + str_match_bits(self.fixedbits, self.fixedmask)

    def str1(self, i):
        return str_indent(i) + self.__str__()

    def dangling_references(self):
        # Return a list of all named references which aren't satisfied
        # directly by this format/pattern. This will be either:
        #  * a format referring to a field which is specified by the
        #    pattern(s) using it
        #  * a pattern referring to a field which is specified by the
        #    format it uses
        #  * a user error (referring to a field that doesn't exist at all)
        if self.dangling is None:
            # Compute this once and cache the answer
            dangling = []
            for n, f in self.fields.items():
                for r in f.referenced_fields():
                    if r not in self.fields:
                        dangling.append(r)
            self.dangling = dangling
        return self.dangling

    def output_fields(self, indent, lvalue_formatter):
        # We use a topological sort to ensure that any use of NamedField
        # comes after the initialization of the field it is referencing.
        graph = {}
        for n, f in self.fields.items():
            refs = f.referenced_fields()
            graph[n] = refs

        try:
            ts = TopologicalSorter(graph)
            for n in ts.static_order():
                # We only want to emit assignments for the keys
                # in our fields list, not for anything that ends up
                # in the tsort graph only because it was referenced as
                # a NamedField.
                try:
                    f = self.fields[n]
                    output(indent, lvalue_formatter(n), ' = ',
                           f.str_extract(lvalue_formatter), ';\n')
                except KeyError:
                    pass
        except CycleError as e:
            # The second element of args is a list of nodes which form
            # a cycle (there might be others too, but only one is reported).
            # Pretty-print it to tell the user.
            cycle = ' => '.join(e.args[1])
            error(self.lineno, 'field definitions form a cycle: ' + cycle)
# end General


class Format(General):
    """Class representing an instruction format"""

    def extract_name(self):
        global decode_function
        return decode_function + '_extract_' + self.name

    def output_extract(self):
        output('static void ', self.extract_name(), '(DisasContext *ctx, ',
               self.base.struct_name(), ' *a, ', insntype, ' insn)\n{\n')
        self.output_fields(str_indent(4), lambda n: 'a->' + n)
        output('}\n\n')
# end Format


class Pattern(General):
    """Class representing an instruction pattern"""

    def output_decl(self):
        global translate_scope
        global translate_prefix
        output('typedef ', self.base.base.struct_name(),
               ' arg_', self.name, ';\n')
        output(translate_scope, 'bool ', translate_prefix, '_', self.name,
               '(DisasContext *ctx, arg_', self.name, ' *a);\n')

    def output_code(self, i, extracted, outerbits, outermask):
        global translate_prefix
        ind = str_indent(i)
        arg = self.base.base.name
        output(ind, '/* ', self.file, ':', str(self.lineno), ' */\n')
        # We might have named references in the format that refer to fields
        # in the pattern, or named references in the pattern that refer
        # to fields in the format. This affects whether we extract the fields
        # for the format before or after the ones for the pattern.
        # For simplicity we don't allow cross references in both directions.
        # This is also where we catch the syntax error of referring to
        # a nonexistent field.
        fmt_refs = self.base.dangling_references()
        for r in fmt_refs:
            if r not in self.fields:
                error(self.lineno, f'format refers to undefined field {r}')
        pat_refs = self.dangling_references()
        for r in pat_refs:
            if r not in self.base.fields:
                error(self.lineno, f'pattern refers to undefined field {r}')
        if pat_refs and fmt_refs:
            error(self.lineno, ('pattern that uses fields defined in format '
                                'cannot use format that uses fields defined '
                                'in pattern'))
        if fmt_refs:
            # pattern fields first
            self.output_fields(ind, lambda n: 'u.f_' + arg + '.' + n)
            assert not extracted, "dangling fmt refs but it was already extracted"
        if not extracted:
            output(ind, self.base.extract_name(),
                   '(ctx, &u.f_', arg, ', insn);\n')
        if not fmt_refs:
            # pattern fields last
            self.output_fields(ind, lambda n: 'u.f_' + arg + '.' + n)

        if insn_facts is None:
            output(ind, 'if (', translate_prefix, '_', self.name,
                   '(ctx, &u.f_', arg, ')) return true;\n')
        else:
            # PLAN 04 §2.1: "The table is the source of the
            # `insn_facts_word` strings and of T1's build gate (§3.2)."
            insn_facts.output_call(ind, self, arg)

    # Normal patterns do not have children.
    def build_tree(self):
        return
    def prop_masks(self):
        return
    def prop_format(self):
        return
    def prop_width(self):
        return

# end Pattern


class MultiPattern(General):
    """Class representing a set of instruction patterns"""

    def __init__(self, lineno):
        self.file = input_file
        self.lineno = lineno
        self.pats = []
        self.base = None
        self.fixedbits = 0
        self.fixedmask = 0
        self.undefmask = 0
        self.width = None

    def __str__(self):
        r = 'group'
        if self.fixedbits is not None:
            r += ' ' + str_match_bits(self.fixedbits, self.fixedmask)
        return r

    def output_decl(self):
        for p in self.pats:
            p.output_decl()

    def prop_masks(self):
        global insnmask

        fixedmask = insnmask
        undefmask = insnmask

        # Collect fixedmask/undefmask for all of the children.
        for p in self.pats:
            p.prop_masks()
            fixedmask &= p.fixedmask
            undefmask &= p.undefmask

        # Widen fixedmask until all fixedbits match
        repeat = True
        fixedbits = 0
        while repeat and fixedmask != 0:
            fixedbits = None
            for p in self.pats:
                thisbits = p.fixedbits & fixedmask
                if fixedbits is None:
                    fixedbits = thisbits
                elif fixedbits != thisbits:
                    fixedmask &= ~(fixedbits ^ thisbits)
                    break
            else:
                repeat = False

        self.fixedbits = fixedbits
        self.fixedmask = fixedmask
        self.undefmask = undefmask

    def build_tree(self):
        for p in self.pats:
            p.build_tree()

    def prop_format(self):
        for p in self.pats:
            p.prop_format()

    def prop_width(self):
        width = None
        for p in self.pats:
            p.prop_width()
            if width is None:
                width = p.width
            elif width != p.width:
                error_with_file(self.file, self.lineno,
                                'width mismatch in patterns within braces')
        self.width = width

# end MultiPattern


class IncMultiPattern(MultiPattern):
    """Class representing an overlapping set of instruction patterns"""

    def output_code(self, i, extracted, outerbits, outermask):
        global translate_prefix
        ind = str_indent(i)
        for p in self.pats:
            if outermask != p.fixedmask:
                innermask = p.fixedmask & ~outermask
                innerbits = p.fixedbits & ~outermask
                output(ind, f'if ((insn & {whexC(innermask)}) == {whexC(innerbits)}) {{\n')
                output(ind, f'    /* {str_match_bits(p.fixedbits, p.fixedmask)} */\n')
                p.output_code(i + 4, extracted, p.fixedbits, p.fixedmask)
                output(ind, '}\n')
            else:
                p.output_code(i, extracted, p.fixedbits, p.fixedmask)

    def build_tree(self):
        if not self.pats:
            error_with_file(self.file, self.lineno, 'empty pattern group')
        super().build_tree()

#end IncMultiPattern


class Tree:
    """Class representing a node in a decode tree"""

    def __init__(self, fm, tm):
        self.fixedmask = fm
        self.thismask = tm
        self.subs = []
        self.base = None

    def str1(self, i):
        ind = str_indent(i)
        r = ind + whex(self.fixedmask)
        if self.format:
            r += ' ' + self.format.name
        r += ' [\n'
        for (b, s) in self.subs:
            r += ind + f'  {whex(b)}:\n'
            r += s.str1(i + 4) + '\n'
        r += ind + ']'
        return r

    def __str__(self):
        return self.str1(0)

    def output_code(self, i, extracted, outerbits, outermask):
        ind = str_indent(i)

        # If we identified all nodes below have the same format,
        # extract the fields now. But don't do it if the format relies
        # on named fields from the insn pattern, as those won't have
        # been initialised at this point.
        if not extracted and self.base and not self.base.dangling_references():
            output(ind, self.base.extract_name(),
                   '(ctx, &u.f_', self.base.base.name, ', insn);\n')
            extracted = True

        # Attempt to aid the compiler in producing compact switch statements.
        # If the bits in the mask are contiguous, extract them.
        sh = is_contiguous(self.thismask)
        if sh > 0:
            # Propagate SH down into the local functions.
            def str_switch(b, sh=sh):
                return f'(insn >> {sh}) & {b >> sh:#x}'

            def str_case(b, sh=sh):
                return hex(b >> sh)
        else:
            def str_switch(b):
                return f'insn & {whexC(b)}'

            def str_case(b):
                return whexC(b)

        output(ind, 'switch (', str_switch(self.thismask), ') {\n')
        for b, s in sorted(self.subs):
            assert (self.thismask & ~s.fixedmask) == 0
            innermask = outermask | self.thismask
            innerbits = outerbits | b
            output(ind, 'case ', str_case(b), ':\n')
            output(ind, '    /* ',
                   str_match_bits(innerbits, innermask), ' */\n')
            s.output_code(i + 4, extracted, innerbits, innermask)
            output(ind, '    break;\n')
        output(ind, '}\n')
# end Tree


class ExcMultiPattern(MultiPattern):
    """Class representing a non-overlapping set of instruction patterns"""

    def output_code(self, i, extracted, outerbits, outermask):
        # Defer everything to our decomposed Tree node
        self.tree.output_code(i, extracted, outerbits, outermask)

    @staticmethod
    def __build_tree(pats, outerbits, outermask):
        # Find the intersection of all remaining fixedmask.
        innermask = ~outermask & insnmask
        for i in pats:
            innermask &= i.fixedmask

        if innermask == 0:
            # Edge condition: One pattern covers the entire insnmask
            if len(pats) == 1:
                t = Tree(outermask, innermask)
                t.subs.append((0, pats[0]))
                return t

            text = 'overlapping patterns:'
            for p in pats:
                text += '\n' + p.file + ':' + str(p.lineno) + ': ' + str(p)
            error_with_file(pats[0].file, pats[0].lineno, text)

        fullmask = outermask | innermask

        # Sort each element of pats into the bin selected by the mask.
        bins = {}
        for i in pats:
            fb = i.fixedbits & innermask
            if fb in bins:
                bins[fb].append(i)
            else:
                bins[fb] = [i]

        # We must recurse if any bin has more than one element or if
        # the single element in the bin has not been fully matched.
        t = Tree(fullmask, innermask)

        for b, l in bins.items():
            s = l[0]
            if len(l) > 1 or s.fixedmask & ~fullmask != 0:
                s = ExcMultiPattern.__build_tree(l, b | outerbits, fullmask)
            t.subs.append((b, s))

        return t

    def build_tree(self):
        super().build_tree()
        self.tree = self.__build_tree(self.pats, self.fixedbits,
                                      self.fixedmask)

    @staticmethod
    def __prop_format(tree):
        """Propagate Format objects into the decode tree"""

        # Depth first search.
        for (b, s) in tree.subs:
            if isinstance(s, Tree):
                ExcMultiPattern.__prop_format(s)

        # If all entries in SUBS have the same format, then
        # propagate that into the tree.
        f = None
        for (b, s) in tree.subs:
            if f is None:
                f = s.base
                if f is None:
                    return
            if f is not s.base:
                return
        tree.base = f

    def prop_format(self):
        super().prop_format()
        self.__prop_format(self.tree)

# end ExcMultiPattern


def parse_field(lineno, name, toks):
    """Parse one instruction field from TOKS at LINENO"""
    global fields
    global insnwidth
    global re_C_ident

    # A "simple" field will have only one entry;
    # a "multifield" will have several.
    subs = []
    width = 0
    func = None
    for t in toks:
        if re.match('^!function=', t):
            if func:
                error(lineno, 'duplicate function')
            func = t.split('=')
            func = func[1]
            continue

        if re.fullmatch(re_C_ident + ':s[0-9]+', t):
            # Signed named field
            subtoks = t.split(':')
            n = subtoks[0]
            le = int(subtoks[1])
            f = NamedField(n, True, le)
            subs.append(f)
            width += le
            continue
        if re.fullmatch(re_C_ident + ':[0-9]+', t):
            # Unsigned named field
            subtoks = t.split(':')
            n = subtoks[0]
            le = int(subtoks[1])
            f = NamedField(n, False, le)
            subs.append(f)
            width += le
            continue

        if re.fullmatch('[0-9]+:s[0-9]+', t):
            # Signed field extract
            subtoks = t.split(':s')
            sign = True
        elif re.fullmatch('[0-9]+:[0-9]+', t):
            # Unsigned field extract
            subtoks = t.split(':')
            sign = False
        else:
            error(lineno, f'invalid field token "{t}"')
        po = int(subtoks[0])
        le = int(subtoks[1])
        if po + le > insnwidth:
            error(lineno, f'field {t} too large')
        f = Field(sign, po, le)
        subs.append(f)
        width += le

    if width > insnwidth:
        error(lineno, 'field too large')
    if len(subs) == 0:
        if func:
            f = ParameterField(func)
        else:
            error(lineno, 'field with no value')
    else:
        if len(subs) == 1:
            f = subs[0]
        else:
            mask = 0
            for s in subs:
                if mask & s.mask:
                    error(lineno, 'field components overlap')
                mask |= s.mask
            f = MultiField(subs, mask)
        if func:
            f = FunctionField(func, f)

    if name in fields:
        error(lineno, 'duplicate field', name)
    fields[name] = f
# end parse_field


def parse_arguments(lineno, name, toks):
    """Parse one argument set from TOKS at LINENO"""
    global arguments
    global re_C_ident
    global anyextern

    flds = []
    types = []
    extern = False
    for n in toks:
        if re.fullmatch('!extern', n):
            extern = True
            anyextern = True
            continue
        if re.fullmatch(re_C_ident + ':' + re_C_ident, n):
            (n, t) = n.split(':')
        elif re.fullmatch(re_C_ident, n):
            t = 'int'
        else:
            error(lineno, f'invalid argument set token "{n}"')
        if n in flds:
            error(lineno, f'duplicate argument "{n}"')
        flds.append(n)
        types.append(t)

    if name in arguments:
        error(lineno, 'duplicate argument set', name)
    arguments[name] = Arguments(name, flds, types, extern)
# end parse_arguments


def lookup_field(lineno, name):
    global fields
    if name in fields:
        return fields[name]
    error(lineno, 'undefined field', name)


def add_field(lineno, flds, new_name, f):
    if new_name in flds:
        error(lineno, 'duplicate field', new_name)
    flds[new_name] = f
    return flds


def add_field_byname(lineno, flds, new_name, old_name):
    return add_field(lineno, flds, new_name, lookup_field(lineno, old_name))


def infer_argument_set(flds):
    global arguments
    global decode_function

    for arg in arguments.values():
        if eq_fields_for_args(flds, arg):
            return arg

    name = decode_function + str(len(arguments))
    arg = Arguments(name, flds.keys(), ['int'] * len(flds), False)
    arguments[name] = arg
    return arg


def infer_format(arg, fieldmask, flds, width):
    global arguments
    global formats
    global decode_function

    const_flds = {}
    var_flds = {}
    for n, c in flds.items():
        if c is ConstField:
            const_flds[n] = c
        else:
            var_flds[n] = c

    # Look for an existing format with the same argument set and fields
    for fmt in formats.values():
        if arg and fmt.base != arg:
            continue
        if fieldmask != fmt.fieldmask:
            continue
        if width != fmt.width:
            continue
        if not eq_fields_for_fmts(flds, fmt.fields):
            continue
        return (fmt, const_flds)

    name = decode_function + '_Fmt_' + str(len(formats))
    if not arg:
        arg = infer_argument_set(flds)

    fmt = Format(name, 0, arg, 0, 0, 0, fieldmask, var_flds, width)
    formats[name] = fmt

    return (fmt, const_flds)
# end infer_format


def parse_generic(lineno, parent_pat, name, toks):
    """Parse one instruction format from TOKS at LINENO"""
    global fields
    global arguments
    global formats
    global allpatterns
    global re_arg_ident
    global re_fld_ident
    global re_fmt_ident
    global re_C_ident
    global insnwidth
    global insnmask
    global variablewidth

    is_format = parent_pat is None

    fixedmask = 0
    fixedbits = 0
    undefmask = 0
    width = 0
    flds = {}
    arg = None
    fmt = None
    for t in toks:
        # '&Foo' gives a format an explicit argument set.
        if re.fullmatch(re_arg_ident, t):
            tt = t[1:]
            if arg:
                error(lineno, 'multiple argument sets')
            if tt in arguments:
                arg = arguments[tt]
            else:
                error(lineno, 'undefined argument set', t)
            continue

        # '@Foo' gives a pattern an explicit format.
        if re.fullmatch(re_fmt_ident, t):
            tt = t[1:]
            if fmt:
                error(lineno, 'multiple formats')
            if tt in formats:
                fmt = formats[tt]
            else:
                error(lineno, 'undefined format', t)
            continue

        # '%Foo' imports a field.
        if re.fullmatch(re_fld_ident, t):
            tt = t[1:]
            flds = add_field_byname(lineno, flds, tt, tt)
            continue

        # 'Foo=%Bar' imports a field with a different name.
        if re.fullmatch(re_C_ident + '=' + re_fld_ident, t):
            (fname, iname) = t.split('=%')
            flds = add_field_byname(lineno, flds, fname, iname)
            continue

        # 'Foo=number' sets an argument field to a constant value
        if re.fullmatch(re_C_ident + '=[+-]?[0-9]+', t):
            (fname, value) = t.split('=')
            value = int(value)
            flds = add_field(lineno, flds, fname, ConstField(value))
            continue

        # Pattern of 0s, 1s, dots and dashes indicate required zeros,
        # required ones, or dont-cares.
        if re.fullmatch('[01.-]+', t):
            shift = len(t)
            fms = t.replace('0', '1')
            fms = fms.replace('.', '0')
            fms = fms.replace('-', '0')
            fbs = t.replace('.', '0')
            fbs = fbs.replace('-', '0')
            ubm = t.replace('1', '0')
            ubm = ubm.replace('.', '0')
            ubm = ubm.replace('-', '1')
            fms = int(fms, 2)
            fbs = int(fbs, 2)
            ubm = int(ubm, 2)
            fixedbits = (fixedbits << shift) | fbs
            fixedmask = (fixedmask << shift) | fms
            undefmask = (undefmask << shift) | ubm
        # Otherwise, fieldname:fieldwidth
        elif re.fullmatch(re_C_ident + ':s?[0-9]+', t):
            (fname, flen) = t.split(':')
            sign = False
            if flen[0] == 's':
                sign = True
                flen = flen[1:]
            shift = int(flen, 10)
            if shift + width > insnwidth:
                error(lineno, f'field {fname} exceeds insnwidth')
            f = Field(sign, insnwidth - width - shift, shift)
            flds = add_field(lineno, flds, fname, f)
            fixedbits <<= shift
            fixedmask <<= shift
            undefmask <<= shift
        else:
            error(lineno, f'invalid token "{t}"')
        width += shift

    if variablewidth and width < insnwidth and width % 8 == 0:
        shift = insnwidth - width
        fixedbits <<= shift
        fixedmask <<= shift
        undefmask <<= shift
        undefmask |= (1 << shift) - 1

    # We should have filled in all of the bits of the instruction.
    elif not (is_format and width == 0) and width != insnwidth:
        error(lineno, f'definition has {width} bits')

    # Do not check for fields overlapping fields; one valid usage
    # is to be able to duplicate fields via import.
    fieldmask = 0
    for f in flds.values():
        fieldmask |= f.mask

    # Fix up what we've parsed to match either a format or a pattern.
    if is_format:
        # Formats cannot reference formats.
        if fmt:
            error(lineno, 'format referencing format')
        # If an argument set is given, then there should be no fields
        # without a place to store it.
        if arg:
            for f in flds.keys():
                if f not in arg.fields:
                    error(lineno, f'field {f} not in argument set {arg.name}')
        else:
            arg = infer_argument_set(flds)
        if name in formats:
            error(lineno, 'duplicate format name', name)
        fmt = Format(name, lineno, arg, fixedbits, fixedmask,
                     undefmask, fieldmask, flds, width)
        formats[name] = fmt
    else:
        # Patterns can reference a format ...
        if fmt:
            # ... but not an argument simultaneously
            if arg:
                error(lineno, 'pattern specifies both format and argument set')
            if fixedmask & fmt.fixedmask:
                error(lineno, 'pattern fixed bits overlap format fixed bits')
            if width != fmt.width:
                error(lineno, 'pattern uses format of different width')
            fieldmask |= fmt.fieldmask
            fixedbits |= fmt.fixedbits
            fixedmask |= fmt.fixedmask
            undefmask |= fmt.undefmask
        else:
            (fmt, flds) = infer_format(arg, fieldmask, flds, width)
        arg = fmt.base
        for f in flds.keys():
            if f not in arg.fields:
                error(lineno, f'field {f} not in argument set {arg.name}')
            if f in fmt.fields.keys():
                error(lineno, f'field {f} set by format and pattern')
        for f in arg.fields:
            if f not in flds.keys() and f not in fmt.fields.keys():
                error(lineno, f'field {f} not initialized')
        pat = Pattern(name, lineno, fmt, fixedbits, fixedmask,
                      undefmask, fieldmask, flds, width)
        parent_pat.pats.append(pat)
        allpatterns.append(pat)

    # Validate the masks that we have assembled.
    if fieldmask & fixedmask:
        error(lineno, 'fieldmask overlaps fixedmask ',
              f'({whex(fieldmask)} & {whex(fixedmask)})')
    if fieldmask & undefmask:
        error(lineno, 'fieldmask overlaps undefmask ',
              f'({whex(fieldmask)} & {whex(undefmask)})')
    if fixedmask & undefmask:
        error(lineno, 'fixedmask overlaps undefmask ',
              f'({whex(fixedmask)} & {whex(undefmask)})')
    if not is_format:
        allbits = fieldmask | fixedmask | undefmask
        if allbits != insnmask:
            error(lineno, 'bits left unspecified ',
                  f'({whex(allbits ^ insnmask)})')
# end parse_general


def parse_file(f, parent_pat):
    """Parse all of the patterns within a file"""
    global re_arg_ident
    global re_fld_ident
    global re_fmt_ident
    global re_pat_ident

    # Read all of the lines of the file.  Concatenate lines
    # ending in backslash; discard empty lines and comments.
    toks = []
    lineno = 0
    nesting = 0
    nesting_pats = []

    for line in f:
        lineno += 1

        # Expand and strip spaces, to find indent.
        line = line.rstrip()
        line = line.expandtabs()
        len1 = len(line)
        line = line.lstrip()
        len2 = len(line)

        # Discard comments
        end = line.find('#')
        if end >= 0:
            line = line[:end]

        t = line.split()
        if len(toks) != 0:
            # Next line after continuation
            toks.extend(t)
        else:
            # Allow completely blank lines.
            if len1 == 0:
                continue
            indent = len1 - len2
            # Empty line due to comment.
            if len(t) == 0:
                # Indentation must be correct, even for comment lines.
                if indent != nesting:
                    error(lineno, 'indentation ', indent, ' != ', nesting)
                continue
            start_lineno = lineno
            toks = t

        # Continuation?
        if toks[-1] == '\\':
            toks.pop()
            continue

        name = toks[0]
        del toks[0]

        # End nesting?
        if name == '}' or name == ']':
            if len(toks) != 0:
                error(start_lineno, 'extra tokens after close brace')

            # Make sure { } and [ ] nest properly.
            if (name == '}') != isinstance(parent_pat, IncMultiPattern):
                error(lineno, 'mismatched close brace')

            try:
                parent_pat = nesting_pats.pop()
            except:
                error(lineno, 'extra close brace')

            nesting -= 2
            if indent != nesting:
                error(lineno, 'indentation ', indent, ' != ', nesting)

            toks = []
            continue

        # Everything else should have current indentation.
        if indent != nesting:
            error(start_lineno, 'indentation ', indent, ' != ', nesting)

        # Start nesting?
        if name == '{' or name == '[':
            if len(toks) != 0:
                error(start_lineno, 'extra tokens after open brace')

            if name == '{':
                nested_pat = IncMultiPattern(start_lineno)
            else:
                nested_pat = ExcMultiPattern(start_lineno)
            parent_pat.pats.append(nested_pat)
            nesting_pats.append(parent_pat)
            parent_pat = nested_pat

            nesting += 2
            toks = []
            continue

        # Determine the type of object needing to be parsed.
        if re.fullmatch(re_fld_ident, name):
            parse_field(start_lineno, name[1:], toks)
        elif re.fullmatch(re_arg_ident, name):
            parse_arguments(start_lineno, name[1:], toks)
        elif re.fullmatch(re_fmt_ident, name):
            parse_generic(start_lineno, None, name[1:], toks)
        elif re.fullmatch(re_pat_ident, name):
            parse_generic(start_lineno, parent_pat, name, toks)
        else:
            error(lineno, f'invalid token "{name}"')
        toks = []

    if nesting != 0:
        error(lineno, 'missing close brace')
# end parse_file


class SizeTree:
    """Class representing a node in a size decode tree"""

    def __init__(self, m, w):
        self.mask = m
        self.subs = []
        self.base = None
        self.width = w

    def str1(self, i):
        ind = str_indent(i)
        r = ind + whex(self.mask) + ' [\n'
        for (b, s) in self.subs:
            r += ind + f'  {whex(b)}:\n'
            r += s.str1(i + 4) + '\n'
        r += ind + ']'
        return r

    def __str__(self):
        return self.str1(0)

    def output_code(self, i, extracted, outerbits, outermask):
        ind = str_indent(i)

        # If we need to load more bytes to test, do so now.
        if extracted < self.width:
            output(ind, f'insn = {decode_function}_load_bytes',
                   f'(ctx, insn, {extracted // 8}, {self.width // 8});\n')
            extracted = self.width

        # Attempt to aid the compiler in producing compact switch statements.
        # If the bits in the mask are contiguous, extract them.
        sh = is_contiguous(self.mask)
        if sh > 0:
            # Propagate SH down into the local functions.
            def str_switch(b, sh=sh):
                return f'(insn >> {sh}) & {b >> sh:#x}'

            def str_case(b, sh=sh):
                return hex(b >> sh)
        else:
            def str_switch(b):
                return f'insn & {whexC(b)}'

            def str_case(b):
                return whexC(b)

        output(ind, 'switch (', str_switch(self.mask), ') {\n')
        for b, s in sorted(self.subs):
            innermask = outermask | self.mask
            innerbits = outerbits | b
            output(ind, 'case ', str_case(b), ':\n')
            output(ind, '    /* ',
                   str_match_bits(innerbits, innermask), ' */\n')
            s.output_code(i + 4, extracted, innerbits, innermask)
        output(ind, '}\n')
        output(ind, 'return insn;\n')
# end SizeTree

class SizeLeaf:
    """Class representing a leaf node in a size decode tree"""

    def __init__(self, m, w):
        self.mask = m
        self.width = w

    def str1(self, i):
        return str_indent(i) + whex(self.mask)

    def __str__(self):
        return self.str1(0)

    def output_code(self, i, extracted, outerbits, outermask):
        global decode_function
        ind = str_indent(i)

        # If we need to load more bytes, do so now.
        if extracted < self.width:
            output(ind, f'insn = {decode_function}_load_bytes',
                   f'(ctx, insn, {extracted // 8}, {self.width // 8});\n')
            extracted = self.width
        output(ind, 'return insn;\n')
# end SizeLeaf


def build_size_tree(pats, width, outerbits, outermask):
    global insnwidth

    # Collect the mask of bits that are fixed in this width
    innermask = 0xff << (insnwidth - width)
    innermask &= ~outermask
    minwidth = None
    onewidth = True
    for i in pats:
        innermask &= i.fixedmask
        if minwidth is None:
            minwidth = i.width
        elif minwidth != i.width:
            onewidth = False;
            if minwidth < i.width:
                minwidth = i.width

    if onewidth:
        return SizeLeaf(innermask, minwidth)

    if innermask == 0:
        if width < minwidth:
            return build_size_tree(pats, width + 8, outerbits, outermask)

        pnames = []
        for p in pats:
            pnames.append(p.name + ':' + p.file + ':' + str(p.lineno))
        error_with_file(pats[0].file, pats[0].lineno,
                        f'overlapping patterns size {width}:', pnames)

    bins = {}
    for i in pats:
        fb = i.fixedbits & innermask
        if fb in bins:
            bins[fb].append(i)
        else:
            bins[fb] = [i]

    fullmask = outermask | innermask
    lens = sorted(bins.keys())
    if len(lens) == 1:
        b = lens[0]
        return build_size_tree(bins[b], width + 8, b | outerbits, fullmask)

    r = SizeTree(innermask, width)
    for b, l in bins.items():
        s = build_size_tree(l, width, b | outerbits, fullmask)
        r.subs.append((b, s))
    return r
# end build_size_tree


def prop_size(tree):
    """Propagate minimum widths up the decode size tree"""

    if isinstance(tree, SizeTree):
        min = None
        for (b, s) in tree.subs:
            width = prop_size(s)
            if min is None or min > width:
                min = width
        assert min >= tree.width
        tree.width = min
    else:
        min = tree.width
    return min
# end prop_size


#
# PLAN 04 §2.1: "the rows a site needs live in two tables per target:
# `insn-facts-words.tsv` (site → word) and `insn-facts-implicit.tsv` (site →
# implicit reads, implicit writes, and for each system register the
# writability decision with its reason; a site with none says `none`
# explicitly)."
# The text --help prints for the decode statements.
INSN_FACTS_HELP = '''\
The decode statements of a ChampSim Tracer target (--insn-facts-words,
--insn-facts-implicit, --insn-facts-lanes, --insn-facts-scope).

A site is the trans_* function of a pattern.  Each table row is one line
of tab-separated fields; a blank line or one starting with '#' is no row:

  insn-facts-words.tsv:     SITE <tab> [WORD?TEST[&TEST]...,]... WORD
  insn-facts-implicit.tsv:  SITE <tab> READS <tab> WRITES <tab> DECISIONS
  insn-facts-lanes.tsv:     SITE <tab> SOURCE <tab> DESTINATION <tab>
                            PARALLEL <tab> OWN [<tab> SELECTED]

The word a site states is the first of its row's whose tests (TEST, below)
hold, and the last, which has none, where none does.

READS and WRITES are 'none' or a comma-separated list of cells:

  ROLE:NAME[/BYTES][=const|=addr][?TEST[&TEST]... | ?STATE]

  ROLE   one of GPR FPR VEC PRED FLAGS FPCTRL VECCTRL THREADPTR SP PC LR
         SYS (the RegRole of qemu-plugin.h without its REG_ROLE_ prefix)
  NAME   the register; it becomes the C expression INSN_FACTS_REG_NAME,
         which the target defines, so a name the target does not define
         fails the build when the decoder is compiled; or @FIELD, a field
         of the pattern's argument set: the register of the role whose
         number the encoding holds in that field
  BYTES  the extent of the access in bytes, an expression (below);
         absent, the whole register
  =const the value written is no function of the instruction's operands
         (a state marked dirty): the destination is stated to depend on
         none of them, by insn_facts_dep() with empty sets; WRITES only
  TEST   FIELD==VALUE or FIELD!=VALUE, FIELD a field of the pattern's
         argument set and VALUE an integer; the cell holds only when the
         decoded field equals, or does not equal, VALUE, and where several
         tests are joined by '&', only when every one of them holds
  STATE  a state of the CPU being translated for, which no field decides;
         the cell holds only when the C expression INSN_FACTS_HAS_STATE,
         which the target defines over the decoder's context, is true, and
         a state the target does not define fails the build when the
         decoder is compiled

DECISIONS is the writability decision of each system register of the row,
in one of three forms:

  none
  as SITE         the decisions of SITE's row, which must have entries
  ENTRY[;ENTRY]   each NAME=source: REASON or NAME=fixed: REASON

  NAME    the target's own C constant for the register's arch id, used
          verbatim; a constant the target does not define fails the build
          when the decoder is compiled
  REASON  why, as free text without ';'; it must not be empty

A register decided both ways anywhere in the table is an error.  A decoder
whose rows carry entries gets, once, before its decode function,
  static int G_GNUC_UNUSED insn_facts_sys_decision(uint32_t arch_id)
returning 1 for a source register, 0 for a fixed one and -1 for a register
the table does not decide.

'''
# PLAN 04 §2.1: "the register fields of the encoding (decodetree arguments on
# AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on x86)"
# PLAN 02a §1: "the element width and lane count of each vector operand"
INSN_FACTS_HELP += '''\
READS may also hold the instruction's immediate, as the cell

  IMM:VALUE[=dst|=addr][?TEST[&TEST]... | ?STATE]

VALUE is an expression (below): the number the encoding holds, as the
architecture counts it, most often a decoded field.  It is stated with
insn_facts_imm() once the operands are: it feeds every destination the row
states (=dst), the address of every memory position (=addr), or neither.

A register of READS marked =addr only forms the address of the
instruction's memory accesses.  It is stated as every source is and then
named to the target, with INSN_FACTS_ADDRESS(role, register): a macro the
target defines, which keeps the register out of what a result or a stored
datum depends on where the instruction's own operations show no source.

An expression is numbers, decoded fields (@FIELD) and functions of one
(NAME(@FIELD), the C expression INSN_FACTS_FN_NAME of the field, which the
target defines), joined by '<<' and '>>'.

A lanes row gives the vector geometry of a site: SOURCE and DESTINATION
are the bytes of an element of its vector sources and of its vector
destinations, each an expression or 'x' (an operand is one element, its
own extent); PARALLEL is an expression, not 0 when the operation works lane
by lane (lane k of each vector register written is of lane k of every
vector source and of no other lane, each counted in its own elements) and 0
when it does not; OWN is 'none' or a comma-separated list FIELD=ELEMENT of
the sources whose element is not SOURCE.  The row is stated, before the
trans_* function is called, with INSN_FACTS_LANES(source, destination,
parallel) and, for each entry of OWN, INSN_FACTS_SRC_EL(register,
element): macros the target defines, to which 'x' is given as 0.  With
--insn-facts-lanes, a pattern whose row names a VEC or PRED register must
have a lanes row.

A lanes row has a sixth field, SELECTED, where the encoding selects the
lanes of a vector register that take part: a comma-separated list of
FIELD=LANES for a register read and >FIELD=LANES for one written.  LANES
is PER:FIRST:COUNT, three expressions: of each run of PER lanes of the
register (0: all of it is one run), COUNT lanes from lane FIRST; or
half:UPPER, the lower half of its lanes where the expression UPPER is 0
and the half above it where it is not.  A register takes part
where any entry for it says, a cell having as many as its lanes need, and
where any cell that names it says, so for a side of the row that has a
selection every VEC and PRED cell is stated: the selected ones with
INSN_FACTS_PICK(role, register, written, bytes, element, per, first,
count) or INSN_FACTS_HALF(role, register, written, bytes, element, upper),
and the others with INSN_FACTS_PICK and every lane; bytes is the cell's
extent and element the bytes of an element the row gives the cell.

With the tables given, the row's operands are stated before each trans_*
function is called, so the translator's own statements see every operand;
the word is stated when the function accepts the encoding, and when it
declines, the next attempt's site drops what this one stated.
Generation fails for a pattern with no row in the words or the implicit
table, for a row that names no pattern of the scope (the input files, and
every file --insn-facts-scope adds), and for a malformed cell.  Without
the tables the output is unchanged.

A target whose tables also hold the rows of the arms of its opcode switches
(MIPS) names such a site FILE:FUNCTION:LABELS; a site with a ':' is no
pattern's, and its row is stated by the target's own generator.
'''

INSN_FACTS_ROLES = ('GPR', 'FPR', 'VEC', 'PRED', 'FLAGS', 'FPCTRL',
                    'VECCTRL', 'THREADPTR', 'SP', 'PC', 'LR', 'SYS')
# PLAN 04 §2.1: "the register fields of the encoding (decodetree arguments on
# AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on x86)"
INSN_FACTS_TEST = r'[A-Za-z_]\w*[=!]=-?\d+'
INSN_FACTS_ATOM = r'(?:\d+|@[A-Za-z_]\w*|[A-Za-z_]\w*\(@[A-Za-z_]\w*\))'
INSN_FACTS_EXPR = INSN_FACTS_ATOM + r'(?:(?:<<|>>)' + INSN_FACTS_ATOM + r')*'
INSN_FACTS_WORD = re.compile(r'(?P<word>[^\s?,]+)(?:\?(?P<tests>' +
                             INSN_FACTS_TEST + r'(?:&' + INSN_FACTS_TEST +
                             r')*))?$')
INSN_FACTS_CELL = re.compile(r'(?P<role>[A-Z]+):(?P<name>@?[A-Za-z_]\w*|' +
                             INSN_FACTS_EXPR + r')(?:/(?P<bytes>' + INSN_FACTS_EXPR + r'))?'
                             r'(?:=(?P<mark>const|dst|addr))?'
                             r'(?:\?(?:(?P<tests>' + INSN_FACTS_TEST +
                             r'(?:&' + INSN_FACTS_TEST + r')*)'
                             r'|(?P<state>[A-Za-z_]\w*)))?$')
INSN_FACTS_DECISION = re.compile(r'(?P<name>[A-Za-z_]\w*)='
                                 r'(?P<kind>source|fixed):(?P<reason>.*)$')
INSN_FACTS_ELEMENT = re.compile(INSN_FACTS_EXPR + r'$')
# PLAN 02 §1.3: "computed from the active-lane state at this execution
# (predicate, mask, `vl`); the opcode kind only says where to read them"
INSN_FACTS_PICK = re.compile(r'(?P<write>>)?(?P<field>[A-Za-z_]\w*)=(?:'
                             r'half:(?P<half>' + INSN_FACTS_EXPR +
                             r')|(?P<per>' + INSN_FACTS_EXPR +
                             r'):(?P<first>' + INSN_FACTS_EXPR +
                             r'):(?P<count>' + INSN_FACTS_EXPR + r'))$')


def insn_facts_tests(cell):
    """The (field, operator, value) tests a cell is conditional on."""
    tests = cell.group('tests')
    return [re.match(r'(\w+)([=!]=)(.+)$', t).groups()
            for t in tests.split('&')] if tests else []


def insn_facts_cond(cell, arg):
    """The C condition that every test of a cell holds, over the decoded
    fields of argument set `arg`."""
    return ' && '.join(f'u.f_{arg}.{field} {op} {value}'
                       for field, op, value in insn_facts_tests(cell))


def insn_facts_fields(cell):
    """Every field of the argument set a cell names."""
    fields = [field for field, _, _ in insn_facts_tests(cell)]
    named = cell.group('name') + ' ' + (cell.group('bytes') or '')
    return fields + re.findall(r'@(\w+)', named)


def insn_facts_expr(text, arg):
    """`text` as C: @FIELD is the decoded field of argument set `arg`,
    and NAME(...) the target's INSN_FACTS_FN_NAME(...).

    PLAN 04 §2.1: "the register fields of the encoding (decodetree
    arguments on AArch64, RISC-V and MIPS; the ModRM/REX/VEX fields on x86)"
    """
    text = re.sub(r'(\w+)\(', r'INSN_FACTS_FN_\1(', text)
    return re.sub(r'@(\w+)', lambda m: f'u.f_{arg}.{m.group(1)}', text)


def insn_facts_reg(cell, arg):
    """The C expression of the register number a cell names."""
    name = cell.group('name')
    if name.startswith('@'):
        return insn_facts_expr(name, arg)
    return 'INSN_FACTS_REG_' + name


def insn_facts_rows(path, width, most=None):
    """The rows of the table at `path`: site to its other fields, `width`
    with the site, or as many as `most` where the last are optional."""
    most = most or width
    rows = {}
    try:
        with open(path, 'rt', encoding='utf-8') as f:
            lines = f.read().split('\n')
    except OSError as err:
        error_with_file(path, 0, 'cannot read:', err.strerror)
    for number, line in enumerate(lines, 1):
        if not line.strip() or line.startswith('#'):
            continue
        fields = line.split('\t')
        if not width <= len(fields) <= most or \
           not all(x.strip() for x in fields):
            count = f'{width}' if most == width else f'{width} to {most}'
            error_with_file(path, number,
                            f'a row is {count} filled, tab-separated fields')
        if fields[0] in rows:
            error_with_file(path, number, f'a second row for {fields[0]}')
        rows[fields[0]] = (number, [x.strip() for x in fields[1:]])
    return rows


def insn_facts_scope_sites(paths):
    """The trans_* site of every pattern line of the decode files `paths`."""
    sites = set()
    for path in paths:
        try:
            with open(path, 'rt', encoding='utf-8') as f:
                text = f.read().replace('\\\n', ' ')
        except OSError as err:
            error_with_file(path, 0, 'cannot read:', err.strerror)
        for line in text.split('\n'):
            line = line.split('#', 1)[0].strip()
            if line and line[0] not in '%&@{}[]':
                sites.add(translate_prefix + '_' + line.split()[0])
    return sites


class InsnFacts:
    """The tables of a target and the statements they make."""

    def __init__(self, words, implicit, lanes, scope):
        self.words_path = words
        self.implicit_path = implicit
        # PLAN 02a §1: "the element width and lane count of each vector
        # operand"
        self.lanes_path = lanes
        self.words = insn_facts_rows(words, 2)
        self.implicit = insn_facts_rows(implicit, 4)
        self.lanes = insn_facts_rows(lanes, 5, 6) if lanes else None
        self.scope = scope
        self.decisions = self.read_decisions()

    def decision_entries(self, number, text):
        """The NAME to 'source'/'fixed' entries of one DECISIONS cell."""
        entries = {}
        for entry in text.split(';'):
            m = INSN_FACTS_DECISION.match(entry.strip())
            if not m:
                error_with_file(self.implicit_path, number,
                                f'malformed decision "{entry.strip()}"')
            if not m.group('reason').strip():
                error_with_file(self.implicit_path, number,
                                f'the decision on {m.group("name")} '
                                'gives no reason')
            entries[m.group('name')] = m.group('kind')
        return entries

    def read_decisions(self):
        """Each site's decisions; the table's register to decision map.

        PLAN 04 §2.1: "a system register only when the architecture lets
        software write it at any time (the implicit table records that
        decision per register, with its reason)"
        """
        own = {}
        for site, (number, fields) in self.implicit.items():
            text = fields[2]
            if text != 'none' and not text.startswith('as '):
                own[site] = self.decision_entries(number, text)
        self.own_decisions = own
        self.site_decisions = dict(own)
        for site, (number, fields) in self.implicit.items():
            if fields[2].startswith('as '):
                other = fields[2][3:].strip()
                if not own.get(other):
                    error_with_file(self.implicit_path, number,
                                    f'"as {other}" names no row with '
                                    'decisions')
                self.site_decisions[site] = own[other]
        table = {}
        where = {}
        for site, entries in own.items():
            for name, kind in entries.items():
                if table.get(name, kind) != kind:
                    error_with_file(self.implicit_path,
                                    self.implicit[site][0],
                                    f'{name} is decided both {kind} and '
                                    f'{table[name]} (also line '
                                    f'{where[name]})')
                table[name] = kind
                where.setdefault(name, self.implicit[site][0])
        return table

    def output_decision(self):
        """insn_facts_sys_decision(), in the decoder whose rows hold entries.

        A row that says `as SITE` uses SITE's entries and emits nothing, so
        a target whose decoders share one translation unit has the function
        once, in the decoder of the row that carries the list.
        PLAN 04 §2.1: "the implicit table records that decision per
        register, with its reason"
        """
        sites = [translate_prefix + '_' + p.name for p in allpatterns]
        if not any(self.own_decisions.get(s) for s in sites):
            return
        output('static int G_GNUC_UNUSED '
               'insn_facts_sys_decision(uint32_t arch_id)\n{\n')
        output('    switch (arch_id) {\n')
        for name in sorted(self.decisions):
            value = '1' if self.decisions[name] == 'source' else '0'
            output('    case ', name, ':\n        return ', value, ';\n')
        output('    default:\n        return -1;\n    }\n}\n\n')

    def check(self, inputs):
        """Every pattern has its rows; every row names a pattern."""
        for p in allpatterns:
            site = translate_prefix + '_' + p.name
            for path, rows in ((self.words_path, self.words),
                               (self.implicit_path, self.implicit)):
                if site not in rows:
                    error_with_file(p.file, p.lineno,
                                    f'{site} has no row in {path}')
            vector = [m for m in self.cells(p, 0) + self.cells(p, 1)
                      if m.group('role') in ('VEC', 'PRED')]
            if self.lanes is not None and vector and not self.geometry(p):
                error_with_file(p.file, p.lineno,
                                f'{site} names a vector register and has '
                                f'no row in {self.lanes_path}')
        sites = insn_facts_scope_sites(inputs + self.scope)
        tables = [(self.words_path, self.words),
                  (self.implicit_path, self.implicit)]
        if self.lanes is not None:
            tables.append((self.lanes_path, self.lanes))
        # PLAN 04 §2.1: "the `case OPC_*` arms of `translate.c` and the
        # companion `*_translate.c*` files, plus the `.decode` files"
        # One table holds the rows of both: an arm's site has a ':'.
        for path, rows in tables:
            for site, (number, _) in rows.items():
                if site not in sites and ':' not in site:
                    error_with_file(path, number,
                                    f'{site} names no pattern')

    def cells(self, pat, column):
        """The parsed cells of `pat`'s implicit reads (0) or writes (1)."""
        site = translate_prefix + '_' + pat.name
        number, fields = self.implicit[site]
        if fields[column] == 'none':
            return []
        out = []
        for text in fields[column].split(','):
            m = INSN_FACTS_CELL.match(text.strip())
            if not m or m.group('role') not in INSN_FACTS_ROLES + ('IMM',):
                error_with_file(self.implicit_path, number,
                                f'malformed cell "{text.strip()}"')
            for field in insn_facts_fields(m):
                if field not in pat.base.base.fields:
                    error_with_file(self.implicit_path, number,
                                    f'{field} is not a field of {pat.name}')
            # PLAN 04 §2.1: "an architectural dependency the implementation
            # does not exhibit"
            if m.group('mark') == 'const' and column == 0:
                error_with_file(self.implicit_path, number,
                                f'a read is no constant: "{text.strip()}"')
            # the immediate is an expression, read; a register feeds no
            # destination by a mark, and one that forms an address is read
            imm = m.group('role') == 'IMM'
            mark = m.group('mark')
            bad = column or m.group('bytes') or mark == 'const'
            number_of = INSN_FACTS_ELEMENT.match(m.group('name'))
            register = re.match(r'@?[A-Za-z_]\w*$', m.group('name'))
            if imm and (bad or not number_of) \
               or not imm and (not register or mark == 'dst' or
                               mark == 'addr' and column):
                error_with_file(self.implicit_path, number,
                                f'malformed cell "{text.strip()}"')
            out.append(m)
        return out

    def geometry(self, pat):
        """The lanes row of `pat`: (source, destination, parallel, own,
        selected).

        PLAN 02a §1: "the element width and lane count of
        each vector operand"
        """
        site = translate_prefix + '_' + pat.name
        if not self.lanes or site not in self.lanes:
            return None
        number, fields = self.lanes[site]
        src, dst, par, own = fields[:4]
        picks = self.picks(pat, number, fields[4]) if len(fields) > 4 else []
        own = [] if own == 'none' else [o.split('=') for o in own.split(',')]
        bad = (any(len(o) != 2 for o in own)
               or not INSN_FACTS_ELEMENT.match(par))
        for element in [src, dst] + [o[-1] for o in own]:
            if element != 'x' and not INSN_FACTS_ELEMENT.match(element):
                bad = True
        if bad:
            error_with_file(self.lanes_path, number, 'malformed lanes row')
        elements = [src, dst] + [o[1] for o in own]
        named = re.findall(r'@(\w+)', ' '.join(elements))
        for field in named + [o[0] for o in own]:
            if field not in pat.base.base.fields:
                error_with_file(self.lanes_path, number,
                                f'{field} is not a field of {pat.name}')
        return src, dst, par, own, picks

    def picks(self, pat, number, text):
        """The parsed entries of a lanes row's SELECTED field.

        PLAN 02 §1.3: "computed from the active-lane state at this execution
        (predicate, mask, `vl`); the opcode kind only says where to read them"
        """
        out = []
        for entry in [e.strip() for e in text.split(',')]:
            m = INSN_FACTS_PICK.match(entry)
            if not m:
                error_with_file(self.lanes_path, number,
                                f'malformed selection "{entry}"')
            named = [c for c in self.cells(pat, 1 if m.group('write') else 0)
                     if c.group('role') in ('VEC', 'PRED') and
                     c.group('name') == '@' + m.group('field')]
            fields = re.findall(r'@(\w+)', entry)
            if not named or \
               any(f not in pat.base.base.fields for f in fields):
                error_with_file(self.lanes_path, number,
                                f'"{entry}" selects lanes of no vector '
                                f'register that {pat.name} names')
            out.append(m)
        return out

    def pick(self, cell, m, side, element, arg):
        """The statement of the lanes one vector cell of a row names, in
        elements of `element` bytes: those the row selects of it (`m`), or
        every one.

        PLAN 01 §3.4: "the actual mask is computed from the operand/memop
        layout"
        """
        head = (f'REG_ROLE_{cell.group("role")}, '
                f'{insn_facts_reg(cell, arg)}, {"true" if side else "false"}, '
                f'{insn_facts_expr(cell.group("bytes") or "0", arg)}, '
                f'{element}')
        if m and m.group('half'):
            upper = insn_facts_expr(m.group('half'), arg)
            return f'INSN_FACTS_HALF({head}, {upper});\n'
        run = [insn_facts_expr(m.group(k), arg)
               for k in ('per', 'first', 'count')] if m else ['0', '0', '255']
        return f'INSN_FACTS_PICK({head}, {", ".join(run)});\n'

    def output_decl(self, ind, var, cells):
        """The RegRef array `var` for `cells`, and its count n_`var`."""
        output(ind, 'unsigned int n_', var, ' = 0;\n')
        output(ind, 'RegRef ', var, '[', str(max(len(cells), 1)),
               '] = { };\n')

    def output_where(self, ind, m, arg, statement):
        """`statement`, under the condition the cell `m` holds on.

        PLAN 04 §2.1: "one row per decode site naming the registers the
        class reads or writes implicitly"
        """
        if insn_facts_tests(m):
            cond = insn_facts_cond(m, arg)
        elif m.group('state'):
            cond = 'INSN_FACTS_HAS_' + m.group('state')
        else:
            output(ind, statement)
            return
        output(ind, 'if (', cond, ') {\n')
        output(ind, '    ', statement)
        output(ind, '}\n')

    def output_regs(self, ind, var, cells, arg):
        """Fill the RegRef array `var` with `cells`; its count in n_`var`."""
        for m in cells:
            extent = insn_facts_expr(m.group('bytes') or '0', arg)
            fill = (f'{var}[n_{var}++] = (RegRef) {{ .arch_id = '
                    f'{insn_facts_reg(m, arg)}, .role = '
                    f'REG_ROLE_{m.group("role")}, .extent = {extent} }};\n')
            self.output_where(ind, m, arg, fill)

    def output_const(self, ind, cells, arg):
        """State each `=const` write of `cells` to depend on no operand.

        PLAN 04 §2.1: "an architectural dependency the implementation does
        not exhibit"
        """
        for m in cells:
            if m.group('mark') == 'const':
                index = ('insn_facts_index(tcg_ctx->insn_facts, true, '
                         f'REG_ROLE_{m.group("role")}, '
                         f'{insn_facts_reg(m, arg)})')
                self.output_where(ind, m, arg,
                                  'insn_facts_dep(tcg_ctx->insn_facts, '
                                  f'{index}, NULL, NULL);\n')

    def output_address(self, ind, cells, arg):
        """Name the sources of `cells` that only form an address.

        PLAN 02a §1: "each load, which registers its address depends on; for
        each store, which registers its address"
        """
        for m in cells:
            if m.group('mark') == 'addr':
                self.output_where(ind, m, arg,
                                  'INSN_FACTS_ADDRESS('
                                  f'REG_ROLE_{m.group("role")}, '
                                  f'{insn_facts_reg(m, arg)});\n')

    def output_imm(self, ind, cells, arg):
        """State the immediate of `cells` and what it feeds.

        PLAN 03 §P1: "bits index src[], then load positions, then imm"
        """
        for m in cells:
            address = 'true' if m.group('mark') == 'addr' else 'false'
            self.output_where(ind, m, arg,
                              'insn_facts_imm(tcg_ctx->insn_facts, '
                              f'{insn_facts_expr(m.group("name"), arg)}, '
                              f'NULL, {address}, false);\n')
            if m.group('mark') == 'dst':
                self.output_where(ind, m, arg,
                                  'insn_facts_imm_feeds_all('
                                  'tcg_ctx->insn_facts);\n')

    def output_lanes(self, ind, pat, arg):
        """State the lanes row of `pat`, where it has one.

        PLAN 02a §1: "the element width and lane count of
        each vector operand"
        """
        row = self.geometry(pat)
        if not row:
            return

        def element(text):
            return '0' if text == 'x' else insn_facts_expr(text, arg)
        output(ind, 'INSN_FACTS_LANES(', element(row[0]), ', ',
               element(row[1]), ', ', insn_facts_expr(row[2], arg), ');\n')
        for field, text in row[3]:
            output(ind, 'INSN_FACTS_SRC_EL(u.f_', arg, '.', field, ', ',
                   element(text), ');\n')
        # PLAN 02 §1.3: "computed from the active-lane state at this
        # execution (predicate, mask, `vl`); the opcode kind only says where
        # to read them"
        own = dict(row[3])
        for side in (0, 1):
            picks = [m for m in row[4]
                     if bool(m.group('write')) == bool(side)]
            cells = [c for c in self.cells(pat, side)
                     if picks and c.group('role') in ('VEC', 'PRED')]
            for cell in cells:
                name = cell.group('name').lstrip('@')
                unit = element(row[1] if side else own.get(name, row[0]))
                mine = [m for m in picks if m.group('field') == name]
                for m in mine or [None]:
                    self.output_where(ind, cell, arg,
                                      self.pick(cell, m, side, unit, arg))

    def word(self, pat, arg):
        """The C expression of the word `pat`'s site states: the first of
        its row's words whose tests hold, the last having none.

        PLAN 04 §2.1: "one row per decode site, naming the generic word that
        site states"
        """
        number, (text,) = self.words[translate_prefix + '_' + pat.name]
        if '"' in text or '\\' in text:
            error_with_file(self.words_path, number,
                            f'word "{text}" cannot be a C string')
        cells = [INSN_FACTS_WORD.match(w.strip()) for w in text.split(',')]
        if not all(cells) or cells[-1].group('tests') \
           or not all(c.group('tests') for c in cells[:-1]):
            error_with_file(self.words_path, number,
                            f'malformed word "{text}"')
        expr = f'"{cells[-1].group("word")}"'
        for c in reversed(cells[:-1]):
            for field, _, _ in insn_facts_tests(c):
                if field not in pat.base.base.fields:
                    error_with_file(self.words_path, number,
                                    f'{field} is not a field of {pat.name}')
            expr = f'{insn_facts_cond(c, arg)} ? "{c.group("word")}" : {expr}'
        return expr

    def output_call(self, ind, pat, arg):
        """The call to `pat`'s trans_* function, with its statements."""
        site = translate_prefix + '_' + pat.name
        word = self.word(pat, arg)
        reads, writes = self.cells(pat, 0), self.cells(pat, 1)
        imm = [m for m in reads if m.group('role') == 'IMM']
        reads = [m for m in reads if m.group('role') != 'IMM']
        i4 = str_indent(4)
        # The row's implicit operands are stated before the call, so the
        # translator's own statements (the vector geometry among them) see
        # every operand of the instruction.  The site is named first: it starts
        # the attempt, dropping what a declined one stated.
        # PLAN 04 §2.1: "A decode site is the unit that states facts"
        output(ind, 'insn_facts_site(tcg_ctx->insn_facts, "', site, '");\n')
        # PLAN 04 §2.1: "plus the class's implicit operands from a per-target
        # table (`target/<isa>/insn-facts-implicit.tsv`"
        if reads or writes or imm:
            output(ind, '{\n')
            self.output_decl(ind + i4, 'if_src', reads)
            self.output_decl(ind + i4, 'if_dst', writes)
            output('\n')
            self.output_regs(ind + i4, 'if_src', reads, arg)
            self.output_regs(ind + i4, 'if_dst', writes, arg)
            output(ind, i4, 'insn_facts_operands(tcg_ctx->insn_facts, ',
                   'if_src, n_if_src, if_dst, n_if_dst);\n')
            self.output_const(ind + i4, writes, arg)
            self.output_address(ind + i4, reads, arg)
            self.output_imm(ind + i4, imm, arg)
            output(ind, '}\n')
        self.output_lanes(ind, pat, arg)
        output(ind, 'if (', site, '(ctx, &u.f_', arg, ')) {\n')
        output(ind, i4, 'insn_facts_word(tcg_ctx->insn_facts, ', word,
               ');\n')
        output(ind, i4, 'return true;\n')
        output(ind, '}\n')
# end InsnFacts


def main():
    global arguments
    global formats
    global allpatterns
    global translate_scope
    global translate_prefix
    global output_fd
    global output_file
    global output_null
    global input_file
    global insnwidth
    global insntype
    global insnmask
    global decode_function
    global bitop_width
    global variablewidth
    global anyextern
    global testforerror
    # PLAN 04 §2.1: "the rows a site needs live in two tables per target"
    global insn_facts

    decode_scope = 'static '
    facts_words = facts_implicit = facts_lanes = None
    facts_scope = []

    long_opts = ['decode=', 'translate=', 'output=', 'insnwidth=',
                 'static-decode=', 'varinsnwidth=', 'test-for-error',
                 'output-null', 'insn-facts-words=', 'insn-facts-implicit=',
                 'insn-facts-lanes=', 'insn-facts-scope=', 'help']
    try:
        (opts, args) = getopt.gnu_getopt(sys.argv[1:], 'o:vw:', long_opts)
    except getopt.GetoptError as err:
        error(0, err)
    for o, a in opts:
        if o in ('-o', '--output'):
            output_file = a
        elif o == '--decode':
            decode_function = a
            decode_scope = ''
        elif o == '--static-decode':
            decode_function = a
        elif o == '--translate':
            translate_prefix = a
            translate_scope = ''
        elif o in ('-w', '--insnwidth', '--varinsnwidth'):
            if o == '--varinsnwidth':
                variablewidth = True
            insnwidth = int(a)
            if insnwidth == 16:
                insntype = 'uint16_t'
                insnmask = 0xffff
            elif insnwidth == 64:
                insntype = 'uint64_t'
                insnmask = 0xffffffffffffffff
                bitop_width = 64
            elif insnwidth != 32:
                error(0, 'cannot handle insns of width', insnwidth)
        elif o == '--test-for-error':
            testforerror = True
        elif o == '--output-null':
            output_null = True
        elif o == '--insn-facts-words':
            facts_words = a
        elif o == '--insn-facts-implicit':
            facts_implicit = a
        elif o == '--insn-facts-lanes':
            # PLAN 02a §1: "the element width and lane
            # count of each vector operand"
            facts_lanes = a
        elif o == '--insn-facts-scope':
            facts_scope.append(a)
        elif o == '--help':
            print(INSN_FACTS_HELP, end='')
            exit(0)
        else:
            assert False, 'unhandled option'

    if len(args) < 1:
        error(0, 'missing input file')

    toppat = ExcMultiPattern(0)

    for filename in args:
        input_file = filename
        f = open(filename, 'rt', encoding='utf-8')
        parse_file(f, toppat)
        f.close()

    # We do not want to compute masks for toppat, because those masks
    # are used as a starting point for build_tree.  For toppat, we must
    # insist that decode begins from naught.
    for i in toppat.pats:
        i.prop_masks()

    toppat.build_tree()
    toppat.prop_format()

    # PLAN 04 §2.1: "fails the build when a site has no row in either table,
    # or a row names a site that does not exist"
    if facts_words or facts_implicit or facts_lanes or facts_scope:
        if not (facts_words and facts_implicit):
            error(0, '--insn-facts-words and --insn-facts-implicit go '
                     'together')
        insn_facts = InsnFacts(facts_words, facts_implicit, facts_lanes,
                               facts_scope)
        insn_facts.check(args)

    if variablewidth:
        for i in toppat.pats:
            i.prop_width()
        stree = build_size_tree(toppat.pats, 8, 0, 0)
        prop_size(stree)

    if output_null:
        output_fd = open(os.devnull, 'wt', encoding='utf-8', errors="ignore")
    elif output_file:
        output_fd = open(output_file, 'wt', encoding='utf-8')
    else:
        output_fd = io.TextIOWrapper(sys.stdout.buffer,
                                     encoding=sys.stdout.encoding,
                                     errors="ignore")

    output_autogen()
    if insn_facts is not None:
        # PLAN 04 §2.1: "the statement entry points the translators call"
        output('#include "exec/insn-facts.h"\n\n')
    for n in sorted(arguments.keys()):
        f = arguments[n]
        f.output_def()

    # A single translate function can be invoked for different patterns.
    # Make sure that the argument sets are the same, and declare the
    # function only once.
    #
    # If we're sharing formats, we're likely also sharing trans_* functions,
    # but we can't tell which ones.  Prevent issues from the compiler by
    # suppressing redundant declaration warnings.
    if anyextern:
        output("#pragma GCC diagnostic push\n",
               "#pragma GCC diagnostic ignored \"-Wredundant-decls\"\n",
               "#ifdef __clang__\n"
               "#  pragma GCC diagnostic ignored \"-Wtypedef-redefinition\"\n",
               "#endif\n\n")

    out_pats = {}
    for i in allpatterns:
        if i.name in out_pats:
            p = out_pats[i.name]
            if i.base.base != p.base.base:
                error(0, i.name, ' has conflicting argument sets')
        else:
            i.output_decl()
            out_pats[i.name] = i
    output('\n')

    if anyextern:
        output("#pragma GCC diagnostic pop\n\n")

    for n in sorted(formats.keys()):
        f = formats[n]
        f.output_extract()

    # PLAN 04 §2.1: "the implicit table records that decision per register,
    # with its reason"
    if insn_facts is not None:
        insn_facts.output_decision()

    output(decode_scope, 'bool ', decode_function,
           '(DisasContext *ctx, ', insntype, ' insn)\n{\n')

    i4 = str_indent(4)

    if len(allpatterns) != 0:
        output(i4, 'union {\n')
        for n in sorted(arguments.keys()):
            f = arguments[n]
            output(i4, i4, f.struct_name(), ' f_', f.name, ';\n')
        output(i4, '} u;\n\n')
        toppat.output_code(4, False, 0, 0)

    output(i4, 'return false;\n')
    output('}\n')

    if variablewidth:
        output('\n', decode_scope, insntype, ' ', decode_function,
               '_load(DisasContext *ctx)\n{\n',
               '    ', insntype, ' insn = 0;\n\n')
        stree.output_code(4, 0, 0, 0)
        output('}\n')

    if output_file:
        output_fd.close()
    exit(1 if testforerror else 0)
# end main


if __name__ == '__main__':
    main()
