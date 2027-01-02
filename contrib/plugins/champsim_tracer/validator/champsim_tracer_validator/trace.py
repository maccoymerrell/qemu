#
# ChampSim Tracer validator: a decoded trace, read as a stream
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The rows of `cst_decode --format=tsv`, brought to what the cells compare.  The decoder leaves
# its rows in a file, and the file is read a row at a time.  Of a trace this keeps the header,
# the maps, the dictionary and, for each thread, a few counts and its register file: never the
# body.  The body is handed out an instruction at a time, in its own order, each instruction
# with its recorded bytes, its destination registers by name and its fields.
# PLAN 02 §0: "Entries are recorded in commit order within each thread"
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."

import collections

MASK = (1 << 64) - 1

# How many of the entries a thread has flagged as its end are kept: one is right, and a
# second is already the defect.
ENDS = 4

# One entry: its number in the body, its template and thread, the range that ran, its flags
# by name and the instructions its template holds.
Entry = collections.namedtuple('Entry', 'seq template thread start stop flags size')

# One instruction of an entry: its PC, its bytes in hex, the names of its destinations, its
# fields as {(FAMILY, slot): value}, the entry it is of, its branch type by name, and the
# load and store positions its template states.
Executed = collections.namedtuple('Executed', 'pc raw dsts fields entry branch stated')

# One register-file record: its thread and {register: value}.
# PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
# wherever its registers change with no instruction to show it"
Registers = collections.namedtuple('Registers', 'thread values')


def rows(path):
    """The rows of a decoded container, one at a time."""
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            yield line.rstrip('\n').split('\t')


class Trace:
    """What the rows of one decoded container hold beside its body, and its body as a stream."""

    def __init__(self, path):
        self.path = path
        self.header = {}
        self.maps = collections.defaultdict(dict)   # an encoding map -> {name: value}
        self.sizes, self.insns = {}, {}             # the dictionary: lengths, instructions
        self.entries = 0                            # the entries of the body
        # thread -> [its instructions, the PC of the last of them, the entry that one is of]
        self.threads = collections.OrderedDict()
        self.ends = collections.defaultdict(list)   # thread -> its entries flagged as its end
        self.regfiles = {}                          # thread -> {register: value}: its file
        self.records = collections.Counter()        # thread -> its file and the updates behind
        self.regfile_first = {}                     # thread -> its file came before its entries
        self.families = collections.Counter()       # the cells of each family
        self.end = None
        for row in rows(path):
            self.row(row)

    def row(self, row):
        kind = row[0]
        if kind == 'header':
            self.header[row[1]] = row[2]
        elif kind == 'template':
            self.sizes[row[1]] = int(row[3])
        elif kind == 'insn':
            self.insns[(row[1], int(row[2]))] = (int(row[3], 16), row[14],
                                                 [name for name in row[9].split(',') if name],
                                                 row[5], (int(row[10]), int(row[11])))
        elif kind == 'regfile':
            # PLAN 02 §9.4: "each thread's full register file at its first appearance in a
            # segment and wherever its registers change with no instruction to show it"
            thread = int(row[1])
            if row[2] == '0':                       # the row a record begins with
                self.regfile_first.setdefault(thread, thread not in self.threads)
                self.records[thread] += 1
            if self.records[thread] == 1:           # its file: the records behind are updates
                self.regfiles.setdefault(thread, {})[row[3]] = int(row[5], 16)
        elif kind == 'entry':
            self.count(self.entry(row))
        elif kind == 'cell' and row[2] == '-1':
            self.families[row[5]] += 1
        elif kind == 'map':
            self.maps[row[1]][row[3]] = int(row[2])
        elif kind == 'end':
            self.end = int(row[1])

    def entry(self, row):
        return Entry(int(row[1]), row[2], int(row[3]), int(row[5]), int(row[6]),
                     [name for name in row[7].split(',') if name], self.sizes.get(row[2], 0))

    def count(self, entry):
        """An entry in what is kept of its thread."""
        strand = self.threads.setdefault(entry.thread, [0, None, None])
        self.entries += 1
        if entry.stop > entry.start:
            last = self.insns.get((entry.template, entry.stop - 1), (None,))
            strand[:] = strand[0] + entry.stop - entry.start, last[0], entry.seq
        if 'CST_BB_FLAG_THREAD_END' in entry.flags and len(self.ends[entry.thread]) < ENDS:
            self.ends[entry.thread].append(entry.seq)

    # The decoder writes the dictionary ahead of the body and an entry's cells behind the
    # entry's own row, so an entry's instructions are whole where the next row of an entry is.
    # PLAN format §4.2a: "The instruction count an entry contributes to the trace is
    # ``bb_stop - bb_start``, not ``num_insns``."
    def executed(self):
        """The instructions of the body, in its order."""
        return (x for x in self.moments() if isinstance(x, Executed))

    # A register-file record lies between two entries, and what it states is so there.
    # PLAN 03 §T4: "the changed registers go to T9 as a register-file update"
    def moments(self):
        """The instructions of the body and the register-file records among them, in order."""
        entry, cells, held = None, {}, None
        for row in rows(self.path):
            first = row[0] == 'regfile' and row[2] == '0'
            if first or row[0] in ('entry', 'end'):
                yield from self.stream(entry, cells)
                if held:
                    yield held
                entry, cells = self.entry(row) if row[0] == 'entry' else None, {}
                held = Registers(int(row[1]), {}) if first else None
            if row[0] == 'regfile':
                held.values[row[3]] = int(row[5], 16)
            elif row[0] == 'cell' and row[2] == '-1':
                cells.setdefault(int(row[3]), {})[(row[5], int(row[6]))] = int(row[7], 16)
        yield from self.stream(entry, cells)

    def stream(self, entry, cells):
        for index in range(entry.start, entry.stop) if entry else ():
            pc, raw, dsts, branch, stated = self.insns.get((entry.template, index),
                                                           (None, '', [], '', (0, 0)))
            yield Executed(pc, raw, dsts, cells.get(index, {}), entry, branch, stated)


def accesses(x, side):
    """The loads (side 'LOAD') or stores ('STORE') of an instruction as (address, size, datum),
    in order."""
    count = x.fields.get(('N_%sS' % side, 0), 0)
    return [(x.fields.get(('%s_ADDR' % side, k)), x.fields.get(('%s_SIZE' % side, k)),
             x.fields.get(('%s_DATA' % side, k))) for k in range(count)]


# PLAN format §5.1: "``CST_FID_N_LOADS`` — count of valid load slots for this insn"
def overcounted(x):
    """Whether an entry counts more loads or stores of an instruction than the positions the
    instruction states: a template's count is the most any execution performs."""
    return any(x.fields.get((family, 0), 0) > most
               for family, most in zip(('N_LOADS', 'N_STORES'), x.stated))


# PLAN 03 §T9: "`BRANCH_TAKEN`, `BRANCH_TARGET` (target − terminator pc) on the terminator's
# position"
def outcome(x):
    """Where an instruction's block went, as (taken, target); None where it records none."""
    taken, went = x.fields.get(('BRANCH_TAKEN', 0)), x.fields.get(('BRANCH_TARGET', 0))
    if taken is None and went is None:
        return None
    return (bool(taken), None if went is None else (x.pc + went) & MASK)
