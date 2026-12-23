#
# ChampSim Tracer validator: building a generated program
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# The program is linked static with no library and no start-up code, so a trace of it holds
# the generated instructions and nothing else, at addresses the link fixes.  What the model
# needs of the linked program is read back from it: where every instruction and label landed,
# and the bytes of its loadable segments.
# PLAN 02 §8.1: "With no `trace_window` a user-mode run is traced whole, from process start to
# exit."

import struct
import subprocess

# Text, data and the code the program writes over, each at an address of its own, and no
# note of the linker's among them.
LINK = ['-nostdlib', '-static', '-Wl,--no-relax', '-Wl,--build-id=none', '-Wl,-Ttext=0x10000',
        '-Wl,-Tdata=0x20000', '-Wl,--section-start=.cv_patched=0x30000']


class Failure(Exception):
    """The validator cannot run: a tool is missing or does not answer."""


def tool(command, **more):
    try:
        done = subprocess.run(command, capture_output=True, **more)
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise Failure('%s: %s' % (command[0], problem))
    return done


def link(isa, source, elf):
    """Link the program; a place CC_FLAGS gives the text is taken over LINK's."""
    done = tool([isa.TOOL + 'gcc'] + LINK + isa.CC_FLAGS + [source, '-o', elf])
    if done.returncode != 0:
        raise Failure('the program does not build: %s'
                      % done.stderr.decode(errors='replace')[-600:])


def symbols(isa, elf):
    """{symbol: address} of the linked program."""
    done = tool([isa.TOOL + 'nm', elf])
    if done.returncode != 0:
        raise Failure('nm: %s' % done.stderr.decode(errors='replace')[-300:])
    rows = (line.split() for line in done.stdout.decode().splitlines())
    return {row[2]: int(row[0], 16) for row in rows if len(row) == 3}


def image(elf):
    """{address: byte} of the program's loadable segments, zero where a segment is larger in
    memory than in the file."""
    with open(elf, 'rb') as f:
        data = f.read()
    if data[:4] != b'\x7fELF' or data[5] != 1:
        raise Failure('%s is not a little-endian ELF file' % elf)
    if data[4] == 2:
        offset, = struct.unpack_from('<Q', data, 0x20)
        size, count = struct.unpack_from('<HH', data, 0x36)
        header, fields = '<IIQQQQQ', (0, 2, 3, 5, 6)
    else:
        offset, = struct.unpack_from('<I', data, 0x1c)
        size, count = struct.unpack_from('<HH', data, 0x2a)
        header, fields = '<IIIIII', (0, 1, 2, 4, 5)
    out = {}
    for k in range(count):
        row = struct.unpack_from(header, data, offset + k * size)
        kind, at, vaddr, filesz, memsz = (row[i] for i in fields)
        if kind != 1:                   # PT_LOAD
            continue
        for j in range(memsz):
            out[vaddr + j] = data[at + j] if j < filesz else 0
    return out
