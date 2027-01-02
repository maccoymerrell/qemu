#
# ChampSim Tracer validator: tracing a program and reading the trace's container
#
# Copyright (c) 2026 Maccoy Merrell
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# A program is traced under the build's qemu with the determinism pins, an empty environment
# and the tracer's memory and register capture; the build's own cst_decode and cst_audit read
# the container.  Every run carries its own caps, and what a run prints goes to a file: nothing
# of a trace is held here, since a trace has no bound a validator could hold it under.
# PLAN 02a §10: "Let a plugin setting reach the guest: the environment the guest sees is the
# user's, not the harness's (02 §9.5)."
# PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
# judged the same way."

import collections
import hashlib
import resource
import shutil
import subprocess
import tarfile
import threading

from .build import Failure
from .program import PID

ADDRESS_SPACE = 16 << 30                # the address-space cap of every run, in bytes
CHUNK = 1 << 20                         # the bytes of a container's member held at once

# A --compress keyword: the plugin's compress= command and the command that undoes it.
CODECS = {
    'none': (None, None),
    'zstd': ('zstd -T0 -3 -q -c', ['zstd', '-dc']),
    'xz': ('xz -T0 -c', ['xz', '-dc']),
    'gzip': ('gzip -c', ['gzip', '-dc']),
}

# One invocation: the ISA module, the seed, the tools of the build under test, the --compress
# keyword and the seconds a run may take.
Config = collections.namedtuple('Config', 'isa seed qemu plugin decode audit compress timeout')


# A cap the validator itself runs under, where that is the lower one, stays in force.
# PLAN 04 §0.3: "Every run carries `ulimit -v` and `timeout`"
def capped():
    hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    space = ADDRESS_SPACE if hard == resource.RLIM_INFINITY else min(ADDRESS_SPACE, hard)
    resource.setrlimit(resource.RLIMIT_AS, (space, space))


def into(path, command, cfg, stderr=subprocess.DEVNULL, **more):
    """Run a tool with its standard output in the file `path`; its exit status."""
    try:
        with open(path, 'wb') as out:
            return subprocess.run(command, stdout=out, stderr=stderr, timeout=cfg.timeout,
                                  preexec_fn=capped, **more).returncode
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise Failure('%s: %s' % (command[0], problem))


# PLAN 02a §9: "`-seed` serves `getrandom` and `AT_RANDOM`; `-pid` names the thread group
# deterministically and refuses a `fork`"
def trace(cfg, elf, base, which):
    """Trace the program whole into base.cst, with what the run prints in base.<which>.stdout
    and base.<which>.stderr; qemu's exit status."""
    option = '%s,outfile=%s,memdata=1,regdata=1,wp=0' % (cfg.plugin, base)
    if CODECS[cfg.compress][0]:
        option += ',compress=%s' % CODECS[cfg.compress][0]
    with open('%s.%s.stderr' % (base, which), 'wb') as err:
        return into('%s.%s.stdout' % (base, which),
                    [cfg.qemu, '-seed', str(cfg.seed), '-pid', str(PID), '-plugin', option, elf],
                    cfg, stderr=err, env={})


# PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator"
def decode(cfg, container, rows):
    """The build's cst_decode over a container, its rows in the file `rows`; its exit status."""
    return into(rows, [cfg.decode, '--format=tsv', container], cfg)


def audit(cfg, container, report):
    """The build's cst_audit over a container, its report in the file `report`; its exit
    status."""
    return into(report, [cfg.audit, container], cfg)


def measured(stream):
    """(size, SHA-256) of a stream's bytes, read a piece at a time."""
    size, digest = 0, hashlib.sha256()
    for piece in iter(lambda: stream.read(CHUNK), b''):
        size += len(piece)
        digest.update(piece)
    return size, digest.hexdigest()


def feed(source, sink):
    """Copy a member into the command that reads it.  A command that stops reading says so by
    its exit status."""
    try:
        with sink:
            shutil.copyfileobj(source, sink, CHUNK)
    except BrokenPipeError:
        pass


def unpacked(cfg, member, name):
    """(size, SHA-256) of one member's bytes as the encoder wrote them: through the command
    that undoes the compression, a piece at a time."""
    undo = CODECS[cfg.compress][1]
    if not undo:
        return measured(member)
    try:
        child = subprocess.Popen(undo, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, preexec_fn=capped)
    except OSError as problem:
        raise Failure('%s: %s' % (undo[0], problem))
    feeder = threading.Thread(target=feed, args=(member, child.stdin))
    late = threading.Timer(cfg.timeout, child.kill)
    feeder.start()
    late.start()
    try:
        result = measured(child.stdout)
        feeder.join()
    finally:
        late.cancel()
    if child.wait() != 0:
        raise Failure('%s does not read the member %s' % (undo[0], name))
    return result


# PLAN 04 §3.11: "members are written in the order body, templates, header, mappings"
def members(cfg, container):
    """{member: (size, SHA-256) of its bytes as the encoder wrote them} of a container, by the
    member's name up to its first dot.  Two members hold the same bytes where both agree."""
    out = {}
    try:
        with tarfile.open(container) as archive:
            for member in archive:
                out[member.name.split('.')[0]] = unpacked(cfg, archive.extractfile(member),
                                                          member.name)
    except (OSError, tarfile.TarError) as problem:
        raise Failure('%s: %s' % (container, problem))
    return out
