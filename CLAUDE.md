# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Purpose — the statement every decision derives from

The maintainer's words (2026-09-22), and nothing in this repository outranks
them — not code, not documentation, not comments:

> The purpose of the tracer is to trace qemu execution on the 4 target ISAs
> for both correct and wrong-path. The information recorded for each
> instruction are those necessary to simulate the microarchitecture of a
> machine executing said instructions: opcode, registers, memops, and the
> natural requirements of those (reg data, mem data, mem addresses) as well
> as information necessary for proper microarchitectural simulation
> (intra-instruction dependencies, vector lanes, memop->lane mappings).

Corollaries that follow directly and have been ruled explicitly: every
instruction reachable in QEMU must be classified — a probe-environment fault
(bad operands, probe state) is the probe's fault and never proof of
non-reachability; and when a design question arises, derive the answer from
this statement before asking, because every ruling so far has been derivable
from it.

## What this repository is

This is a **fork of QEMU** whose primary in-house contribution is the **`champsim_tracer`** TCG plugin under
`contrib/plugins/champsim_tracer/`. The plugin emits binary `.cst` traces (CP + wrong-path) consumed by
ChampSim-style simulators. Almost all active development happens in that directory plus a few QEMU base
modifications the plugin depends on (see `docs/qemu_modifications.rst`).

The base QEMU code is upstream and largely untouched. When in doubt about whether a change belongs here,
assume it touches the plugin and its supporting QEMU hooks, not arbitrary QEMU subsystems.

## Build

Standard from-scratch:

```sh
mkdir build && cd build
../configure --enable-plugins --disable-capstone \
             --target-list=x86_64-linux-user,aarch64-linux-user,riscv64-linux-user,mipsel-linux-user,\
x86_64-softmmu,aarch64-softmmu,riscv64-softmmu,mipsel-softmmu
make                                  # full build
```

Incremental (no meson reconfigure needed when source files change but file lists don't):

```sh
ninja -C build contrib-plugins        # plugin .so + cst_decode + cst_audit + cst_visualize (~10-20s)
ninja -C build qemu-x86_64 qemu-aarch64 qemu-riscv64 qemu-mipsel
```

When `meson.build` file lists change, plain `make`/`ninja` reconfigures automatically — don't run
`meson setup --reconfigure` unless something is wedged. Don't brute-force standalone meson invocations;
the documented `../configure` flow is what's expected.

Some Python tooling on PATH (e.g. `gdbus-codegen`) needs Anaconda Python 3.11 (has `distutils`); a venv
Python 3.12 will fail. Prepend `PATH=/home/maccoy-merrell/anaconda3/bin:$PATH` if needed.

The repository carries **no Capstone**: no wrap, no vendored copy, no generated tables, and nothing it
builds links the library. `--disable-capstone` is part of the documented flow so a host that happens to
have a system Capstone cannot pull one into QEMU's own disassembler either; `disas/capstone.c` and the
meson feature option are upstream's, untouched. The reference decoder the acceptance comparison scores
against runs offline through the Python Capstone bindings —
`contrib/plugins/champsim_tracer/tools/cst_referee.py`.

## Run, decode, audit

```sh
qemu-x86_64 -plugin ./build/contrib/plugins/libchampsim_tracer.so,outfile=run,wpdepth=64 ./prog
build/contrib/plugins/cst_decode  run.cst | head        # objdump-style disassembly
build/contrib/plugins/cst_audit   run.cst               # byte-budget breakdown (must roll up to 100%)
```

See `contrib/plugins/champsim_tracer/docs/quickstart.rst` for the option reference and reproducibility flags
(`-seed`, `-B`, `-R`, `taskset`, `setarch -R`).

## Validator (end-to-end self-check)

The seed-driven generator validates the plugin across 4 ISAs. Canonical entrypoint:

```sh
# run from contrib/plugins/champsim_tracer/validator/
python -m champsim_tracer_validator all --isa x86_64 --seed 4242 \
       --build-dir /mnt/md0/QEMU/qemu/build -o /mnt/md0/QEMU/cst_runs/<name>
```

`--isa`, `--seed`, `--build-dir` and `-o` are all required, and there is **no `--run` flag**.
`--compress` here takes a keyword (`none|xz|zstd|gzip`), unlike the plugin's own `compress=` option,
which takes a command string.

The whole-suite entrypoint is a different subcommand, `full`:

```sh
python -m champsim_tracer_validator full --build-dir <build> -o <out-dir>
```

When validating a build dir that is **not** the canonical `build/`, pass that dir's decoder as a
**flag**: `--cst-decode <build-dir>/contrib/plugins/cst_decode` (landed 6ac5fb2c72; `all` prints the
`[all] decoder=<path>` line it resolved and refuses a run whose decoder is not the build under
test's). Do **not** export `CST_DECODE` into the environment for user-mode cells: qemu-user hands the
harness environment to the guest, and the extra string moves the guest stack and changes the trace
(measured 2026-10-28, x86_64 w1_baseline body hash moved). Without the flag,
`_cst_decode_runner.py` falls back to `../../build/contrib/plugins/cst_decode` and decodes the traces
with the shared binary, producing false system-tier failures.

Do **not** invoke `tests/run_roundtrip.sh` directly. When changing the `--format=legacy` output of `cst_decode`,
update `validator/champsim_tracer_validator/_cst_decode_runner.py` (it shells out to `cst_decode --format=legacy`
and parses the textual output).

## Documentation

Sphinx site under `contrib/plugins/champsim_tracer/docs/`:

```sh
make -C contrib/plugins/champsim_tracer/docs html       # _build/html/index.html
make -C contrib/plugins/champsim_tracer/docs latexpdf   # needs texlive-xetex + fonts-freefont-otf
```

If `sphinx-build` isn't on PATH, prefix with `SPHINXBUILD=/home/maccoy-merrell/anaconda3/bin/sphinx-build`.
The doc tree (`architecture.rst`, `concepts.rst`, `decoder.rst`, `extending.rst`, `format.rst`,
`limitations.rst`, `quickstart.rst`, `reference.rst`, `troubleshooting.rst`) is the authoritative source
for plugin behaviour — read it before guessing.

The wire-format spec is `contrib/plugins/champsim_tracer/docs/format.rst` (the single
source of truth).

## Plugin architecture (big picture)

Read `docs/architecture.rst` for the full picture; the key load-bearing pieces:

- **Plugin is C++17 throughout** (one TU per subsystem in `contrib/plugins/champsim_tracer/`). The only C
  boundary is the QEMU plugin entry points. Do **not** add C TUs or `extern "C"` wrappers.

- **Two flow loops:** *CP* (correct path) in `vcpu_tb_exec` walks the previously-executed QEMU TB's
  fragment list, attributes stats, folds into a true-BB chain, and emits a body record. *WP*
  (wrong path) is a synchronous nested loop kicked from `emit_finalized_bb` that flips
  `cpu->plugin_spec_mode`, redirects PC, and runs `cpu_plugin_exec_tb` until the `wpdepth` budget exhausts,
  then restores state.

- **TBs are not basic blocks.** A QEMU TB can split a true BB (page boundary) or contain multiple true
  BBs (mid-TB-branch ISAs like MIPS `teq`). The translation-time **fragment splitter**
  (`split_tb_into_fragments`) partitions each TB at non-final branch terminators; the **chain assembler**
  (`BBChainAssembler`) folds fragments across TBs into true BBs sealed at the next branch. Always reason
  about true BBs, not TBs.

- **Two caches:** `tb_templates_` (a vector of per-fragment templates; dropped wholesale on
  `vcpu_tb_flush`) and `bb_map_` (the true-BB cache, keyed by branch-target start_pc; cleared on segment
  switch). `bb_map_` is what the trace's templates section serialises.

- **Synchronization:** `exec_lock` serialises `vcpu_tb_exec` (including any nested WP simulation); `data_lock`
  is grabbed inside that window for cache mutations. `unknown_warn_lock` serialises the sidecar log.

- **Multi-vCPU:** one body stream per segment, interleaved across vCPUs through `exec_lock`. `thread_id`
  in records is a **guest-thread identifier, never a vCPU id** — the vCPU is deliberately absent from the
  wire (`docs/format.rst` is the contract). System mode derives it from the guest's per-thread pointer
  register, sampled at every privilege level where the target reports
  `qemu_plugin_thread_ptr_tracks_current()`, so a task switch inside the kernel retags the strand; user
  mode uses `cpu_index`, which qemu-user allocates one-per-guest-thread. Each thread has its own
  `FieldStateTable`; an initial `BODY_TAG_REGFILE` rides with the body stream before each thread's first
  entry.

- **Wire format:** frozen during pre-release. `CST_MAGIC` is the format-epoch identifier — it **may**
  bump at a formal release, but **do not bump it now**, and don't write "never changes" into the spec
  or docs.

## Conventions

- The user (Maccoy Merrell) is the sole plugin author. Use his name for author/copyright fields, not
  generic phrasing.
- In prose use the friendly name **"ChampSim Tracer"**. In code, file paths, identifiers, build targets,
  etc., keep `champsim_tracer`.
- Before doing a large mechanical edit anywhere, grep for "generated by" / "Auto-generated" first.
  `champsim_tracer_mnemonic_audit.py` survives as the referee's vocabulary source: `cst_referee.py`
  imports its rule functions (`ISAS`/`classify`/`classify_reg`), and it is the REFEREE that reaches
  Capstone — offline, through the Python bindings. The audit's own `--diff`/`--apply` modes are
  retired and refuse loudly: the vendored headers they parsed and the per-ISA tables they rewrote
  are gone with the walk that read them.
- The 4-per-slot dynamic **lane-mask model** (src / dst / load / store) is the required design: the
  opcode `kind` only says where to read; the actual mask is computed dynamically from the operand /
  memop layout.
- When the root cause of a bug is **upstream** (QEMU, glibc), report it as a bug with a fix path —
  don't automatically downgrade it into a documented plugin limitation. Capstone defects are now the
  offline referee's business alone: they cannot reach the wire, and the workarounds that used to live
  at the boundary are ported into `tools/cst_referee.py`.

## Running anything on this host

- **Every qemu, validator, `cst_decode` and build invocation goes through Slurm**, partition `ludd`
  (one node, 144 CPUs): `srun -p ludd -c <N> -t <limit> -J <name> -- <cmd>` for short steps,
  `sbatch` for longer ones, builds as `srun -p ludd -c 16 -- make -j16`. **Never pass `--mem`**: the
  node is configured with RealMemory=1, so a memory request can never be satisfied. Queueing behind
  the maintainer's own job arrays is expected; never bypass Slurm to avoid it.
- **Every run carries its own caps**: `ulimit -v` (state the number; 16 GiB per job by default)
  and a `timeout`. Agent shells run outside the maintainer's limit wrapper, so host limits do not
  reach them. Total RAM across concurrent jobs stays under 300 GiB. Cells are bounded; never trace an
  unbounded run.
- **Host load stays at or below 50% of the 144 cores** (load average 72). Every build gets an
  explicit `-j` (default 12 per agent); never `-j$(nproc)`. Check `uptime` before heavy work.
- **All reads and writes stay on `/mnt/md0`**: outputs, scratch, logs, and intermediate files alike.
  Never `/tmp`, the home directory, or the session scratchpad / `$CLAUDE_JOB_DIR/tmp`, all of which
  live on the SSD. Run outputs go under `/mnt/md0/QEMU/cst_runs/<name>`; scratch goes under
  `/mnt/md0/QEMU/cst_runs/scratch/`. Set `TMPDIR` there for tools that honour it. The disk budget is
  4 TiB, separate from the RAM budget above.
- **Compress traces at generation**: pass `compress="zstd -T0 -3 -q -c"` on every trace-producing
  run.
- **Guest environment is part of the input.** The length of guest-visible env/argv strings
  (HOME, TMPDIR, PWD, the plugin option string) moves the qemu-user guest stack and changes the
  trace. Pin `env -i` verbatim across compared arms, use equal-length option strings, and pass
  harness-only settings as flags, never as environment.
- **Agents never run above Opus.** Every Workflow `agent()` call carries an explicit
  `model: 'claude-opus-5-5'` (or a lower tier). Grep the script for `agent(` before launch.
- **Private papers never reach the repo.** The maintainer's unpublished papers and anything
  derived from them stay local. Before any push, screen commit diffs and messages with
  `git log -p origin/<branch>..HEAD | grep -ciwE '<private-paper names>'` and require 0. The names
  themselves are never written into a tracked file.
- **No upstream QEMU pull requests.** Fixes to upstream defects stay on this fork.

## Standards of evidence

- **A check without a subject must fail.** The most common way this project has produced a wrong
  answer is a check that reported success without verifying anything: a gate that matched nothing, a
  pipeline whose exit code was the `tail`'s, `timeout` exit 124 read as a verdict, a log read while
  still being written. Prove an instrument can fire before trusting its zero.
- **State is asserted only from the same turn's tool output.** A time, a tip sha, a branch position,
  or a file's existence is written only if that turn ran the `date`/`rev-parse`/`ls`/`stat` that
  shows it. Never reconstruct one from memory.
- **Fix at source.** A hang, livelock or stall is fixed where it arises, never wrapped in a watchdog,
  deadline or detect-and-handle layer in the product. Timeouts that find bugs belong in the harness.
- **No fabricated events.** No interrupt, timer or kick is ever synthesized; a replay must be of a
  recorded real event.
- **A finding is fixed, not parked.** A defect found in passing is fixed or becomes a tracked item;
  there is no "residue".
- **Derive before asking.** Answer a design question from the purpose statement and the standing
  rulings in `rebuild/docs/01_intent.md`; ask only for an unconstrained preference.
- **A milestone is one full step.** Close it decisively; fold small gaps into the step and decide
  snags with one resolution rather than spinning on them.
- **Docs use a documentarian voice**: describe how the tool works, not what changed this session.

## Repository layout (the parts that matter here)

| Path | What lives there |
| --- | --- |
| `contrib/plugins/champsim_tracer/` | The plugin itself, header/TU per subsystem |
| `contrib/plugins/champsim_tracer/tools/` | `cst_decode`, `cst_audit`, `cst_visualize` (C++ offline tools) |
| `contrib/plugins/champsim_tracer/validator/` | Seed-driven multi-ISA self-check harness |
| `contrib/plugins/champsim_tracer/docs/` | Sphinx documentation (the canonical reference) |
| `contrib/plugins/champsim_tracer/docs/format.rst` | Wire-format spec |
| `contrib/plugins/meson.build` | Build entry for the plugin and tools |
| `contrib/plugins/champsim_tracer/tools/cst_referee.py` | The offline referee — Capstone's column of the two-decoder comparison, through the Python bindings |

## Branch and remote

Active dev branch: **`champsim-trace`** (PRs against `master`, which is the QEMU base). The user's fork
lives at `github.com/maccoymerrell/qemu`.

**The rebuild** lives on branch **`tracer-rebuild`**, with its design documents under
`rebuild/docs/` (`01_intent.md` is the design of record and its rulings bind every agent).
`champsim-trace` is the golden reference the rebuild is checked against: a flawed reference,
consulted to ground the plan, never an oracle.

### The branch is the only source of truth — work ratchets onto it

This is not a style preference. Work once spread across ~130 checkouts and a dozen branches, passed
worktree-to-worktree instead of landing, until nobody could say which tree was current. Fixes were
"done" in three places and on the branch in none, and several were nearly lost. The rules below exist
so that cannot recur.

1. **Base every piece of work on `champsim-trace`.** Not on another worktree, not on `origin`
   (`origin` is upstream QEMU and does not contain the plugin at all — an agent worktree branched
   from it silently gets a tree with no `contrib/plugins/champsim_tracer`). `.claude/settings.local.json`
   sets `worktree.baseRef: head` so agent worktrees branch from the local HEAD; verify anyway.

2. **Prefer working directly in `/mnt/md0/QEMU/qemu`.** Use a worktree only when parallel agents would
   otherwise collide on the same files, and create it explicitly from `champsim-trace`, naming the base
   sha in the report.

3. **Land it or lose it.** A worktree is scratch space, never a holding pen. When a change builds and
   its check passes, commit it to `champsim-trace` in that session. Never hand uncommitted work to the
   next worktree — that is exactly how the mess formed.

4. **State the base sha when starting, and re-sync before landing.** An agent that began hours ago is
   working against a stale tree; rebase onto the current tip before committing rather than merging a
   diff that silently reverts someone else's landed fix.

5. **Every agent brief must say which tree to use and how to prove it.** A verification the agent runs
   itself, e.g.:
   `test -d contrib/plugins/champsim_tracer && git rev-parse --abbrev-ref HEAD` — and it must STOP and
   report if the tree is wrong rather than working around it.

6. **Before deleting any checkout, prove nothing unique is in it.** `git patch-id --stable` against the
   merged equivalent for commits, and archive the working diff. Subjects and commit messages are not
   proof — rebased copies share both.
