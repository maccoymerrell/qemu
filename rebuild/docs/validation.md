# ChampSim Tracer — Validation: the reference sources and how each stage is checked

*Companion to Layers 1–4 (01 §5). This document names the external sources the rebuild is checked
against, what each one can and cannot vouch for, how conflicts are settled, and which checks close
each milestone of 04 §7. It adds no behaviour.*

---

## 0. The rule that governs every source here

**The sources below are offline, reference-only material. None of them is part of the tracer.
None is a dependency of the plugin, of the modified QEMU, of the build, or of a trace run. Nothing
the tracer records is derived from any of them, and nothing the tracer does at trace time consults
any of them** (maintainer, 2026-11-04; 01 §3.1, §3.11). They are run after a trace exists, over the
bytes the trace recorded, by programs under `tools/` and `validator/` that never run in-process.
A proposal that would make the tracer or its build depend on one of them is refused on this rule.

The tracer's own build gates (04 §3.2, §2.1) are internal: they check the tracer against itself
(every decode site has its rows; every stated word has a vocabulary row). They consult nothing
external.

## 1. The six sources

Each is fallible. Together they are the indicator of what a program's trace must contain —
templates, correct path and wrong path. When sources conflict with each other or with the trace,
**realism, correctness and accuracy decide**, from the architecture's own definition of the
instruction (02 §1.1), and the adjudication is written down: in `lessons.md` for a golden defect, in
the referee's workaround table for a Capstone or LLVM defect, in the validator's cell for a PIN,
Spike or gem5 normalisation.

| Source | Scope | What it vouches for | Where it is wrong or silent |
| --- | --- | --- | --- |
| **LLVM** (MC layer: instruction descriptions, implicit uses and defs, `mayLoad`/`mayStore`, operand classes) | all four ISAs | templates: the architectural operand set per instruction — the full `src`/`dst`, implicit registers, both operands of a conditional move, zero registers — the opcode class, the branch flavour | models what a compiler needs; a few system registers and ISA-specific implicit operands are missing or folded |
| **Capstone** (Python bindings, in `cst_referee.py`) | all four ISAs | templates: `regs_read`/`regs_write`, operand access, memory operands, branch classification; a second decoder beside LLVM | per-ISA decode defects, recorded one by one in the referee's workaround table; no runtime state |
| **PIN** | x86-64 user mode | correct path: the retired instruction stream, memory addresses and sizes, register values after each instruction, branch outcomes | x86 only; its REP accounting is normalised to 02 §1.4 before comparison |
| **Spike** | RISC-V | correct path: the committed instruction stream with register writes, memory accesses and CSR reads | RISC-V only; no wrong path |
| **gem5** | x86, Arm, RISC-V, MIPS | correct path on all four; **the only arbiter of wrong-path content** (01 §3.11): which value a wrong-path instruction computes, instruction by instruction; the micro-op view of what a real out-of-order core reads and writes | its speculation depth and squash points differ from a fixed `wpdepth` walk, so it is never compared on the wrong-path instruction *stream*, only on the content of instructions both executed |
| **The golden tracer** (`champsim-trace`) | everything | a flawed reference for the whole shape: templates, entries, wrong paths, context records, options | its defects are enumerated in `lessons.md` and are never the reference; a difference from the golden is adjudicated on correctness, never resolved toward the golden |

## 2. The template checklist

Applied by the referee to every template, from the architecture's definition (02 §1.1):

- the operand set is the full possible set: a conditional move lists both sources and its
  destination; `x0`/`$zero`/`xzr` reads and writes are present; a folded idiom (`xor r, r`) still
  reads its operands; nothing is dropped without an architectural reason;
- a system register is a source exactly when the architecture lets software write it at any time;
  the per-target implicit-operand table records that decision per register with its reason, and
  the referee checks the table's decisions, not only the templates;
- widths and extents are the architecture's;
- the kind and flags match 02 §2's table; the return flag follows the architected hint, never a
  mnemonic alias;
- the dependency map's positions are the most the instruction may perform; the dep bits agree with
  LLVM's and Capstone's operand roles where they state them.

These are examples of the rule, not its extent: the check is whether the template says what the
architecture says the instruction does.

## 3. How each stage is checked

**The discipline (maintainer, 2026-11-04).** Every milestone closes with a comparison against every
source that covers its content; it is not a one-time acceptance at the end. What is implemented
must **match** the sources, or differ only by a correct choice the tracer makes that the source does
not — and each such difference is written down once (the adjudication list below) and then expected,
so a run passes when every difference is a recorded choice and fails on any other. The sources all
produce instruction traces, so the comparison is 1-to-1 on equivalent content: `cst_compare.py`
aligns the two streams instruction by instruction (by PC and order within a thread) and reports
every field that disagrees — opcode class, operand sets, access addresses and sizes, values where
both carry them, branch direction and target, and for gem5 the wrong-path values of instructions
both executed. Against the golden the wires are nearly identical, so the comparison is direct;
PIN, Spike and gem5 need their own setup (a reader per source's trace format, the same binary and
inputs, the pins of 01 §3.9), after which the comparison is as direct. That setup is part of M7 and
is in place before the milestone that first needs each source.

**Who checks.** The comparison at a milestone's close is run by an agent other than the one that
implemented the milestone, pointed at Layers 1–4, this document and `lessons.md`, and its report is
what closes the milestone (04 §0.3). Its findings are answered in one iteration; a milestone that
does not close after the checker's second run goes to the orchestrator to resolve, never back to
the pair (04 §0.3).

**Recorded correct choices** (the differences a comparison expects; each cites its ruling): the
full architectural operand set where a source lists only the operands used (02 §1.1); one entry per
`REP`/MOPS iteration where a source reports the instruction once (02 §1.4); a conditional trap as a
block terminator (02 §2); exception return as its own kind (02 §2); the return flag from the
architected hint (02 §2); wrong-path shape fixed by `wpdepth` where gem5 speculates by its own
machine (01 §3.11); and every golden defect of `lessons.md` §1. A difference not on this list is a
defect in the tracer until shown otherwise and recorded here.

| Stage (04 §7) | Internal checks | Offline sources |
| --- | --- | --- |
| M0 base, skeleton | `git diff` to the base shows only the design docs, the tracer docs, the PDFs and the skeleton; option refusals; `vocab_check.py` and `sites_check.py` fail on a planted gap | — |
| M1 templates | every reachable instruction has a word and an operand row; `cst_decode` round trip; `cst_audit` 100 % | LLVM and Capstone through the referee on each ISA's corpus (§2); the golden's templates for the same corpus as a flawed reference |
| M2 correct path | validator cells: attribution, memop counts, branch outcome consistency, REP/MOPS one entry per iteration, metaflags, multi-thread isolation, SMC revisions, determinism (two seeded runs byte-identical) | PIN (x86), Spike (RISC-V), gem5 (all four) on the same binaries: instruction stream, addresses, values, outcomes; the golden |
| M3 system mode | marked process traced whole; fault continuation ranges; thread ids stable across `clone`/`exec`/signals; `interrupts=0` excludes handlers; the PAN read; `SYSTEM` uniform per template | gem5 full-system where it boots the guest; the golden |
| M4 wrong path | chain stops only by budget or fetch fault (every counter for a former host stop reads 0); `wp=0` and `wp=1` correct paths identical; `wpdepth` changes nothing on the correct path; timer agreement (the guest's clock reads before and after a dense-excursion region agree with `wp=0` within the measured shift; no lost tick) | gem5 on wrong-path **content**; the wrong-path **shape** against 02 §6 only; the golden as a flawed reference |
| M5 windows, closes, static templates, devio | SimPoint region identity; every close reason produced and read back; `static_templates=1` leaves the body byte-identical; devio owners exact or absent | the golden |
| M6 performance | 20M instructions in a few minutes per ISA, run and close separately; the memory-limit cell | — |
| M7 tools | each tool's check fails on a planted defect before it passes | the referee is itself a tool here; its Capstone and LLVM workarounds are its own table |

## 4. Where the comparison harnesses live

`tools/cst_referee.py` (LLVM and Capstone over recorded bytes), `tools/cst_compare.py --against
pin|spike|gem5|golden` (one comparison harness with a reader per source: correct path and
wrong-path content from each tool's own trace format; templates, entries and chains against a
`champsim-trace` trace of the same corpus), and the validator's cells.
All run under Slurm as CLAUDE.md requires, after the trace exists, and none is reachable from the
plugin, the emulator or the build.
