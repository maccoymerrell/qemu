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

`tools/cst_referee.py` (LLVM and Capstone over recorded bytes), `tools/compare_pin.py`,
`tools/compare_spike.py`, `tools/compare_gem5.py` (correct-path and wrong-path-content
comparisons from each tool's own trace format), `tools/compare_golden.py` (template, entry and
chain comparison against a `champsim-trace` trace of the same corpus), and the validator's cells.
All run under Slurm as CLAUDE.md requires, after the trace exists, and none is reachable from the
plugin, the emulator or the build.
