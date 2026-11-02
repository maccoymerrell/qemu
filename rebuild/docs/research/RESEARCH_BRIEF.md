# Research brief for Layer 2 of the ChampSim Tracer rebuild (common to every area)

## Before anything else
1. Tree check, and STOP and report if it is wrong:
   `cd /mnt/md0/QEMU/qemu && test -d contrib/plugins/champsim_tracer && git rev-parse --abbrev-ref HEAD`
   must print `tracer-rebuild`. The existing tracer's history is on branch `champsim-trace`
   (`git log champsim-trace ...`).
2. Read `/mnt/md0/QEMU/cst_runs/scratch/l2/L2_DIRECTIONS.md` in full, the section "What Layer 2 IS"
   above all. Its order of design is binding on your research.
3. Read `/mnt/md0/QEMU/qemu/rebuild/docs/01_intent.md` in full. Its §4a lists DEAD rulings. Never use
   them. In particular, the existing tracer's output is not a spec, and matching its bytes is never a
   goal.

## What you are doing
You are researching ONE area so that a designer can design that area **from reality and the
intent**, and then account for the evidence. You are **not** describing the existing tracer for
someone to edit. A report organised around the existing tracer's mechanisms is a failed report. The
existing tracer appears in your report only as evidence: of what capabilities exist, of lessons
learned, of failures, and of what QEMU can and cannot provide.

## Answer these, in this order, for your area
1. **REALITY.** What physically happens in a real processor or system here? Be concrete, and go per
   ISA (x86_64, aarch64, riscv64, mipsel) where the ISAs differ. QEMU's target code is a model of the
   architecture and may be read as one.
2. **INTENT.** Which facts does Layer 1 require recorded here, and for whom? Cite the § numbers.
3. **CORRECTNESS and ACCURACY.** What makes a recorded fact right here, and what makes it wrong? Wrong
   includes: the wrong fact, the wrong moment, the wrong extent, fabricated, guessed, stale, or lost.
   Name the hard cases explicitly.
4. **THE INSTRUMENT.** What does QEMU know about this area, and at which moment? The moments are:
   translation, during an instruction's execution, at its retirement, at a TB exit, in runtime code
   outside TCG (helpers, the cpu loop, syscall emulation, exception entry), and at events. What does
   QEMU expose today, and what does it not expose? Wherever QEMU fails to expose a fact at the moment
   reality produces it, name that precisely with file:line.
5. **EVIDENCE.** Give the evidence in three parts:
   - **Lessons:** hard truths learned the hard way, with the WHY from commit messages or maintainer
     rulings.
   - **Failures:** golden bugs and previous-rebuild corrections. Give each one's status in the golden
     tree: fixed at a named sha (verify it), or not fixed.
   - **Capabilities:** what the existing tracer offers in this area that the design must account for.
     For each, say what it is, why it exists, and give a receipt.
6. **UNNECESSARY COMPLEXITY.** Identify machinery in the existing tracer in this area whose only job is
   to compensate for other machinery or for a gap in the instrument. Give receipts, so the designer
   knows what NOT to carry.

You may state constraints the design must satisfy. Do **not** propose the design's block structure.

## Sources
- Authoritative docs: `/mnt/md0/QEMU/qemu/contrib/plugins/champsim_tracer/docs/*.rst`.
- Existing tracer source: `/mnt/md0/QEMU/qemu/contrib/plugins/champsim_tracer/`. This is the planning
  phase, so reading it to ground facts is allowed.
- Golden history: `git log champsim-trace`, `git show <sha>`.
- QEMU base source: `accel/tcg/`, `tcg/`, `target/*/`, `linux-user/`, `system/`, `plugins/`,
  `include/qemu/qemu-plugin.h`, `include/exec/insn-dataflow.h`.
- Archived task ledger: `/mnt/md0/QEMU/qemu/rebuild/docs/_ledger_archive_2026-11-01.md`.
- Archived session memory, which carries the previous rebuild's findings and maintainer rulings:
  `/mnt/md0/QEMU/cst_runs/scratch/l2/memory_archive/memory/*.md`.
- The maintainer's verbatim recent directions: `/mnt/md0/QEMU/cst_runs/scratch/l2/maintainer_directions_verbatim.md`.

## Rules
- Every claim needs a receipt you actually opened: file:line, a sha with its subject, a doc section,
  a ledger row, or a memory-archive file. Quote maintainer rulings verbatim. Mark a superseded ruling
  as superseded.
- Write ONLY to your dossier path under `/mnt/md0/QEMU/cst_runs/scratch/l2/dossiers/`. Never write to
  /tmp. Do not edit any repository file. Do not run qemu or builds. For Python, use
  `/home/maccoy-merrell/anaconda3/bin/python -I`.
- Return the dossier path and a summary of at most 300 words.
