# R3 — The fetch stream as basic blocks, and the dictionary of them

Research dossier for Layer 2. Written 2026-11-02T03:26:54Z (read from `date -u`).
Tree check passed: `/mnt/md0/QEMU/qemu`, branch `tracer-rebuild` (HEAD 9cd28c88b2), plugin dir present.
Golden = `champsim-trace` tip 47e954b18e. `git diff champsim-trace HEAD` over the plugin sources, docs,
`accel/`, `include/`, `plugins/` and `target/` is empty, so every golden file:line below was read in the
working tree and holds for the golden tip.

Order follows RESEARCH_BRIEF.md: reality, intent, correctness/accuracy, instrument, evidence, unnecessary
complexity. The golden tracer appears only as evidence. Where this dossier states a constraint the design
must satisfy, it is marked **CONSTRAINT**. It does not propose a block structure.

---

## 1. REALITY

### 1.1 What a frontend fetches

- A frontend fetches a **run of instructions from a redirect target (a branch target, an exception vector,
  an exception-return target, or a resume point) up to and including the next control transfer**. That
  run is a true basic block. Fetch is by **virtual address** through the instruction-side MMU. It reads the
  bytes that are in memory at that moment. The I-cache and BTB are indexed by VA, so the frontend's own
  notion of "the same code" is *these bytes at this VA*.
- A run is closed by the **instruction that redirects fetch**, not by anything structural about the code
  layout. Page boundaries, cache-line boundaries and fetch-width boundaries do **not** end a basic block.
  They are fetch-bandwidth facts inside one block.
- **The same static run executes many times.** Loops re-fetch the same bytes at the same VA. That is why a
  dictionary of runs plus one record per dynamic invocation is the natural shape of a fetch-stream trace.
- **A branch into the middle of a run already seen starts a new run.** The fetch stream does not split the
  earlier run at the new entry point. Hardware has no CFG. Two runs that share a suffix are two distinct
  fetch runs: `[a1..a5, br]` entered at a1, and `[a3..a5, br]` entered at a3.

### 1.2 Per ISA: what ends a run

| ISA | Width | Run-ending instructions | Special cases |
|---|---|---|---|
| x86_64 | 1–15 B, variable | jcc, jmp, call, ret, loop/jcxz, int/int3/syscall/sysenter/iret, far transfers, ud0/1/2 (always raise) | No delay slots. INTO/BOUND are *conditional* traps: a compare that may except, not a branch (5bf597d751). REP string ops are interruptible per iteration. The maintainer ruled that they are treated as branches: each iteration is its own 1-insn block (rulings 2026-10-28 #16 and the "design invariant", memory `project_rulings_2026_10_28.md`). An instruction can straddle a page. |
| aarch64 | 4 B fixed | b, bl, br, blr, ret(aa/ab), b.cond, cbz/cbnz, tbz/tbnz, svc/hvc/smc, eret, brk, udf | No delay slots. No conditional traps (5bf597d751). FEAT_MOPS prologue/main/epilogue are each "a loop" and are treated like REP (ruling 16, e1c3e4a238). |
| riscv64 | 2/4 B (C ext.) | jal, jalr, beq/bne/blt/bge(u), the c.j/c.jr/c.jalr/c.beqz/c.bnez forms, ecall/ebreak, mret/sret, unimp | No delay slots and no conditional traps. A 4-byte instruction can straddle a page. |
| mipsel | 4 B (MIPS32; 16-bit microMIPS/MIPS16 modes on some models) | branches/jumps **plus their delay slot**: the run ends *after* the slot. syscall/break end on the instruction itself. eret/deret have **no** delay slot. | **Branch-likely** (beql, bnel, blezl, bc1tl, ...): when *not taken*, the delay slot is **nullified**. The run is `[.., beql]` and fetch resumes at slot+4. T-family conditional traps (teq/tne/tge/...) are compares, not branches (5bf597d751). Release 6 is out of scope (01 §3.6). |

### 1.3 Things that cut a run short, and how a real machine sees them

- **Synchronous fault mid-run** (page fault, TLB refill, illegal instruction, FP-unusable): the instructions
  before the fault retired. The faulting instruction did not. The handler runs. The run then *resumes* at
  the faulting instruction (or after it, for a trap-type exception), and completes the same static block.
- **Asynchronous interrupt**: real hardware takes it at **any** instruction boundary. That includes the
  middle of a basic block.
- **End of tracing**: the trace stops wherever the stopping condition lands. A stop inside a block leaves a
  retired prefix.
- **Wrong path**: the frontend fetches down the mispredicted direction until it is squashed. For the trace,
  that means until the `wpdepth` budget or a real fetch stop (01 §3.5; maintainer 2026-11-01T21:43:46Z,
  three stops only). A wrong-path run cut by the budget is a *fetched prefix* of a static block.

### 1.4 Code that changes, and code that is shared

- **Self-modifying / JIT / patched code** (x86 kernel alternatives and static keys, inline-cache patching,
  JIT re-emission): the bytes at a VA change. The next fetch sees the new bytes. A rewrite can keep the
  instruction boundaries, move them, or change the instruction count.
- **One VA, different code**: different address spaces (static binaries all load at 0x400000), or the same
  address space after `exec()`, or demand paging bringing in a different page. The frontend has no notion of
  "same block" beyond the bytes it fetches at that VA in the current translation context.
- **One VA, same code, many address spaces**: shared libraries, and the kernel under KPTI-off (01 §3.6).
  The fetched runs are byte-identical.

---

## 2. INTENT (Layer 1 receipts)

- **01 §3.2** is the governing section. It requires:
  - a deduplicated dictionary of **true basic blocks** ("branch target → next branch"), each carrying the
    static shape: PC sequence, generic opcode, branch type, src/dst register IDs, immediate, raw bytes;
  - plus a discardable run-aggregated profile block;
  - one body record per dynamic invocation, keyed to a template;
  - identity = `template_id`, **never** `start_pc`;
  - SMC mints a new revision at the same address;
  - "a million-iteration loop is one template".
- **01 §0 purpose**: opcode, registers, memops and dependencies, per instruction, on CP and WP. The template
  is where the static per-instruction facts live, so the dictionary carries the purpose's static half.
- **01 §3.3**: REP/MOPS are rendered one access per body entry on a synthetic 1-insn self-loop. That makes
  the self-loop a dictionary member.
- **01 §3.5**: every wrong-path block is a block of the same kind. The wrong path is a *fetch* phenomenon.
- **01 §3.6**: content-at-vaddr is the only identity, and no ASID/root/pid is stored or compared as an
  identity. Fault-interrupted blocks emit the prefix and then a continuation **of the same template**, each
  declaring the range it is complete for. The wrong path crosses the privilege boundary.
- **01 §3.7**: each SimPoint `.cst` is stand-alone, with its own templates dictionary.
- **01 §3.12**: dictionary size and decode cost are acceptance axes.
- **01 §4.6 / §4.7**: no information loss, and nothing fabricated.
- **Maintainer, verbatim** (2026-11-01T21:33:31Z): "The golden should be including first-seen templates on
  the wrong-path as well."
- **Minting ruling** (2026-10-16, memory `feedback_windowed_sysmode_and_minting.md` §2, verbatim): "any
  code, executed on WP or CP, must have a minted template to reference. A template that only appears on
  wrong-path, or a template that only appears on correct-path, should be included. There are also minting
  modes that mints templates on the other side of nested wrong-path branches which will mint templates
  that NEVER execute on either side, yet are included so that consumers can use techniques like
  trace-inferred wrong-path to simulate fetch and decode for instructions we never observed executing.
  There is no rule that claims templates must meet some requirement to be minted, that is an invented
  requirement. By nature, templates mirror true basic blocks, so are observed statically or the subject of
  SMC (which should be sufficiently rare in real workloads to the point where minting new templates for
  said blocks is acceptable)."
- **No features dropped** (same file §3, verbatim): "We had that feature. The fact that it has been dropped
  means you have failed. No features should have been dropped."
- Consumers: ChampSim-style frontends (decode/BTB/I-cache from template bytes and PCs), the
  trace-inferred-WP consumer (`static_templates`), PGO-style sizing (the profile block), and the offline
  tools (`cst_decode`, `cst_audit`, `cst_visualize`; 01 §3.11).

---

## 3. CORRECTNESS and ACCURACY

### 3.1 What a template is

A template is right when it is **the static content of one fetch run as it existed at that VA when it was
fetched**: the PCs, sizes, bytes and decoded facts, from the entry PC through the run-ending instruction
(and its delay slot on MIPS). It is wrong when any of the following holds:

- it carries bytes that were not in memory at that VA when the referencing invocation fetched them (stale
  SMC state, another address space's code, placeholder bytes);
- it carries an extent the code does not have (cut at a TB boundary, or extended past the run-ending
  instruction);
- two invocations of *different content* share it;
- it was fabricated: never fetched, never translated, never statically decoded.

### 3.2 What an invocation record is

An invocation is right when it names the template whose content it executed and declares **exactly the
extent that ran and was fully observed**. format.rst §4.2a, lines 1607–1633, already states this contract:
`bb_stop` counts fully observed instructions, and a record must never sit outside its range.

### 3.3 "The same block": the identity question

- **Reality's answer is content at VA**: equal start VA plus byte-identical fetched content over the run
  means the same block, whatever the address space. 01 §3.6 forbids ASID/root/pid as identity.
  **CONSTRAINT:** dedup identity is a function of `(start VA, content)` — PCs, sizes, bytes — plus whatever
  translation context changes the *decoded meaning* of identical bytes (see the next bullet). It is never a
  function of address-space labels. The `(thread_id, asid)` label belongs to the body record, not to the
  template.
- **Same bytes, different meaning.** Some contexts decode identical bytes differently:
  - x86 code-segment mode (16/32/64-bit; `cs_base`/`flags` in the TB key);
  - MIPS16/microMIPS vs MIPS32 ISA mode;
  - privilege-dependent decode (an instruction that is UD at user privilege);
  - MIPS delay-slot state: the same instruction at the same VA translated as a delay slot vs not. Ledger
    #502 (pending): "12 mips identities state a source on first translation, nothing later (delay-slot
    hflag hypothesis)".

  QEMU keys TBs by `(pc, cs_base, flags, cflags)` (architecture.rst:411–413), so QEMU already separates
  them. **CONSTRAINT:** if the decoded facts differ, the templates differ. Byte equality alone is not
  sufficient when the decoded facts differ.
- **Kernel code shared across processes (KPTI-off)** is the same content at the same VA. Under content
  identity it is one template with no special bucket. The golden needed a kernel sentinel bucket plus a VA
  classifier plus a WP domain-switch terminate to get there (§6).

### 3.4 Hard cases

| Case | Reality | Right record | How it goes wrong |
|---|---|---|---|
| **Branch into the middle of a known block** | a new fetch run starting at X | a distinct template starting at X (suffix duplicated in the dictionary) | splitting the earlier template at X (a CFG notion, not a fetch notion); or emitting the long template with a range starting at X (the format forbids a skipped prefix: format.rst:1688–1691) |
| **Block entered, not finished: fault, then resume** | prefix retired, handler, resumed suffix | the **same template**, prefix range `[0,k)`, then handler entries, then `[k,n)` (format.rst:1670–1691; 01 §3.6) | minting a shorter template for the prefix; dropping the prefix (91179166b0); merging out of order (fixed by the 08bf21bb52 epoch) |
| **Entered, not finished, never resumed** (end of tracing, a migration departure, a thread death) | a retired prefix of a static block | the whole static template with a range `[0,k)`, **if the whole block's content is known** | publishing the translated length (32863f0430: "8021 emitted, 8018 executed"); dropping the chain (c89f64c35e: 438–1287 chains per cell lost); minting a new short template (golden `partial_bb_map_`, which contradicts format.rst:248–252) |
| **Tail never fetched** (a block straddling a page whose next page was never fetched, or was unmapped) | only the prefix's bytes are known | the format's one sanctioned extra template: "a block whose TAIL WAS NEVER TRANSLATED ... what was translated is a template in its own right" (format.rst:252–256). **CONSTRAINT:** this must be distinguishable from a complete block. The honest extent claim is "content known through instruction k; no run-ending instruction observed". | claiming it is a complete true BB |
| **A/B/A code patching** | three fetch epochs; the content at VA is A, then B, then A | two templates (A, B); the third epoch reuses A's id. The golden does this with a content signature (architecture.rst:2494–2497) | minting four ids; keeping stale A while B executes (pre-ea7a3b3f5e); reusing a stale chain across an x86-alternatives patch (04f93d4926: "jmp" templates serialised for sites really executing `ret`) |
| **SMC first seen on the wrong path** | WP fetched the current bytes, and those may be newer than the CP template's | the WP record names a template carrying the bytes WP fetched | golden: "a wrong-path/spec translation never versions" (bb_template_cache.cc:994–1002), so the WP entry is attributed the CP template's older bytes. **Suspected golden defect, from reading the code; unverified on the wire.** |
| **First CP confirmation of a WP-seeded block whose bytes differ** | CP executes the bytes now in memory | a template with those bytes | golden returns the WP-seeded template unchanged ("its stored bytes were never authoritative", bb_template_cache.cc:995–1001), so CP names bytes it did not execute. **Suspected golden defect, from reading the code; unverified.** |
| **MIPS teq family mid-block** | a compare that may except; the run continues through it | no block boundary | golden bug 5bf597d751: "188,726 blocks typed syscall in a workload that makes no syscalls ... On the wrong path ... a further 11.6M single-instruction blocks" |
| **MIPS branch + delay slot split by a page boundary** | one run: branch, then slot | one template including the slot | sealing at the branch without its slot (aa2d63102d); welding an eret's return target in as its "slot" (champsim_tracer.cc:10144–10152) |
| **MIPS branch-likely, not taken** | slot nullified; fetch resumes at slot+4 | the executed extent excludes the slot | QEMU emits the not-taken exit at the *start of the slot's translation*, after `plugin_gen_insn_start` (target/mips/tcg/translate.c:15892–15899 vs accel/tcg/translator.c:422–431). The slot's pre-insn plugin ops are therefore emitted ahead of the nullifying exit. No code in the plugin mentions branch-likely (grep `likely\|beql\|nullif` = 0 hits outside docs). **Open question: on reading, the nullified slot may be published as executed. Unverified; needs a must-fire cell.** |
| **Page-boundary split** (non-delay ISAs) | one run | one template | treating the TB end as a block end (the class of bug that `feedback_tbs_are_not_bbs.md` names) |
| **REP / MOPS** | interruptible; each iteration is a re-fetch of the same instruction (ruling) | the entering block ends AT the REP; each later iteration is one entry of the 1-insn block `[REP]` at its own PC (architecture.rst:2509–2524; the 2026-10-28 design invariant: "NEVER the same PC more than once inside a block, NEVER a block whose length varies with the iteration count") | collapsing iterations (the WP loop dedup golden bug, §5.2 G1); a monolithic MOPS on WP (e1c3e4a238) |
| **Blocks first seen on the wrong path** | real fetched code | minted into the same dictionary (maintainer 21:33:31Z) | a "publish-only"/"CP-only" minting rule (rebuild F17 51f1592551 — not in golden, flagged by the 2026-10-16 ruling); WP-only kernel duplicates per process (5f643f0915: 33,122) |
| **WP block cut by the budget** | the frontend fetched a prefix of the static block | the static template (if known) with the entry's range clamped to what was fetched | executing past the budget to learn the extent (golden: the walk "Loop[s] until the depth budget is exhausted *and* the in-flight BB is empty", architecture.rst:1380). This produced the nop-slide runaway: 512-insn giant templates, 23 GB (memory `project_heap_runaway_solved.md`). |
| **WP into a zeroed or data page that is present and executable** | the frontend decodes whatever is there (maintainer 21:43:46Z, 22:07:02Z) | ordinary templates of what was fetched, bounded by the budget | the golden's 2048-insn "nop-slide" drop (wp.cc:1885–1891) discards fetched content; templates of placeholder bytes for no-RAM fetches (F16: 60.8% of the x86 wp16 dictionary, 3.04 M templates; 9b55be35aa, **not in golden**) |
| **Never-executed coverage** (`static_templates`) | not fetched on either path; statically decodable | a dictionary-only template of the real bytes, decoded by QEMU's own decoder (`qemu_plugin_translate_at`) | decoding with a second decoder (the history up to b32609d2fd/9936716463); translating in the wrong mode (qemu-plugin.h:2269–2271: "The translation CONTEXT is the current vCPU state ... wrong for a target in another mode") |

### 3.5 Extent claims that are honest

- A **template** claims static extent only. **CONSTRAINT:** its last instruction is the run-ending
  instruction (plus slot), or else the template says explicitly why not (tail never translated; a bound
  reached). Today the format has no flag for "not branch-terminated". `fall_through_pc = 0 if last insn
  isn't a branch` (format.rst:503–507) is the only hint.
- An **entry** claims executed extent through `[bb_start, bb_stop)`. Nothing else is needed for cut-short
  executions. The golden runs two mechanisms for this one fact: ranges, and extent-keyed partial
  templates (§6).
- **The profile's `exec_cp`/`exec_wp` count entries, not invocations.** `profile_accumulate` runs once per
  BodyEntry (champsim_tracer_output.cc:4133–4142, 4216, 4231). A fault-split invocation therefore counts
  2, and each REP iteration counts 1. **CONSTRAINT:** state which one the field counts.

### 3.6 Moment

Template content belongs to the **fetch** moment. Its executed extent belongs to the **retirement**
moment. Its terminal outcome belongs to **exit** (branch-area research). If the content snapshot is
taken at a later moment (re-translation, or a later fetch), the result is a stale or future template.

---

## 4. THE INSTRUMENT (QEMU)

### 4.1 How a TB differs from a true BB, per target

A TB is QEMU's translation unit. It is keyed `(pc, cs_base, flags, cflags)`, and sibling translations of
one PC coexist (architecture.rst:411–413, 2720–2737). It ends for these reasons.

**Generic (accel/tcg):**
- **Instruction cap.** At most 512 instructions (`CF_COUNT_MASK`, include/exec/translation-block.h:72;
  translate-all.c:331–335). The op buffer can also fill (translator.c:511).
- **Code too large.** A TB whose host code is too large is retried with `max_insns /= 2`
  (translate-all.c:466–477). TB shape therefore depends on host code size. Ledger #508 (pending):
  "entry counts depend on tb_flush placement, and flush placement depends on non-reproducible host code
  size".
- **MMIO or no-RAM code.**
  - First page is MMIO or has no RAM: a one-instruction TB (translate-all.c:326–329).
  - Second page is MMIO: the current instruction must be final (translator.c:667–671).
- **icount budget.** It ends TBs at counts set in cflags.
- **Interrupts are checked only at TB entry** (`exitreq_label`, translator.c:116–121). An async interrupt
  therefore lands on a **TB** boundary. That is a true-BB boundary only when the TB boundary happens to be
  one. format.rst:1776–1777 ("An asynchronous interrupt lands on a basic-block boundary, so the block it
  follows is a whole one") is wrong on both counts: real hardware takes interrupts at any instruction, and
  QEMU takes them at TB entries, which include page splits and artificial cuts. architecture.rst:463–466
  itself describes "an async window swallows the rest of a true BB".
- **Never-split marker sequences.** A registered marker sequence is kept whole: it extends through a clean
  stop or retreats before the sequence (translator.c:169–354, 471–542). This is the one place the
  translator bends TB formation for the tracer.

**x86_64 (target/i386/tcg/translate.c):**
- The TB ends at a page boundary (5396–5398).
- Any instruction after the first that would cross into the next page is rewound, and the TB ends before
  it (advance_pc 2085–2101; siglongjmp case 2 at 5362–5375). **A page-straddling instruction therefore
  always begins a TB.**
- TF / interrupt shadow ends the TB after one instruction (5385–5395).
- Many system instructions call `gen_eob`.
- **REP always ends its TB.** `do_gen_rep` finishes with `gen_jmp_rel_csize(s, 0, 1)` at @done (1896),
  and the re-enter path jumps to itself (1863). Under `CF_SINGLE_STEP`/icount it translates one iteration
  (`can_loop`, 1680–1683).

**aarch64 (target/arm/tcg/translate-a64.c):**
- `max_insns` is bounded to the instructions left on the page (11293–11299), so **every page boundary
  splits a TB**.
- MSR/hflag-changing instructions use `DISAS_TOO_MANY` (e.g. 2500–2513).
- Under a plugin, FEAT_MOPS ends the TB (`gen_mops_plugin_tb_end`, 5211–5218).
- Architectural single-step bounds the TB to 1 instruction (11296–11298).

**riscv64 (target/riscv/translate.c):**
- Only the first instruction may cross a page. A next instruction that would cross ends the TB
  (1640–1656).
- The trigger module (`itrigger`) ends the TB.
- CSR writes and `fence.i` end the TB.

**mipsel (target/mips/tcg/translate.c):**
- The TB ends at a page boundary **unless `CF_SINGLE_STEP`** (16125–16128).
- Under `CF_SINGLE_STEP` with a branch pending, `max_insns = 2` (15986–15995).
- A branch on a page's last word therefore puts its delay slot in the next TB.
- CP0/interrupt-mask writes use `DISAS_STOP` (16135–16145).
- The delay-slot state is the hflags `BMASK`/`BDS16`/`BDS32`/`FBNSLOT` (16053–16071).

**The two disagreements:**
- **TB shorter than the true BB** (a page split, an artificial end, MMIO, the budget, halving, an MSR end).
  This is pervasive on all 4 ISAs.
- **TB containing more than one true BB** (an instruction the tracer calls a run-ender that QEMU translates
  past). After 5bf597d751 reclassified the MIPS T-family, the golden's own validator pins that **MIPS has
  none** (73ae0ea81b; validator `_full.py:171`). The validator says x86 REP and aarch64 MOPS still exercise
  the path. But on reading, both *end* their TB: i386 translate.c:1896, and translate-a64.c:5211–5218
  under a plugin. **No live producer of a mid-TB split was found on any of the four ISAs.** That needs to
  be confirmed with a counter, since the splitter has none.

**Wrong-path TBs are not CP TBs.** `cpu_plugin_exec_tb` adds `CF_NO_GOTO_TB|CF_NO_GOTO_PTR|CF_SINGLE_STEP`
and, under spec, `CF_FORCE_SLOW` (accel/tcg/cpu-exec.c:880–886). On MIPS, `CF_SINGLE_STEP` disables the
page-end check (translate.c:16125–16128), so **WP TBs cross pages where CP TBs do not**. This was filed as
F5 ("mipsel WP TBs cross pages via CF_SINGLE_STEP overload", memory `project_champsim_rebuild.md`). It was
fixed only on the discarded branch by 7c9f44eb03 (`CF_SINGLE_ITER`); `git merge-base --is-ancestor` says it
is NOT in golden.

### 4.2 What QEMU exposes to locate true block boundaries, and when

| Fact | Moment | Exposure | Receipt |
|---|---|---|---|
| Per-insn VA, size, bytes | translation only | `qemu_plugin_insn_vaddr/size/data` | champsim_tracer.cc:11046–11053 |
| Branch class | translation only, (tb, idx) keyed | the translator-stated generic word, read through the vocabulary: `qemu_plugin_insn_decode_word` | qemu-plugin-dataflow.h:370; champsim_tracer.cc:10103–10109 |
| Self-loop (REP/MOPS) unit | translation | `qemu_plugin_insn_dataflow_status(...).self_loop_memops` | qemu-plugin-dataflow.h:494–515; champsim_tracer.cc:10126–10135 |
| Static branch target | translation | `qemu_plugin_insn_branch_target_pc` (the value given to gen_goto_tb; 28 `plugin_gen_record_branch_target` sites per 4004a2c179) | qemu-plugin.h:769–788 |
| Decode rule name | translation | `qemu_plugin_insn_decode_name` | used only to spot the MIPS no-delay-slot returns, champsim_tracer.cc:10175–10189 |
| "No decode rule matched" | translation | `qemu_plugin_insn_undecoded` | qemu-plugin-dataflow.h:373 |
| Translate a block never reached | from an exec callback | `qemu_plugin_translate_at` (API v24; probes `MMU_INST_FETCH` non-faulting, keeps the TB, declines on buffer-full and counts it in `qemu_plugin_decode_only_nobuf`) | qemu-plugin.h:2257–2300; 9936716463 |
| Executed extent of a TB | execution, by inline ops | per-fragment inline stores (`prev_start_pc`, `prev_fall_through`), a per-insn ADD (`insn_started`) registered LAST so a reader sees only completed instructions | champsim_tracer.cc:11365–11374, 11410–11429; 32863f0430 |
| REP iteration accounting | after exec | `qemu_plugin_rep_iterations/complete/pc/reenter/bytes/chunk_boundary` | qemu-plugin.h:2035–2163 |
| Code VA privilege domain | any time | `qemu_plugin_vaddr_is_kernel` (API v11) | qemu-plugin.h:2400–2419; 5f643f0915 |
| Guest memory read by VA | any time | `qemu_plugin_read_memory_vaddr` | qemu-plugin.h:1510–1528 |

### 4.3 What QEMU does NOT expose (gaps, at the moment reality produces the fact)

1. **No per-instruction delay-slot fact.** QEMU knows exactly whether, and how wide, a delay slot is
   (hflags `BDS16`/`BDS32`/`FBNSLOT` and the forbidden slot, target/mips/tcg/translate.c:16053–16071).
   The plugin re-derives it from an ISA-wide property plus a rule-name list
   (champsim_tracer.cc:10175–10190). The code itself calls this "NAMED RESIDUE": the borrow note "has no
   call site on any target at this tip" (10170–10173). That comment is now stale:
   `insn_dataflow_borrow_begin` *is* called at target/mips/tcg/translate.c:16104. Either way, the plugin
   still does not consume it for block boundaries.
2. **No branch-likely nullification fact.** The not-taken exit sits inside the slot's translation
   (translate.c:15892–15899). The plugin cannot tell a nullified slot from an executed one (§3.4).
3. **No TB-end reason.** Nothing tells the plugin whether a translation stopped at a real transfer, a
   page, the budget, MMIO, halving, an hflag change, or a never-split retreat. The discarded champsim-rebuild
   added a "may-transfer exposure STATIC/INDIRECT/COND_NO_TARGET, API v25, no generic TB-end mark —
   dishonest there" (memory `project_champsim_rebuild.md`, "OVERNIGHT LANDINGS"). That is not in golden.
4. **No TB-exit callback.** A TB's executed extent and exit are learned only at the *next* TB's exec
   callback. This is the "deferred to the next translation block" structure the maintainer named
   (L2_DIRECTIONS item 3). The pending-seal slot, the scoreboard inline stores, and the one-late register
   snap (architecture.rst:884–893) all follow from it.
5. **No TB lifetime events.** There is no plugin callback when a TB is invalidated (SMC; QEMU knows,
   accel/tcg/tb-maint.c:1084, 1117) or freed. Only the whole-cache `tb_flush` is visible. So:
   - per-translation plugin data can never be freed per TB (hence "CODE templates are never freed",
     architecture.rst:1292–1299);
   - SMC is noticed only when a re-translation fires and the plugin re-compares bytes
     (architecture.rst:2384–2396).
6. **All per-insn facts are readable only during the translation callback**, keyed (tb, idx)
   (qemu-plugin.h:2262–2268). The plugin therefore copies the full decoded payload of *every translation*
   into its own store at translate time. That is the root of the fragment-template store's size
   (`sizeof(InsnFields)=3272 B` per insn, 85% of heap per massif: `project_heap_runaway_solved.md`).
7. **Translate-on-demand uses the current vCPU context** (qemu-plugin.h:2269–2271). The caller must know
   whether the target is in another mode (x86 CS mode, MIPS ISA mode, privilege).

**CONSTRAINT:** QEMU knows the true-BB extent at **translation** (the run-ending instruction is decoded
there). The tracer does not need to *execute* past the wpdepth budget, or wait for a later TB, to learn
how long a block is. Translation (including translate-on-demand) is enough.

---

## 5. EVIDENCE

### 5.1 Lessons (hard truths, with the WHY)

- **TBs are not BBs** (memory `feedback_tbs_are_not_bbs.md`): "Bugs reasoning at the TB level ... are the
  main bug class in this code. Several fragment-collision bugs (e.g. WP=CP mirror on mipsel) came directly
  from treating a cached TB-template as the source of truth instead of the true-BB."
- **Identity is content, not a label.** b6a76f51cc: "No page-table root, ASID, or process id is ever
  stored or compared as an identity ... the window ordinal keys every internal cache". Before that,
  46bbff4a2a keyed caches by `(asid_root, start_pc)` because "two owned processes routinely map distinct
  code at the same VA". Content-at-vaddr is the ruled survivor (01 §3.6, §4a).
- **Correct-path bytes are ground truth; byte change is not poison.** System mode legitimately reads
  different bytes at one VA across CP translations (demand paging, ASID reuse). Poisoning on that dropped
  whole executed blocks (memory `project_sysmode_poison_smc_leak.md`; architecture.rst:2390–2396).
- **A spec read must not write persistent identity state.** WP reading a mid-refill page "permanently
  poisoned that PC, blocking correct-path tracing forever" (same memory).
- **The extent that ran is a fact of the execution, not of the code.** 41d0761b0c: "'The overlapping
  instructions are byte-identical, so nothing changed' is true about the CODE and says nothing about the
  EXECUTION".
- **Never drop executed instructions; never claim unexecuted ones.** 32863f0430 (close over-claim) and
  c89f64c35e (chain drop: "executed minus emitted (user) 1885 → 3").
- **A block is emitted when execution leaves it, at the extent that ran, in program order**
  (08bf21bb52; format.rst:1709–1716).
- **SMC revision must be shape-agnostic.** ea7a3b3f5e: a rewrite that moved instruction boundaries "silently
  kept the STALE template and only warned".
- **Chain reuse must verify bytes.** 04f93d4926: x86 alternatives rewrote `jmp __x86_return_thunk` to `ret`
  at the same VA with the same instruction count, so "return-address pops riding on 'jmp' templates".
- **Fixed-length blocks are the point.** The REP/MOPS invariant (2026-10-28): each iteration is one entry of
  a 1-insn block, "NEVER a block whose length varies with the iteration count".
- **Single-corpus byte-identity masks block-shape gaps.** GAP 2 surfaced only off the loop-heavy corpus
  (memory `feedback_corpus_breadth_byte_identity.md` / `project_rebuild_writing_program.md` line 88).
  Acceptance needs calls/returns plus self-loop exits.
- **The other-side minting feature exists and must not be dropped** (2026-10-16 §3 above).
- **Delay-slot order is execution order.** The old `[delay, branch]` swap broke a cascade of consumers.
  Positional PCs broke more. "Resolution: dropped the swap entirely" (memory
  `project_delayslot_positional_pcs.md`; 8ea8880799 in golden).

### 5.2 Failures — golden bugs and previous-rebuild corrections, with golden status

Status was verified with `git merge-base --is-ancestor <sha> champsim-trace`, and by reading the golden
tip's code.

| # | Failure | Golden status |
|---|---|---|
| **G1** | **WP loop dedup** (one of the maintainer's named golden bugs). The WP accumulator drops any instruction identical to the accumulator tail (`wp_append_fragment_insns`, champsim_tracer_wp.cc:298–349). The budget then charges "AT LEAST 1 per exec_tb even when every appended insn dedup'd" (wp.cc:1893–1904). Repeated self-loop executions collapse into one instruction with a budget refund. The ruling (memory `project_rebuild_writing_program.md` line 90, 2026-11-01): "the REP/MOPS terminate+refund is VESTIGIAL under the current BB-unrolling ... it must NOT be applied to loops generally ... golden's collapse+refund (incl. mis-scoped to general loops) is an ACCEPTED documented divergence". | **NOT fixed in golden** (code present at 47e954b18e). Not documented anywhere in the golden docs (grep "dedup" in docs finds only the TB-chain index). The same tail-dedup also appears in `get_or_create_bb_template` (cache.cc:1311–1323), `commit_partial_bb` (1463–1475) and `build_canonical_insns` (champsim_tracer.cc:11089–11099). |
| G2 | MIPS T-family typed BRANCH_SYSCALL: degenerate 1-insn blocks (188,726 CP, 11.6 M WP) | Fixed in golden, 5bf597d751 (+ b90bcf8255, 73ae0ea81b pins) |
| G3 | Per-TB "ends in branch" seal broke MIPS page-split delay slots | Fixed in golden, aa2d63102d |
| G4 | Delay-slot swap / positional PCs | Fixed in golden, 8ea8880799 (bf1cf4d522 reverted) |
| G5 | WP fault committed truncated "BBs" into the true-BB cache | Fixed in golden, 1ee37a8498 |
| G6 | Close published the translated length (over-claim) | Fixed in golden, 32863f0430 |
| G7 | EXTENT_ONLY returned another run's length | Fixed in golden, 41d0761b0c |
| G8 | Chain discarded on discontinuity | Fixed in golden, c89f64c35e |
| G9 | Page-split prefix destroyed at the fault fold | Fixed in golden, 91179166b0. The discontinuous arm is still destroyed and counted (`fold_prev_prefix_discontinuous`). |
| G10 | Translation-cut faulting head bounded its continuation (+20 insns lost) | Fixed in golden, 72d5517e85 |
| G11 | Chain reuse across code patching (stale "jmp" templates) | Fixed in golden, 04f93d4926 |
| G12 | SMC rewrite that moved boundaries kept the stale template | Fixed in golden, ea7a3b3f5e (revisions 7503d62587) |
| G13 | WP-only kernel templates duplicated per process (33,122) | "Fixed" in golden by 5f643f0915, using a VA classifier, the shared kernel sentinel, **and a WP privilege-domain-switch terminate**. That terminate contradicts 01 §3.6 ("The wrong path crosses the privilege boundary") and the three-stop rule (21:43:46Z). It compensates for address-space keying (§6). |
| G14 | Spec contamination / CP byte-change false poison dropped executed blocks | Fixed in golden (logic present in `detect_tb_poison`, champsim_tracer.cc:10913–10967; dated by a8feec7995). Memory `project_sysmode_poison_smc_leak.md`. |
| G15 | Cross-context poison keyed by bare VA → permanent 0-block WP | Fixed in golden: a whole-TB content hash (champsim_tracer.cc:10966; memory `project_92_wp_zero_block_bugfix.md`) |
| G16 | Heap runaway: WP wandering minted millions of permanent templates; nop-slide giants 23 GB | Mitigated in golden by 9db30fdeb1/a8feec7995 (2048-insn drop, SPEC reclaim). The drop discards fetched content (§3.4). |
| G17 | Templates of **placeholder bytes** from no-RAM/absent-page instruction fetch (F16: 60.8% of the x86 wp16 dictionary, 3.04 M templates) | **NOT in golden.** 9b55be35aa is on no branch. Its message: "The same branches exist in the original; they are latent there because the original never traces a boot window". Latent in golden. |
| G18 | WP first-fetch "translation-time poison/non-code" gate refuses resident real code (aarch64 golden 7 vs 0; the targets decoded as abort/memcpy prologues) | **NOT fixed in golden.** Superseded by the three-stop ruling (21:43:46Z: poison is not a stop reason). Memory `project_rebuild_writing_program.md` line 92. |
| G19 | MIPS WP TBs cross pages under `CF_SINGLE_STEP` (F5), so WP and CP TB shapes differ | **NOT in golden** (7c9f44eb03 only on `origin/champsim-rebuild`) |
| G20 | Wrong taken-edge criteria (named golden bug): `taken_pc` from the raw immediate / the fall-through | Fixed in golden, 4004a2c179 (WP), 22ffe52bb5 (CP). Branch area, but it lands in the template header. |
| G21 | A page-split rewound block's exit write was attributed to its last instruction | Fixed in golden, c884129eb5 |
| G22 | MOPS template declared 0 accesses; WP did not iterate MOPS | Fixed in golden, e1c3e4a238 (WP REP iteration 1: 6217ac7b98) |
| G23 | Suspected: a spec translation never versions, and the first CP confirmation of a WP seed is not versioned (bb_template_cache.cc:994–1002) → an entry may name bytes it did not fetch | **Open, unverified** (found on reading in this research) |
| G24 | Suspected: branch-likely nullified slot published as executed (§3.4) | **Open, unverified** |
| G25 | Entry counts depend on tb_flush placement (host code size) | **Open**, ledger #508 |
| G26 | Per-translation fact variance on MIPS WP retranslation | **Open**, ledger #502 |
| G27 | CP stream depends on WP | **Open**, ledger #513. Template ids are drawn in mint order (`next_template_id_++`, cache.cc:1124), and WP mints interleave. The rebuild needed "481b3aeb4a (defer WP true-BB id draw to golden's mint order)" to match (memory line 84). |

Previous-rebuild corrections relevant here. All of them live on deleted or discarded branches, so none is
in golden:
- **F17 "publish-only minting"** (51f1592551) conflicts with the 2026-10-16 minting ruling. The memory says
  "must be checked against the original's minting modes and narrowed if it forecloses one". It is
  superseded by 21:33:31Z.
- **TB-chain dedup "CP+WP share one template-id set"** (b8712d5db7). Under the old wire-parity rule it was
  needed to match golden. Wire parity is now dead (01 §4a).
- **"Revisable templates"**: "templates must become revisable (facts learned at execution flow back)"
  (memory `project_champsim_rebuild.md`, PLUGIN_PARTITION facts). It names the dependence of block
  boundaries on branch classification: "An all-UNKNOWN stub yields an EMPTY trace".

**Doc contradictions** in the golden doc tree. These must not propagate into the rebuild:
- format.rst:248–252 ("A block whose EXECUTION was cut short does **not** mint a template") vs the code's
  `partial_bb_map_` / `install_own_extent` (bb_template_cache.h:679–703; .cc:1418–1598), seven producers
  (architecture.rst:1156–1170), and the `cut-short block templates minted` stat
  (stats_report.cc:362).
- limitations.rst:113–120 (extent-only "the committed template is kept") vs 41d0761b0c (its own extent is
  installed).
- limitations.rst:988–991: "Capstone decode failures" (Capstone is gone) and "a speculative wander never
  adds a template". The second contradicts the WP-first-seen ruling and the code.
- architecture.rst:2442, limitations.rst:68 and bb_template_cache.h:50–61 say the key is `asid_root` =
  `qemu_plugin_get_addr_space_id()`. The code keys by the **window ordinal** (cache.cc:53–69,
  `cst_cur_window()`).
- architecture.rst:406–410 and champsim_tracer.cc:10063–10086 still give MIPS `teq` as the mid-TB
  terminator example. concepts.rst:316–318 and 5bf597d751 say it is not a branch.
- format.rst:1776–1777: async interrupts on a BB boundary (§4.1).

### 5.3 Capabilities the design must account for (keep or drop with a reason)

| Capability | What / why | Receipt |
|---|---|---|
| Deduplicated true-BB dictionary + per-invocation body | the core of 01 §3.2 | concepts.rst:13–50 |
| `template_id` identity; SMC revisions; A/B/A content-signature reuse; per-PC cap `smc_revisions=N` (default 1024; env `CST_SMC_REVISION_CAP`); stats `smc_revisions_minted`, `smc_revision_reuses`, `smc_overflow_*`, `smc_extent_artifacts` | correctness under patching and JIT; cap = bug detector | architecture.rst:2439–2507; reference.rst:1211–1222; 7503d62587, ea7a3b3f5e |
| WP-first-seen and CP-only templates in one dictionary | ruled | 21:33:31Z; 2026-10-16 ruling |
| `static_templates=0/1`, `static_depth=N` (default 4), `CST_ALT_MINT_BUDGET` (2^20 per segment), counters checks/mints/depth_mints/skips_unmapped/budget_hits/xlat_declined/chain_missing; both modes; hook sites at the WP commit and at the CP seal when the WP fork does not launch; no wire flag | trace-inferred-WP consumers | architecture.rst:1564–1631; champsim_tracer.cc:4004–4326; 54374acde6 (depth knee: "30→79% (mcf) / 36→72% (system) from depth 0 to 4") |
| `qemu_plugin_translate_at` + `qemu_plugin_decode_only_nobuf` | QEMU-decoded never-executed blocks; no second decoder | qemu-plugin.h:2257–2300; 9936716463 |
| Profile block, always on (`CST_FLAG_PROFILE` set unconditionally, output.cc:3531): exec_cp/exec_wp; terminal-branch targets (CP-only indirect pool); per-target taken/not-taken CP/WP; per-insn memops CP/WP, EA range, data-is-address, access-pattern class | PGO sizing; discardable | concepts.rst:121–170; format.rst:567–650 |
| REP/MOPS 1-insn self-loop block (`BRANCH_REP`); 0/0 pre-declared templates valid | 01 §3.3 | architecture.rst:2509–2550; format.rst:577–582; cache.cc:1759–1808 |
| Executed range `[bb_start,bb_stop)`, fault-split continuation of the same template, the licensed REP overlap, `THREAD_END` | 01 §3.6; honest partials | format.rst:1607–1804 |
| Unsealed-at-close accounting (per close, per route; bound "zero ... one per context only where a close stops a thread that has neither") | an honest close | architecture.rst:1143–1243 |
| Per-segment dictionary (cleared at segment switch; template ids reset per segment, 51d3792782) | SimPoint stand-alone (01 §3.7) | architecture.rst:1310–1312, 2637–2648 |
| Same-VA multi-process disambiguation; shared kernel templates under KPTI-off | multi-ASID system mode | 46bbff4a2a; quickstart.rst:955–959 |
| Flush invariance (trace identical with/without `tb_flush`) + must-be-0 `WP chain cut by code-buffer` | determinism | architecture.rst:2611–2635 |
| Per-template `symbol_name` (symbol window trigger); per-insn SYSTEM bit stamped CP-authoritatively | user window mode; 01 §3.6 | champsim_tracer.cc:11261, 11301–11305; cache.cc:1377–1386 |
| Observability: `tb_count` vs `bb_count` / "BB templates created", `cut-short block templates minted`, `extent_only_mints`, `close_walk_*`, `reg_snap_chain_*`, `departure_unsealed_blocks`; env `CST_MEMSTATS`, `CST_LIFE_AUDIT`, `CST_SPEC_FLUSH_BUDGET`, `CST_CHAINDROP_DIAG`, `CST_CHAIN_RESET_TRACE`, `CST_TMPL_CENSUS` | instruments that have caught real bugs | architecture.rst:481–494, 1354–1362; stats_report.cc:362–364; 91179166b0, c89f64c35e, 5f643f0915 |
| Never-split marker sequences in the translator | the marker arrives whole in one TB | translator.c:169–354; b6a76f51cc |

---

## 6. UNNECESSARY COMPLEXITY (what grew, why, and what it compensates for)

All of the following exist in golden. For each, the thing it compensates for is named.

1. **The fragment layer: `split_tb_into_fragments`, `TbTerminus` {COMPLETE, BARE_BRANCH, NONE},
   `next_tb_fragment` lists, per-fragment scoreboard stores** (champsim_tracer.cc:10088–10233,
   11365–11374).
   - Born to cut TBs at mid-TB branch terminators (b6bd8320f6, for MIPS `teq`).
   - Its mid-TB purpose has **no live producer** found (§4.1).
   - It remains a translation-shape adapter: TB ≠ BB because of page splits and artificial ends, plus the
     MIPS delay-slot page split.
   - It compensates for (a) the plugin seeing only TBs, and (b) no per-insn delay-slot or TB-end-reason
     fact (§4.3 items 1, 3).
   - The MIPS `eret`/`deret` rule-name list (10175–10189) compensates for gap 1.
2. **`BBChainAssembler`** (bb_chain_assembler.cc:36–205): fall-through-continuity folding, the
   `awaiting_delay_slot_` state, the generation stamp, `finalize`/`finalize_truncated`/`reset` with loss
   counters.
   - It compensates for building true BBs **from executions** of TBs, learned one TB late (gap 4).
   - The true BB's extent is known at **translation** (a decoded run-ender). Assembling it from executed
     fragments is what makes extent depend on execution: chains broken by discontinuities, partials, and
     extent artifacts.
3. **Two template stores and their lifetime apparatus**:
   - `tb_templates_` (persistent per-translation), CODE and SPEC dedup indexes (`tb_chain_dedup_`,
     `spec_chain_index_`), `promote()`, `TranslationScope`, `spec_pending_bytes` budget + latch + deferred
     flush request, `reclaim_spec_templates`, `SegRef` generation handles, `parent_true_bb` fast-path
     back-edges, `CST_LIFE_AUDIT` (cache.h:636–731; architecture.rst:1286–1362).
   - It compensates for gap 6 (facts readable only at translation, so a full copy per translation), gap 5
     (no TB free/invalidate event, so never free, then dedup and reclaim), and WP translations minting into
     the same store.
   - 269516e0e2 exists only to fix the lifetime label leaking past its translation.
4. **Address-space keying of the dictionary and its satellites**: `BBKey{asid_root,start_pc}` (now the
   window ordinal), the `CST_KERNEL_ASID_ROOT` sentinel, the VA classifier `qemu_plugin_vaddr_is_kernel`
   (TCGCPUOps hook per target), the CP-confirmed privilege stamping, and the **WP privilege domain-switch
   terminate** (cache.cc:53–102; 46bbff4a2a, 5f643f0915).
   - It compensates for not keying by **content**. With content-at-VA identity, distinct code at one VA
     separates by bytes, and shared kernel code merges by bytes.
   - The domain-switch terminate also conflicts with 01 §3.6.
5. **SMC revision machinery**: one live template per `(key,start_pc)`, `retired_revisions_`,
   `revision_by_sig_`, `revision_slots_`, the 3-way discriminator EXACT/SMC/EXTENT_ONLY
   (`champsim_tracer_smc_match.h`), and the CP-confirmed speculation guard (cache.cc:940–1027).
   - Most of it compensates for slot-by-start_pc identity. If identity is content, a changed block is
     simply a different key, and A/B/A reuse falls out. What survives: the cap as a bug detector, and
     *which* template an invocation names (the content it fetched).
   - The speculation guard compensates for WP fetching garbage or mid-refill bytes, which the three-stop
     fetch rule handles at fetch. The guard is also the source of suspected G23.
6. **Two mechanisms for "the extent that ran"**: entry ranges (format §4.2a) *and* extent-keyed partial
   templates (`partial_bb_map_`, `PartialKey{.., n_insns, sig}`, `install_own_extent`,
   `whole_block_covering`, `extent_only_mints`, seven producers; cache.h:82–98, 679–703; .cc:148–173,
   1418–1598; path_builder.cc:846–940).
   - The partial templates compensate for item 2: when the whole block was never assembled, there is no
     template to put a range on.
   - Translation-time knowledge of extent removes that except for the genuine "tail never fetched" case
     the format names (format.rst:252–256).
7. **Translation-time poison detection** (`g_first_insn_word`, `g_poisoned_pcs` with a whole-TB hash, CP
   heal, spec read-only, a per-excursion local poison set; champsim_tracer.cc:10880–10971;
   architecture.rst:2373–2435). This overlaps the WP area.
   - It compensates for a wrong path that had no real fetch-stop rule, and for byte-change detection with
     no invalidate event (gap 5).
   - The three-stop ruling retires "poison" as a stop reason. G18 is its residue.
8. **The canonical consecutive-duplicate fold**: four copies (champsim_tracer.cc:11089–11099;
   cache.cc:1311–1323, 1463–1475; wp.cc:325–349).
   - The stated cause is "a looping REP string operation translates its body twice" (cache.h:191–194).
   - Current i386 emits one `insn_start` per `translate_insn` (translate.c:5321–5338), and no producer of
     a repeated raw instruction was found.
   - In the WP accumulator it **is** golden bug G1.
9. **Executing the WP walk past the budget to seal the in-flight block**, plus the 2048-insn nop-slide
   drop and the charge-at-least-1 rule (architecture.rst:1380; wp.cc:1885–1904).
   - It compensates for not knowing a block's static extent without executing it (gap 4).
   - It created runaway B (memory `project_heap_runaway_solved.md`), which required the cap, which drops
     fetched content.
10. **`alt_map_` as a separate store with shadowing and ids assigned above every executed id** "so the
    trace body is byte-identical whether or not the option is on" (architecture.rst:1611–1614;
    cache.h:331–343).
    - It compensates for the wire-parity era. Byte identity is no longer a goal (01 §1, §4a).
    - The minted alternate is a dictionary entry like any other, so a single content-keyed dictionary
      covers it.
11. **The per-translation privilege stamp chain** (`is_system`, `is_system_cp_confirmed`, refreshed on the
    fast path; cache.cc:1247–1256, 1377–1386, 1799–1807).
    - It compensates for WP translations stamping the wrong privilege into a shared template, i.e. for the
      privilege bit living on the template rather than being read from the context that executed.

**What is essential once the compensations are removed:**
- learn each true BB's static extent and content from QEMU at translation (including translate-on-demand);
- name the template by content at VA (plus decode context);
- record each invocation's executed range;
- keep CP, WP and static minting in one dictionary per segment;
- keep REP/MOPS as 1-insn blocks;
- keep the cap and the instruments.

**CONSTRAINT** (consolidating): the derived design must not learn block boundaries from TB boundaries, must
not learn block extent from execution, and must not key identity by any address-space label. Where QEMU
does not expose a fact needed for this (gaps 1–7 above), the interface changes: L2_DIRECTIONS
"What Layer 2 IS", step 2.
