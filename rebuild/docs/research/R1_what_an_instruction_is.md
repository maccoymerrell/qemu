# R1: What an instruction is (facts knowable from decode, before it runs)

Research dossier for Layer 2. Area: the static facts of one instruction. These are its opcode class,
architectural register reads and writes, aliasing, intra-instruction dependency structure, vector
shape, memory-access shape, address-without-access operations, branch class, delay slots and
implicit operands.

**Tree.** `/mnt/md0/QEMU/qemu`, branch `tracer-rebuild` @ 9cd28c88b2. Checked with
`test -d contrib/plugins/champsim_tracer && git rev-parse --abbrev-ref HEAD`. Golden is `champsim-trace` @ 47e954b18e.
`git diff --stat champsim-trace HEAD` over `contrib/plugins/champsim_tracer include accel target plugins` is empty. So all code and docs cited here are the golden's, and every "fixed" or "not fixed" statement is a statement about the golden.

**How to read this dossier.**
- **Receipts.** Every claim carries a receipt: file:line, sha + subject, doc §, ledger row, or a
  memory-archive file. Memory-archive files are cited by bare name; they live in
  `/mnt/md0/QEMU/cst_runs/scratch/l2/memory_archive/memory/`.
- **Sources.** Part of the census was done by read-only helper agents. Their receipts are carried
  over as they gave them. Load-bearing ones were re-opened by me and are marked **(verified)**.
- **Dead rulings.** I do not use any dead ruling (01 §4a). "Wire parity is the spec"
  (feedback_wire_parity_is_spec.md) is dead. Nothing below says to match the golden.

---

## 1. REALITY: what a real front end and decoder determine about an instruction

A real decoder reads the bytes at the fetch PC and produces one or more micro-ops. Everything below is
fixed by the encoding together with the static mode state. The mode state is the operating mode,
x86 REX/VEX prefixes, aarch64 SVE VL, RISC-V vtype/SEW/LMUL at the time of the instruction, and MIPS
FR. None of it depends on the values the instruction computes. That is the precise boundary of this
area. The values themselves (addresses, data, taken or not taken, iteration counts, the active-lane
predicate) are runtime facts and belong to the capture area. However, the slots those values fill are
fixed here.

### 1.1 Opcode class: what the instruction does
A decoder routes the micro-op to a functional unit class: integer ALU, multiply, divide, FP
add/mul/div/sqrt, vector permute, load, store, branch, and so on. A simulator takes execution latency
and port binding from this class, and memory latency from the memop stream. That is why the
maintainer ruled that the class is the most significant non-memory work
(project_rulings_2026_10_28.md:34-36, ruling 15, verbatim in §5.1 L2).

The classes that matter to a consumer are coarser than mnemonics but finer than "ALU":
- integer add / mul / div;
- FP add / mul / div / sqrt / FMA / convert / transcendental;
- vector permute vs vector arithmetic;
- the memory ops, including prefetch, cache maintenance and TLB maintenance;
- control transfer;
- serialising ops (fences, CSR/sysreg writes that change mode);
- system ops that change privilege.

### 1.2 Architectural registers read and written, and implicit operands
The encoding names some operands explicitly and implies others:
- x86: RSP for push/pop/call/ret, RCX/RSI/RDI for string ops, RFLAGS, MXCSR for SSE FP, the x87
  status, control and tag words and TOP.
- aarch64: NZCV, FPCR/FPSR, SP vs XZR in the same field position, LR for BL/BLR.
- RISC-V: ra/x5 link, fcsr/frm/fflags, vl/vtype/vstart, the v0 mask.
- MIPS: HI/LO and the DSP accumulators, FCSR condition codes, $31 for JAL, CP0.

A rename stage must see every one. A missed implicit read is a missed ordering; a phantom read is a
false serialisation.

Partial and conditional writes are part of the shape:
- A conditional move or select keeps its old destination value when the condition is false, so the
  destination is a real source. This is ruling R4, cited inside 68ddd77e01's referee rule text.
- A predicated or masked vector op with undisturbed lanes likewise reads its old destination
  (tcg/tcg-op-gvec.c:47-60, RISC-V vta/vma=0).

### 1.3 Partial-register aliasing, per ISA
This is the physical fact a consumer's rename must model.

**x86_64.**
- AL, AH, AX, EAX and RAX are one 64-bit physical register.
- An 8-bit or 16-bit write merges into the old value. In hardware the merge is either a dependency on
  the old value or separate renaming of the low/high byte. Which one is a microarchitectural policy.
- A 32-bit write zero-extends and breaks the dependency.
- QEMU models exactly this in `gen_op_deposit_reg_v`, target/i386/tcg/translate.c:533-566
  **(verified)**:
  - MO_8 and MO_16 are a `tcg_gen_deposit_tl` into the whole `cpu_regs[]`;
  - MO_32 is `ext32u`;
  - AH is a deposit at bit 8 of `cpu_regs[reg-4]` (:536-541).
- XMM, YMM and ZMM are one register. A legacy-SSE write to XMM preserves the upper YMM bits, which is
  the false dependency that compilers break with `vzeroupper` or `xorps`. A VEX write zeroes them.
- Scalar SSE ops (`sqrtss`, `cvtsi2ss`) merge into the low lane, so they physically depend on the old
  register. This is the textbook false dependency real cores carry.
- RFLAGS is architecturally one register but physically split in modern cores. CF and the OSZAP group
  are renamed separately: `inc`/`dec` preserve CF and depend only on it. DF and AC are control bits.

**aarch64.**
- Wn is the low half of Xn. A W write zero-extends, so it is a full write.
- Register 31 is SP or XZR depending on the field.
- Bn/Hn/Sn/Dn/Qn are views of Vn; a scalar FP or SIMD write zeroes the rest
  (`clear_vec_high`, target/arm/tcg/translate-a64.c:822; `write_fp_dreg` :831 **(verified)**).
- Zn extends Vn under SVE. Pn are predicates and FFR is the first-fault register.
- NZCV is one register (written as four TCG globals by QEMU).
- FPCR is control and FPSR is sticky status. Real cores do not serialise FP ops on FPSR.

**riscv64.**
- x0 is hardwired zero.
- F registers hold NaN-boxed narrower values (`gen_nanbox_s`, target/riscv/translate.c:198
  **(verified)**). A single-precision write writes the whole 64-bit register.
- fcsr = frm + fflags. frm is a control input only when rm = DYN. fflags is sticky.
- vl and vtype are written by vset{i}vl{i} and read by every vector op.
- vstart is architecturally cleared by every vector op, but real cores do not rename it as a data
  dependency.
- vxrm/vxsat are fields of vcsr, used only by fixed-point vector ops.
- vlenb is a read-only constant.
- v0 is the mask source for masked ops.
- LMUL > 1 groups name 2/4/8 consecutive registers by the base register.

**mipsel.**
- GPRs.
- HI and LO are separate hardware (02d2e16c44 "mfhi and mflo read different hardware").
- The DSP ASE has ac1-3 and DSPControl.
- FPRs depend on Status.FR:
  - FR=0: a double is an even/odd pair of 32-bit registers (target/mips/tcg/translate.c:1574-1580,
    1648-1675 **(verified)**).
  - FR=1: 64-bit FPRs.
- The FCSR holds the fcc0..7 condition codes, which are written per code by c.cond.fmt and read per
  code by bc1t/movf.
- MSA W registers alias the FPRs (W<n>[63:0] = F<n>).
- CP0 registers.

### 1.4 Intra-instruction dependency structure
Inside one instruction, a real core separates:
- each destination's data inputs;
- each memory address's inputs, computed at address generation and ready when the base and index
  are;
- each store's data input, which can be later;
- each load's datum, which is ready only when the access completes.

Examples:
- `mov reg,[base+index]`: the destination depends on the load, and the load address on base and
  index. Base and index can be freed at address generation (project_refiner_design_principle.md:12-22).
- `ldp w0,w1,[x2]`: w0 ← load0 and w1 ← load1; neither depends on x2 except through the address.
- Atomic RMW: the store datum is a function of the load datum.
- A zeroing idiom (`xor r,r`, `pxor x,x`) has no data input. Hardware special-cases it. The register
  is still architecturally read (de4a847a4b "pxor %xmm2,%xmm2 reads xmm2, and the fold erased it").

### 1.5 Vector shape and lanes
The encoding fixes:
- element size;
- operand width (aarch64 Q bit, x86 VEX.L, SVE VL from mode, RVV SEW and LMUL from vtype, MSA df);
- the lane relationship:
  - elementwise (lane i ← lane i);
  - insert, extract or broadcast with an immediate selector;
  - permute, shuffle or reduction (cross-lane);
  - widening or narrowing (lane i of the destination ← lane 2i/2i+1 of the source);
- predication or masking source: SVE Pg, RVV v0.t, AVX-512 k-masks.

The active lanes come from the predicate or mask value and from RVV vl, which are runtime. The fact
that they are predicated, and by which register, is static.

**Reachability caveat.** QEMU TCG does not implement EVEX/AVX-512.
`grep -ci "evex\|avx512" target/i386/tcg/decode-new.c.inc` = 0 **(verified)**. So x86 k-masks are
architecturally real but not reachable in this instrument. The x86 regmap maps k0-7 → PRED0-7 anyway
(regmap/x86_64.tsv:46-53).

### 1.6 Memory-access shape
The encoding fixes:
- the number of accesses, their sizes, directions and order;
- pair or multiple (ldp/stp, ld1-4/st1-4 de-interleave, x86 push/pop/call/enter);
- gather/scatter (SVE, RVV indexed) and strided access;
- fault-only-first (RVV vleff, SVE ldff1);
- atomic RMW;
- state-area moves (FXSAVE 512 B, XSAVE variable by XCR0 and RFBM);
- block zero (DC ZVA, CBO.ZERO: one cache-block-sized write in the real machine);
- bulk copy/set (x86 REP string ops, aarch64 FEAT_MOPS CPY/SET).

For bulk copy/set, the count is register-bounded and the instruction is interruptible per iteration,
so the register file changes per iteration. AC-22 verbatim, project_rulings_2026_10_28.md:37-38: "a
real processor treats REP (and Arm MOPS) as interruptible".

### 1.7 Addressing without accessing
Prefetch (x86 PREFETCHh, aarch64 PRFM, RISC-V prefetch.r/w/i, MIPS PREF), cache maintenance
(DC CIVAC/CVAU, IC IVAU, CBO.CLEAN/FLUSH/INVAL, MIPS CACHE/SYNCI) and TLB maintenance (TLBI by VA,
INVLPG, SFENCE.VMA with rs1) all compute an effective address in the address-generation unit and
present it to the memory system with no data transfer. A prefetcher or cache model needs that
address (01 §3.3).

### 1.8 Branch class
A real branch unit and a return-address stack distinguish:
- conditional direct;
- unconditional direct;
- indirect jump;
- direct call and indirect call (push the RAS);
- return (pop the RAS);
- trap/syscall (privilege change, never a RAS operation);
- exception return (ERET/SRET/MRET/IRET/SYSRET/DERET: privilege change, which must not pop a user RAS);
- coincident edge: a conditional branch whose target equals its fall-through.

The coincident edge still has a direction in reality; it just cannot be inferred from the next PC
(59f8101261).

Call/return identity is partly convention:
- RISC-V uses rd/rs1 ∈ {x1,x5} hint semantics from the spec's RAS table.
- MIPS `jr $ra` is a return by convention.

### 1.9 Delay slots (MIPS pre-R6)
The instruction after a branch executes before the transfer. Fetch order is [branch, slot]. The
transfer belongs to the branch.

Variants:
- Branch-likely annuls the slot when not taken.
- R6 compact branches have no delay slot but have a forbidden slot.
- ERET and DERET have no delay slot.

### 1.10 What is NOT knowable from decode
- Memory addresses, values and the taken bit.
- Indirect targets.
- REP/MOPS iteration counts.
- SVE predicate values, RVV vl at the time of the instruction, and x87 TOP-relative physical slots.

The slots for these are fixed statically and their contents at execution. That split is what lets a
template dictionary exist (01 §3.2).

---

## 2. INTENT: what Layer 1 requires here, and for whom

| Fact | Layer 1 § | For whom / why |
|---|---|---|
| Opcode (portable generic word), register sets, per-access provenance, fold notes; read from QEMU's decode rules, joined to one small vocabulary; no second decoder | §3.1, non-negotiable 2 | simulator scheduling; "what the emulator refuses to execute is exactly what the tracer refuses to record" |
| Every instruction reachable in QEMU classified; a probe fault never proves non-reachability | §0 corollary, §4.3, non-negotiable 5 | completeness |
| Static shape in the template: PC sequence, generic opcode, branch type, src/dst register IDs, immediate, raw bytes | §3.2 | dictionary reuse |
| Every load and store: EA, size, and value; synthetic EA for prefetch, cache-line and TLB ops; REP/MOPS one access per body entry as a 1-insn self-loop | §3.3 | prefetcher/cache models |
| Intra-instruction deps; per-insn src/dst sets; per-memop→per-lane maps; generic ID aliasing "exactly when a consumer ordering one against the other is right"; the 4-class dynamic lane-mask model; refiner precision only when it enables a real CPU optimisation | §3.4 | OoO rename/scoreboard |
| Branch-terminated block carries resolved direction and target, on CP and every WP block | §3.5 | branch predictor training |
| Bounds as chosen contracts: 512 slots/direction, 64-byte value width, 255 generic register IDs, MO_128, documented modelling limits (SME, SVE predicate value, FPSR/fflags accumulation, RVV vstart/tail-undisturbed) | §3.10 | — |
| Never fabricate; a fact not seen is declared absent or unresolved | §4.7 | consumer trust |
| No information loss; no pessimistic discount standing in for a real edge | §4.6, non-negotiable 8 | — |
| Derive from QEMU's behaviour; "derivation in the translators is the violation the rebuild exists to remove" | §4.2 | boundary |
| Capstone offline only (referee) | §3.1, §3.11 | — |

### The tension the designer must resolve explicitly

§3.1 says facts are "read from QEMU's own decode rules through the dataflow plugin ABI". §4.2 says
"derivation in the translators is the violation". The maintainer's source ruling is
project_intended_architecture.md, 2026-09-24, verbatim: "EXPOSE THE EMULATION STEPS THEMSELVES TO THE
PLUGIN, and the plugin determines the instruction's memops, regops, etc. — all instruction information
from its behavior itself". Its gloss names "the insn-dataflow statement layer, per-target statement
calls, helper notes, fan pools" as "on the WRONG side of the boundary" (~43K QEMU-side lines).

The evidence in §4 and §5 shows the two kinds of fact separate cleanly.

**Facts that exist only at the decode site.** No op stream can carry them, so QEMU must expose them
as statements. This is exposure, not derivation:
- which decode rule accepted the bytes (decodetree knows; the ops do not);
- the immediate or displacement value, when folded into an address;
- the lane selector, when folded into a byte offset;
- whether a lowering's contiguous accesses are one architectural access or many (only the emitter
  chose the granule: insn-dataflow.h:1256-1262);
- helper-internal accesses and their datum registers;
- the address of a no-access op;
- vece/oprsz, which do not survive expansion (tcg/tcg-op-gvec.c:77-89).

**Facts derivable from exposed behaviour.** These are register reads and writes, per-destination
provenance through temps, the address provenance of each qemu_ld/st, and the transfer shape.
Currently the derivation runs inside QEMU (accel/tcg/insn-dataflow.c, 2913 lines). The ruling places
it in the plugin over an exposed op stream.

The design must say on which side of the boundary each row of §4 sits.

---

## 3. CORRECTNESS and ACCURACY: what makes a recorded fact right or wrong here

The governing rule for errors is asymmetric, and the header states it well:
- A missed dependency is wrong: the consumer reorders across a real edge.
- A false dependency is "pessimistic" (insn-dataflow.h:198-215).
- 01 §3.4 makes the two costs equal for register aliasing ("a false dependency edge costs a consumer
  as much as a missing one").
- §4.6 forbids "pessimistic discount standing in for a real edge".

So a fallback that fills an unknown with an over-approximation is admissible only when it is
declared. The wire's "absence of HAS_DEP_BLOCK = all-to-all" (format.rst:3599-3602) is one such
declaration. A fallback is never admissible as a silent answer.

### Wrong-fact classes, with the hard case for each

1. **Phantom source from a lowering artifact.** TCG cannot write part of a global, so partial writes
   lower to deposit(read old, …).
   - MIPS FR merge: fixed at 7086ecb39a "a narrow write is not a read of what it preserves",
     anchored note.
   - x86 8/16-bit writes take the same deposit (translate.c:536-548) and are **not** noted:
     `note_preserve_read` has 5 call sites, all in target/mips. The reader has no deposit special
     case: `grep INDEX_op_deposit accel/tcg/insn-dataflow.c` is empty **(verified)**.
   - The referee's R7.1 rule text in 68ddd77e01 says `setz %al` and `mov r/m8,r8` "acquire NO
     source". Statically, the op walk publishes RAX as a source of `setz %al`. **This is a
     contradiction to measure, not a settled fact.**
2. **Reality vs ruling R7.1.** R7.1 verbatim, quoted in 68ddd77e01: "the fact that a register's upper
   contents may not be modified does not imply it is a source AND a destination for the instruction
   unless the instruction specifically takes it as a source."
   - Real cores do merge partial writes: x86 8/16-bit GPR writes, legacy-SSE scalar ops, and
     INSERT-shaped vector ops. gem5 models the merge (68ddd77e01, "gem5 models the preserve at the
     hardware level").
   - Whether the merge is a dependency is microarchitectural policy (01 §1 carve-out).
   - The reality-correct shape is therefore to state no fabricated source **and** to carry the write's
     extent (which bytes or lanes were written), so the consumer applies its own merge policy.
   - The wire carries extent for vector registers (DST_LANE_MASK) but **not for GPR or FP partial
     writes**. `dst_regs` is a bare one-byte ID (format.rst:3542-3546, 2999-3001), and the template's
     raw bytes are the only remaining source. This is an information gap against §4.6.
   - The doc's own pinsrd worked example lists xmm0 as a pass-through **source** with lanes {0,1,2}
     (format.rst:3715-3725). That is inconsistent with R7.1 being applied elsewhere.
3. **Lost edge from a QEMU optimisation.** Lazy flags, constant folds and dead-store elimination are
   QEMU behaviour, not architecture (project_behavioral_oracle.md:92-98, verbatim: "you are describing
   a QEMU optimization behavior, not reality"). The ops must be read before `tcg_optimize`
   (insn-dataflow.h:1005-1015).
4. **Wrong dependency source.**
   - The address register published as the producer of a loaded datum. Fixed by the MEMOP provenance
     bits (insn-dataflow.h:61-75) and 4af42ed668.
   - A self-reload: `ldp w0,w1` "w0 was a source of itself" (insn-dataflow.h:646-663).
   - Hard case: a helper with no visible access, `fldt`/`fbld`. These are left unsourced, and the
     fallback is the whole read set (insn-dataflow.h:892-897; accel/tcg/insn-dataflow.c:2632-2649 per
     the census).
   - GAP B: memory-operand ALU flags with an imm8 depend on the address register. **Ruled a golden bug
     2026-10-31, not fixed in golden** (feedback_correctness_over_golden.md:34-39).
5. **Wrong shape of the access stream: emulation instead of architecture.**
   - DC ZVA:
     - user mode states blocklen/16 pieces of 16 B;
     - system mode states blocklen one-byte stores;
     - the same instruction gets a mode-dependent template (translate-a64.c:4450-4495
       **(verified)**).
   - CBO.ZERO: up to cboz_blocksize one-byte stores, or a memset nobody sees
     (target/riscv/insn_trans/trans_rvzicbo.c.inc:92-130 **(verified)**).
   - x86 INS: "its unit is 2 accesses even though the instruction architecturally performs one store"
     (insn-dataflow.h:306-312).
   - The header says outright "THE NUMBER IS THE EMULATION'S, NOT THE ARCHITECTURE'S". Under "reality
     is the ground" (01 §1) that is a correctness defect. The real machine performs one block write
     (ZVA/CBO.ZERO) or one store (INS).
   - The current shape exists because QEMU delivers the accesses that way, so it is an instrument gap.
6. **Wrong-path content shape differs from the correct path.** The MOPS spec clamp, 256 bytes:
   `MOPS_SPEC_MAX_BYTES`, target/arm/tcg/helper-a64.c:1843-1847 **(verified)**. It is **not fixed**
   (ledger row 535). The justification at limitations.rst:464-475 is ruled false.
7. **Truncated set passed off as whole.** The header refuses an incomplete instruction rather than
   publishing it short (insn-dataflow.h:198-226). That direction is right. But a refusal publishes no
   destination at all (F4: LD2/3/4 src=[] dst=[] before 26ae426e29). Refusal is an honest absence, but
   it is still information loss, so caps must be derived from the reachable population, not chosen.
8. **Unclassified.** A rule with no word → `GEN_OP_UNKNOWN` (champsim_tracer_qdep.cc:551-568
   **(verified)**). Undecoded → the whole TB is refused by the poison gate (architecture.rst:2375-2382
   **(verified)**). Both violate §0 for every reachable encoding they hit (§4.6).
9. **Wrong branch class.**
   - One rule covering two roles: `b`/`b.cond`, `jr`/`jr $ra`, MIPS BLEZ/BGTZ as call.
   - Exception returns typed as RETURN: aarch64 ERET is word `ret` (a64.decode; census) and x86
     IRET/SYSRET are `ret` (target/i386/tcg/insn-df-words.tsv). A consumer RAS pops on a
     privilege-changing return that never pushed. This is a reality defect, and no failure row records
     it.
   - Traps (MIPS TEQ family) are typed SYSCALL. They are conditional.
10. **Coincident edge.** Direction is not derivable from the PC (59f8101261). It needs QEMU's resolved
    direction.
11. **Static vs dynamic confusion.** Template dep masks must never be shaped by runtime values
    (project_sve_wp_empty_dep.md:12-18). Layout anchors (n_src, n_dst, max_dep_loads/stores) are
    template-static. Counts per execution may be smaller, never larger (format.rst:3569-3574).

---

## 4. THE INSTRUMENT: what QEMU knows, when, and what it exposes

### 4.1 Moments
- **Translation (decode + op emission).** The decoder knows every static fact in §1:
  - rule identity;
  - encoded fields;
  - the mode state baked into tb_flags (aarch64 `dc->vl` from tb_flags, translate-a64.c:11237;
    RISC-V `vl_eq_vlmax`/`vstart_eq_zero` from tb_flags, target/riscv/translate.c:1571-1572;
    MIPS FR in hflags) **(verified)**.

  The op stream between insn_start markers holds the register reads and writes and the address
  arithmetic. Folds have already happened, and helper bodies are opaque.
- **Execution.** Memory callbacks, helper progress, the cond-branch latch, rep counters.
- **TB exit / next TB.** The only point at which an indirect target or the successor is known today.

### 4.2 The statement layer today: `include/exec/insn-dataflow.h` (1600 lines), all entry points

The file's own head comment says "the five verbs at the bottom of this file" (:23-25). There are 29
statement entry points plus 7 readers, so the comment is stale. Call-site counts come from the census
helper, which grepped target/, tcg/, accel/, scripts/ and plugins/. Wrapper-hidden frequency is higher
than the literal counts (MIPS gen_load_gpr, x87 wrappers).

| Entry point (header line) | States | Sites: i386 / arm / riscv / mips / generic | Instrument gap it fills |
|---|---|---|---|
| `insn_begin` (:986) | open insn idx | translator.c:430 | cursor |
| `block_stop` (:1003) | re-point after rewind | translator.c:552 | i386 page-cross restart |
| `extract` (:1015) | run the op walk before tcg_optimize | translator.c:589 | — |
| `state_read` / `state_write` (:1025-1026) | read or write no op shows (folded register, zero register, helper-reached env) | 13/16/14/6 ; 8/8/11/3 | folds, helpers |
| `note_preserve_read` (:1057) | merge read is not an input (R7.1) | 0/0/0/5 (MIPS only) | partial-write lowering |
| `state_write_from` (:1080) | destination plus its sources | 4/0/0/0 (CPUID, xcr0, x87) | helper-written destinations |
| `bind` (:1094) | temp carries atom, anchored | 7/4/1/1 | exclusive_addr, lladdr, load_res |
| `window_begin/end` (:1122) | EPILOGUE / BLOCK_PC ops are QEMU's | 2/7/1/2 | tb_stop PC write landed on a nop (12d94ec903) |
| `borrow_begin/end` (:1135) | ops belong to lender (delay slot) | mips:16104/16108 | MIPS transfer emitted after slot |
| `note_property` (:1139) | ATOMIC (only property) | 1/5/6/3 | atomicity is encoding-only |
| `note_rule` (:1150) | decode rule that accepted | i386 1; decodetree.py:634; mips-df-ident.py:473 | rule identity |
| `note_word` (:1153) | generic word | 49/8/4/16 + decodetree `!word=` | class |
| `refuse` (:1166) | do not trust ops | 1/2/2/0 (all fan overflow) | — |
| `note_immediate` (:1169) | IMM / DISP value | 3/26/15/7 | folded immediates |
| `note_vec_shape` (:1180) | vece, oprsz, implies UNIFORM | 7/10/1/1 + tcg-op-gvec.c:96 | shape lost in expansion |
| `note_vec_lane` (:1197) | INSERT / EXTRACT / BROADCAST + lane | 7/9/6/1 | selector folded |
| `refuse_vec_lane` (:1211) | DYNAMIC / COMPOSITE, clears kind | 1/3/5/2 | — |
| `note_self_loop` (:1228) | fan-out unit, iterated? | i386 translate.c:984; a64:5137 | REP/MOPS |
| `note_split_access` (:1263) | lowering split one access | a64:4628,4725 | LD2-4 de-interleave |
| `note_vec_operand` (:1273) | env range + dir of gvec operand | tcg-op-gvec.c:66,69 only | out-of-line helper pointers |
| `note_synthetic_ea` (:1320) | no-access address, or helper access | 1/2/2/2 | prefetch, cache ops |
| `note_helper_store` (:1344) | helper store + datum + step | mips:209,237 (SWL/SWR) | — |
| `note_helper_rmw` (:1368) | atomic helper ld+st | i386 decode-new:786; riscv translate.c:1385 | CF_PARALLEL atomics |
| `note_helper_accesses` (:1401) | helper fan (max count) | 0/3/1/0 | DC ZVA, MOPS, CBO.ZERO |
| `note_helper_accesses_datum` (:1416) | fan + datum registers | 1/1/1/0 | XSAVE area, RVV unit-stride |
| `note_element_accesses` (:1440) | element order of split access | a64:4550 | LDn/STn lanes |
| `declare_helper_usage` (:1456) | per-helper argument directions (adjudicated table) | i386, arm only | env-pointer helpers |
| `declare_regfile` (:1471) | env register file with no TCG global | 14/5/5/0 | x86 XMM/x87, ARM Z/P, RISC-V CSRs |
| readers `get`, `nregs`, `reg_name`, `prov_field`, `prov_memop`, `field_reg` (:1476-1491) | — | plugins/api.c | — |

Atoms (:827-903):
- REG, ZERO, IMM, CONST, LOADED.
- `insn_df_const()` has **zero callers** (header :857-866; census confirmed).

Stale header claims:
- **`insn_dataflow_refuse()` comment.** It says "NO DECODE SITE REFUSES TODAY" (:1158-1165). There
  are 5 callers **(verified)**:
  - decode-new.c.inc:718
  - translate-a64.c:4491, 4531
  - trans_rvv.c.inc:806
  - trans_rvzicbo.c.inc:119
- **"five verbs" comment** (:23).

### 4.3 Per-destination provenance: how it is computed (accel/tcg/insn-dataflow.c)
Line numbers here are from the census helper.
1. Op-level union: an output's provenance is the union of its inputs (:1389-1403). This
   over-approximates movcond.
2. A first read of a global enters `rd` (:585).
3. **Self-reload rule:** a read of a global this instruction already wrote inherits that write's
   provenance and is not a read (:543-602). This is the ldp/ldxr fix, 4af42ed668.
4. Preserve notes skip the merge read (:575-614).
5. Guest load: the value's provenance is replaced by its MEMOP bit (:1405-1426).
6. Env loads of bytes this instruction wrote take those writes' provenance, for ranges ≤ 64 B
   (:1160-1211).
7. **Helpers are opaque:** every result depends on every argument (df_call :1005-1158). An env
   pointer is bounded only by a gvec operand statement or a helper-usage row; otherwise it is
   UNBOUNDED, both directions, counted. riscv and mips install **no** helper-usage table, so their
   env-pointer helpers fall back to UNBOUNDED unless gvec covers them.
8. Close: an unsourced write with empty provenance gets the **whole read set** (:2632-2649). This is
   the declared pessimistic fallback.

### 4.4 Plugin ABI exposed today
`include/qemu/qemu-plugin-dataflow.h`, 519 lines, per the census:
- Register reads/writes/kills (:201-208).
- Write and field provenance (:231, 257-261).
- Memops with address/data provenance and datum (:285-310).
- Synthetic EAs (:354).
- Decode name, word, undecoded (:367-373).
- Immediate (:380).
- Status struct (:448-512): incomplete bits, calls, mem counts, xfer, vece/oprsz, vec kind/lane/refuse,
  env-pointer bounded/unbounded counts, self-loop unit.

Branch: `qemu_plugin_insn_branch_target_pc()` is a static target recorded by the translator
(include/qemu/qemu-plugin.h:768-788). It returns 0 for indirect branches.

Runtime:
- `qemu_plugin_cond_branch_taken/_pc()` (qemu-plugin.h:2193, 2208) are a last-branch-only latch.
- `qemu_plugin_rep_*` (:2066-2163) are last-instruction-only globals in CPUState
  (include/hw/core/cpu.h:695-780 **(verified)**).

Readable only during the translation callback: plugins/api.c:280-293 refuses a stale tb.

### 4.5 What QEMU does NOT expose at the moment reality produces it

Each row is an instrument gap. Layer-2 direction: "the interface changes", not the design.

| Gap | Where | Consequence today |
|---|---|---|
| Op stream itself is not exposed; the derivation runs in QEMU | accel/tcg/insn-dataflow.c (2913 lines) | boundary violation per project_intended_architecture.md |
| Helper bodies are opaque: result ← all arguments; env pointers unbounded on riscv/mips (no helper-usage table) | insn-dataflow.c df_call :1005-1158; census | over-approximate deps on every out-of-line helper (RVV, MSA, x86 SSE helpers) |
| Element size of out-of-line gvec forms unstated ("a shape invented here would be a guess") | tcg/tcg-op-gvec.c:77-89 **(verified)** | no lanes for helper-only vector ops |
| Every gvec shape implies UNIFORM, first-wins | tcg-op-gvec.c:90-97 **(verified)**; insn-dataflow.h:1171-1179 | widening, narrowing, pairwise and cross-lane ops expanded through gvec are published lane-parallel unless a site states otherwise. **Wrong-fact risk; scope not measured** |
| Partial-write extent of a GPR/FP destination | no ABI field | consumer cannot model the merge (§3, item 2) |
| Write width per destination for RVV LMUL groups and segments | limitations.rst:551-558 | elements past the base register carry no lane; nf > 1 names no register |
| SVE predicate / RVV vl / v0 mask as a lane gate | limitations.rst:833-847; qdep.cc RISCV_VTYPE kind never assigned (lanes census) | lane masks static full-width; vl seen only through memop count |
| Indirect target at the instruction | not exposed | learned at the next TB (deferred; maintainer_directions_verbatim.md:125) |
| Per-executed-branch direction (not a last-branch latch) | qemu-plugin.h:2193-2208 | plugin keeps PC inference plus latch override (champsim_tracer.cc:8212-8255) |
| Per-access (tb, insn index) identity on memory callbacks | plugin matches the PC in udata | attribution, lockstep rescan and straggler carry (mem_access_recorder.cc:341-500) |
| "Has a delay slot" per instruction | none | plugin string-matches `OPC_ERET`/`OPC_DERET` rule names (champsim_tracer.cc:10175-10189); R6 compact branches would be mis-slotted if reachable |
| One handle for "which register" and "read its value" | two namespaces (dataflow names vs gdbstub) | two generated maps per ISA (regmap/*.tsv, *.gdb.tsv) plus an alias inserter |
| Architectural access shape of block-zero / INS | helpers deliver emulator pieces | §3, item 5 |
| Synthetic EA value | QEMU states parts; the plugin reads register values and computes | qdep.cc:1104-1201 |

### 4.6 Coverage: decode sites that state nothing, instructions with no classification

Census by read-only parse of the .decode files. `grep -c "word="` re-checked: msa.decode 0, rel6.decode
0, a64.decode 1090 **(verified)**.

| ISA | Unclassified (rule but no word → GEN_OP_UNKNOWN) | Unruled (no rule → undecoded → poison gate refuses the TB) |
|---|---|---|
| aarch64 | SYS ×3 (a64.decode:293-295): all TLBI, AT, DC ZVA, MRS/MSR; only by-VA DC/IC get `cacheflush` (translate-a64.c:2960-2974). CPYFP/M/E, CPYP/M/E (a64.decode:676-683 **(verified)**), while SET* carry `store`. Failure F37: ledger row 520(b) pending | none; all decodetree |
| riscv64 | none in insn32/xthead/XVentana; insn16 only illegal patterns | none |
| x86_64 | tsv "-" rows: `3dnow`, `RSM`, `UD`, `multi0F` (descriptor-table ops, MPX, cmpxchg8b/16b, rdrand), and x87 encodings outside `x86_df_x87()`'s list (translate.c:3738-3739 `default: break`). Rule granularity is coarse for groups | — |
| mipsel | **every** MSA pattern (msa.decode 180/180); rel6 22/22; tx79 28; vr54xx 14; octeon 8; loong-ext 10; godson2 10; lcsr 5. Switch side has 25 "-" rows (DI/EI/DMT/EVPE/FORK/YIELD/TLBP/TLBR/PMON/SPIM/CP2/MDMX/DAUI) | **DSP ASE has no rule**, so whole CP TBs are refused (failure F41, ledger row 523 pending). microMIPS / mips16e / nanoMIPS .c.inc and mxu_translate.c carry 0 ident calls |

**Vocabulary gaps.** `insn-dataflow-words.h:47-145` defines 69 words **(verified)**. There is no word
for:
- vector compare, convert, reduction, widen/narrow or crypto;
- CSR/sysreg move;
- exception return;
- trap;
- string/bulk ops (by design they are load/store plus self-loop).

So ERET/SRET/IRET collapse to `ret`, and MIPS conditional traps collapse to `syscall`. Branch taxonomy
(generic_ids.h:158-195): NONE, DIRECT_JUMP, INDIRECT_JUMP, RETURN, SYSCALL_TYPE, COND_DIRECT, REP,
DIRECT_CALL, INDIRECT_CALL. There is no exception-return, conditional-trap or coincident class.

---

## 5. EVIDENCE

### 5.1 Lessons (hard truths, with the WHY)

- **L1 Behaviour beats decoder metadata.**
  - "Every dataflow defect this project has found was Capstone right about the name and wrong about
    the behaviour" (project_behavioral_oracle.md:14-15).
  - IR is the upper bound and state diffs the lower bound. Read pre-optimisation ops
    (83aafea3cf "derive an instruction's register reads and writes from the ops it emitted").
- **L2 Opcode = most significant non-memory work.** Verbatim ruling 15, 2026-10-28: "an instruction is
  classified by the most significant NON-memory work it does; if its main work IS a load or a store,
  LOAD/STORE is the CORRECT class (x86 STOS/LODS, aarch64 writeback)" (project_rulings_2026_10_28.md:34-36).
  - It **supersedes in part** feedback_substantial_op_classification.md (writeback = INT_ADD).
  - "never re-raise 11 or 15" (:50).
  - format.rst:2468-2475 still carries the superseded INT_ADD rule. That is a stale doc.
- **L3 The lane-mask model is required.** Four per-operand dynamic classes; the kind says only where
  to read.
  - Verbatim 2026-09-23: "Do not misunderstand how the load/store vector lane maps work."
  - "Do NOT treat 'static' as 'uniform/replicated'."
  - Layout anchors are template-static (project_lane_mask_model.md:13-21, 28-134).
- **L4 Never key a dependency shape on GenericOpcode.** "I noticed you are mapping generic opcodes to
  dependency refiners. This is specifically what I asked you to NOT do." (feedback_dep_classifier_not_genop.md:10-16)
- **L5 Precision is justified only if it enables modelling a real CPU optimisation.**
  - Example: `mov reg,[base+index]`, where base and index are freed at address generation.
  - Refiners "cover a behavior group, targeted towards wide but likely not complete coverage"
    (feedback_refiner_behavior_groups.md:19; project_refiner_design_principle.md:12-22).
- **L6 A QEMU optimisation is not the architecture.** Lazy flags, verbatim: "you are describing a QEMU
  optimization behavior, not reality" (project_behavioral_oracle.md:92-98). Instances:
  - 4976b57fb8 "a carry-in the lazy-flags state folds away is still a read"
  - de4a847a4b pxor
  - 40b2d45b25 "an identity or constant-folded form still reads and writes its registers"
- **L7 No information loss.** Verbatim 2026-08-27: "Removing capstone does not mean an acceptance of
  degradation in our trace. We should lose NO information…" (feedback_no_information_loss.md:8-12).
  REAL-LOST=0.
- **L8 Contiguity is not a licence to fold.** `ldp q26,q27` is two accesses, while LD4 is one region
  with per-element accesses. Only the emitter knows which (26ae426e29; insn-dataflow.h:1256-1262).
- **L9 Element size ≠ which lane.** A kind plus a selector is needed. DYNAMIC and COMPOSITE selectors
  are refused, and the refusal clears the kind (cdb647c18c; insn-dataflow.h:1205-1210).
- **L10 Big fans are declared, never refused for capacity.** Ledger row 517 ruling: "the format
  already supports the per-memop register/lane association… the fix is statement + seating, not a
  format change".
- **L11 One rule can carry two roles, and profile counts launder it.** Cases: `b`/`b.cond`, `jr $ra`,
  riscv jal/jalr hints, BLEZ/BGTZ. Only an entry-stream fall-through check catches them
  (project_branch_taxonomy_hardening.md:14-40).
- **L12 Branch target and direction come from QEMU's plumbing.** Ruling 17 (project_rulings_2026_10_28.md:39-42):
  "the branch target must come from QEMU's exposed branch-target plumbing (built precisely so the
  other direction of every branch is known)". The coincident edge needs QEMU's direction (59f8101261:
  a hard-coded taken=true "was a fabrication").
- **L13 REP/MOPS:**
  - Each one is its own one-instruction block, one entry per iteration, carrying that iteration's
    registers and memops (AC-22 verbatim above).
  - Ruling 16: "REPs are treated as branches, and MOPS SHOULD BE TOO."
  - Invariant: "NEVER the same PC more than once inside a block, NEVER a block whose length varies
    with the iteration count" (project_rulings_2026_10_28.md:37-38, 56, 64).
  - The fan-out unit is an encoding fact, not a delivery count (594fe6e8b0, ffc26a76b8).
- **L14 MIPS delay slot.** Keep true order [branch, slot] with real PCs. The branch is at n-2. The swap
  and positional-PC attempts broke register-data coherence (project_delayslot_positional_pcs.md:10-14).
- **L15 Generic register IDs.** A fold that manufactures a dependency is a mapping defect, not a price.
  - 02d2e16c44 rewrote generic_ids.h from "ordinary price" (6738bd9341) to "MAPPING DEFECT"
    (generic_ids.h:292-298).
  - Verbatim, feedback_mnemonic_table_scope.md: "Those are mapping isa-specific flag regs to
    isa-generic flag reg, it is exactly where it belongs."
- **L16 A check without a subject must fail.**
  - Lane plants turned no cell red until `_lanecheck.py` existed (ledger row 520(d)).
  - The never-delivered oracle could not see a total MOPS loss (row 533).
- **L17 An anchored note is load-bearing at both ends.** The unanchored preserve note deleted 32 real
  mipsel reads (7086ecb39a). The same discipline applies to bindings (e8693c66cc confines the
  reservation binding to its instruction).

### 5.2 Failures: golden bugs and previous-rebuild corrections, with status in golden

Status "IN" means `git merge-base --is-ancestor <sha> champsim-trace` is true. I re-checked 4af42ed668,
cdb647c18c, d3a353b188, 30e2246c0e, 4004a2c179, 59f8101261 and 26ae426e29 (IN), and ed6253eaf7 and
cb26c3e774 (NOT) **(verified)**. The rest are per the evidence helper.

| # | Failure | Golden status |
|---|---|---|
| F1 | Lane mask was one replicated scalar | FIXED 8d1c3a8990; kind/selector cdb647c18c |
| F2 | Multi-register vector memop lanes in global lane space | FIXED 786eee819a (refiner later retired) |
| F3 | SVE/NEON LD2-4 no data dependency | FIXED f3aff372fa + 946e570f35 |
| F4 | LD2/3/4 published src=[] dst=[] (cap refusal) | FIXED 26ae426e29 split-access; d3a353b188 element fan |
| F5 | Memops in permuted slots (unstable sort) | FIXED d3a353b188 |
| F6 | Vector-ness by operation width, not register | FIXED d3a353b188 |
| F7 | Dep mask bit ≥ 64 undefined | FIXED 4e127daba3 (multi-limb, 511 positions) |
| F8 | Load datum missed its destination (ldp self-RAW, ldxr exclusive_val, x86 xmm_t0); provenance ABI had zero callers | FIXED 4af42ed668. The earlier "self-reload pass" cb26c3e774 is an ORPHAN, NOT in golden |
| F9 | Out-of-line gvec destination stated write-only (RVV undisturbed edges lost) | FIXED fb80ef594a |
| F10 | pxor same,same read erased | FIXED de4a847a4b. The deleted rebuild's "GAP A" closure 530a1f6aa0 is VOID |
| F11 | Register-source broadcast lost source (dupm_vec) | FIXED ad9ad531c3 |
| F12 | **"M8 residuals"** (deleted rebuild, aarch64): NEON gvec dataflow missing; DC ZVA bulk memops missing | Rebuild gaps; golden had both (1dacb5d3ce, e297d49f5b; 25c9c41cb7 + d3a353b188). Rebuild closure af3959d4a2 VOID (project_rebuild_writing_program.md:90-91). **Lesson: gvec operand and shape statements are load-bearing for NEON; a design that drops them loses all NEON dataflow** |
| F13 | WP DC ZVA zeroed real memory (deleted rebuild M9) | Golden routes through cpu_stb_mmuidx_ra in spec mode (helper-a64.c HELPER(dc_zva)) |
| F14 | **GAP B**: memory-operand ALU flags dst_dep ← address register, imm8 forms only | **NOT FIXED in golden.** Ruled golden bug 2026-10-31 (after golden tip 2026-10-29); gem5 confirmed (feedback_correctness_over_golden.md:34-39) |
| F15 | Writeback/string-op class | Code conforms to ruling 15. **Doc not fixed**: format.rst:2468-2475 |
| F16 | REP option-B registerless iterations | FIXED 30e2246c0e |
| F17 | MOPS memops vs 0/0 templates; MOPS not iterated on WP | FIXED e1c3e4a238 (ledger row 525 stale) |
| F18-F20 | WP REP lost first iteration; trailing zero-work pass; count as delivery artifact | FIXED 6217ac7b98, 5a6cb09d0a, ffc26a76b8 |
| F21 | WP loop dedup/refund | **NOT FIXED in golden** by ruling; golden divergence documented (project_rebuild_writing_program.md:90) |
| F22 | WP MOPS 256 B clamp changes the access stream | **NOT FIXED** (helper-a64.c:1843 **(verified)**; row 535) |
| F23 | Wrong branch-target criteria (raw immediate; fall-through as taken on syscall terminators) | FIXED 4004a2c179 + 22ffe52bb5 |
| F24 | Coincident edge always not-taken | FIXED 59f8101261 + 572102ab1b |
| F25-F27 | BLEZ/BGTZ as call; `b.cond` as DIRECT_JUMP, `jr $ra` as INDIRECT; BND-prefixed branches as REP | FIXED adc7e2537a, f6aeae90dc, 0be51eb312 |
| F29 | Immediates at wrong width | FIXED f787a3a591, e574e33e87 |
| F30 | sc empty store-address dependency | FIXED f5c3a8b3f8, confined e8693c66cc |
| F31 | RIP-relative prefetch EA added PC twice | FIXED 2908184fb0 (INSN_DF_EA_EXT_FOLDED, insn-dataflow.h:526-540) |
| F32 | "WP prefetch is address-less" | Not a bug (951e77a3a7; docs cc1ee7a7e3) |
| F33-F36 | FXSAVE one row; XSAVE 0/0; state-save datum; qemu-user state-save lost; ZVA/CBO one row | FIXED 4e13027832, 789fde35ac, c9d01eb874, d3a353b188. **Residue NOT fixed**: ST(i), MXCSR, PKRU, BNDCSR, XSAVE header carry no datum (format.rst:3664-3668) |
| F37 | DC ZVA, MRS/MSR, TLBI, CPY* no word | **NOT FIXED** (row 520(b)) |
| F38 | By-VA cache ops published no access | FIXED 14c81f0eca + d57d200283 |
| F39 | RVV residues: LMUL > 1 lanes, segment datum, strided/indexed/whole-register/ff/mask accesses, VLEN fan > 255 refused (trans_rvv.c.inc:803-807 **(verified)**) | **NOT FIXED** (row 520(a)) |
| F40 | SVE predicate value not a lane gate | **NOT FIXED** (limitations.rst:833-847; chosen bound in 01 §3.10) |
| F41 | MIPS DSP ASE no rule; TB poisoned | **NOT FIXED** (row 523) |
| F42 | CF_PARALLEL locked-RMW provenance superset | FIXED 646940f50f (row 528 stale) |
| F43 | LOCK NEG under CF_PARALLEL; no declared-vs-delivered width oracle | **NOT FIXED** (rows 529, 530) |
| F44 | FLDENV access_prepare MMU_DATA_STORE (upstream QEMU bug; spurious #PF on read-only page) | **NOT FIXED** (target/i386/tcg/fpu_helper.c:2562 **(verified)**). Report upstream with a fix path, per CLAUDE.md |
| F45-F48 | Capstone PEXTR/MSA/store-move/FCMOV defects | Referee-only (tools/cst_referee.py); wire-irrelevant |
| F49 | Block-exit PC write on last insn (nop wrote pc) | FIXED 12d94ec903, c884129eb5 |
| F50 | MIPS delay-slot transfer attributed to slot (1,991/6,549) | Fix ed6253eaf7 is an ORPHAN. Golden uses the borrow at translate.c:16104. **Equivalence UNVERIFIED** |
| F51 | Ledger "CLOSED" rows citing orphans (cb26c3e774, 8e56cc1290, 99531d88a6, e3a693f357, 7139a6317d, f262adc415) | **Not in golden**; each must be re-verified |
| F52 | riscv j vs jal rd separation | OPEN (row 410) |
| F53 | Generic register-ID contradictions R1-R22 (§5.4) | **NOT FIXED**; none addressed in any commit |

### 5.3 Capabilities the design must account for (keep, or drop with a reason)

| Capability | What / why | Receipt |
|---|---|---|
| GenericOpcode vocabulary, about 68 classes incl. VEC_*, FP_*, PREFETCH/CACHE_FLUSH/TLB_FLUSH | latency class for consumer | generic_ids.h:48-157; vocabulary.cc:65-148 (one 68-row table) |
| Words stated at QEMU decode sites (decodetree `!word=`, x86/MIPS TSVs checked both ways at build) | Capstone-free classification | decodetree.py:1107-1116; scripts/insn-df-words.py; target/*/insn-df-words.tsv |
| BranchType taxonomy (9 values), BRANCH_COND flag, ATOMIC flag | RAS/predictor; atomics | generic_ids.h:158-195; qdep.cc:657-665 |
| Static taken target from QEMU at translation; resolved direction latch | ruling 17 | qemu-plugin.h:768-788, 2193-2208 |
| Register sets from TCG ops (pre-optimisation), mapped to 255 generic IDs via generated per-ISA tables | rename | 83aafea3cf; regmap/*.tsv |
| Dep block: dst_dep[d], store_data_dep[s], load_addr_dep[l], store_addr_dep[s]; bit layout src \| load-data \| imm; multi-limb to 511; absence = declared all-to-all | intra-instruction deps | format.rst:3555-3602, 3670-3679 |
| Per-destination provenance from QEMU (write/field prov, datum binding, RMW statement, MEMOP bits) | exact deps | 4af42ed668; f5c3a8b3f8; 646940f50f |
| Four lane-mask families + VEC + LANE_PARALLEL; kind/selector stated by QEMU | lanes | format.rst:3604-3694 |
| Memop→lane map with no field of its own (slot order = execution order; register via dep block; r-th memop → r-th active lane) | memop→lane (§0) | format.rst:3625-3651 (ld3 example) |
| Lane-granularity dependency reconstruction recipe | consumer-side precision | format.rst:3696-3729 |
| Helper-access fans (XSAVE/FXSAVE, LDn/STn, DC ZVA, CBO.ZERO, RVV unit-stride, MOPS) with datum | helper accesses visible | 4e13027832; 789fde35ac; d3a353b188 |
| Synthetic EA for prefetch/cache/TLB, in LOAD_ADDR[0] with width 0; counted | prefetcher model | format.rst §5.2; 96c8792b3c; d57d200283 |
| REP/MOPS self-loop one-instruction BB, per-iteration registers and memops | bounded slots; interruptible reality | format.rst "Bulk-memory self-loop BBs"; 30e2246c0e; e1c3e4a238 |
| Template-static max_dep_loads/stores; dynamic counts ≤ template; over-max/impossible/never-delivered lints | layout anchor; honesty | format.rst:3569-3574; f49bd1c188 |
| Immediate (one SLEB slot, operation width) | — | qdep.cc:671-690; e574e33e87 |
| METAFLAGS canonical flag byte | ISA-agnostic flags | format.rst:1093-1114 |
| Kills (`qemu_plugin_insn_reg_kills`) and X_STATIC/COMPUTED/TRANSFER bits | exposed but **unused** by the plugin (plugin-side helper grep) | qemu-plugin-dataflow.h:208, 405-408 |
| Offline referee (Capstone via Python) with adjudication rows | external truth, never on the wire | tools/cst_referee.py; tools/gapreport_rulings.tsv |

### 5.4 Generic register-ID space: policy against the actual tables

**Policy, verbatim.**
- 01 §3.4: share "exactly when a consumer ordering one against the other is right".
- generic_ids.h:292-298: "A FOLD THAT MANUFACTURES A DEPENDENCY IS A MAPPING DEFECT"; "only distinct
  hardware sharing an id is a collision."
- The same header still carries the contrary 6738bd9341-era text: "a register that exists in a SINGLE
  ISA never qualifies. Fold it onto whichever existing ID roughly matches its role"
  (generic_ids.h:288-291, 306-308).

So the policy text contradicts itself. The design must take 01 §3.4 alone.

**Budget.** Room is not a constraint:
- IDs used: x86_64 80, aarch64 86, riscv64 99, mipsel 109.
- 251 allocated + 3 holes (247-249) + REG_NONE.
- GPR32-59, FPR32-63, VEC32-63, PRED16-31, REG_DEBUG and REG_MATRIX are unused.

**WHY, in consumer terms.**
- A shared ID that a hot instruction both reads and writes builds a serial chain through the whole
  stream (vector or FP), so ILP collapses.
- A sub-field write published as a full redefinition of a shared ID adds a false edge **and** drops
  the true one.
- Two IDs for one physical register waste slots, and ordering survives only while every writer
  writes both.
- No ID silently loses the edge.

**Contradictions found.** None is fixed in golden. Receipts are from the register-ID helper unless
marked.

| # | Sev | Contradiction | Receipt |
|---|---|---|---|
| R1 | serial chain | riscv vl, vstart, vtype, vxrm and vxsat all → REG_VCTRL **(verified)**. Every vector op writes vstart and reads vl, so every vector op is ordered behind the previous vector op, not its vsetvli. Contradicts reference.rst:619-622 ("would look like it redefined vl"), format.rst:3029-3030, and limitations.rst:877-883 (vstart only on explicit accesses). Source comment admits "All six fold onto one generic id" (target/riscv/translate.c:1769-1773 **(verified)**). Introduced 58e3e4b9ea | regmap/riscv64.tsv:78-82; translate.c:846, 871 |
| R2 | false/lost | vxrm/vxsat in REG_VCTRL, while architecture.rst:671-675 says REG_FCSR. No fixed-point op states a vxrm read or vxsat write, so the edge exists only by accident through R1 | riscv64.tsv:81-82 |
| R3 | doc | `csrr vlenb` publishes no source (correct: it is a constant). reference.rst:605-608 and architecture.rst:676-678 say REG_SYS | trans_rvi.c.inc riscv_csr_df_atom |
| R4 | serial chain | riscv fcsr read+write on every rounding-form FP op, even with static rm (gen_fcsr_access, target/riscv/translate.c:897-904 **(verified)**). Contradicts limitations.rst:866-875 ("would put every FP instruction on a serial chain no implementation renames") | riscv64.tsv:42 |
| R5 | serial chain | aarch64 fp_status → REG_FCSR, read+write on every FP/SIMD helper (FPCR and FPSR on one ID). From 48653af97d; contradicts limitations.rst:866-875. Value route publishes FPCR while the dependency is FPSR | aarch64.tsv:18; insn-df-helper-usage.tsv:516,518 |
| R6 | serial chain | x87 fpuc, fpus, fptag and fpstt all → REG_FCSR; arithmetic RMW of fpus and push/pop RMW of TOP/tag serialise; control word readers ordered behind status writes | x86_64.tsv:40-43; i386/translate.c:3126-3139, 3197-3205 |
| R7 | lost | x86 MXCSR has no edge (noroute; no declaration). The ldmxcsr → addps rounding dependency is lost, while AArch64/RISC-V are over-serialised: one role, opposite answers | x86_64.gdb.tsv:30,39,43; limitations.rst:541-542 |
| R8 | false | x86 DF → REG_FLAGS: every string op ordered behind the last cmp | x86_64.tsv:23 |
| R9 | inconsistent | fs_base → REG_SEG3 (dataflow) vs REG_TLS (gdb value map) | x86_64.tsv:44 vs x86_64.gdb.tsv:37 |
| R10 | inconsistent | x87 status: REG_FLAGS (gdb) vs REG_FCSR (dataflow) | x86_64.gdb.tsv:38 vs x86_64.tsv:43 |
| R11 | wrong value | MIPS REG_FCSR value route is fcr0 (FIR, read-only), not fcr31 | mipsel.gdb.tsv:57-58 |
| R12 | false | MIPS FIR and FCSR share REG_FCSR | mipsel.tsv:80-81 |
| R13 | false + lost | MIPS fcc0..7 + FCSR on one ID; a per-code compare write is published as a full redefinition (merge read suppressed by preserve note, translate.c:4571-4580). So bc1t $fcc0 links to the fcc1 writer and loses the fcc0 writer. reference.rst:540-541 says fcc → REG_PRED | mips translate.c:2036-2045; 824885f738 |
| R14 | split | MSA W<n> low doubleword is the TCG global f<n> (msa_translate.c:174-179) → REG_FPR<n>, high → REG_VEC<n>: one physical register, two IDs. The w<n>.d0 rows are dead | mipsel.tsv:48-79, 139-202 |
| R15 | lost | MIPS CP0, UserLocal (rdhwr $29) and MSACSR have no rows and no declare_regfile; contradicts reference.rst:610-611 and architecture.rst:680-683 | mipsel.tsv |
| R16 | lost | riscv M/S/H CSRs return NULL, so csrw sstatus/satp publish nothing (system mode) | trans_rvi.c.inc |
| R17 | lost | SME ZA/ZT0/SVCR unnamed; no REG_MATRIX row; no aarch64 REG_SYS row, so generic mrs/msr publish nothing. reference.rst:583-587 cites a nonexistent QEMU_PLUGIN_OP_SYSREG | translate.c:85-125 |
| R18-R22 | minor/doc | FFR → REG_VCTRL; RVV v0 listed under REG_PRED in docs but VEC0 in the table; MXU XR vs MSA W share REG_VEC (never co-resident); aarch64 r13/r14 → SP/LR vs X13/X14; regmap.h:100-101 stale HI/LO; limitations.rst:901-902 says HI/LO share an ID (contradicts 02d2e16c44) | — |

**Cases that comply:**
- AArch64 W/X, NZCV, Z/Q/D/S.
- XMM/YMM/ZMM.
- x87 ST by physical slot.
- MIPS FR=0 pair (both IDs touched).
- x0/$zero → REG_ZERO.

On x86 AL/AH/AX/EAX → REG_GPR0, see §3, item 2: the ID policy is right, but extent is missing and the
R7.1 status of the merge read is unresolved.

### 5.5 Doc and code inconsistencies in this area (carry none forward)

- format.rst:2468-2475: superseded INT_ADD rule.
- format.rst:2512: REP "identified from the Capstone prefix detail".
- format.rst:3731-3732: "branch … is the last instruction" vs :3087-3089 n-2.
- limitations.rst:809-922 and qemu_modifications.rst:1826-1850 describe Capstone operand metadata.
  `qemu_plugin_insn_info` and `qemu_plugin_operand` no longer exist.
- architecture.rst:2712-2715: scale/shift_type on qemu_plugin_operand.
- extending.rst:
  - line 34: isa_properties location;
  - lines 42-44: nonexistent fields;
  - line 52: `branch.cond` vs `jump.cond`;
  - line 166: `insn_dataflow_set_opcode` does not exist;
  - lines 77-87: the RISCV_VTYPE step, which the code never does.
- generic_ids.h:183-191: Capstone ids in comments.
- insn-dataflow.h:23 "five verbs" and :1158 "NO DECODE SITE REFUSES TODAY", both stale.
- champsim_tracer.cc:10170-10173 says borrow has no call site; it has one at mips:16104.

---

## 6. UNNECESSARY COMPLEXITY: machinery that only compensates (do not carry)

| # | Machinery | Compensates for | Receipt | Clean-design note |
|---|---|---|---|---|
| U1 | Dep-refiner library (dep_passthrough, dep_lea, x86 stack, vec_struct) | Capstone's phantom or missing operands | 2b4ddc67e2; 786eee819a; retired at b04bf6a6ff (project_behavioral_oracle.md:100-103) | Already gone from code. Its comments survive (output.cc:2257-2449, mnemonics.h). Provenance replaces it |
| U2 | disas/capstone.c boundary workarounds; mnemonic tables and audit generator | Capstone defects and role ambiguity | external_capstone_*.md; CLAUDE.md | Referee-only now; never in the tracer |
| U3 | Duplicate derivations: BRANCH_REP from self_loop computed twice; splitter re-runs the vocabulary lookup instead of reading the seated template | Ordering of split vs seat | qdep.cc:1053-1076; champsim_tracer.cc:10103-10137 | One fact, one computation |
| U4 | Delay-slot exception by rule-name strcmp (`OPC_ERET`/`OPC_DERET`) | QEMU states no delay-slot fact | champsim_tracer.cc:10175-10189 | QEMU should state it per instruction; this also covers R6 compact/forbidden slots |
| U5 | Memop attribution by PC match, lockstep rescan, straggler carry, orphan drop, impossible-slot lint with opcode-class exemptions | Memory callbacks carry no (insn) identity; TB ≠ BB | mem_access_recorder.cc:341-500; champsim_tracer.cc:11150-11153 | Needs a per-access instruction identity from QEMU |
| U6 | Branch direction by PC inference + latch override + agree/mismatch counters | Last-branch-only latch | champsim_tracer.cc:8212-8255 | Needs a per-executed-branch outcome; two mechanisms for one fact |
| U7 | Insert/extract memop lane taken from `f->immediate` | vec_lane not kept plugin-side | output.cc:2323-2327 | QEMU already states vec_lane; Capstone-era leftover |
| U8 | Lane rank from dep masks with stated-rank override | Older refiner attribution | output.cc:2335-2388 | memop_datum states it |
| U9 | `reg_is_vector_wide` by generic-ID range | No register-class fact in the ABI | qdep.cc:419-434 | Predicates and ZA never get lanes |
| U10 | Two register namespaces + generated maps + alias inserter | Dataflow names ≠ gdbstub register handles | regmap/*.tsv, *.gdb.tsv; isa_properties.cc:85-118 | One QEMU handle for identity and value. R9/R10/R11 are bugs this split produced |
| U11 | Plugin-evaluated synthetic EA (reads registers at exec, computes base + idx<<sh + disp; dead `scale`/`shift_type`) | QEMU does not compute the no-access EA | qdep.cc:1104-1201; champsim_tracer.h:721-729 | QEMU's translator could emit the address computation |
| U12 | Canonical-insn dedup map (identical consecutive pc/bytes) | REP translated as repeated insn in a TB | champsim_tracer.cc:10983-11104 | Representation artifact |
| U13 | Dead RISCV_VTYPE lane kind, gate, source register and fallback | Never wired | qdep.cc:495,520-522; output.cc:2237-2305 | Delete. The real need (vl/v0 lane gate) is an instrument gap (§4.5) |
| U14 | `include_implicit_regs` field (unread, comment contradicts table) | — | mnemonics.h:442-453; isa_properties.cc:230 | Dead |
| U15 | Per-target lowering repairs: pxor fold, lazy-flags carry-in, MIPS const-fold, dupm_vec, exclusive_val/xmm_t0 scratch, epilogue windows, RIP fold | TCG emission artifacts seen by an op-stream reader inside QEMU | de4a847a4b, 4976b57fb8, 40b2d45b25, ad9ad531c3, 4af42ed668, 12d94ec903, 2908184fb0 | Each is real information (L6). Under "expose the steps" the reader still meets every one of them. The design must decide where the fold knowledge lives: QEMU exposing pre-fold facts vs plugin rules. Not removable as such |
| U16 | REP trailing-pass suppression / exit-edge recovery | Pre-source-fix artifact | 5a6cb09d0a ("no longer fire") | Vestigial |
| U17 | MOPS spec clamp; WP dedup/refund | Monolithic helper with a garbage WP size | helper-a64.c:1843; project_rebuild_writing_program.md:90 | Ruled vestigial and corrupting (F21, F22) |
| U18 | Poison gate refusing whole TBs on an undecoded insn | Missing rules (MIPS DSP) | architecture.rst:2375-2382; row 523 | Loses CP content; the fix is coverage |
| U19 | REP/MOPS per-vCPU last-instruction globals (rep_iters/pc/complete/reenter/chunk/bytes, mops_report) + pc tag "so a consumer that reaches the accounting later … can tell and fall back" | Deferred consumption; QEMU translates REP differently under icount/single-step | include/hw/core/cpu.h:695-780 **(verified)** | The `reenter`/`chunk` facts exist only to undo QEMU's translation variance. A per-iteration event at the moment it happens removes the pc tag and fallback |

---

## 7. Constraints the design must satisfy (derived; not a block structure)

1. **Classification and branch class.**
   - Every reachable encoding gets a rule, a class, and a branch class, on all four ISAs.
     §4.6 lists today's holes: MSA, rel6, DSP, SYS/MRS/MSR/TLBI/ZVA, CPY*, x86 multi0F/3dnow/x87 tail,
     MIPS switch "-" rows.
   - The vocabulary must express at least exception-return and trap distinctly from return and
     syscall, so RAS behaviour is right.
2. **Decode-site-only facts are exposed by QEMU as statements of fact:** rule identity, folded
   immediates and lane selectors, access granule, helper-internal accesses and datum, no-access EAs,
   vece/oprsz/kind. Anything derivable from exposed behaviour (reg sets, provenance, transfer shape)
   is derived on the plugin side of the boundary (project_intended_architecture.md). The design states
   the side for each fact.
3. **Memory-access shape must be the architectural shape**, identical across user mode, system mode,
   CP and WP:
   - DC ZVA and CBO.ZERO are one block write.
   - INS is one store.
   - No spec clamp.

   Where QEMU's helper delivers otherwise, the interface changes.
4. **Partial writes publish no fabricated source and carry their extent** (bytes/lanes written) for
   GPR, FP and vector destinations. The R7.1 merge question becomes the consumer's policy. Resolve the
   x86 deposit contradiction (§3, item 1) by measurement.
5. **Generic register IDs follow 01 §3.4 alone.** Specifically:
   - Split control from sticky status: FPCR/FPSR, frm/fflags, x87 CW vs SW/TW, MXCSR.
   - Take vstart and vxrm/vxsat off vl/vtype.
   - Give vlenb and FIR no edge.
   - Make MIPS fcc per-code or published as a merge.
   - Use one ID per physical register (MSA W = F).
   - Fill the lost ones: MXCSR, CP0, UserLocal, MSACSR, S/M CSRs, SME, aarch64 sysregs.
   - Use one namespace for identity and value.

   Budget allows all of it (§5.4).
6. **Lanes come from stated kind and shape**, never from implicit-UNIFORM-by-expansion where the
   operation is not elementwise. The predicate/mask/vl lane gate is either exposed at execution or
   declared a chosen bound (01 §3.10 lists SVE predicate value and RVV vstart/tail as chosen bounds).
7. **Refusal is honest absence**, counted per cause. Caps are derived from the reachable population
   and measured (the WRITES census pattern, insn-dataflow.h:150-176), never chosen by rarity.
8. **Branch target, direction and indirect target come from QEMU at the executed branch**, not from
   the next TB (maintainer_directions_verbatim.md:125; ruling 17).
9. **The delay-slot property is stated per instruction by QEMU.** The order stays [branch, slot] with
   real PCs.
10. **Carry forward unfixed golden bugs as requirements, not as matches:** F14 GAP B, F21, F22, F37,
    F39-F41, F43, F44 (upstream), F34 residue, F53 (R1-R22).
