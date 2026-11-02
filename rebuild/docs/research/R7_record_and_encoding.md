# R7 — The record a consumer receives, and how it is encoded

Research dossier for Layer 2. Tree verified: `/mnt/md0/QEMU/qemu`, branch `tracer-rebuild`
(`test -d contrib/plugins/champsim_tracer && git rev-parse --abbrev-ref HEAD` -> `tracer-rebuild`).
The golden is read here only as **evidence**: what it carries, what it costs, what went wrong.
Paths below are relative to `contrib/plugins/champsim_tracer/` unless absolute. `fmt` = `docs/format.rst`.

This dossier keeps two things apart throughout:
- **INFORMATION**: the facts a consumer learns. It is fixed by the purpose, by reality and by Layer 1.
- **ENCODING**: how those facts are laid out in bytes. It is replaceable. Tester (e) asks for it to be
  replaceable.

---

## 1. REALITY — what the consumer is and how it reads

### 1.1 What a microarchitectural simulator does with a trace
ChampSim and its peers are trace-driven, timing-free-input simulators. They consume a stream of
instructions in **commit order**. They model fetch, decode, rename, OoO issue, the caches and the
predictors themselves, from these per-instruction facts:
- **Identity and static shape.** The PC, the instruction size and bytes (for the fetch and decode width
  and the I-cache), an opcode class (to pick a functional unit and latency), and whether it is a
  branch and which kind (for the BTB, RAS and indirect predictor).
- **Register dataflow.** The source and destination register IDs, which drive rename and the
  dependency wakeup. Values are needed only by value-prediction studies.
- **Memory.** The effective address and size of each load and store. ChampSim's native `input_instr`
  carries up to 2 destination memory addresses and 4 source memory addresses per instruction. Values
  are again only for value or compression studies. Physical addresses are needed when the cache
  hierarchy is physically indexed and the trace spans address spaces.
- **Branch outcome.** Taken or not, and the target, for every branch. ChampSim's native format carries
  `is_branch` and `branch_taken`, and derives the target from the next record's IP. That works only
  because its records are strictly sequential, with no OS interposition (see fmt §5.6 "Successor
  adjacency and diversion" for why that fails in system mode).
- **Wrong path** (this tracer's distinctive content). The blocks a mispredicting frontend would fetch.
  They are consumed only when the model mispredicts. A simulator with a perfect or idealized predictor,
  or a CP-only study, never needs them.

### 1.2 Access patterns a real consumer uses
1. **Sequential replay, CP only.** This is the dominant pattern. It runs one pass, front to back, at
   simulator speed, which is typically 0.1–2 MIPS for detailed OoO models. The decoder must never be
   the bottleneck and must run in bounded memory. ChampSim itself reads its native traces through an
   `xz -dc`/`gzip -dc` pipe, purely sequentially.
2. **Sequential replay, CP plus WP on demand.** At a mispredict the model asks for the wrong-path
   blocks attached to the branch it just mispredicted. Most entries' wrong paths are never asked for:
   with a 95% accurate predictor, about 1 in 20 branches mispredicts.
3. **Skip to a point.** Warm-up is the case here. The header's `warmup_end_trace_insn_idx` exists so
   a consumer can find the warmup-to-measure boundary (fmt Step 2.13). Others are resuming, sampling,
   and parallel simulation of slices.
4. **Per-context filtering.** One `(thread_id, asid)` strand is treated as one instruction stream
   (fmt §4, "Order"). Multi-core consumers map threads onto cores.
5. **Offline analysis.** Histograms, the profile, byte budgets and referee scoring. These are
   aggregate scans that often touch one column (for example only branch outcomes, or only load
   addresses).

### 1.3 Scale (reality, measured)
- **Rate.** Twenty million CP instructions in a few minutes or less is the bar (01 §3.12). At
  `wpdepth=64` the WP block count is about 15x the CP block count ("the ~15x greater WP block count",
  sha `1ef7c1c1e3` *branch FIDs as PC offsets + wrong-path coverage via the WP overlay*). The record
  volume is therefore dominated by WP.
- **Size.** On 20M CP instructions of mcf_r at depth 64, with memdata and regdata on, the trace was
  2.04 GiB under a per-chain WP overlay reset and 672 MiB under the persistent WP overlay. Wall time
  went from 4:49 to 3:22 (sha `6fd48c7aa4` *Format v1.9: persistent WP delta-encoding overlay*).
- **System mode.** One x86_64 system trace at wp16 had 4,103,111 templates holding 21,005,099
  instructions, 418,877,139 CP entries and 1,490,932,876 chain blocks. Raw it was 22 GB; repacked
  with zstd it was 4 GB. Its wire header alone was 385 MB (shas `f81dd62ad8`, `2e6e7651b9`).
- **Real traces reach hundreds of GiB** (01 §3.12).

---

## 2. INTENT — what the record must carry, and the rules on how

| Requirement | Source |
|---|---|
| Per instruction: opcode, registers, memops, and the natural requirements of those (register data, memory data, memory addresses), intra-instruction dependencies, vector lanes, and memop-to-lane mappings | purpose statement (01 §0) |
| A deduplicated dictionary of true BBs (static shape, identity by `template_id`, never by `start_pc`) and a body timeline that keys each invocation to a template | 01 §3.2 |
| An effective address and size on every memop, always; a value when capture is on; a synthesized EA for prefetch, cache-op and TLB-op instructions; REP/MOPS emitted one access per entry | 01 §3.3 |
| Source and destination sets, generic register IDs, lane masks in four dynamic per-slot classes | 01 §3.4 |
| The resolved direction and target on every branch-terminated block, CP and WP | 01 §3.5 |
| `(thread_id, asid)` and a SYSTEM bit on every record; fault depth; partial-block ranges | 01 §3.6 |
| One stand-alone `.cst` per simpoint, with its own header, dictionary and body | 01 §3.7 |
| Determinism: a pinned single-vCPU user trace is bit-deterministic, WP included | 01 §3.9 |
| Deliberate bounds: 512 slots, 64-byte values, 255 generic register IDs | 01 §3.10 |
| Offline tools, an external referee and the validator, all reading after the trace is written | 01 §3.11 |
| 20M instructions in a few minutes; the body streams to disk; size, decode cost and decode memory judged as correctness | 01 §3.12 |
| No information loss | 01 §4.6 |
| **Never fabricate an unobserved value; declare it absent or unresolved** | 01 §4.7 |
| The golden's layout is not a spec. The maintainer's own format changes (low branch FIDs, initial values in templates, a lazy WP layer, database backends) confirm this | 01 §4a, first row |

Tester points, verbatim (maintainer, `/mnt/md0/QEMU/cst_runs/scratch/l2/maintainer_directions_verbatim.md`
line 125):
> a. branch direction and target fids are large despite being emitted for nearly every record. They
> should be the lower FIDs so 16-bit FID encodings don't need to be used often. This is the same
> discipline applied to the current FID ordering. b. Templates should be initialized with initial FID
> slots and their first-allocated values. This allows consumers to pre-allocate space for each FID's
> data. c. Wrong-path overlay should be flushed and applied lazily on top of the main correct-path
> overlay to track deltas, such that the wrong-path does not need to always be decoded, just when it
> is needed. The template initial FID values help to keep the state-overheads of wrong-path entries
> which never see correct-path visits to base deltas off of low. [...] e. keep the trace-encoding
> separable from the tracer, experimentation with database files should be attempted instead of the
> complex encoding we are currently using, to simplify encode and decode into well understood and
> maintained open-source formats + libraries, so we don't need to optimize for size and read
> efficiency, we rely on a different library to do that.

---

## 3. THE INFORMATION CONTENT — every record kind and fact the trace carries today

This section gives the information first; the encoding of each item is in §4. "Why it exists" is the
consumer need. Receipts point to fmt sections.

### 3.1 Container and header (per segment)
| Fact | Why it exists | Receipt |
|---|---|---|
| Magic / format epoch | rejects a reader built for another layout | fmt "The magic epoch" |
| ISA | selects the consumer's ISA model | fmt Step 2.2 |
| Feature flags: MEM_DATA, REG_DATA, PROFILE, WP, FAULT, PHYSADDR | say which optional facts may appear | fmt §2 |
| `start_insn`, `warmup_insns`, `total_target_insns` | where the window sits on the global instruction clock; the targeted length | fmt §3 |
| `simpoint_weight` | lets the per-simpoint traces be rebuilt into a whole-program metric | fmt Step 2.7 |
| `command`, `datetime`, `comment`, `target_name` strings | provenance and reproducibility (the `command` string is also the only place `wpdepth` is recorded, fmt §4.4) | fmt Step 2.8–2.11 |
| Encoding maps (12 maps, value to name) | make every numeric domain self-describing | fmt §3.1 |
| `warmup_end_trace_insn_idx` | the trace position of the warmup/measure boundary, bridging the BBV window clock and the fanned-out body (REP/MOPS) | fmt Step 2.13 |

### 3.2 Template (the dictionary entry, one per true BB revision)
| Fact | Why | Receipt |
|---|---|---|
| `template_id` (the sole identity) | SMC revisions share a `start_pc` | fmt Step 0, §6 |
| `start_pc`, `num_insns`, per-instruction `pc_delta` | fetch addresses; the I-cache footprint | fmt Step 4.3–4.4 |
| `fall_through_pc`, `n_targets` and `target_pc[]` (CP-observed, up to 16 for indirect) | both terminal edges, so a consumer can model the not-taken side and BTB contents | fmt Step 4.3, §6 closing paragraph |
| `symbol_name` | human orientation | fmt Step 4.3 |
| Per instruction: opcode, branch_type, flags (BRANCH_COND, HAS_IMM, ATOMIC, VEC, LANE_PARALLEL, HAS_DEP_BLOCK, SYSTEM), src_regs[], dst_regs[], `max_dep_loads`, `max_dep_stores`, immediate, size and raw bytes | the static per-instruction facts of the purpose statement | fmt Step 4.4, §2 |
| Dependency sub-block: `dst_dep`, `store_data_dep`, `load_addr_dep`, `store_addr_dep` masks | intra-instruction dependencies (purpose statement); memop-to-register association (fmt §6 "Vector lane masks") | fmt Step 4.5, §6 |
| Profile block: exec_cp/exec_wp, per-target taken/not-taken for CP and WP, per instruction memops_cp/wp, access-pattern class, data-is-address bits, address span | PGO-style annotation that a consumer may discard (01 §3.2) | fmt Step 4.6, §6 |

### 3.3 Body records
| Record | Fact it carries | Why | Receipt |
|---|---|---|---|
| ASID_SWITCH | the compact asid index; on first sighting, the `root_phys` label and a reserved `sig` | memory is keyed `(asid, vaddr)` | fmt §4.1a |
| THREAD_SWITCH | the guest-thread id for the following entries | per-strand streams; per-thread state | fmt §4.1 |
| REGFILE | a thread's initial architectural registers (`gen_id`, width, LE bytes) | seeds the consumer's register model so DST snapshots give absolute values | fmt §4.6 |
| DEVIO_START/STOP | a block-device request (id, rw, bytes, block, owner when exact) | system-mode I/O blocking behaviour | fmt §4.1b |
| ENTRY | one contiguous run of one CP true-BB invocation: the template, a CP field section, and a WP chain | the timeline | fmt §4.2 |
| WP chain (inside ENTRY) | the ordered speculative blocks fetched after this entry's terminating branch, each with its own field section | wrong-path fetch (01 §3.5) | fmt §4.3 |
| IFRAME | an absolute re-encoding of the preceding ENTRY | validation of delta replay only ("pure redundancy") | fmt §4.5 |
| END | the ENTRY count | completeness check | fmt Step 6.6 |
| trailing magic | truncation sentinel | pipe-compressed traces truncate | fmt §2; output.cc:4802–4805 |

### 3.4 Per-instruction dynamic facts (field families, all "per (template, ipos)")
| Family | Fact | Receipt |
|---|---|---|
| N_LOADS / N_STORES | the runtime memop count for this execution | fmt §5.1 |
| LOAD_ADDR{k} / STORE_ADDR{k} | the effective vaddr per slot, in execution order | fmt §5.1, §5.2 |
| LOAD_DATA{k} / STORE_DATA{k} | the value (up to 512 bits) | fmt §5.3 |
| LOAD_SIZE{k} / STORE_SIZE{k} | the access width | fmt §5.1 |
| DST_REG{k} / DST_REG_WIDTH{k} | the post-execution destination snapshot and its width | fmt §5.4 |
| METAFLAGS | a canonical Z/N/C/V/P byte (x86, AArch64) | fmt §2 |
| SRC/DST/LOAD_DATA/STORE_DATA_LANE_MASK{k} | the dynamic lane participation | fmt §6 |
| LOAD_PPAGE{k} / STORE_PPAGE{k} | the physical page base (system mode, `physaddr=1`) | fmt §5.3.1 |
| INSN_* (bytes, opcode, branch type, flags, immediate, size) | a per-execution override of template metadata | fmt §5.5 |
| BRANCH_TAKEN / BRANCH_TARGET | the resolved direction, and the successor as a displacement from the branch PC | fmt §5.6 |

### 3.5 Per-block dynamic facts (at BLOCK_POS)
| Field / flag | Fact | Receipt |
|---|---|---|
| BB_START / BB_STOP | the executed range `[start, stop)`, which is what makes interrupted blocks honest | fmt §4.2a, §5.7 |
| BB_FAULT_DEPTH | the exception-nesting depth | fmt §4.2a |
| BB_FAULT_INSN | the index of the synthetic-data fault in a WP block | fmt §4.4 |
| BB_FLAGS: SYNTHETIC_FAULT | a WP block consumed placeholder data (an attribute, never a terminator) | fmt §4.4 |
| BB_FLAGS: TRANSLATION_UNAVAIL | this WP block is its excursion's last, because the next fetch could not be translated | fmt §4.4 |
| BB_FLAGS: WP_FIRST_TARGET_UNAVAIL | on a CP entry: the excursion was kicked but its first fetch failed, so the chain is empty | fmt §4.4 |
| BB_FLAGS: THREAD_END | the last entry of a `(thread, asid)` context in this segment | fmt §4.2a |
| BB_FLAGS: BRANCH_UNRESOLVED | the range contains the branch but the successor was never observed; the branch cells are stale | fmt §5.6 |

### 3.6 Information the record does NOT carry, or carries only implicitly (gaps)
- **Why a WP excursion ended short of `wpdepth`** when a containment bail fired. "None of them is
  signalled"; the only test is to compare the chain's range sum with the `wpdepth` parsed from the
  `command` string (fmt §4.4). This is an information gap. `wpdepth` itself is not a header field.
- **A per-path data gate.** `wp_memdata` and `wp_regdata` exist as options (reference.rst
  "wp_memdata", "wp_regdata"). The header has a single MEM_DATA bit and a single REG_DATA bit. The
  decoder sets `has_data = true` for every materialised memop whenever MEM_DATA is set
  (tools/cst_decode.cc:1259–1262), on CP and WP alike. So a WP value that was not captured is
  rendered as a value.
- **Value absence per execution.** See §6.2. fmt §5.3 promises "a consumer distinguishes 'no value'
  from 'a value of zero' by the absence of the LOAD_DATA[k] field". Under delta persistence, absence
  means "unchanged" (fmt §5.7). The implementation instead signals a failed read-back as
  `data_size = 0` (champsim_tracer_mem_access_recorder.cc:119–123), and the decoder still sets
  `has_data` (cst_decode.cc:1262).
- **Memory ordering semantics** (acquire/release) are "not currently surfaced on the wire" (fmt §5.2,
  "Load-acquire / store-release").
- **Source register values** are deliberately absent. They are reconstructed from REGFILE plus the
  DST snapshots (fmt §5.4). This is an encoding choice that loses nothing, provided every write is
  observed, including writes from REP/MOPS sub-entries and writes from uncaptured paths.

---

## 4. THE ENCODING TODAY (evidence of one encoding, with its costs)

### 4.1 Container, compression and writer pipeline
- **Container.** A POSIX ustar archive with exactly two members, `body.cst[.codec]` first and
  `header.cst[.codec]` second (fmt §1). The tar writer is champsim_tracer_tar.cc (212 lines). It uses
  a GNU base-256 size for members over 8 GiB (tar.cc lines 50–60).
- **Assembly at close copies the whole body.** Each member is written through the compressor to a temp
  file (`<out>.body_tmp<ext>`, trace_segment_manager.cc:236–242). At finish, `cst_tar_pack` freads
  and fwrites the body temp into the archive and then unlinks it (trace_segment_manager.cc:354–364;
  tar.cc fopen/fread/fwrite loop). The close therefore rewrites the full compressed body: close time
  and disk write grow with trace size.
- **The header is written last** because the templates (with their run-aggregated profile) are
  serialized at segment finish (output.cc:4789–4818, `write_bin_templates` under `data_lock`). The
  whole dictionary stays in plugin memory until close.
- **Compression.** `compress=<shell command>` is popen'd once per member, and the codec is inferred
  from the command into the member suffix (trace_segment_manager.cc:57–85, 171–190; reference.rst
  `compress=`). The decoder forks a decompressor plus a feeder child (tools/cst_format.cc, the
  `ChildProcessSource` around lines 710–770). There is no seekable compression: random access inside
  a compressed body is impossible, so a consumer must decompress from byte 0.
- **Async writer.** champsim_tracer_writer.cc (322 lines) is an SPSC chunk queue of 16 × 4 MiB = 64 MiB
  in flight per segment. It exists to decouple the vCPU thread from compressor stalls ("every
  compressor stall blocks the QEMU thread and deforms the guest workload's timing", writer.cc:1–8). It
  blocks honestly on a slow sink (writer.cc:23–31).
- **The body streams.** Records go through `bw_raw` to `writer_submit` (output.cc:110–132). Only
  per-entry scratch is buffered; the body is never whole in memory.

### 4.2 Body record framing
- One tag byte per record. The body-tag space is **closed**: an unknown tag cannot be skipped, so a new
  record kind needs an epoch bump (fmt "Forward compatibility", 4th bullet).
- ENTRY = tag, then an SLEB template delta, then a CP `section` (ULEB length plus payload), then, if
  WP, a WP chain `section` (fmt Step 6.4). A chain = a ULEB `num_wp`, then per block an SLEB template
  delta and a `section` (Step 6.8).
- **The WP chain is length-prefixed**, so a CP-only reader skips it by length without decoding
  (tools/cst_decode.cc:1946–1957, `SectionScope`; cst_audit_main.cc:678).

### 4.3 Field-delta sections — the core of the encoding
- A record is `ipos_delta:ULEB, fid:ULEB, delta:SLEB_WIDE` (fmt Step 6.9). Records are sorted
  non-descending by `(ipos, fid)`, which the writer enforces with a stable sort (output.cc:3019–3021,
  3454). The position `ipos == num_insns` is BLOCK_POS (fmt §5.7).
- **State is keyed `(template_id, ins_pos, field_id)` and persists for the whole body stream**, per
  `(asid, thread)` context (fmt §5; output.cc:4728, 4754–4757, ctx_key = asid<<32 | tid). A value
  equal to the last value at the same static instruction costs zero bytes. This keying by static
  instruction, not by stream adjacency, is where the size comes from: a load at a fixed static
  instruction with a constant stride costs a 1-byte delta.
- **Baseline at first observation = `template_default`**. That is 0 for most families, the template's
  own value for INSN_*, and `num_insns` for BB_STOP (fmt §5, "template_default is a function of all
  three key components"). So the first sighting of any address, value or branch target pays its full
  magnitude in SLEB form. A 47-bit user address is a 7-byte SLEB.
- **Omission means "unchanged", never "absent"** (fmt §5.7). The writer must re-stage a return to the
  default (fmt §4.4; the worked example, entry C, fmt §5.7).
- **Writer state store.** A two-plane block per template: a scalar u64 plane (17 fixed cells plus 11
  scalar families × max_slots) and a wide U512 plane (3 families × max_slots). It is sized to the
  high-water slot count and grown lazily with a re-layout copy, with an FID-to-location LUT of 8192
  entries (output.cc:1242–1291, 1303–1420, 1506–1530). The per-template vector index replaced a glib
  hash that was "~10% of runtime on mcf" (output.cc:1332–1337). The LUT replaced a branch chain that
  was "2.6% of runtime" (output.cc:1344–1347).
- **Two extract paths per family**, `extr_*` for U512 and `extr_u64_*` for scalars
  (output.cc:1773–2490), which is duplication that exists for speed.

### 4.4 FID allocation and its ordering discipline (tester a)
Numeric assignment, from champsim_tracer.h:371–510. The values are computed from the macros at
`FID_SLOT_COUNT = 512`, `CST_FID_SLOT_STRIDE = 8`:

| Block | IDs | ULEB bytes |
|---|---|---|
| N_LOADS, N_STORES, METAFLAGS | 0, 1, 2 | 1 |
| 8 slotted families interleaved by slot (LOAD_ADDR, STORE_ADDR, LOAD_DATA, STORE_DATA, DST_REG, LOAD_SIZE, STORE_SIZE, DST_REG_WIDTH): slot k of family f = 3+f+8k | 3 .. 4098 | 1 for slot 0..14 (all families) and slot 15 (first five families); 2 beyond |
| 4 lane-mask families, stride 4 | 4099 .. 6146 | 2 |
| INSN_BYTES_LO .. INSN_SIZE, EXTENDED | 6147 .. 6154 | 2 |
| LOAD_PPAGE / STORE_PPAGE, stride 2 | 6155 .. 7178 | 2 |
| **BRANCH_TAKEN, BRANCH_TARGET** | **7179, 7180** | **2** |
| BB_START, BB_STOP, BB_FLAGS, BB_FAULT_DEPTH, BB_FAULT_INSN | 7181 .. 7185 | 2 |

- **Discipline today.** "hot fields — slot counts, metaflags, and low-slot memops + destination
  snapshots — collectively occupy IDs < 128 and therefore emit as a single ULEB byte" (fmt §5.1
  "Layout intent"). It is enforced by `static_assert(CST_FID_DST_REG_WIDTH_BASE < 128)`
  (champsim_tracer.h:545). The whole space stays under 2^14, so no FID is 3 bytes
  (champsim_tracer.h:541).
- **Why the branch and block FIDs are high.** Append-only placement for backward compatibility:
  "Placed AFTER the physical-page block so no pre-existing field-id moves" (champsim_tracer.h:468);
  the PPAGE block went "AFTER the reserved EXTENDED escape ... so no pre-existing field-id moves: a
  trace produced without the flag is byte-identical" (champsim_tracer.h:442–445). The reason was
  byte-stability against older traces. That reason is dead with "wire parity" (01 §4a). The
  block-level FIDs' placement is "purely a byte-cost choice" (fmt §5.1).
- **How often they are actually emitted.** On the CP side, a direct branch costs one record at first
  sighting and zero bytes afterwards. A conditional branch pays only when its direction flips; an
  indirect one, when its target moves (fmt §5.6). On system churn, "~93% of block executions emit zero
  branch bytes", and branch records were 7.92% of field-delta bytes on x86_64 and 6.34% on mipsel
  (sha `1ef7c1c1e3`). The tester's "emitted for nearly every record" therefore holds for the
  branch-*bearing* population whenever deltas do not collapse: a first WP visit, any per-chain-flushed
  WP overlay (tester c), conditional flips, and the BB_START/BB_STOP records on every partial entry.
  **Interaction.** Under tester (c)'s flushed WP overlay, every WP block's branch cell would be a
  first observation against the CP or template baseline, so branch FIDs would ride most WP blocks. Low
  IDs for them then matter more.
- **Stale counts in the source.** champsim_tracer.h:344–346 says "slot k's five family IDs ... slot
  0..24 → 1 byte, 25..63 → 2". The stride is 8 and slots stop being 1-byte after slot 15. Decoders
  resolve every FID through the `field_id` map by name, never by arithmetic (decoder.rst "Slot
  families resolve by full name"). A renumbering therefore needs no reader change.
- **Cost of the map itself.** The `field_id` map names every slot of every family, "about 180 KiB per
  segment header at 512 slots ... compresses to a few KiB" (fmt §3.1). In the cst_audit sample the
  preamble plus maps are 67% of a small trace's header (decoder.rst, sample output: 23.74 KiB of
  35.41 KiB). This is a fixed per-segment cost, and it is paid once per simpoint trace.

### 4.5 CP and WP overlays (tester c)
- **Today.** Two persistent overlays per context. A WP record's baseline is the WP overlay, then the CP
  overlay on a miss, then the template default. WP updates land only in the WP overlay, "which
  persists for the whole body stream" (fmt §4.3, §5 diagram). The writer passes `wp_state` with
  `wp_base = cp_state` (output.cc:4754–4763, 3845).
- **History.** Before v1.9 the WP overlay was **reset to a CP-state copy at every chain start**. That
  reset was replaced because "the per-chain reset paid first-observation cost on every record in every
  chain. Hot WP templates re-visited from many chains (very common — shared library code is reached
  from 100K+ different CP branches)". Measured: 2.04 GiB to 672 MiB, and WP memop-count records
  24.8M to 21.6K (sha `6fd48c7aa4`). A stale comment still describes the old model: "WP state forks
  from CP at chain start, discarded at chain end" (output.cc:1100–1102), along with the retired
  `EXTRA_*` path.
- **What a reader can and cannot do today.** A CP-only replay skips every WP chain by length; CP state
  never depends on WP (fmt §5: "CP reconstruction is unaffected by speculative side effects"). But
  decoding the WP chain of entry N requires the WP overlay accumulated over **every earlier chain** of
  that context. A consumer that wants WP only at mispredicts must still apply all prior WP sections.
  The decoder also forces CP field decode whenever WP fields are wanted (cst_decode.cc:1972–1977). So
  "decode WP only when it is needed" is impossible today. That is the property tester (c) asks for.
- **What tester (c) trades.** A flushed or lazy WP layer makes each chain decodable from CP state plus
  its own bytes. Its first-observation cost is the cost v1.9 removed (about 3x size on mcf), unless the
  baseline for a WP-only template is something better than 0. Tester (b)'s template initial values are
  that better baseline ("help to keep the state-overheads of wrong-path entries which never see
  correct-path visits to base deltas off of low"). The 3x figure was measured against a CP-copy-or-zero
  baseline, without initial values. No measurement with initial values exists.

### 4.6 What templates carry at mint (tester b)
- **Today a template carries only static shape** (fmt §6; `write_bin_templates`, output.cc:1026–1089).
  It has **no** per-field initial values, and **no** per-instruction slot inventory beyond
  `max_dep_loads` / `max_dep_stores` (the static MAX counts) and `n_dst` (fmt Step 4.4).
- **Consumers grow state lazily.** The writer block starts at `max_slots = 1` and is re-laid-out on
  growth (output.cc:1483–1486, 1498–1530). The decoder "mirrors the writer's lazy max_slots design"
  (cst_decode.cc:105). It also needs a liveness pre-pass to free template state (sha `f81dd62ad8`,
  below), because nothing in the record says when a template's state is dead.
- **When templates are written.** Templates are serialized at segment close, so their content is
  known whole and includes the run-aggregated profile. A "first-allocated value" is known to the
  writer at the template's first execution, which is earlier. Writing it into the header at close is
  possible, because the header is written last. The first-entry delta would then be against that
  value; the first such delta is zero by construction.
- **Templates never executed on CP** include WP-only templates (now required: "The golden should be
  including first-seen templates on the wrong-path as well", maintainer verbatim line 5) and
  opportunistic branch alternates with zero counts (fmt §2, "Never-executed fetch/decode coverage").
  Their initial values would be WP-first values or nothing.
- **Constraint.** 01 §4.7 forbids fabricating. A template initial value must be an *observed* value,
  the first observation, never an invented default. A slot never observed must say so. For example,
  a template minted only as a branch alternate has no observed dynamic values at all.

### 4.7 Lines of code — the encoding and its readers
| Part | File | Lines |
|---|---|---|
| Encoder (maps, templates, field-delta, profile, body stream, IFRAME, DEVIO) | champsim_tracer_output.cc | 4853 |
| Wire constants (FIDs, flags, tags) | champsim_tracer.h (wire part, lines ~200–560 of 1919) | ~360 |
| Async writer | champsim_tracer_writer.cc / .h | 322 / 44 |
| ustar writer | champsim_tracer_tar.cc / .h | 212 / 49 |
| Segment and member sinks, compression popen, tar assembly | champsim_tracer_trace_segment_manager.cc / .h | 375 / 108 |
| Decoder core (walker, field replay, lint) | tools/cst_decode.cc, cst_decode.h, cst_lint.h | 2212 + 489 + 1106 |
| Format parsing, ustar reader, decompressor child | tools/cst_format.cc / .h, cst_reader.h, cst_common.h | 1210 + 136 + 460 + 982 |
| cst_decode front end (disasm, legacy, verify-branch, show-deps/lanes) | tools/cst_decode_main.cc + cst_raw.cc/.h | 3300 + 777 + 42 |
| cst_audit (byte budget) | tools/cst_audit_main.cc | 1700 |
| cst_visualize | tools/cst_visualize.cc | 6870 |
| Validator's decode bridge (parses `--format=legacy` text) | validator/.../_cst_decode_runner.py | 2165 |

About 6,300 lines on the write side and about 7,800 of shared reader core and front end, before audit
and visualize, exist to produce and read one bespoke encoding.

### 4.8 Measured costs on record
- **Size and rate on mcf, 20M CP insns, wpdepth 64, memdata and regdata on.** 672 MiB, 3:22, under the
  persistent overlay; 2.04 GiB, 4:49, before it (sha `6fd48c7aa4`).
- **Decode RSS** (x86_64 system wp16, 4.1M templates, 418.9M CP entries, 1.49G chain blocks). The
  container used to be mmap'd whole, a 22 GB raw file could not be mapped under a 16 GiB cap, and the
  4 GB zstd decode died at 14.33 GB maxrss. The dictionary was about 500 B per instruction against
  "~18 B of wire header per instruction", plus a 2.25 GB lint. After the fixes the peak was 9.28 GB
  maxrss and the wall time 3193 s (the cells were contended) (sha `2e6e7651b9`, *the decoder reads a
  container as a stream and holds its dictionary at a quarter the size*). Freeing per-template state
  when no later record names it took mipsel wp16 from 10.91 GB to 4.27 GB (sha `f81dd62ad8`).
- **Validator text bridge.** `cst_decode --format=legacy` emits "roughly 27 lines per guest
  instruction, so a 20 M-instruction trace is ~540 M lines and tens of gigabytes of text". Holding it
  whole "exhausted 487 GiB of host RAM and took the machine down for two days"
  (_cst_decode_runner.py:745–760, the `_LineFile` docstring).
- **Header size.** 385 MB of wire header for 4.1M templates, "under separate adjudication as a
  writer-side defect" (sha `2e6e7651b9`).
- Further measured numbers from the evidence sweep are in §9.

---

## 5. THE OFFLINE CONSUMERS — what each needs from the record

| Consumer | Reads | What it needs | Receipt |
|---|---|---|---|
| `cst_decode` | the .cst directly, by streaming | everything; objdump-style text; `--format=legacy` for the validator; `raw` structural dump; `--verify-branch` (checks outcome FIDs against the architectural continuation); `--show-deps/--show-lanes` (lane-granularity dependency reconstruction); `--strict`; `--templates-only` | decoder.rst; cst_decode_main.cc option set |
| `cst_audit` | the .cst directly | **byte-level attribution of the encoding itself**: every byte counted once and rolled up to 100%, broken out per FID family | decoder.rst "cst_audit"; fmt is its subject |
| `cst_visualize` | the shared cst_decode walker | aggregate metrics (branch behaviour, access patterns, WP waste per 1000 CP, reuse distance, dependency chains), one trace at a time, with bounded memory | visualizer.rst, lines 14–139 and 310 |
| `cst_referee.py` | **not the .cst**: a QEMU-side capture corpus of `(isa, encoding)` rows | the raw instruction bytes and QEMU's register/opcode classification per encoding, which it compares with Capstone offline | tools/cst_referee.py docstring and `--in CORPUS` (lines 1871–1890) |
| validator | `cst_decode --format=legacy` text through `_cst_decode_runner.py` | all decoded fields; it must stay bounded on disk and in RAM (an 8-byte-per-line offset index, pread window) | _cst_decode_runner.py:1–30, 740–770; CLAUDE.md "Validator" |

**Constraint for any re-encoding.** cst_audit's job is defined in terms of the bespoke encoding
(bytes per FID family). Under a library format its question becomes the library's own column and size
statistics. The validator's coupling to a text rendering (27 lines per instruction) exists only
because nothing else could read the binary without a C++ decoder. A self-describing library format
can be read directly from Python.

---

## 6. CORRECTNESS AND ACCURACY OF THE RECORD — what makes an encoded fact wrong

### 6.1 The general rule
A record is right when the decoded value at `(entry, instruction, fact)` equals what was observed at
that execution, and is marked absent when nothing was observed. It is wrong when:
- a delta or cell is mis-keyed (the wrong template revision, the wrong position, the wrong context);
- a persisted cell is read as a fresh observation (stale);
- a gap is filled by the encoding's default (fabricated);
- a record is attributed to an instruction that could not produce it;
- bytes are lost, as in truncation or a dropped member.

### 6.2 The structural weakness: delta persistence cannot say "absent"
Under keyed persistence, an omitted record means "unchanged" (fmt §5.7). Every fact that can be
**absent on one execution** therefore needs a side channel, or it reads back as the previous
occupant's value. The golden met this problem one fact at a time:
- **Branch outcome.** An entry that does not reach its branch carries no outcome, and the consumer
  "must decide by the range ... never by whether records were present" (fmt §5.6 warning). An entry
  whose successor was unobserved needed a dedicated flag, `CST_BB_FLAG_BRANCH_UNRESOLVED`
  (champsim_tracer.h:296–302), because "staging nothing would read back as a repeat of the slot's
  previous occupant" (output.cc:3345–3350).
- **Executed range.** "Omitting the BB_START record instead would be the stuck-cell writer defect ...
  the entry would decode as [3, 7), a partial run that never happened" (fmt §5.7, entry C).
- **Memory data.** fmt §5.3 says absence of the field means "no value". Under persistence it means
  "the previous value". The writer signals a failed read-back as size 0 with a zeroed value
  (mem_access_recorder.cc:118–123; output.cc:1852–1860, value masked to `data_size`), and the decoder
  reports `has_data` for every memop when MEM_DATA is set (cst_decode.cc:1259–1262). The spec and the
  implementation disagree. The consumer-visible behaviour is "value 0, width 0", not "absent".
- **Physical page.** A memop with no translation "emits no record, so the running value simply holds
  the last real translation". On WP that is "best-effort, and possibly stale for the wild address"
  (fmt §5.3.1). The decoder can only treat a cell value of 0 as "never seen" (cst_decode.cc:1245–1257).
  This is a stale value presented as an observation. 01 §4.7 forbids it.
- **Slots past N_LOADS.** These are meaningless: "the delta stream leaves whatever the previous
  observation of that slot wrote" (fmt §5.1).
- **Per-path data gates** (`wp_memdata`, `wp_regdata`) have no per-path wire flag (§3.6).
- **Writer duty.** The writer must emit a return to the default, and "a reader has no way to tell a
  stuck value from a genuine repeat" (fmt §5.7).

**What a designer needs from this.** In a delta-persistent keyed encoding, "absent" has to be a
first-class state of the cell (a validity bit, a null) for every fact that can be unobserved. Without
it, each such fact grows its own flag and its own consumer rule. Columnar formats carry nulls natively
(definition levels in Parquet, a validity bitmap in Arrow, NULL in SQLite).

### 6.3 Other hard cases
- **Revision identity.** BLOCK_POS and every per-block size come from the referenced template's own
  `num_insns`, never from a sibling revision (fmt §5.7, "The position is the referenced template's
  own").
- **Range scoping.** A per-instruction record outside `[bb_start, bb_stop)` is malformed (fmt §4.2a).
  The range arrives last in its section, so a reader must apply the whole section before it
  interprets anything (fmt §5.7, "The whole section defines the entry"). That two-pass rule follows
  from the sort order.
- **Context keying.** The writer's overlays and the reader's replay tables must be keyed identically,
  by the WIRE asid, "BY CONSTRUCTION" (output.cc:4723–4728).
- **Attribution corruption.** "the class of bug where a `lui` 'carried' a thousand memops"
  (tools/cst_lint.h:1–15). The lint exists because a mis-attributed record decodes cleanly.
- **Truncation.** The trailing magic plus the END count (fmt §2, Step 7). Under a pipe compressor
  "truncation is the dominant corruption mode" (output.cc:4802–4805).
- **The epoch-0x1E lesson.** A reader that skipped unrecognised range records "would stay
  byte-synchronised while silently over-claiming executed instructions on every partial entry". So
  BB_START and BB_STOP are required names even though no parse depends on them (fmt "The magic epoch";
  Step 3.3(a)). That is information whose absence is undetectable from the bytes.

---

## 7. THE INSTRUMENT — what QEMU supplies to the record, and when

This area is the plugin-side output. The QEMU-facing facts it consumes are other dossiers' subject.
Here they matter only for **when** a fact is complete enough to encode:
- **Destination register values** are readable only once the next instruction starts, or at the next
  TB's `tb_exec` for a TB's tail (fmt §5.4 "Capture timing"). So an entry's last instruction is
  complete only when the successor runs, and an entry is emitted at the end of its block, never
  earlier (fmt §4.2a). The record cannot be finalized before the next TB executes. That is the
  "deferred" structure the maintainer flags (L2_DIRECTIONS item 3). It belongs to the capture design,
  but it sets when the encoder may write an entry.
- **Branch successor.** The CP successor is known at the next block's start. The resolved direction is
  stamped by the branch's translation (fmt §5.6). The WP successor is the walker's `commit_post_pc`
  (sha `1ef7c1c1e3`).
- **Memory values.** `qemu_plugin_mem_get_value` covers up to 128 bits. Wider values are read back with
  `qemu_plugin_read_memory_vaddr`, which can fail (mem_access_recorder.cc:84–123). A failure is an
  unobserved value and must be encodable as absent (§6.2).
- **Template content** is known at translation for static shape. The profile and `target_pc[]` (CP
  observed) are known only at segment end, which is why the header is written last.

---

## 8. DATABASE AND COLUMNAR OPTIONS (tester e) — facts only, no selection

The facts here are from general knowledge of the libraries as of 2026, not measured in this tree.
**Workload shape, for reference.** Rows come in three nestings: an entry; its instructions; each
instruction's memops, destination registers and lane masks. That is variable-length at two levels.
There is one WP chain per entry, and its blocks have the same nesting. Rows arrive in strict stream
order from one writer thread (under `exec_lock`). The volume is on the order of 10^8–10^9 instructions
per trace, with WP about 13x CP at depth 64. Most per-instruction facts repeat the value seen at the
same static instruction.

### 8.1 SQLite
- **License and library.** Public domain; a single C amalgamation, trivially vendored; no
  dependencies. C++ use is via the C API or thin wrappers. It is ubiquitous and readable from Python's
  stdlib `sqlite3`.
- **Storage.** Row-oriented B-tree pages, with varint record headers per row. There is **no built-in
  compression**: the official options (ZIPVFS, CEROD) are proprietary, and the open ones are
  third-party extensions (for example sqlite-zstd row or dictionary compression, compressed VFS
  shims). Per-row overhead is a record header, a rowid and page slack. Small-integer columns are
  stored as 1–8 byte varints.
- **Streaming append.** Supported: INSERT in large transactions with prepared statements. Writer
  throughput is typically hundreds of thousands to low millions of simple rows per second per thread
  when batched in big transactions, `journal_mode=WAL` or `OFF`, `synchronous=OFF`, and few indexes.
  Indexes on non-rowid columns slow inserts substantially. There is one writer at a time.
- **Random access.** Excellent: an indexed lookup by rowid or key, and range scans. A consumer can jump
  to entry N or to the WP rows of entry N directly. Concurrent readers are fine.
- **Nested and variable-length data.** There are no nested column types. The options are child tables
  keyed by parent id (an entries table, an instructions table, a memops table, each with foreign
  keys), a BLOB column holding a packed sub-record (which is then a custom encoding again), or JSON
  (large and slow).
- **Size limits.** The maximum database is about 281 TB. The default maximum row or BLOB is 1 GB
  (`SQLITE_MAX_LENGTH`). Multi-GiB to TB files work.
- **Sequential replay** is `SELECT ... ORDER BY rowid` or a join across child tables. The joins cost
  CPU; a rowid-ordered scan of one table is fast. The file is not useful through a decompression pipe;
  it must be a seekable file.
- **Crash or kill behaviour.** Transactional, so committed data survives. A file is valid after every
  commit, which is relevant to runs that end abruptly.

### 8.2 Apache Parquet (with Apache Arrow C++)
- **License and library.** Apache-2.0. The canonical C++ implementation is part of Apache Arrow C++
  (`parquet-cpp`). It is a large dependency (Arrow core, Thrift, the compression codecs) with a heavy
  build. Alternatives exist in Rust (`parquet`/`arrow-rs`) and Java. DuckDB (MIT) and polars read and
  write it. Python reads it through `pyarrow` or `polars`.
- **Storage.** Columnar. A file holds row groups (typically 64 MB–1 GB), each holding column chunks of
  pages. Per-column encodings include dictionary, RLE/bit-packing, `DELTA_BINARY_PACKED` (deltas
  between **consecutive values in the column**), `DELTA_BYTE_ARRAY` and `BYTE_STREAM_SPLIT`. Per-page
  compression includes zstd, snappy, lz4, gzip and brotli. Compression is excellent on columns that
  are sorted or repetitive.
- **Absence.** Native: optional fields carry definition levels (nulls cost about a bit).
- **Nested data.** Native lists and structs, through Dremel repetition and definition levels. A list
  of instructions, each with a list of memops, is expressible directly.
- **Streaming append.** Row groups are written sequentially, so memory is bounded by one row group per
  column. **The footer (schema plus row-group index) is written at close.** A file without a footer is
  unreadable by standard readers, so a killed writer loses the file unless it splits output into
  several files. A closed file cannot be appended to; append means a new file in a dataset.
- **Random access.** At row-group and page granularity: through footer metadata, the column and offset
  indexes, and min/max statistics for skipping. **Column projection** lets a reader skip whole columns
  (for example every WP column) without reading their bytes.
- **Writer throughput.** High for batched columnar appends (millions of values per second per
  column). Per-row append APIs are much slower than building Arrow record batches.
- **Sequential replay.** The reader decodes row groups in order into Arrow batches, which is fast and
  vectorized. Reconstructing per-instruction records means walking nested list offsets.

### 8.3 Arrow IPC (Feather v2)
- **License and library.** Apache-2.0, the same Arrow C++ library, a smaller subset.
- **Format.** The columnar in-memory layout is serialized as a **stream format** (record batches
  appended, with no footer needed) or a **file format** (with a footer for random access to batches).
  Optional per-buffer lz4_frame or zstd compression. Fewer encodings than Parquet (dictionary only, no
  delta or RLE), so files are larger. Reads can be zero-copy and memory-mapped.
- **Streaming append** is native in the stream format. Random access is per record batch in the file
  format. Nested types and nulls are native.

### 8.4 Others with relevant properties
- **ORC** (Apache-2.0, C++ library apache/orc). Columnar stripes, strong integer RLE and
  delta-of-delta encodings, nested types, a footer at close. Similar trade-offs to Parquet.
- **HDF5** (BSD-style). Chunked extendable datasets with per-chunk compression filters, so append is
  supported. Variable-length nested data is awkward and compresses poorly. Thread safety and
  concurrency are limited. The C library is mature.
- **DuckDB native file** (MIT). An embedded columnar database with lightweight compression (RLE,
  bit-packing, dictionary, FSST, ALP), a transactional append API, and SQL readers. The C/C++ library
  is a single amalgamation, but large.
- **Length-delimited Protocol Buffers / FlatBuffers / Cap'n Proto record streams plus zstd** (BSD /
  Apache / MIT). These are row-oriented, schema-evolving, maintained and readable from many languages.
  Streaming append is trivial. Compression is left to the outer codec, and there is no random access
  without an external index. Perfetto traces are this shape.
- **Seekable zstd** (the zstd "seekable format", BSD). It keeps any byte stream but adds a frame index,
  so a reader can seek to a frame, which gives random access without changing the record layout.

### 8.5 Facts bearing directly on this workload
1. **Keyed delta is not column delta.** Today's size comes from deltas keyed by
   `(template, ipos, field)`, against the last value at the same static instruction (§4.3). The
   columnar delta encodings delta **adjacent rows in a column**, and adjacent rows of a memop-address
   column belong to different static instructions. A columnar or database backend reproduces keyed
   deltas only if the writer still computes them, which keeps a stateful encoder, or if the rows are
   sorted by static instruction, which destroys commit order. Otherwise it relies on dictionary or zstd
   over the column. The v1.8 to v1.9 measurement (about 3x from keying the WP overlay) is the only
   in-tree measure of what keying is worth. No database or columnar experiment exists in the tree, and none
   is discussed in memory, commits or ledgers (§9.4).
2. **Absence.** The columnar formats and SQLite have native null. The bespoke encoding does not
   (§6.2).
3. **Footer-at-close formats** (Parquet, ORC, the Arrow file format) conflict with "the trace must be
   readable after an abrupt end" unless they are split into rolling files. Stream formats (Arrow IPC
   stream, protobuf streams) and SQLite commit points do not have this problem.
4. **Lazy WP (tester c) maps onto column projection** (columnar) or a separate WP table keyed by the
   owning entry (SQLite). A consumer reads WP rows only for the entries it mispredicts, provided no WP
   value depends on prior WP rows. Today it does: the WP overlay persists (§4.5).
5. **Pre-allocation (tester b) maps onto the schema.** A columnar or relational schema states every
   column up front. "Slots" become list lengths or child rows.
6. **The FID question (tester a) disappears under a library backend.** Column names replace numeric
   FIDs, and the 1-byte versus 2-byte cost no longer exists. It stays a real cost under any bespoke
   varint encoding.
7. **The rate bar.** At about 13x WP amplification, 20M CP instructions in about 3 minutes is about
   1.5M instructions per second through the encoder, each with several memop and register facts. A
   backend must sustain that on the vCPU thread or behind the async writer (§4.1). Per-row SQL inserts
   at that rate are at the edge of what SQLite does. Batched columnar appends are within Arrow's
   range. These are general-knowledge figures, not measured here.
8. **Licensing.** Every format named is permissively licensed and compatible with the plugin's
   GPL-2.0-or-later. Arrow C++ brings a large build and runtime dependency into a QEMU plugin `.so`.
   SQLite and zstd are single-file C.

---

## 9. EVIDENCE — lessons, failures, capabilities

(§9.4 holds the receipts from the evidence sweep, all verified on `champsim-trace`.)

### 9.1 Lessons (hard truths)
- **L1. The body streams; it is never buffered whole.** 01 §3.12 [rule 2026-09-25, 2026-09-26].
- **L2. Rate is gated.** 20M instructions in a few minutes, with run and close reported separately.
  01 §3.12.
- **L3. Keying the WP overlay persistently cut size about 3x** and wall time about 30% on mcf
  (sha `6fd48c7aa4`). Any lazy or flushed WP design must answer this cost (tester b is the stated
  answer).
- **L4. Block facts are field records, not framing (epoch 0x1E).** The 0x1D epoch had "a fixed
  synchronous-fault trailer, a packed wrong-path chain header, and a separate wrong-path events
  section", and one entry always meant a whole block. 0x1E replaced all four with block-level field
  records and an explicit executed range. A skipping reader "would stay byte-synchronised while
  silently over-claiming executed instructions on every partial entry" (fmt "The magic epoch").
  **Lesson.** Facts whose absence is undetectable must be structurally required, and a block fact
  costs nothing when it is unchanged.
- **L5. Displacement, not absolute, for branch targets.** A first sighting costs a small SLEB
  (sha `1ef7c1c1e3`). The same holds for any PC-valued fact.
- **L6. The decoder must stream and never mmap.** Whole-container mmap made a 22 GB trace undecodable
  under a 16 GiB cap (sha `2e6e7651b9`).
- **L7. Decoder state must have a lifetime.** Without one, the per-template state of 4.1M WP-minted
  templates exhausts RAM (sha `f81dd62ad8`).
- **L8. Text as an interchange format is a hazard at scale.** 27 lines per instruction led to an OOM
  of 487 GiB and two days down (_cst_decode_runner.py:745–760).
- **L9. Self-describing maps decouple numbering from readers.** Readers resolve by name, so FIDs can
  be renumbered freely (fmt "Forward compatibility"; decoder.rst "Slot families resolve by full
  name").

### 9.2 Failures and golden bugs in this area (status in golden)
See §9.4 for the items from the sweep, each with its sha and status. The items found directly while
writing this dossier:
- **F1. Absence under persistence: memory data.** fmt §5.3 contradicts the implementation: a failed
  wide read-back decodes as value 0, width 0, `has_data = true` (§6.2). **Not fixed in golden**
  (champsim-trace code as read: mem_access_recorder.cc:118–123, cst_decode.cc:1259–1262).
- **F2. A WP value under `wp_memdata=0` with `memdata=1`.** The single header MEM_DATA bit cannot say
  that WP values were not captured, and the decoder reports `has_data` for WP memops
  (cst_decode.cc:1259–1262). The value read is whatever the cell holds. This is inferred from the
  code, not run. **Not fixed.**
- **F3. A stale WP physical page** presented as an observation (fmt §5.3.1, documented as
  "best-effort"). **Not fixed, by design.** It conflicts with 01 §4.7.
- **F4. Silent WP containment bails.** A chain shorter than `wpdepth` with no wire signal (fmt §4.4).
  **Not fixed.** An information gap.
- **F5. Stale source comments in the encoder** (output.cc:1100–1102, a per-chain WP fork and
  `EXTRA_*`; champsim_tracer.h:344–346, "slot 0..24 → 1 byte"; decoder.rst:804, a `wp_event_flag`
  map that no longer exists). These are not wire bugs, but they mislead a reader of the code.

### 9.3 Capabilities the design must account for (keep or drop, with a reason)
| Capability | What it is | Why it exists | Receipt |
|---|---|---|---|
| Self-describing numeric domains | 12 encoding maps; resolve by name | foreign writers and renumbering | fmt §3.1, Step 3 |
| Template dictionary with SMC revisions | identity by `template_id` | SMC, JIT, kernel alternatives | fmt Step 0, §6 |
| Executed range per entry | `[bb_start, bb_stop)` | faults and partial blocks honest | fmt §4.2a |
| Per-context strands | THREAD_SWITCH, ASID_SWITCH, `(asid, vaddr)` keying | multi-thread and multi-AS | fmt §4.1, §4.1a |
| REGFILE seed | the initial register file per thread | absolute values from DST deltas | fmt §4.6 |
| Branch outcome FIDs on CP and WP | the direction and the displacement target | no look-ahead; coincident edges; OS diversion | fmt §5.6 |
| WP chain per CP entry | the speculative blocks, each with its own range and flags | wrong-path fetch | fmt §4.3–4.4 |
| Profile block | run-aggregated PGO data | analysis; a consumer may discard it | fmt §6 |
| IFRAMEs | absolute re-encoding at `iframe_rate` (default 100000) | validation of delta replay | fmt §4.5; reference.rst `iframe_rate` |
| DEVIO records | block-I/O start/stop with owner | I/O blocking in system mode | fmt §4.1b |
| PPAGE families | physical page per memop | physically indexed caches | fmt §5.3.1 |
| Width families | value widths | value prediction (RVV SEW, SVE VL) | fmt §5.1 |
| `warmup_end_trace_insn_idx`, `simpoint_weight` | SimPoint consumption | stand-alone simpoint traces | fmt Step 2.7, 2.13 |
| Truncation sentinel plus END count | trailing magic | pipe truncation | fmt §2 |
| Member compression via `compress=` | any shell codec | size on disk | reference.rst `compress=` |
| CP-only skip of WP | a length-prefixed chain section | CP-only consumers | fmt Step 6.4; cst_decode.cc:1946 |
| Byte-budget audit | cst_audit rollup 100% | tuning the size of the bespoke encoding | decoder.rst |

### 9.4 Items from the evidence sweep
Every sha below was verified as an ancestor of `champsim-trace`. MEM is
`/mnt/md0/QEMU/cst_runs/scratch/l2/memory_archive/memory/`, LEDGER is
`rebuild/docs/_ledger_archive_2026-11-01.md`, and VERB is `maintainer_directions_verbatim.md`.

**Rulings, verbatim**
- **Streaming** (MEM `feedback_resource_guards_mandatory.md`, 2026-09-25): "Buffering the entire trace
  inside the plugin is unacceptable. How could you ever think that is okay? You understand the trace
  bodies we generated previously were on the order of hundred of GiBs uncompressed? It should be
  streaming to disk." It came after an inc1 design buffered the body and pushed RAM toward 487 GB. The
  previous rebuild's fix was 6ff14183ed ("flat 30MB RSS vs 33.8GB spill", MEM
  `project_champsim_rebuild.md:262-264`).
- **Rate** (MEM `feedback_tracing_rate_bar.md`, 2026-09-26): "Building a tracer that takes hours to
  trace a meaningful number of instructions is unacceptable. ... it should be meaningfully fast, 20M in
  a few minutes if not less." The floor is about 110k insns/s, with run and close separate.
- **Compression** (MEM `feedback_compress_traces.md`): "you really should be feeding those into the
  compressor via the plugin cla option". The standing setting is `compress="zstd -T0 -3 -q -c"`, about
  5x on mcf (621 MB to 122 MB).
- **Consumer costs** (MEM `feedback_consult_reference_first.md`, 2026-10-15): "The purpose of you
  rebuilding this was to help iron out all the wrinkles in the old design, not have to reinvent every
  tiny optimization we made." Bytes, dictionary, spills, close wall, decode RSS and rate are all
  acceptance axes.
- **Validator decode** (MEM `feedback_validator_decode_bounded.md`): "DECODE IS STREAMING, THIS IS A
  BUG." Eager decode was about 11 GiB per 3M-insn cell and 25.6 GB on a 20M-insn trace.
- **Simpoint** (VERB 23:29): "Each generated trace should be stand-alone, unpolluted by the previously
  traced regions."

**Writer and container history**
- **Async writer.** 1618d760eb replaced GAsyncQueue with a pthread SPSC queue, to avoid the
  `<mutex>`/ctype collision. 48cf0aa439 handled a sink that stopped reading: the producer parks with
  the guest frozen, so it added a progress watch (`CST_SINK_STALL_SECS`, exit 97). be6b74b71a found
  that a slow sink is not a stopped one: it moved to 64 KiB grains, found the header written at close
  with one `fwrite` and no writer thread behind it, and found that a failed `pthread_create`
  deadlocked the producer (fixed with `CST_WRITER_NO_THREAD`). The docs are architecture.rst:605-609.
  02_shape.md G already marks the writer KEEP.
- **Container.** a2ed2ea79b split the .cst into tar(body, header) members, dropped the 64-byte trailer
  and the whole-file `outpipe=`, and introduced per-member `compress=`. d82256494d added the GNU
  base-256 >8 GiB size and checksum/PAX reading. The previous rebuild wrongly treated ">8 GiB" as an
  open decision; it had been in tar.cc:50 all along (MEM `feedback_derive_before_asking.md:54-56`).
- **Close.** #67 "compress-sink close has no bound and no diagnostic" (LEDGER:86).

**Measurements**
- **PERF_NOTES.**
  - 5M full config on mcf: 45.3 s, about 110K insns/s, a 979x slowdown. `emit_field_delta_section` is
    18.4% of self time (l.296-299).
  - 20M full config: 163.83 s. Register data costs 39.3 s, 24% (l.80-86).
  - The encoder is 55.8 s, 38% of the run (l.148-160).
  - After round 3: cp_only 4.44 s, wp_no_data 84.85 s, full 127.75 s (l.177-196). The wrong path
    dominates.
  - The encoder takes about 620 ns per entry; the decoder about 25 ns per entry.
  - Round 3 (l.160-175): 7 of 11 narrow families are template-static, which is relevant to tester b.
- **Field state.** The two-plane layout took RSS from 1.40 GB to 453 MB on 30M mcf. Dense delta writes
  only about 5.6 MB/s, so the emit loop is compute-bound, not I/O-bound (MEM
  `project_fid_emit_loop_refactor.md`).
- **System mcf simpoint-5.** 23.9 GB for 400M insns at wp64, with regdata and memdata: 59.9 B per CP
  insn, WP 14.22 per entry, about 45K insns/s, about 2.5 h (MEM `project_sysmode_marker_attach.md:23`).
  A 28 GB mcf trial ran uncompressed (MEM `feedback_compress_traces.md`).
- **Per-FID cost.** PPAGE costs 0.19 B/insn on x86_64, 12.3% of field-delta bytes (6c7955c912). Branch
  FIDs cost 1.49 B/insn (MEM `project_multiasid_accepted.md:18`).
- **Previous rebuild.** The dictionary went from 4.10M templates / 385.5 MB to 611K / 77.5 MB (LEDGER
  #506, 9b55be35aa). #490 recorded a d64 spill of more than 30 GB per run. #495 records the rate bar
  met at ≥752K insns/s. The A/B against the old tracer was "within 16% of old at matched content,
  register-value emission = 57% of heavy wall" (MEM `project_champsim_rebuild.md:270-272`).
- **Decoder.** 9be3b92820 found decoder eager blocks at "53KB/insn", which caused an OOM (MEM
  `project_multiasid_accepted.md:16`).

**FID history (tester a)**
- In the v1.8 era the FID was a fixed u8 with 16-slot families (MEM `reference_trace_format.md`).
- 3f9ea8bf12 (0x1D) introduced ULEB FIDs, a 64-slot cap, interleaving by slot, and the stable
  (pos, fid) sort, and retired EXTRA. Its "slot 0..24" claim fit a stride of 5. It is stale at the
  current stride of 8, as champsim_tracer.h:344 shows.
- 3b9da3ba53 raised the slot ceiling to 512.
- 3314f17865 added the branch FIDs: "IDs sit after the physical-page block … so no pre-existing
  field-id moves".
- 1ef7c1c1e3 made the target a displacement and put both FIDs on WP blocks.
- Previous-rebuild lesson, the WIRE-CONSTANT RULE (MEM `project_rebuild_writing_program.md:51`): an
  adversary passed "EXTENDED 6151 vs golden-wire 6154", so FID constants must be checked against a
  decoded trace, not against prose.

**Epoch 0x1E (L4), directive verbatim** (MEM `project_blockfid_epoch.md`, 2026-08-11): "just change
the trace format so that for each bb block entry there are FIDs just like for the instructions. These
are emitting similarly, treated as a lazily-emitted dict. … add a new block-level FID that indicates
start/stop position for the bb, remove the emit-on-seal constraint … Rip out the entire delay-til-seal."
On the ipos encoding: "The more I think about it, the more I like the ipos idea, but it needs to be
carefully done, such that it doesn't lead to misunderstandings."
- The commits are spec 2aba5a2d65 and f249c4ee4c, writer fb18a05fc6, readers 9b078f8af4, and emission
  model 08bf21bb52 (+715/−2121).
- 0f68b4663b fixed the rep_split arming line, which the refactor had deleted.

**Golden encoding bugs and status**
| # | Bug | Status in golden |
|---|---|---|
| #81 | Branch outcome omission read as a repeat: an unresolved entry staged nothing, and the decoder read the previous occupant's outcome as valid, "from an unrelated template's branch at the same index" (LEDGER:100; TASK_LEDGER.tsv:98). 6494135e39 only counted the bad emissions. | **FIXED** under 0x1E by `CST_BB_FLAG_BRANCH_UNRESOLVED`. MEM `project_blockfid_epoch.md`: "#79 and #81 dead by construction". The structural root (§6.2) remains for the other families (F1–F3). |
| 9be3b92820 | IFRAMEs re-encoded from the entry's own snapshots, which decoded to baseline values. The writer keyed state by the context latch while the wire carried the live root, so "935 divergent entries in one 24M 2-process trace". The decoder keyed by thread only. | **FIXED** on golden. It is the origin of the IFRAME compensations in §10 item 1, and of the "keyed identically BY CONSTRUCTION" rule. |
| PERF_NOTES r4 l.206-210 | Template ids were not reset at segment switch, so the field-state table grew. | **FIXED** on golden. |
| #92 | WP_FIRST_TARGET_UNAVAIL was added for a "TLB-cold fetch" (MEM `project_92_wp_zero_block_bugfix.md`). | It is on golden, but **its rationale contradicts the ruling** (VERB 21:43): "IF YOU ARE TALKING ABOUT THE TLB AT ANY POINT FOR WHY CODE IS NOT FETCHED YOU ARE WRONG WRONG WRONG." The flag's information (an empty chain because the first fetch is impossible) can stay. Its trigger must be re-derived from the three WP stop reasons (L2_DIRECTIONS standing rulings). |
| AC-22 | REP/MOPS register contract: "the golden's last-iteration-only contract (option B) is a BUG" (MEM `project_rulings_2026_10_28.md`). | **FIXED** on golden: 30e2246c0e, e1c3e4a238, 6217ac7b98 (WP REP first-iteration loss), 5a6cb09d0a. Invariant, verbatim: "NEVER the same PC more than once inside a block, NEVER a block whose length varies with the iteration count." |
| — | Coincident-edge direction, and the WP/CP taken edge. | **FIXED**: 59f8101261 and 572102ab1b; 4004a2c179 and 22ffe52bb5. |
| Wave 2b | Wire defects. | **FIXED**: f787a3a591, 40b2d45b25, e574e33e87, ad9ad531c3, c884129eb5. |
| GAP B | The FLAGS dependency on the address register for imm8 forms, ruled a golden bug (MEM `feedback_correctness_over_golden.md`: "The golden should never override CORRECTNESS"). | **No golden fix sha found.** Patched only in the rebuild. |
| F1–F5 | §9.2 above. | Not fixed. |

**Prior database or columnar discussion.** None anywhere in memory, commits or ledgers. The only text
is the current `rebuild/docs/02_shape.md:385-417` (SQLite vs Parquet/Arrow as "an open, measured
experiment"; open item 2 at l.467). 02_shape.md also already touches tester a (l.316-318, 415),
tester b (274-277) and tester c (407-412), so the designer should reconcile this dossier with those
lines.

**Consumer reading facts**
- The header member comes after the body in the tar. A consumer needs the end of the file, by pread,
  before it can decode the body, so a pipe-fed `.cst` cannot be decoded.
- Field state resets per segment through a generation counter (decoder.rst:853).
- Simpoint segments are separate files, `run-<pos>B.cst` (decoder.rst:618-627).
- `cst_visualize --all` exists to make one decode pass (b0ba11600d).
- `--format=legacy` survives only for byte-compatibility with the retired Python decoder's text
  (decoder.rst:205-215).
- No in-repo record of how ChampSim itself reads a trace was found. §1.2 relies on general knowledge
  that ChampSim reads its native format sequentially through an xz/gzip pipe.

---

## 10. UNNECESSARY COMPLEXITY — machinery that only compensates

Each item names what it compensates for, so a designer knows what not to carry when the cause goes
away.
1. **IFRAME and its special-casing.** IFRAMEs validate that delta replay matches the writer. To make
   them agree, the writer **synthesizes register snapshots from the persistent overlay**
   (output.cc:4318–4394, "trips the decoder's self-validation") and **backfills physical-page values
   into the dyn params** (output.cc:3080–3093, STAGE_PPAGE "under the IFRAME contract (9be3b92820)").
   Both exist only because the delta encoding can disagree with itself silently. A library format with
   per-execution values, or a validity state on cells, needs no IFRAME.
2. **Per-fact "absent" flags** (BRANCH_UNRESOLVED; range-based outcome reading; the `data_size = 0`
   convention; ppage 0 meaning unseen). They compensate for persistence having no null (§6.2).
3. **The decoder liveness pre-pass**: a second parse-skip pass over the whole body, to learn each
   template's last use so its state can be freed (sha `f81dd62ad8`). It compensates for unbounded
   state lifetime under keyed persistence with no lifetime marker.
4. **The FID layout machinery**: interleaved strides, append-only blocks for byte-stability, 8192-entry
   LUTs on both sides, the "slot-0 must be < 128" asserts, and a 180 KiB per-segment `field_id` map.
   All of it exists to make a varint field ID cheap and stable. The stability goal is dead (01 §4a).
   Under a library backend the whole thing is replaced by column names.
5. **Dual extract paths** (`extr_*` U512 and `extr_u64_*`) and two staging paths (output.cc:1773–2490,
   2956–3006). These compensate for the cost of 512-bit arithmetic on every field.
6. **The "BitWriter" with no bit writing** (`bw_byte_align` is a "self-documenting no-op",
   output.cc:134–138) and four sink kinds in `bw_raw` (output.cc:110–132). These are vestigial.
7. **Tar assembly by full copy at close** (trace_segment_manager.cc:354–364; tar.cc copy loop). It
   doubles the body's disk write and puts close time proportional to size. It compensates for writing
   members to temp files. The header must be last only because the profile and the target list are
   end-of-run aggregates.
8. **The validator's text bridge**: legacy text format, a 2,165-line parser and an offset index
   (_cst_decode_runner.py). It compensates for Python being unable to read the binary.
9. **Header written last and the dictionary held whole until close.** This is forced only by the
   run-aggregated profile and the CP-observed target list living inside the template. Static shape is
   known at mint.

**Constraints a design must satisfy, from this area** (not a structure):
- C1. Every fact that can be unobserved on an execution has an encodable "absent" (01 §4.7).
- C2. CP replay must not depend on WP bytes. WP decode of one entry should not depend on every
  earlier chain (tester c).
- C3. The body streams with bounded writer memory. Close cost must not be proportional to trace size,
  or must be reported (01 §3.12).
- C4. The decoder runs in bounded memory against millions of templates, with state that has a
  lifetime (L6, L7).
- C5. Keyed-by-static-instruction compression is where the size comes from today. A replacement must
  match it or measure the loss (L3; §8.5 item 1).
- C6. Each simpoint trace is stand-alone: its own dictionary, maps and body (01 §3.7).
- C7. Readers resolve the numbering by name, so renumbering (tester a) is free for readers (L9).
- C8. Template initial values must be observed values, never defaults (tester b with 01 §4.7).
