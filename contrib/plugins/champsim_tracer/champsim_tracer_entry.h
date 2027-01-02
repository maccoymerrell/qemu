/*
 * PLAN 04 §1.1: "`champsim_tracer_entry.{h,cc}` | T3 | `Entry`, `VcpuBuild`, `after`, `mem`,
 * `Seal`"
 *
 * ChampSim Tracer, part T3: the entry builder
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// An entry is one uninterrupted stretch of one execution of a block.  Everything about cut
// blocks follows from the entry rule.
// PLAN 02 §0: "an entry is emitted when execution leaves the block, at the range that ran, and
// the block itself never changes"
//
// T3.after is the hot path of the plugin, so everything an entry holds is allocated from the
// arena of the vCPU that builds it.
// PLAN 04 §0.4: "Hot-path allocation only from per-vCPU arenas."
//
// While a block runs the builder names it by its start PC and by the instructions it has
// taken, never by a template: each segment has its own templates, which other vCPUs extend
// and a close lets go of, so a template is looked up when the entry is sealed, under the lock,
// in every segment open then.
// PLAN 03 §4: "Per-vCPU structures are touched only by their vCPU's thread."
//
// The same callbacks build the blocks of a wrong path while a session runs on the vCPU.  They
// read the context and write none of it; an instruction that raised stays in its block, marked;
// and a sealed block goes to the wrong path the session fills, not to T9.
// PLAN 04 §3.4: "In session (`VcpuBuild.session` present) every step is the same with the two
// differences 03 states (T3.4 wrong-path raise; no history, no events, no clock)."

#ifndef CHAMPSIM_TRACER_ENTRY_H
#define CHAMPSIM_TRACER_ENTRY_H

#include <memory_resource>
#include <mutex>
#include <optional>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_template.h"

namespace champsim_tracer {

struct Thread;      // T4, champsim_tracer_context.h
struct Segment;     // T7, champsim_tracer_window.h
struct Vcpu;        // T7, champsim_tracer_window.h

using Arena = std::pmr::memory_resource;

// One register value as the instrument delivered it.
// PLAN 03 §P2: "after the instruction; absent where not observable (widths are static, in
// RegRef)"
struct Value {
    uint8_t len = 0;                        // bytes held; 0: absent
    uint8_t bytes[QEMU_PLUGIN_VALUE_MAX];
};

// Where control went at a terminator.
struct Outcome {
    bool taken = false;
    uint64_t target = 0;
};

// The dynamic facts of one executed instruction of an entry (03 T3 `insn[i]`).
struct EntryInsn {
    // PLAN 03 §T3: "Access.absent: a read the wrong path did not make (02 §6.3)"
    std::pmr::vector<Access> accesses;
    std::pmr::vector<Value> dst_values;     // one per destination; register capture
    std::pmr::vector<uint64_t> lanes;       // the active-lane mask of each operand; vectors only
    // PLAN 03 §T3: "the instruction raised and the raise was not taken (wrong path, 02 §6.3)"
    bool raised = false;

    explicit EntryInsn(Arena *arena) : accesses(arena), dst_values(arena), lanes(arena) {}
};

// PLAN 03 §T3: "the context the block ran in; depth per 02 §3.3"
struct EntryCtx {
    Thread *thread = nullptr;
    uint32_t space = 0;                     // index into SpaceTable.spaces
    uint32_t depth = 0;                     // exception-nesting depth of the thread
};

// One entry (03 T3 `Entry`).
struct Entry {
    // The wrong path of the block this entry retired the terminator of.
    struct WrongPath {
        std::pmr::vector<Entry> blocks;     // one entry per wrong-path block, in fetch order
        bool fetch_faulted = false;         // a fetch that would fault ended it

        explicit WrongPath(Arena *arena) : blocks(arena) {}
    };

    // 03's `template`, a keyword here: the block's template in the segment the entry is being
    // handed to.  It is set at the seal, once for each open segment.
    Template *tmpl = nullptr;
    // PLAN 03 §T3: "the indices that ran: [first, last); last grows as instructions complete"
    uint32_t first = 0;
    uint32_t last = 0;
    // PLAN 04 §3.4: "the entry's `insn` vector is indexed by `i - first`"
    std::pmr::vector<EntryInsn> insn;
    // PLAN 03 §T3: "absent when the entry was cut before its terminator resolved"
    std::optional<Outcome> outcome;
    EntryCtx ctx;
    bool thread_end = false;                // the thread's last entry (02 §3.5)
    // PLAN 03 §T3: "correct path only; absent when none was chosen (T6)"
    std::optional<WrongPath> wrong_path;

    explicit Entry(Arena *arena) : insn(arena) {}
};

// A cut entry awaiting its continuation: the block it is of, the side of the kernel/user split
// that block is on, the index it resumes at, and the END owed to the block, if one ran in it.
// PLAN 02 §3.4: "A `sigreturn` to the PC where an entry was cut continues that block."
struct Cut {
    uint64_t start_pc = 0;
    uint32_t index = 0;
    bool system = false;
    std::vector<uint64_t> ends;
};

// Per vCPU (03 T3 `VcpuBuild`).
struct VcpuBuild {
    // PLAN 03 §T3: "at most one; the PC it expects next is its last insn's pc + len"
    std::optional<Entry> open;
    // Where the vCPU's execution is in its block, kept whether its context is gated or not: it
    // names the block of an entry that opens mid-block, as the key `(template, i)` of the
    // callback does in 03.  `index` is 0 between blocks.
    // PLAN 03 §T4: "the next `after` opens an entry at its index (a continuation of that block
    // by the entry rule, `lo = i`)"
    uint64_t start_pc = 0;                  // the start of the block execution is in
    // Which side of the kernel/user split the code runs on.  P4 judges an address in the vCPU's
    // state as it stands, and an instruction that leaves its privilege (an exception return)
    // has its `after` in the state it entered, so the side is judged where a translation block
    // begins, before any of it runs, and kept where a block starts or resumes.
    // PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
    bool tb_system = false;                 // the running translation block's side
    bool system = false;                    // the side of the block execution is in
    uint32_t index = 0;                     // its instructions retired so far
    uint64_t expect = 0;                    // the PC of the next of them; between blocks, of
                                            // the instruction the next block begins with
    const Insn *branch = nullptr;           // the last of them, if a delay slot follows it
    // The block `open` is an entry of: its instructions from its start on, as the context that
    // runs it had them where the entry opened (name_block).  The log of decodes is one for
    // every address space, so the block is asked of it once, by the context that runs it, and
    // the entry's template is the revision that is this block.
    // PLAN 02 §1.7: "revision again; a record names the bytes that executed"
    std::vector<const Insn *> block;
    // An END that ran in the block, in a gated context: the latched addresses whose START its
    // context mapped there, which the block's end unlatches.  It is the block's, whatever
    // thread or address space the block goes on in, and goes with its cut.
    // PLAN 03 §T7: "close the window at the end of the block END fired in: `LatchSet.remove(v')`
    // for every latched `v'` the current context maps"
    std::vector<uint64_t> ends;
    // No cuts: a cut block is kept with the departure it was cut at, a program's with its thread
    // (Thread.cuts) and the kernel's with the place an exception left open
    // (ThreadTable.interrupted), as it may resume on another vCPU.
    // PLAN 03 §T3: "present while an excursion runs on this vCPU (wrong-path mode)"
    Session session = nullptr;
    // T3 under a session.  The session's instructions build their blocks with this record,
    // which the correct path's block, sealed ahead of its excursion, has left between blocks.
    // Each block goes to `wrong_path` as it is sealed, with its template from the store of the
    // segment the excursion is recorded in, which `recorded` names by its ordinal: the segment
    // may close while the session runs, and is looked up again at each seal.
    // PLAN 03 §T6: "T3's callbacks have built and sealed the block's entry `b` (templates first
    // seen here are created with `origin = WP`)"
    Entry::WrongPath *wrong_path = nullptr;
    uint64_t recorded = 0;
    // PLAN 03 §T3: "`thread_end` is set when the thread's exit was reported in this `after`
    // (02 §3.5)"
    // Set where the thread's end is reported, and at a close for every thread still live:
    // the entry sealed next is the thread's last.
    bool thread_ends = false;
    // How many segments had opened when the vCPU began the block `open` is of (Vcpu.joined):
    // the entry is theirs alone.
    // PLAN 02 §8.5: "A window opens at the block entry at which the position crosses its start"
    uint64_t joined = 0;
    // The block ended last was an iteration of a bulk-memory instruction whose loop goes on.
    // PLAN format §Step2: "Boundary rule (fan-out atomicity): the boundary never splits one
    // architectural instruction's records across the warmup/measure line."
    bool looping = false;
};

// The memory callback of an instrumented instruction: one access, as the emulator made it.
// PLAN 04 §3.4: "push `a` onto the vCPU's access buffer (per-vCPU vector, cleared by `after`)"
// Under physaddr=1 in system mode it also records the physical page of the access.
void mem(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr, void *udata);

// The `after` callback of an instrumented instruction; `udata` is its Insn.
// PLAN 03 §0: "Every dynamic fact of an instruction, including the last instruction of a
// translation block and the direction and target of a branch, is delivered in that
// instruction's `after` callback"
//
// 03 T3.1 to T3.5, in order: apply the events queued since the last delivery; open or
// continue an entry; append the instruction's accesses, values and lanes; at the terminator
// take the outcome, resolve with T7 an END owed to the block (end_closes) and seal; the run
// ends there where that END closed the last window (close_at_end).  At a terminator of the
// correct path the seal is made for each open segment in turn: the block's execution joins its
// branch's history there (T5), the wrong path is chosen from it and run (T6), and the entry
// goes to T9 with it.
// PLAN 03 §T3: "on the correct path update the history (T5) and run the wrong-path driver
// (T6), which sets `open.wrong_path`; seal `open` and hand it to T9."
// An instruction that raised
// is no part of the entry, and what it attempted is dropped.  The vCPU's position in its block
// is kept for every instruction that retires, and an ungated context returns once it is: where
// execution leaves a block with no event the next instruction to arrive is not the one the
// position expects, and the entry is sealed there as cut.
void after(unsigned int vcpu, const InsnExec *exec, void *udata);

// The instructions the instrument did not deliver moved the vCPU's place in its block, and the
// place is brought up to them before anything reads it: at the start of every delivery and of
// every block-entry callback, ahead of the events drained there, since no event lies among the
// instructions skipped.  A block entered among them is the one the vCPU is in, from its start.
// PLAN 02 §5.1: "The change happens inside a kernel block, so the verdict can turn mid-block;
// the block follows the entry rule (§0)"
// PLAN 02 §0: "its extent follows from its bytes, it is never minted at another length, and it
// is keyed solely by its start PC"
// `pc` is where the vCPU is: the instruction being delivered, or the first of the translation
// block entered.
void catch_up(std::unique_lock<std::mutex> &hold, unsigned int vcpu, uint64_t pc);

// Which of the vCPU's instructions the instrument delivers from here: every one of a context
// that is traced, or whose gate is to be read again at its next block (a latch changed: START's
// own block, and an END in it, run to their terminator in view), or that is gated while an END
// waits for its block's terminator; in the kernel of any other context the calls and returns,
// which T4 follows on every vCPU (`went`); and otherwise only what follows an event.  Set at the
// end of every delivery and of every block-entry callback, with `pc` where the vCPU is.  Where
// the level turns to every instruction inside a translation block, the block's side is read
// here, as the block-entry callback would have read it.
// PLAN 03 §T4: "Only a gated context is traced (entries, excursions, clock); an ungated
// context's `after` callbacks apply events and return."
void set_level(unsigned int vcpu, uint64_t pc);

// `after` for the instruction that ends a whole START or END sequence in its translation (T2.6),
// followed, once the instruction has retired, by T7's marker.  `udata` is the instruction.
// PLAN 04 §3.7: "invoked from T3.after when the instruction `(template, k)` recorded by T2.6
// retires on the correct path"
void after_start(unsigned int vcpu, const InsnExec *exec, void *udata);
void after_end(unsigned int vcpu, const InsnExec *exec, void *udata);

// How an entry is sealed.
// PLAN 03 §T3: "a CUT entry has no `outcome` and no wrong path"
enum class SealHow : uint8_t { TERMINATOR, CUT };

// Seal the vCPU's open entry and hand it to T9 for every open segment.  The caller holds the
// Tracer's lock.
// PLAN 03 §T3: "An entry with `last == first` is discarded (nothing executed is not an event)."
void seal(unsigned int vcpu, SealHow how);

// The rest of the block a session leaves before its end, decoded through the live context and
// put behind what ran, so that the seal names the whole block.  Called without the Tracer's
// lock.
// PLAN format §6: "the entry names the whole block and declares the range that ran"
void decode_whole(unsigned int vcpu);

// A branch whose delay slot does not retire executes again, so neither has retired.  The
// position goes back to the branch, and the branch leaves the open entry; an entry that was
// the branch alone is no entry.  The slot does not retire where it raises, and where
// execution leaves the block between the two: a signal or an interrupt taken there returns
// to the branch.
// PLAN 02 §2: "fault in a slot re-executes the branch: neither retires, and the entry's range"
void branch_restarts(VcpuBuild &build);

// Execution leaves the block the vCPU is in: the entry open there is sealed as cut, and the cut
// is returned, with the PC the block would have gone on at left in the position's `expect`; none
// where the vCPU was between blocks, as it is afterwards.  What took execution away keeps the
// cut, by the place its return goes back to (T4).  The caller holds the Tracer's lock where an
// entry is open.
// PLAN 03 §T4: "`INT_ENTER`: seal `open` as CUT; `cuts[thread][departure_pc] = (template,
// last)`."
std::optional<Cut> leave_block(unsigned int vcpu);

// A return of the machine's (an exception's, a `sigreturn`) takes the vCPU to `pc`: the block
// `cut` was made in goes on there, or with no cut the vCPU is between blocks.  No branch resumes
// a cut: code that comes to the PC by itself, a handler's or a loop's, begins a block there.
// PLAN 02 §0: "If the block resumes at that PC, the rest is a **continuation entry** of the
// same template at the next index"
void resume_block(VcpuBuild &build, uint64_t pc, const std::optional<Cut> &cut);

// Whether the vCPU's thread begins a block at `pc`, where its next translation block starts: it
// does not go on the block it is in or came back to.  A thread inside a handler excluded from it
// begins no block of its own.  The events queued before the translation block are applied.
// PLAN 03 §T7: "open the segment now; this block is traced whole (entries begin at its first
// instruction)"
bool begins_block(Vcpu &self, uint64_t pc);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_ENTRY_H
