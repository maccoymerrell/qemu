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
// The correct path is written.  The wrong path's half (a session, a raise that is not taken)
// lands with the wrong-path driver, and the events' half (step 1 of T3.after) with the
// instrument's event queue.

#ifndef CHAMPSIM_TRACER_ENTRY_H
#define CHAMPSIM_TRACER_ENTRY_H

#include <memory_resource>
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

// A cut entry awaiting its continuation: the block it is of and the index it resumes at.
// PLAN 02 §3.4: "A `sigreturn` to the PC where an entry was cut continues that block."
struct Cut {
    uint64_t start_pc = 0;
    uint32_t index = 0;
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
    uint64_t expect = 0;                    // the PC of the next of them
    const Insn *branch = nullptr;           // the last of them, if a delay slot follows it
    std::vector<const Insn *> ran;          // the instructions `open` holds, in order
    // No cuts: a thread's cut blocks are the thread's (Thread.cuts), as it may resume on
    // another vCPU.
    // PLAN 03 §T3: "present while an excursion runs on this vCPU (wrong-path mode)"
    Session session = nullptr;
    // PLAN 03 §T3: "`thread_end` is set when the thread's exit was reported in this `after`
    // (02 §3.5)"
    // Set where the thread's end is reported, and at a close for every thread still live:
    // the entry sealed next is the thread's last.
    bool thread_ends = false;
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
// ends there where that END closed the last window (close_at_end).  An instruction that raised
// is no part of the entry, and what it attempted is dropped.  The vCPU's position in its block
// is kept for every instruction that retires, and an ungated context returns once it is: where
// execution leaves a block the next instruction to arrive is not the one the position expects,
// and the entry is sealed there as cut, with the block kept as cut there for its thread.
void after(unsigned int vcpu, const InsnExec *exec, void *udata);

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

// A branch whose delay slot does not retire executes again, so neither has retired.  The
// position goes back to the branch, and the branch leaves the open entry; an entry that was
// the branch alone is no entry.  The slot does not retire where it raises, and where
// execution leaves the block between the two: a signal or an interrupt taken there returns
// to the branch.
// PLAN 02 §2: "fault in a slot re-executes the branch: neither retires, and the entry's range"
void branch_restarts(VcpuBuild &build);

// Execution leaves the block the vCPU is in: the entry open there is sealed as cut, and where
// the block would have gone on is kept as a cut of it, for the vCPU's thread or, inside a
// handler excluded from the thread, for the handler.  The vCPU is between blocks afterwards.
// The caller holds the Tracer's lock where an entry is open.
// PLAN 03 §T4: "`INT_ENTER`: seal `open` as CUT; `cuts[thread][departure_pc] = (template,
// last)`."
void leave_block(unsigned int vcpu);

// Whether the vCPU's thread begins a block at `pc`, where its next translation block starts: it
// goes on neither the block it is in nor one it was cut in.  A thread inside a handler excluded
// from it begins no block of its own.  The events queued before the translation block are
// applied.
// PLAN 03 §T7: "open the segment now; this block is traced whole (entries begin at its first
// instruction)"
bool begins_block(Vcpu &self, uint64_t pc);

// Name the entry's block in one segment's store and hand the entry to T9 there: the block from
// `start_pc`, on `system`'s side of the kernel/user split, that holds from the entry's first
// index the instructions `ran`.  An entry whose block the store does not hold is not recorded,
// and the run says so.  A sealed entry is named at its seal, an entry a span held once its
// thread is known.  The caller holds the Tracer's lock.
// PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
// names the bytes that executed"
void push_in(Segment &segment, Entry &entry, uint64_t start_pc, bool system,
             const std::vector<const Insn *> &ran);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_ENTRY_H
