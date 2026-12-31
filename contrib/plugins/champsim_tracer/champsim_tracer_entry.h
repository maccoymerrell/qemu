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
// SKELETON: declarations only.  Part T3 writes champsim_tracer_entry.cc behind them.

#ifndef CHAMPSIM_TRACER_ENTRY_H
#define CHAMPSIM_TRACER_ENTRY_H

#include <memory_resource>
#include <optional>
#include <unordered_map>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_template.h"

namespace champsim_tracer {

struct Thread;      // T4, champsim_tracer_context.h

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

    Template *tmpl = nullptr;               // 03's `template`, a keyword here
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

// A cut entry awaiting its continuation: the template and the index it resumes at.
struct Cut {
    Template *tmpl = nullptr;
    uint32_t index = 0;
};

// Per vCPU (03 T3 `VcpuBuild`).
struct VcpuBuild {
    // PLAN 03 §T3: "at most one; the PC it expects next is its last insn's pc + len"
    std::optional<Entry> open;
    // PLAN 03 §T3: "cuts: thread → (resume_pc → (template, index)) -- cut entries awaiting their
    // continuation"
    std::unordered_map<const Thread *, std::unordered_map<uint64_t, Cut>> cuts;
    // PLAN 03 §T3: "present while an excursion runs on this vCPU (wrong-path mode)"
    Session session = nullptr;
};

// The memory callback of an instrumented instruction.
// PLAN 04 §3.4: "push `a` onto the vCPU's access buffer (per-vCPU vector, cleared by `after`)"
// Under physaddr=1 in system mode it also records the physical page of the access.
void mem(unsigned int vcpu, Access a, void *udata);

// The `after` callback of an instrumented instruction; `udata` is its Insn.
// PLAN 03 §0: "Every dynamic fact of an instruction, including the last instruction of a
// translation block and the direction and target of a branch, is delivered in that
// instruction's `after` callback"
//
// 03 T3.1 to T3.5, in order: drain and apply the vCPU's events (T4); open or continue an entry;
// append the instruction's accesses, values and lanes; handle a raise; at the terminator take
// the outcome, update the history (T5), run the wrong-path driver (T6) and seal.  An ungated
// context returns after the first step; inside a session there is no history, no event and no
// clock, and a raise that is not an instruction-fetch fault does not seal.
void after(unsigned int vcpu, const InsnExec *exec, void *udata);

// How an entry is sealed.
// PLAN 03 §T3: "a CUT entry has no `outcome` and no wrong path"
enum class SealHow : uint8_t { TERMINATOR, CUT };

// Seal the vCPU's open entry and hand it to T9, or to the pending span when one is present.
// PLAN 03 §T3: "An entry with `last == first` is discarded (nothing executed is not an event)."
void seal(unsigned int vcpu, SealHow how);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_ENTRY_H
