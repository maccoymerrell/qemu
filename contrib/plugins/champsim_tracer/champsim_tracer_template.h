/*
 * PLAN 04 §1.1: "`Insn`, `Template`, `TemplateStore`, `VcpuDecode`, `translate`, the history
 * update"
 *
 * ChampSim Tracer, parts T2 and T5: the template builder, the template store, the branch history
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// A template is the static content of one true basic block: the instructions from a block start
// to its terminator (the first instruction whose kind is not KIND_NONE) and, where the
// terminator has one, its delay slot.  A block is keyed by its start PC and never changes; a
// translation block of the emulator is not a block, and one block may be decoded across several
// of them.
//
// SKELETON: declarations only.  Parts T2 and T5 write champsim_tracer_template.cc behind them.

#ifndef CHAMPSIM_TRACER_TEMPLATE_H
#define CHAMPSIM_TRACER_TEMPLATE_H

#include <atomic>
#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_vocab.h"

namespace champsim_tracer {

struct Entry;       // T3, champsim_tracer_entry.h
struct Template;

// The dependency map of one instruction, copied out of the InsnFacts that stated it (the
// instrument's arrays live only for the translation callback).
// PLAN 03 §T2: "the dependency map and its positions, as P1 delivers them"
// PLAN 03 §P1: "bits index src[], then load positions, then imm"
struct Dep {
    uint8_t limbs = 0;                      // every mask is `limbs` 64-bit limbs, LS limb first
    std::vector<uint64_t> dst_dep;          // one mask per destination
    std::vector<uint64_t> store_data_dep;   // one mask per store position
    std::vector<uint64_t> load_addr_dep;    // one mask per load position
    std::vector<uint64_t> store_addr_dep;   // one mask per store position
};

// The lane geometry of a vector instruction (03 T2 `vec`, as P1 delivers it).  The operands are
// the sources, the destinations, and after them the registers stated once more as memory
// fills them.
// PLAN 03 §P1: "pos_operand[]: load/store position → operand index"
struct Vec {
    uint8_t elem_width = 0;
    bool lane_parallel = false;
    std::vector<uint8_t> lanes_per_operand;
    std::vector<uint16_t> pos_operand;
};

// A count read without the Tracer's lock and written under it.
struct Count : std::atomic<uint32_t> {
    Count(uint32_t n = 0) : std::atomic<uint32_t>(n) {}
    Count(const Count &from) : std::atomic<uint32_t>(from.load()) {}
    using std::atomic<uint32_t>::operator=;
};

// One instruction of a template (03 T2 `Insn`).
struct Insn {
    uint64_t pc = 0;
    std::vector<uint8_t> bytes;
    GenericOpcode opcode = GEN_OP_UNKNOWN;  // from T1
    Kind kind = KIND_NONE;
    uint8_t flags = 0;                      // Flags bits
    bool has_static_target = false;
    uint64_t static_target = 0;
    bool delay_slot = false;
    std::vector<RegRef> src;
    std::vector<RegRef> dst;
    bool has_imm = false;
    int64_t imm = 0;
    uint16_t n_loads = 0;
    uint16_t n_stores = 0;
    Dep dep;
    bool has_vec = false;
    Vec vec;

    // The execution callbacks of this instruction are registered with a pointer to it, so an
    // Insn never moves once its template holds it.
    // PLAN 04 §3.3: "the `Insn` carries a back-pointer to its template, so the key `(template,
    // index)` is one pointer"
    Template *owner = nullptr;
    uint32_t index = 0;
};

enum class Origin : uint8_t { CP, WP, STATIC };

// One target a terminator went to and how often.
// PLAN 04 §3.3: "insertion order kept: `targets` is a small vector of `(pc, count)`"
using Targets = std::vector<std::pair<uint64_t, uint64_t>>;

// The static content of one block (03 T2 `Template`), with the branch history of its terminator.
struct Template {
    uint32_t id = 0;
    uint64_t start_pc = 0;
    std::deque<Insn> insns;                 // a deque: appending never moves an Insn

    // PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
    bool system = false;
    std::string symbol;                     // QEMU's symbol at start_pc; empty when it has none

    uint64_t runs = 0;                      // correct-path executions of the terminator
    // PLAN 03 §T2: "where the terminator went on the correct path, in first-seen order"
    Targets targets;
    // PLAN 03 §T2: "of insns' bytes; survives when insns are dropped (memory limit)"
    uint64_t hash = 0;
    Origin origin = Origin::CP;
    bool written = false;                   // handed to the encoder (T9)

    // PLAN 03 §T2: "complete when the last insn's kind != NONE (and its slot, if any, is in)"
    bool complete() const;
    // The PC after the terminator, after its delay slot where there is one.
    uint64_t fall_through_pc() const;
    // The last instruction whose kind is not KIND_NONE; null while the template is incomplete.
    const Insn *terminator() const;
    // The PC after the last instruction decoded so far.
    uint64_t next_pc() const;
};

// The templates of one segment (03 T2 `TemplateStore`).  A store carries nothing from another
// segment's, so a SimPoint region's dictionary and history are its own (02 §8.3).
struct TemplateStore {
    // Revisions at one start PC, most recent first: changed bytes mint a new revision, bytes
    // that return to an earlier form select that revision again (02 §1.7).
    std::unordered_map<uint64_t, std::vector<Template *>> by_start;
    std::unordered_map<uint32_t, std::unique_ptr<Template>> by_id;    // owns every template
    // PLAN 03 §T2: "every template ending at this branch (overlapping blocks share one)"
    std::unordered_map<uint64_t, std::vector<Template *>> by_terminator;

    uint32_t next_id = 1;                   // executed templates: 1, 2, 3, ...
    // PLAN 03 §T2: "STATIC templates: from a high base, written at close (02 §9.2)"
    uint32_t next_static_id = 0;            // set to the base when the store is created
    uint64_t wp_bytes = 0;                  // size of the wrong-path-minted templates held
    uint64_t wp_limit = 0;                  // the memory limit on them (02 §8.6)

    // 03 T2.2: the revision at start_pc whose bytes are bytes_at_pc, by content or, where the
    // content was dropped, by hash; a new template with the next id when none matches.
    Template *find_or_create(uint64_t start_pc, const uint8_t *bytes_at_pc, size_t n_bytes,
                             Origin origin);
};

// Per vCPU.
// PLAN 03 §T2: "the block whose terminator has not been decoded yet"
struct VcpuDecode {
    Template *open = nullptr;
};

// PLAN 04 §3.3: "the translation callback, 03 T2.1–T2.7 step for step"
//
// For each instruction of the translation block, in order: extend the open template or select or
// create the one at this PC (T2.1 to T2.3); append the instruction and register its `after` and
// memory callbacks (T2.4); complete the template at its terminator or slot (T2.5); test the
// block's bytes against the marker sequences (T2.6); apply the memory limit (T2.7).
void translate(unsigned int vcpu, struct qemu_plugin_tb *tb);

// T5, at a correct-path terminator seal: one more run of the entry's template, one more visit of
// the target its outcome names.
// PLAN 03 §T5: "Nothing is recorded on the wrong path: the history is correct-path only (02
// §6.2)"
void history_update(const Entry &entry);

// The history of one branch instruction, H of 03 T6.
// PLAN 04 §3.3: "the sum of `targets` over `by_terminator[pc]`"
Targets history_sum(uint64_t pc);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_TEMPLATE_H
