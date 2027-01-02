/*
 * PLAN 04 §1.1: "`champsim_tracer_static.{h,cc}` | T8 | the static-template minter"
 *
 * ChampSim Tracer, part T8: the static-template minter
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// A block is minted into the store of one segment, from what that store holds: each segment
// open is minted for by itself.
// PLAN 02 §8.3: "a region's trace is the same whether traced alone or as one of N"
//
// A decode is the emulator's, through P4, and is made with the Tracer's lock let go: it takes
// the emulator's translation lock, and a translation takes the Tracer's lock under that one.
// PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"

#include "champsim_tracer_static.h"

#include <algorithm>
#include <mutex>
#include <optional>
#include <unordered_set>
#include <utility>
#include <vector>

#include "champsim_tracer_window.h"

namespace champsim_tracer {

namespace {

// The most facts one decode is asked for: a longer block is decoded in parts.
constexpr int DECODE_MAX = 32;

// The most instructions a minted block has.  Memory a fetch reaches need not hold code: where
// all of RAM is executable (MIPS kseg0), zeroed memory decodes as one block with no end, and a
// decode that executes nothing has no budget to stop it, as a wrong path has.  A block longer
// than this is skipped and counted, as one is that a fetch would not reach the end of.
// PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an address that would fault
// is skipped and counted."
constexpr size_t BLOCK_MAX = 4096;

// One call's work: the vCPU that decodes, the privilege its fetches are judged at, the segment
// minted for, and the Tracer's lock.
struct Minting {
    unsigned int vcpu;
    PRIV priv;
    uint64_t ordinal;
    std::unique_lock<std::mutex> hold;
};

// The segment of that ordinal, while it is open.  It may close while the lock is let go for a
// decode, so it is looked up again each time the lock is taken.  The caller holds the lock.
// PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
// independently"
Segment *segment_of(uint64_t ordinal)
{
    for (const std::unique_ptr<Segment> &segment : tracer().segments) {
        if (segment->ordinal == ordinal) {
            return segment.get();
        }
    }
    return nullptr;
}

// Whether the segment, if it is still open, has neither a template at `pc` nor the knowledge
// that the block there does not end.  The caller holds the lock.
// PLAN 03 §T8: "If no template at `u` exists in `by_start` and `fetchable(u, ctx.priv)`"
bool lacks(const Segment *segment, uint64_t pc)
{
    return segment != nullptr && !segment->store.covers(pc) &&
           segment->store.unended.count(pc) == 0;
}

// The same of the segment of that ordinal, asked by a caller that does not hold the lock.
bool wanted(uint64_t ordinal, uint64_t pc)
{
    std::lock_guard<std::mutex> hold(tracer().lock);

    return lacks(segment_of(ordinal), pc);
}

// The side of a sealed terminator that control did not go to.  An iteration of a self-loop has
// none: what follows it is the sequencer's and no fetch's to choose.  A conditional that was
// not taken has its target, where the translator resolved one; the handler a trap that did not
// fire would have entered is no address the instruction states.  Every other seal has the
// fall-through, where the block's end is decoded.
// PLAN 03 §T8: "`u = untaken side` (`DIRECT|CONDITIONAL`: the side not taken; `DIRECT`:
// `fall_through_pc`; `INDIRECT`: `fall_through_pc`; `SYSCALL`/`ERET`: `fall_through_pc`)"
// PLAN 02 §6.2: "its loop-back is the sequencer's, not a fetch redirect"
std::optional<uint64_t> untaken_side(const Entry &entry, const std::vector<const Insn *> &block,
                                     const Insn *terminator)
{
    if (terminator == nullptr || !entry.outcome || terminator->kind == KIND_SELFLOOP) {
        return std::nullopt;
    }
    const Insn &branch = *terminator;

    if ((branch.flags & FLAG_CONDITIONAL) != 0 && !entry.outcome->taken) {
        if (branch.kind == KIND_DIRECT && branch.has_static_target) {
            return branch.static_target;
        }
        return std::nullopt;
    }
    if (!block.back()->ends_block()) {
        return std::nullopt;
    }
    return block.back()->next_pc();
}

// The block that starts at `pc`, decoded through P4 to its terminator and the terminator's
// slot; empty where it does not end so far as a fetch reaches, or within BLOCK_MAX.  A block
// longer than one decode gives comes in parts, and a branch that ends a part without its slot
// is decoded again, which brings the slot.  The facts are the emulator's until its next decode,
// so each part is kept before the next is asked for.
// PLAN 04 §2.1: "returns the facts up to and including the first `kind != NONE` instruction
// and, on MIPS, its slot"
std::vector<Insn> decoded_block(unsigned int vcpu, uint64_t pc)
{
    std::vector<Insn> block;
    InsnFacts facts[DECODE_MAX];

    while (block.empty() || !block.back().ends_block()) {
        const Insn *last = block.empty() ? nullptr : &block.back();
        const int again = last != nullptr && last->slot_follows ? 1 : 0;
        const uint64_t from = last == nullptr ? pc : again ? last->pc : last->next_pc();
        const int n = qemu_plugin_decode_at(vcpu, from, again ? 2 : DECODE_MAX, facts);

        if (n <= again || facts[again].delay_slot != (again == 1)) {
            return {};
        }
        for (int i = again; i < n; i++) {
            block.push_back(minted_insn(facts[i]));
        }
        if (block.size() > BLOCK_MAX) {
            return {};
        }
    }
    return block;
}

// The PCs a minted block leads to: its fall-through and a DIRECT terminator's static target.
// PLAN 03 §T8: "then follow `fall_through_pc` and, for a `DIRECT` terminator, `static_target`"
std::vector<uint64_t> successors(const Template &tmpl)
{
    const Insn *terminator = tmpl.terminator();
    std::vector<uint64_t> out{ tmpl.fall_through_pc() };

    if (terminator != nullptr && terminator->kind == KIND_DIRECT &&
        terminator->has_static_target) {
        out.push_back(terminator->static_target);
    }
    return out;
}

// Mint the block at `pc`, unless a template covers it, and return the PCs it leads to.  An
// address no fetch would reach is skipped and counted at each seal that asks: the page may be
// mapped by the next.  A block that was decoded and did not end is skipped and counted once in
// the segment: the decode is not made again.  `work` holds the lock on entry and on return.
// PLAN 03 §T8: "If no template at `u` exists in `by_start` and `fetchable(u, ctx.priv)`"
// PLAN 04 §3.8: "recursion to `static_depth` with a visited set per call; a `fetchable` false →
// counter"
std::vector<uint64_t> mint_at(Minting &work, uint64_t pc)
{
    Segment *segment = segment_of(work.ordinal);

    if (!lacks(segment, pc)) {
        return {};
    }
    work.hold.unlock();
    const bool reached = qemu_plugin_fetchable(work.vcpu, pc, work.priv);
    std::vector<Insn> block = reached ? decoded_block(work.vcpu, pc) : std::vector<Insn>();
    // PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
    const bool system = !block.empty() && qemu_plugin_vaddr_is_kernel(work.vcpu, pc);

    work.hold.lock();
    segment = segment_of(work.ordinal);
    if (segment == nullptr) {
        return {};
    }
    if (block.empty()) {
        segment->counters.static_skips++;
        if (reached) {
            segment->store.unended.insert(pc);
        }
        return {};
    }
    // Another vCPU may have executed or minted the block while the lock was let go.
    // PLAN 02 §9.2: "byte-identical with the option on or off, and one template exists per start
    // PC."
    if (segment->store.covers(pc)) {
        return {};
    }
    return successors(*segment->store.mint(pc, std::move(block), system));
}

// The block at `start`, level 0, and from each block minted what it leads to, `static_depth`
// levels deep.  A level is gone through whole before the next, so a block is minted at the
// least level that leads to it, and is followed as far as that allows.
// PLAN 02 §9.2: "its statically known successors (the fall-through, a direct branch's target)
// are followed `static_depth` blocks deep"
void mint_from(Minting &work, uint64_t start)
{
    std::unordered_set<uint64_t> visited;
    std::vector<uint64_t> level{ start };

    for (unsigned int depth = 0; !level.empty(); depth++) {
        std::vector<uint64_t> next;

        for (uint64_t pc : level) {
            if (visited.insert(pc).second) {
                const std::vector<uint64_t> leads = mint_at(work, pc);

                next.insert(next.end(), leads.begin(), leads.end());
            }
        }
        if (depth == tracer().options.static_depth) {
            break;
        }
        level = std::move(next);
    }
}

} // namespace

// A fetch is judged, and its bytes decoded, in the state the terminator ran in.  A terminator
// that leaves its privilege (a call into the kernel, a return from it) is sealed with the
// machine in the state it entered: its side is minted inside a session, which the emulator
// opens in the state the instruction began in and closes with nothing changed.  A seal of a
// wrong path is inside its excursion's session already.
// PLAN 02 §6.3: "Privilege and translation regime stay as they were at the terminator."
//
// With translation off there is no address space to judge a fetch in, and nothing is minted;
// a session refuses to open there.
// PLAN 02 §6.4: "wrong path needs a valid address space to judge fetches in: while address
// translation is off (the pre-paging boot path, RISC-V bare mode) there is no wrong path"
void mint_untaken(unsigned int vcpu, const Entry &entry, const std::vector<const Insn *> &block)
{
    const auto first = std::find_if(block.begin(), block.end(), [](const Insn *insn) {
        return insn->kind != KIND_NONE;
    });
    const Insn *terminator = first != block.end() ? *first : nullptr;
    const std::optional<uint64_t> side = untaken_side(entry, block, terminator);

    const uint64_t ordinal = vcpu_of(vcpu).build.recorded;

    // Nothing is followed from a block the segment has, so a session is opened for no other.
    // PLAN 03 §T8: "to `static_depth` levels, each subject to the same test"
    if (!side || !wanted(ordinal, *side)) {
        return;
    }
    const bool leaves = tracer().system && vcpu_of(vcpu).build.session == nullptr &&
                        (terminator->kind == KIND_SYSCALL || terminator->kind == KIND_ERET);
    const Session session = leaves ? qemu_plugin_spec_begin(vcpu) : nullptr;

    if (leaves ? session == nullptr : !qemu_plugin_paging_enabled(vcpu)) {
        return;
    }
    {
        Minting work{ vcpu, qemu_plugin_priv_level(vcpu), ordinal,
                      std::unique_lock<std::mutex>(tracer().lock) };

        mint_from(work, *side);
    }
    if (session != nullptr) {
        qemu_plugin_spec_end(session);
    }
}

} // namespace champsim_tracer
