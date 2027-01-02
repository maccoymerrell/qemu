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

#include "champsim_tracer_entry.h"

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>

#include "champsim_tracer_emit.h"
// PLAN 04 §1.1: "`champsim_tracer_static.{h,cc}` | T8 | the static-template minter"
#include "champsim_tracer_static.h"
#include "champsim_tracer_window.h"
// PLAN 03 §T3: "on the correct path update the history (T5) and run the wrong-path driver
// (T6), which sets `open.wrong_path`; seal `open` and hand it to T9."
#include "champsim_tracer_wrongpath.h"

namespace champsim_tracer {

namespace {

// The datum of an access, as memory holds it: its first byte first.  An access the emulator
// states whole has its bytes read back, where it has any.  Any other has the value the
// emulator reports, which is the register's: a big-endian access holds those bytes the other
// way round.
// PLAN 04 §2.2: "the `qemu_plugin_mem_value` for ≤ 16 bytes, else a read-back of the bytes just
// transferred"
// Says whether the emulator states that the access has no value: of a session's load, that the
// session did not make it.
// PLAN 02 §6.3: "A load from a page that is absent or unreadable has no value."
bool take_value(Access &a, qemu_plugin_meminfo_t info)
{
    const int whole = qemu_plugin_mem_get_bytes(info, a.value);
    uint64_t halves[2] = { 0, 0 };

    if (whole >= 0) {
        a.value_len = static_cast<uint8_t>(whole);
        return whole == 0;
    }
    if (a.size == 0 || a.size > sizeof(halves)) {
        return false;
    }
    const qemu_plugin_mem_value value = qemu_plugin_mem_get_value(info);
    switch (value.type) {
    case QEMU_PLUGIN_MEM_VALUE_U8:
        halves[0] = value.data.u8;
        break;
    case QEMU_PLUGIN_MEM_VALUE_U16:
        halves[0] = value.data.u16;
        break;
    case QEMU_PLUGIN_MEM_VALUE_U32:
        halves[0] = value.data.u32;
        break;
    case QEMU_PLUGIN_MEM_VALUE_U64:
        halves[0] = value.data.u64;
        break;
    case QEMU_PLUGIN_MEM_VALUE_U128:
        halves[0] = value.data.u128.low;
        halves[1] = value.data.u128.high;
        break;
    }
    a.value_len = static_cast<uint8_t>(a.size);
    std::memcpy(a.value, halves, a.size);
    if (qemu_plugin_mem_is_big_endian(info)) {
        std::reverse(a.value, a.value + a.size);
    }
    return false;
}

// T3.2: open an entry where execution is in its block: at the block's start, or at the index
// a cut block resumes at or a context is gated at.
// PLAN 03 §T4: "the next `after` opens an entry at its index (a continuation of that block by
// the entry rule, `lo = i`)"
void open_entry(Vcpu &self)
{
    VcpuBuild &build = self.build;
    Entry &opened = build.open.emplace(&self.arena);

    // PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its
    // start, so a window's first entry is a whole block (§8.5)."
    build.joined = self.joined;
    opened.first = opened.last = build.index;
    // PLAN 04 §0.4: "Hot-path allocation only from per-vCPU arenas."
    // Once, for what the block is known to have from here on, where that is no long run.
    if (build.block.size() > build.index) {
        opened.insn.reserve(std::min<size_t>(build.block.size() - build.index, 64));
    }
    // PLAN 03 §T3: "`open.ctx = {ctx.thread, ctx.space, ctx.thread.depth}`."
    opened.ctx = EntryCtx{ self.ctx.thread, self.ctx.space, self.ctx.thread->depth };
}

// T3.3: the instruction joins the open entry with what this execution of it did.
// PLAN 03 §T3: "accesses collected since the previous after (the memory callbacks buffer them
// per vCPU"
void record(Vcpu &self, const Insn *insn, const InsnExec *exec, bool regdata)
{
    Entry &open = *self.build.open;
    EntryInsn &ran = open.insn.emplace_back(&self.arena);

    ran.accesses.assign(self.accesses.begin(), self.accesses.end());
    self.accesses.clear();
    if (regdata) {
        ran.dst_values.reserve(insn->dst.size());
        for (size_t d = 0; d < insn->dst.size(); d++) {
            Value value;

            value.len = exec->dst_value_len[d];
            std::memcpy(value.bytes, exec->dst_values[d], value.len);
            ran.dst_values.push_back(value);
        }
    }
    if (insn->has_vec && exec->lanes != nullptr) {
        ran.lanes.assign(exec->lanes, exec->lanes + insn->vec.lanes_per_operand.size());
    }
    open.last++;
}

// T3.5: where control went, as the delivery that ends the block carries it.  A system call
// the host has completed went to the instruction after it: the OS is outside the trace.
// Its direction is the delivery's: a conditional trap that got there fired.
// PLAN 02 §2: "taken when it fires, not taken when it falls through"
// PLAN 03 §T3: "`open.outcome = exec.outcome` (user-mode `SYSCALL`: not taken, the
// fall-through)"
std::optional<Outcome> outcome_of(const Insn *insn, const InsnExec *exec)
{
    if (!exec->has_outcome) {
        return std::nullopt;
    }
    if (!exec->has_target) {
        return Outcome{ exec->taken, insn->next_pc() };
    }
    return Outcome{ exec->taken, exec->target };
}

// Seal from a delivery: the Tracer's lock is taken if the delivery does not hold it yet, and
// is then held to the delivery's end.
// PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"
void seal_locked(std::unique_lock<std::mutex> &hold, unsigned int vcpu, SealHow how)
{
    if (!hold.owns_lock()) {
        hold.lock();
    }
    seal(vcpu, how);
}

// T3.2: where the arriving instruction stands in its block, whether its context is gated or
// not.  Execution goes on in the block while the instruction is the one after the last that
// retired there, or the one a return brought the block back at (resume_block).  Anything else
// shows that execution left the block, and with no event nothing returns to it: the entry open
// there is sealed as cut.  An instruction that does not go on a block begins one, whichever
// blocks were cut at its PC: they resume where a return goes back to them, and not where a
// branch arrives.
// PLAN 02 §0: "If the block resumes at that PC, the rest is a **continuation entry** of the
// same template at the next index"
// PLAN 02 §1.4: "iterations 2..N are entries of its one-instruction self-loop block"
void locate(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn *insn)
{
    Vcpu &self = vcpu_of(vcpu);
    VcpuBuild &build = self.build;

    if (build.index != 0 && insn->pc != build.expect) {
        if (build.open && !hold.owns_lock()) {
            hold.lock();
        }
        leave_block(vcpu);
    }
    if (build.index != 0) {
        return;
    }
    build.start_pc = insn->pc;
    build.system = build.tb_system;
}

// The instruction has retired: execution is one instruction further in its block, or, where
// the delivery ends the block, between blocks.  Says whether it does.  The PC expected next is
// the next instruction's inside a block, and between blocks where the block went: it is where
// the thread is taken from, if something takes it there.
// PLAN 03 §T3: "at most one; the PC it expects next is its last insn's pc + len"
bool advance(VcpuBuild &build, const Insn *insn, const InsnExec *exec)
{
    build.index++;
    build.expect = insn->next_pc();
    build.branch = insn->slot_follows ? insn : nullptr;
    // The block ends at the delivery that carries its outcome: its terminator's, its delay
    // slot's, and that of a branch which left without its slot.
    // PLAN 02 §2: "A not-taken branch-likely annuls its slot: the slot is never recorded."
    if (insn->ends_block() || exec->has_outcome) {
        build.index = 0;
        if (exec->has_outcome && exec->has_target) {
            build.expect = exec->target;
        }
        // PLAN 03 §P2: "SELFLOOP: which iteration this is (outcome.taken says whether another
        // follows)"
        build.looping = insn->kind == KIND_SELFLOOP && exec->taken;
        return true;
    }
    return false;
}

// The block that starts at `start` (its first instruction a delay slot or not, as `slot` says),
// decoded through the vCPU's live context: from its start where `again`, and in any case from
// where the log's block ends, to its end.  The emulator translates no further than it has come:
// a block may run on behind an instruction that always raises, over a page's end, or into the
// slot of a branch that annulled it.  Where execution goes elsewhere from there (a handler that
// does not return to the block) no translation brings the rest, and the block has it all the
// same; no entry of the block can be written before its length is known.  After a branch it is
// the branch that is decoded again, which brings its slot.  The Tracer's lock is released for
// a decode, since a decode takes the emulator's translation lock and a translation takes the
// Tracer's under that.  What no fetch would reach stays out, and its block open, until one does.
// PLAN 02 §0: "its extent follows from its bytes, it is never minted at another length"
// PLAN 04 §2.1: "returns the facts up to and including the first `kind != NONE` instruction
// and, on MIPS, its slot"
void decode_block(std::unique_lock<std::mutex> &hold, unsigned int vcpu, uint64_t start,
                  bool slot, bool again)
{
    Decoded &log = tracer().decoded;
    std::vector<const Insn *> &block = vcpu_of(vcpu).build.block;
    InsnFacts facts[32];

    if (again && !slot) {
        hold.unlock();
        const int n = qemu_plugin_decode_at(vcpu, start, 32, facts);

        hold.lock();
        decoded_at(facts, n > 0 ? static_cast<size_t>(n) : 0);
    }
    for (log.block(start, slot, block); !block.empty() && !block.back()->ends_block();
         log.block(start, slot, block)) {
        const Insn *last = block.back();
        const int after = last->slot_follows ? 1 : 0;

        hold.unlock();
        const int n = qemu_plugin_decode_at(vcpu, after ? last->pc : last->next_pc(),
                                            after ? 2 : 32, facts);

        hold.lock();
        if (n <= after || facts[after].delay_slot != (after == 1)) {
            return;
        }
        decoded_at(&facts[after], static_cast<size_t>(n - after));
    }
}

// The block execution is in, named where an entry of it opens: its instructions from its start
// on, as the context that runs it has them (`VcpuBuild::block`).  The log is one for every
// address space, and its most recent decodes at the block's PCs are the last context's that
// decoded there, which need not be this one: another program may have other code at the same
// addresses.  The instruction that executes is the running context's own, and is made the most
// recent at its PC; and where a decode has taken another's place since an entry last opened
// at it, the block is decoded again from its start through the live context, whose bytes are
// the block's.  An instruction the block does not hold at the vCPU's position begins a block
// of its own.
// PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
// names the bytes that executed"
// PLAN 03 §T2: "a jump target inside a known block is a block start of its own"
void name_block(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn *insn)
{
    Decoded &log = tracer().decoded;
    VcpuBuild &build = vcpu_of(vcpu).build;
    const bool slot = build.index == 0 && insn->delay_slot;

    if (!hold.owns_lock()) {
        hold.lock();
    }
    log.renew(insn);
    decode_block(hold, vcpu, build.start_pc, slot, insn->whole_at != log.changes);
    log.renew(insn);
    log.block(build.start_pc, slot, build.block);
    if (build.block.size() <= build.index || build.block[build.index] != insn) {
        build.start_pc = insn->pc;
        build.index = 0;
        build.system = build.tb_system;
        decode_block(hold, vcpu, insn->pc, insn->delay_slot, false);
        log.block(insn->pc, insn->delay_slot, build.block);
    }
    insn->whole_at = log.changes.load();
}

// The segment the vCPU's excursion is recorded in, where it takes entries still: open, or closed
// by its budget and waiting for the entries held for it, this excursion's among them.  The
// caller holds the Tracer's lock.
// PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
// independently"
Segment *recorded_in(const VcpuBuild &build)
{
    return taking(build.recorded);
}

// Seal for a session: the block goes to the wrong path the session fills, under its template in
// the store of the segment the excursion is recorded in.  A block that executed nothing is no
// block.  The block is what the session ran from the block's start (`VcpuBuild::block`), with
// the rest of it where the session left it before its end (`decode_whole`).  The log of
// decodes is not asked: the name is the same whatever was decoded before, by the sessions of
// this segment or of another.  The caller holds the Tracer's lock.
// PLAN 03 §T6: "T3's callbacks have built and sealed the block's entry `b` (templates first seen
// here are created with `origin = WP`)"
// PLAN 02 §8.3: "a region's trace is the same whether traced alone or as one of N"
void seal_speculated(Vcpu &self)
{
    VcpuBuild &build = self.build;
    Entry &entry = *build.open;
    Segment *segment = recorded_in(build);

    if (segment != nullptr && entry.last != entry.first) {
        entry.tmpl = segment->store.find_or_create(build.start_pc, build.block, Origin::WP,
                                                   build.system);
        build.wrong_path->blocks.push_back(std::move(entry));
    }
    build.open.reset();
    build.block.clear();
}

// What a session's instruction left of its destinations.  One that raised wrote none, and one
// fed by a read the session did not make holds the emulator's stand-in, which is no value of
// the guest's: neither is recorded.
// PLAN 02 §6.3: "The instruction is marked, its result is absent, and the walk continues at the
// next instruction."
// PLAN 03 §P2: "destinations fed by a value a session did not read (02 §6.3); empty on the
// correct path"
void withhold(EntryInsn &ran, const InsnExec *exec)
{
    for (size_t d = 0; d < ran.dst_values.size(); d++) {
        const bool fed = exec->absent != nullptr && (exec->absent[d / 64] >> (d % 64) & 1) != 0;

        if (exec->raised || fed) {
            ran.dst_values[d].len = 0;
        }
    }
}

// T3.2 to T3.5 for an instruction of a session.  A block of the wrong path begins where the one
// before it ended, at its first instruction: a session takes up no block its thread was cut in,
// and leaves it none.  An instruction that raised stays in the range, marked, with the access
// it was making where it was making one; a fetch that raised is no instruction, and the driver
// seals what the block has.  The block ends at the delivery that says where control went, or at
// a terminator that raised and went nowhere.
// PLAN 03 §T3: "a `REEXEC` or back-end raise does not seal; the instruction stays in range with
// `raised` and execution continues (02 §6.3); an `IFETCH` raise seals as CUT and the driver stops
// the excursion with `fetch_faulted` (T6)"
// PLAN 03 §T6: "Inside the session the context does not change (02 §6.3): `ctx` is read, never
// written, by wrong-path callbacks"
void speculated(unsigned int vcpu, const Insn *insn, const InsnExec *exec)
{
    Vcpu &self = vcpu_of(vcpu);
    VcpuBuild &build = self.build;

    if (exec->raised && exec->raise_kind == RAISE_IFETCH) {
        self.accesses.clear();
        return;
    }
    if (build.index == 0) {
        build.start_pc = insn->pc;
        build.system = qemu_plugin_vaddr_is_kernel(vcpu, insn->pc);
        build.block.clear();
    }
    if (!build.open) {
        open_entry(self);
    }
    // PLAN 02a §2: "An instruction that raises reports the attempt it made (the faulting access)
    // and that it did not retire (02 §3.1)."
    if (exec->raised && exec->has_attempt) {
        self.accesses.push_back(exec->attempt);
    }
    build.block.push_back(insn);
    record(self, insn, exec, tracer().options.wp_regdata);
    build.open->insn.back().raised = exec->raised;
    withhold(build.open->insn.back(), exec);
    if (!advance(build, insn, exec)) {
        return;
    }
    build.open->outcome = outcome_of(insn, exec);
    // A branch that annulled its slot ends its block without it.
    // PLAN 02 §2: "A not-taken branch-likely annuls its slot: the slot is never recorded."
    decode_whole(vcpu);

    // T8 at a seal of a wrong path.  The block is its template's, read while the lock is held;
    // the minter takes the lock itself.
    // PLAN 03 §T8: "At every terminator seal, correct path or wrong path: `u = untaken side`"
    const bool minting = tracer().options.static_templates && exec->has_outcome;
    const size_t had = build.wrong_path->blocks.size();
    std::vector<const Insn *> block;
    {
        std::lock_guard<std::mutex> hold(tracer().lock);

        seal(vcpu, exec->has_outcome ? SealHow::TERMINATOR : SealHow::CUT);
        if (minting && build.wrong_path->blocks.size() != had) {
            block = build.wrong_path->blocks.back().tmpl->insns;
        }
    }
    if (!block.empty()) {
        mint_untaken(vcpu, build.wrong_path->blocks.back(), block);
    }
}

// An instruction of a context that is not traced makes no entry; the position goes on.  An entry
// still open from while it was ends where it turned.  Execution stays in the block, so no cut is
// kept: the position continues it.
// PLAN 03 §T4: "if `was && !gated`: seal `open` as CUT (unresolved; the block departed into
// an untraced span)"
// START's own block is one: the window's first entry is the next.  An END that ran in it, in a
// block between two regions of a schedule, or in a block that has since been left and come back
// to ungated, ends the run at the block's terminator all the same.
// PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its
// start, so a window's first entry is a whole block (§8.5)."
// PLAN 02 §8.5: "END closes on the whole block it fired in"
void untraced(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn *insn,
              const InsnExec *exec)
{
    Vcpu &self = vcpu_of(vcpu);

    if (self.build.open) {
        seal_locked(hold, vcpu, SealHow::CUT);
    }
    self.accesses.clear();
    if (advance(self.build, insn, exec) && end_closes(hold, vcpu)) {
        close_at_end(hold, vcpu);
    }
}

// What names the block of an entry taken out of the builder: where it starts, its side of the
// kernel/user split, and its instructions as named where the entry opened (name_block).
struct Named {
    uint64_t start_pc = 0;
    bool system = false;
    std::vector<const Insn *> block;
};

// What a block's end gave beside the entry: its terminator, the vector of a trap that raised,
// and what a call it completed changed beside its stated destinations, none where it did not.
// PLAN 02 §3.2: "return value and whatever else it wrote) are recorded as the syscall's
// destinations"
struct Sealed {
    const Insn *terminator = nullptr;
    std::optional<uint64_t> vector;
    RegFile changed;
};

// The wrong path of the block `entry` retired the terminator of, where it has one, run with the
// vCPU's builder between blocks and without the Tracer's lock, and recorded in the segment of
// ordinal `ordinal`.  `next` is the PC after the block.  Returns that segment, or null where it
// closed meanwhile.
// PLAN 03 §T3: "on the correct path update the history (T5) and run the wrong-path driver
// (T6), which sets `open.wrong_path`; seal `open` and hand it to T9."
// PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"
Segment *excursion(std::unique_lock<std::mutex> &hold, unsigned int vcpu, Entry &entry,
                   const Insn *terminator, std::optional<uint64_t> vector, uint64_t next,
                   uint64_t ordinal)
{
    VcpuBuild &build = vcpu_of(vcpu).build;
    std::optional<uint64_t> start;

    build.recorded = ordinal;
    if (const Segment *segment = recorded_in(build)) {
        start = choose(vcpu, segment->store, entry, *terminator, *entry.outcome, vector, next);
    }
    if (start) {
        hold.unlock();
        run(vcpu, entry, *start);
        hold.lock();
    }
    return recorded_in(build);
}

// T8 at a seal of the correct path, in the segment the builder names.  The minter takes the
// lock itself, and lets it go for each decode.
// PLAN 03 §T8: "At every terminator seal, correct path or wrong path: `u = untaken side`"
void mint(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Entry &entry,
          const std::vector<const Insn *> &block)
{
    if (tracer().options.static_templates) {
        hold.unlock();
        mint_untaken(vcpu, entry, block);
        hold.lock();
    }
}

// A sealed terminator's entry in the segment of ordinal `ordinal`, one of those it was sealed
// in: the block is named there, this execution joins its branch's history, the wrong path is
// chosen from that history and run, and the entry goes to T9 with it.  Then the segment holds
// the entry, and nothing is held for it on the entry's account.  What a call the block completed
// changed follows the entry there, as its thread's update.
// PLAN 03 §T5: "At every correct-path terminator seal, on the entry's template: `runs++`;
// `targets[outcome.target]++`"
// PLAN 02 §3.2: "return value and whatever else it wrote) are recorded as the syscall's
// destinations"
void record_terminator(std::unique_lock<std::mutex> &hold, unsigned int vcpu, Entry &entry,
                       const Named &named, const Sealed &sealed, uint64_t ordinal)
{
    VcpuBuild &build = vcpu_of(vcpu).build;

    build.recorded = ordinal;
    Segment *segment = recorded_in(build);

    entry.wrong_path.reset();
    // No segment where the run ended meanwhile, by another thread's exit.
    if (segment == nullptr) {
        return;
    }
    entry.tmpl = segment->store.find_or_create(named.start_pc, named.block, Origin::CP,
                                               named.system);
    history_update(entry);
    segment = excursion(hold, vcpu, entry, sealed.terminator, sealed.vector,
                        named.block.back()->next_pc(), ordinal);
    if (segment != nullptr) {
        // Where the block completed the segment's budget it is its thread's last there.
        // PLAN 03 §T7: "this block is the last; after its terminator seals, close with `BUDGET`"
        entry.thread_end = build.thread_ends || segment->sealing == vcpu;
        emit::push(*segment, entry);
        emit::update(*segment, *entry.ctx.thread, sealed.changed);
        mint(hold, vcpu, entry, named.block);
        segment = recorded_in(build);
    }
    if (segment != nullptr) {
        entry_released(*segment);
    }
}

// T3.5 at a correct-path terminator.  The entry leaves the builder, which is between blocks for
// the excursion, and is sealed in each open segment: each has a history, and so a wrong path, of
// its own.
// PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
// independently (their histories differ, so their wrong paths may differ: each gets its own)"
void seal_terminator(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Sealed &sealed)
{
    VcpuBuild &build = vcpu_of(vcpu).build;
    std::vector<uint64_t> ordinals;
    Entry entry = std::move(*build.open);
    Named named{ build.start_pc, build.system, std::move(build.block) };

    build.open.reset();
    build.block.clear();
    entry.thread_end = build.thread_ends;
    // The entry is sealed here in each segment that takes the block, and written behind its
    // excursion, for which the lock is let go: it is held meanwhile, so that a budget met in
    // between waits for it (close_segment).  A segment opened since the vCPU began the block
    // takes nothing of it.
    // PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its
    // start, so a window's first entry is a whole block (§8.5)."
    for (const std::unique_ptr<Segment> &segment : tracer().segments) {
        if (segment->ordinal <= build.joined) {
            ordinals.push_back(segment->ordinal);
            segment->counters.entries_held++;
        }
    }
    for (uint64_t ordinal : ordinals) {
        record_terminator(hold, vcpu, entry, named, sealed, ordinal);
    }
}

// An instruction of a gated context goes into the entry its block has open, or opens one; the
// one that ends its block closes the entry, with where control went.  `terminator` is the
// instruction whose block the delivery ends where it ends one: the branch, where the delivery
// is its delay slot's.
// PLAN 03 §T3: "`how ∈ {TERMINATOR, CUT}`; a CUT entry has no `outcome` and no wrong path."
void traced(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn *insn,
            const InsnExec *exec, const Insn *terminator)
{
    const bool regdata = tracer().options.regdata;
    Vcpu &self = vcpu_of(vcpu);
    VcpuBuild &build = self.build;

    // An instruction the open entry's block does not hold at its position ends the entry: the
    // bytes changed under it, and the block is named again.
    // PLAN 02 §1.7: "Changed bytes under a block's start PC mint a new revision of that block"
    if (build.open && (build.index >= build.block.size() || build.block[build.index] != insn)) {
        seal_locked(hold, vcpu, SealHow::CUT);
    }
    if (!build.open) {
        name_block(hold, vcpu, insn);
        open_entry(self);
    }
    record(self, insn, exec, regdata);
    if (!advance(self.build, insn, exec)) {
        return;
    }
    self.build.open->outcome = outcome_of(insn, exec);
    // The block's end is made under the lock: what it closes and where it is sealed are the
    // Tracer's.
    // PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"
    if (!hold.owns_lock()) {
        hold.lock();
    }
    // Where an END in the block closes the last window, the entry is its thread's last.
    // PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
    // Where the block completes a segment's budget it is its thread's last in that segment.
    // PLAN 03 §T7: "this block is the last; after its terminator seals, close with `BUDGET`"
    const bool closes = end_closes(hold, vcpu);
    const bool spends = budget_ends(vcpu, insn, exec);
    Sealed sealed{ terminator, std::nullopt, {} };

    if (exec->has_vector) {
        sealed.vector = exec->vector;
    }
    // What a completed system call changed beside its stated destinations has no place in the
    // block's template: it follows the call's entry as its thread's update.
    // PLAN 02 §3.2: "return value and whatever else it wrote) are recorded as the syscall's
    // destinations"
    if (exec->n_changed != 0 && regdata) {
        sealed.changed = register_rows(exec->changed, exec->changed_values, exec->n_changed);
    }
    self.build.thread_ends = self.build.thread_ends || closes;
    seal_terminator(hold, vcpu, sealed);
    // PLAN 02 §8.5: "on the whole block that completes its budget, so it lands exactly where a
    // BBV-cut schedule put it (§8.2); END closes on the whole block it fired in."
    if (closes) {
        close_at_end(hold, vcpu);
    } else if (spends) {
        close_at_budget(hold, vcpu);
    }
}

} // namespace

// A session's block that the session leaves before its end, made whole: its rest is decoded
// through the live context, as the correct path's is (decode_block), and follows what ran in
// `VcpuBuild::block`.  A session executes one instruction to a translation, so nothing it
// translates says how its block goes on: a branch that annulled its slot left without it, and
// a block of more instructions than the session had left to run was stopped inside.  The
// block has the rest all the same.  One with no end so far as a block is decoded, or whose
// rest no fetch reaches, stays what ran.  Called without the Tracer's lock, which no decode is
// made under.
// PLAN format §6: "the entry names the whole block and declares the range that ran"
// PLAN 02 §0: "its extent follows from its bytes, it is never minted at another length"
void decode_whole(unsigned int vcpu)
{
    std::vector<const Insn *> &block = vcpu_of(vcpu).build.block;

    if (block.empty() || block.back()->ends_block()) {
        return;
    }
    // After a branch it is the branch that is decoded again, which brings its slot.
    const size_t again = block.back()->slot_follows ? 1 : 0;
    std::vector<Insn> rest =
        decoded_block(vcpu, again ? block.back()->pc : block.back()->next_pc());
    std::lock_guard<std::mutex> hold(tracer().lock);

    for (size_t i = again; i < rest.size(); i++) {
        block.push_back(tracer().decoded.put(std::move(rest[i]), false));
    }
}

// PLAN 02 §2: "fault in a slot re-executes the branch: neither retires, and the entry's range"
void branch_restarts(VcpuBuild &build)
{
    const Insn *branch = build.branch;

    if (build.index == 0 || branch == nullptr) {
        return;
    }
    build.index--;
    build.expect = branch->pc;
    build.branch = nullptr;
    if (build.open) {
        build.open->insn.pop_back();
        if (--build.open->last == build.open->first) {
            build.open.reset();
        }
    }
}

// PLAN 03 §P2: "An address-only operation (prefetch, cache or TLB maintenance by address) fires
// one memory callback with `size = 0` and the synthesized address."
void mem(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr, void *)
{
    Vcpu &self = vcpu_of(vcpu);

    // PLAN 02 §8.5: "Before a window opens nothing is recorded, but the position and thread
    // identity are kept exactly."
    if (!traces(self)) {
        return;
    }
    Tracer &state = tracer();
    Access a = {};

    a.dir = qemu_plugin_mem_is_store(info) ? ACCESS_STORE : ACCESS_LOAD;
    a.addr = vaddr;
    // PLAN 02 §1.2: "One access per architectural access, with its true address and size"
    a.size = qemu_plugin_mem_size(info);
    // PLAN 03 §T3: "an access whose read the session did not make is `absent` (02 §6.3)"
    a.absent = take_value(a, info) && self.build.session != nullptr && a.dir == ACCESS_LOAD &&
               a.size != 0;
    // PLAN 04 §3.4: "under `physaddr=1` and system mode, `a.phys_page =
    // qemu_plugin_phys_page(a.addr)`"
    // The page asked for is this access's own: one made as another privilege's has that
    // privilege's translation, not the executing one's.
    if (state.system && state.options.physaddr) {
        a.has_phys_page = qemu_plugin_mem_phys_page(vcpu, info, vaddr, &a.phys_page);
    }
    self.accesses.push_back(a);
}

// PLAN 03 §T3: "`how ∈ {TERMINATOR, CUT}`; a CUT entry has no `outcome` and no wrong path."
// The entry's template is looked up here, in each open segment's store, by the block named
// where the entry opened (name_block): the log is not asked again, since another context may
// have decoded other bytes at the block's addresses meanwhile.  A segment opened since the vCPU
// began the block takes nothing of it, and one whose budget the block completed has in it the
// thread's last.
// PLAN 02 §8.3: "a region's trace is the same whether traced alone or as one of N"
void seal(unsigned int vcpu, SealHow how)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    VcpuBuild &build = self.build;

    if (!build.open) {
        return;
    }
    // PLAN 04 §3.4: "In session (`VcpuBuild.session` present) every step is the same with the
    // two differences 03 states (T3.4 wrong-path raise; no history, no events, no clock)."
    // A session's block goes to its wrong path, and reaches T9 with the entry that carries it.
    if (build.session != nullptr) {
        assert(how == SealHow::TERMINATOR || !build.open->outcome);
        seal_speculated(self);
        return;
    }
    Entry &entry = *build.open;

    // The outcome is taken at the terminator, ahead of its seal (T3.5): a cut entry has none.
    assert(how == SealHow::TERMINATOR || !entry.outcome);
    // PLAN 03 §T3: "`thread_end` is set when the thread's exit was reported in this `after`
    // (02 §3.5)"
    entry.thread_end = build.thread_ends;
    for (size_t s = 0; entry.last != entry.first && s < state.segments.size(); s++) {
        Segment &segment = *state.segments[s];

        // The entry's template is the segment's revision that is the block the entry ran in.
        // PLAN 03 §T2: "bytes equal to an older revision's select that revision"
        if (segment.ordinal <= build.joined) {
            entry.tmpl = segment.store.find_or_create(build.start_pc, build.block, Origin::CP,
                                                      build.system);
            emit::push(segment, entry);
        }
    }
    build.open.reset();
    build.block.clear();
}

// PLAN 03 §T3: "record `cuts[thread][pc_i] = (template, i)`; the event stream carries the
// exception (T4)."
std::optional<Cut> leave_block(unsigned int vcpu)
{
    Vcpu &self = vcpu_of(vcpu);
    VcpuBuild &build = self.build;
    std::optional<Cut> cut;

    // A context kept traced for the block END ran in (refresh) is read again where the block
    // is left before its end.
    self.refresh_owed = self.refresh_owed || !build.ends.empty();
    // A block left between a branch and its delay slot is left at the branch.
    branch_restarts(build);
    if (build.index != 0) {
        cut = Cut{ build.start_pc, build.index, build.system, std::move(build.ends) };
        build.index = 0;
    }
    // An END owed to a block goes with the block: one left for good closes nothing.
    build.ends.clear();
    seal(vcpu, SealHow::CUT);
    return cut;
}

// The position is set where the return is applied, ahead of the instruction at `pc`: one that
// never runs there (another exception is taken first) leaves the block at the same index again.
// PLAN 02 §0: "If the block resumes at that PC, the rest is a **continuation entry** of the
// same template at the next index"
void resume_block(VcpuBuild &build, uint64_t pc, const std::optional<Cut> &cut)
{
    build.index = 0;
    build.branch = nullptr;
    build.expect = pc;
    if (cut) {
        build.start_pc = cut->start_pc;
        build.index = cut->index;
        build.system = cut->system;
        build.ends = cut->ends;
    }
}

// It is what `locate` will find of the instruction at `pc`, before it runs: an instruction that
// raised is made again where the position expects it, and a branch left ahead of its slot at the
// branch.
// PLAN 02 §2: "fault in a slot re-executes the branch: neither retires, and the entry's range"
// PLAN 03 §T7: "open the segment now; this block is traced whole (entries begin at its first
// instruction)"
bool begins_block(Vcpu &self, uint64_t pc)
{
    const VcpuBuild &build = self.build;
    const bool goes_on = build.index != 0 && pc == build.expect;
    const bool again = build.index > 1 && build.branch != nullptr && pc == build.branch->pc;

    return !self.ctx.thread->exclusion && !goes_on && !again;
}

namespace {

// An instruction that retired, in the block it is located in: its facts are recorded where its
// context is traced, and then whose work goes on after it is told from what it did, traced or
// not: the stack a load of the stack pointer took the work to, and the place a call left or a
// return went back to.
// PLAN 04 §3.4: "Step 2: the ungated case (`!ctx.gated`) returns after step 1."
// So does a thread whose handler is excluded, and every one while no segment is open.
// PLAN 03 §T4: "while present, `after` callbacks for this vCPU only apply events"
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
void completed(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn *insn,
               const InsnExec *exec)
{
    Vcpu &self = vcpu_of(vcpu);
    const Insn *branch = self.build.branch != nullptr ? self.build.branch : insn;

    if (records(self)) {
        traced(hold, vcpu, insn, exec, branch);
    } else {
        untraced(hold, vcpu, insn, exec);
    }
    moved(hold, vcpu, *insn, exec);
    if (exec->has_outcome && exec->has_target && exec->taken) {
        went(hold, vcpu, *branch, insn->next_pc(), exec->target);
    }
}

// PLAN 04 §3.4: "`after(vcpu, const InsnExec *exec, udata)` — 03 T3.1–T3.5 step for step."
void retired(unsigned int vcpu, const InsnExec *exec, void *udata)
{
    Vcpu &self = vcpu_of(vcpu);
    VcpuBuild &build = self.build;
    const Insn *insn = static_cast<const Insn *>(udata);

    // The run ended with the block the vCPU ran the closing END in: what the translation block
    // holds behind that block is executed until the emulator stops the vCPU, and not recorded.
    // PLAN 02 §8.5: "END closes on the whole block it fired in"
    if (self.ended) {
        return;
    }
    // PLAN 04 §3.4: "In session (`VcpuBuild.session` present) every step is the same with the
    // two differences 03 states (T3.4 wrong-path raise; no history, no events, no clock)."
    if (build.session != nullptr) {
        return speculated(vcpu, insn, exec);
    }
    std::unique_lock<std::mutex> hold(tracer().lock, std::defer_lock);
    catch_up(hold, vcpu, insn->pc);
    size_t queued = 0;
    const Event *events = qemu_plugin_drain_cpu_events(vcpu, &queued);

    // A system call the host has completed is the one delivery that can arrive while the
    // process's exit, on another thread, seals this vCPU's entry: every other instruction is
    // delivered before its vCPU can stop.  It is made under the lock from its start, and so
    // is one that has events to apply.
    // PLAN 03 §P2: "In user mode a `SYSCALL`'s `after` fires once the host has completed the
    // call"
    if ((queued != 0 || (exec->has_outcome && !exec->has_target)) && !hold.owns_lock()) {
        hold.lock();
    }
    // PLAN 03 §T3: "`events = drain(vcpu)`; apply each in order (T4.apply). An applied event
    // may seal `open` (entry rule) and change `ctx`."
    for (size_t i = 0; i < queued; i++) {
        apply(hold, vcpu, &events[i]);
    }
    // An instruction that raised did not retire: it is in no range, and what its attempt
    // reported does not stand.  The emulator may simply make the attempt again; whether
    // execution left the block is what the next instruction to arrive shows.  A delay slot
    // that raised leaves its branch to execute again.
    // PLAN 03 §T3: "`last = i` (the instruction is not in the range)"
    if (exec->raised) {
        branch_restarts(build);
        self.accesses.clear();
        return;
    }
    locate(hold, vcpu, insn);
    completed(hold, vcpu, insn, exec);
}

} // namespace

// PLAN 03 §T4: "an ungated context's `after` callbacks apply events and return."
void catch_up(std::unique_lock<std::mutex> &hold, unsigned int vcpu, uint64_t pc)
{
    VcpuBuild &build = vcpu_of(vcpu).build;
    AfterSkipped skipped;

    if (!qemu_plugin_after_skipped(vcpu, &skipped)) {
        return;
    }
    // Nothing is recorded of a context whose instructions are not delivered: an entry open
    // from before ends where they began.
    if (build.open) {
        seal_locked(hold, vcpu, SealHow::CUT);
    }
    if (skipped.entered) {
        build.start_pc = skipped.block_pc;
        build.system = qemu_plugin_vaddr_is_kernel(vcpu, skipped.block_pc);
        build.index = 0;
    }
    build.index += skipped.n;
    build.expect = pc;
    build.branch = static_cast<const Insn *>(skipped.branch);
}

// A block that an END is owed to is delivered to its end, whatever its context turns to.
// PLAN 02 §8.5: "END closes on the whole block it fired in"
void set_level(unsigned int vcpu, uint64_t pc)
{
    Vcpu &self = vcpu_of(vcpu);
    // PLAN 03 §T4: "Only a gated context is traced (entries, excursions, clock); an ungated
    // context's `after` callbacks apply events and return."
    // A handler left out of its thread is watched as kernel work no segment records is: what
    // ends it, and a switch of threads inside it, are events and marked instructions.
    const bool all = records(self) || self.refresh_owed || !self.build.ends.empty();
    const qemu_plugin_after_level level =
        all                                                 ? QEMU_PLUGIN_AFTER_ALL
        : tracer().system && self.ctx.priv != PRIV_USER     ? QEMU_PLUGIN_AFTER_WATCHED
                                                            : QEMU_PLUGIN_AFTER_EVENTS;

    if (level != self.level) {
        if (level == QEMU_PLUGIN_AFTER_ALL) {
            self.build.tb_system = qemu_plugin_vaddr_is_kernel(vcpu, pc);
        }
        self.level = level;
        qemu_plugin_after_set_level(vcpu, level);
    }
    // What another vCPU changes of these (a latch, a segment opened) it turns the slot on for,
    // and this one finds at its next block's entry (count), where this is called again.  What
    // the slot stands for is read again once the slot is written, so the other vCPU's two
    // writes cannot both fall between this one's read and its write.
    // PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
    // next boundary"
    qemu_plugin_u64_set(tracer().counting, vcpu, 0);
    if (asked(self)) {
        qemu_plugin_u64_set(tracer().counting, vcpu, 1);
    }
}

namespace {

// What follows every delivery.  Where it left the vCPU between blocks, the gate a latch change
// left owed is read here, ahead of the block that begins: that block need not begin a
// translation block (a conditional trap that does not fire goes on inside one), and the tick
// reads the gate only where one does.  A thread the read gates has its file stated where its
// block begins.  Then the level the vCPU's deliveries are made at.
// PLAN 03 §T7: "open the segment now; this block is traced whole (entries begin at its first
// instruction)"
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
void delivered(unsigned int vcpu, const void *udata)
{
    Vcpu &self = vcpu_of(vcpu);
    const Thread *t = self.ctx.thread;

    if (self.build.index == 0 && self.refresh_owed && !self.ended && t != nullptr &&
        !t->exclusion) {
        self.refresh_owed = false;
        refresh(vcpu);
        self.joined = tracer().opened;
        if (traces(self) && self.ctx.thread->stated != self.joined) {
            state_regfile(vcpu, self.build.expect);
        }
    }
    set_level(vcpu, static_cast<const Insn *>(udata)->pc);
}

} // namespace

void after(unsigned int vcpu, const InsnExec *exec, void *udata)
{
    retired(vcpu, exec, udata);
    delivered(vcpu, udata);
}

// The marker is T7's only where the instruction retired: one that raised ran no sequence.  And
// only on the correct path: a sequence a session runs is no marker.
// PLAN 03 §T7: "START's `after` (correct path, `k` is the last instruction of the sequence)"
// PLAN 03 §T6: "the position clock does not advance; a marker match on the wrong path is ignored."
void after_start(unsigned int vcpu, const InsnExec *exec, void *udata)
{
    const bool session = vcpu_of(vcpu).build.session != nullptr;

    retired(vcpu, exec, udata);
    if (!exec->raised && !session) {
        marker_start(vcpu, static_cast<const Insn *>(udata));
    }
    delivered(vcpu, udata);
}

// PLAN 03 §T7: "END's `after` (correct path, `gated`): close the window at the end of the
// block END fired in"
// PLAN 03 §T6: "the position clock does not advance; a marker match on the wrong path is ignored."
void after_end(unsigned int vcpu, const InsnExec *exec, void *udata)
{
    const bool session = vcpu_of(vcpu).build.session != nullptr;

    retired(vcpu, exec, udata);
    if (!exec->raised && !session) {
        marker_end(vcpu, static_cast<const Insn *>(udata));
    }
    delivered(vcpu, udata);
}

} // namespace champsim_tracer
