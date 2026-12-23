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
#include "champsim_tracer_window.h"

namespace champsim_tracer {

namespace {

// Whether `tmpl` is the block an entry ran: at the entry's range it holds the very
// instructions that executed.
// PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again; a record
// names the bytes that executed"
bool holds(const Template &tmpl, uint32_t first, const std::vector<const Insn *> &ran)
{
    return tmpl.insns.size() >= first + ran.size() &&
           std::equal(ran.begin(), ran.end(), tmpl.insns.begin() + first);
}

// The template of the block in one segment's store: the revision that stands for the bytes
// as the log last decoded them, which is what ran unless another vCPU has decoded changed
// bytes there since; then the revision that does hold what ran.  Null where the store has
// none.
// PLAN 03 §T2: "bytes equal to an older revision's select that revision"
// The block's first instruction is a delay slot only where it ran as one (find_or_create).
Template *block_in(TemplateStore &store, const Decoded &log, uint64_t start_pc, bool system,
                   uint32_t first, const std::vector<const Insn *> &ran)
{
    const bool slot = first == 0 && ran.front()->delay_slot;
    Template *newest = store.find_or_create(start_pc, slot, log, Origin::CP, system);

    if (holds(*newest, first, ran)) {
        return newest;
    }
    for (Template *revision : store.by_start[start_pc]) {
        if (holds(*revision, first, ran)) {
            return revision;
        }
    }
    return nullptr;
}

// The datum of an access, as memory holds it: its first byte first.  An access the emulator
// states whole has its bytes read back, where it has any.  Any other has the value the
// emulator reports, which is the register's: a big-endian access holds those bytes the other
// way round.
// PLAN 04 §2.2: "the `qemu_plugin_mem_value` for ≤ 16 bytes, else a read-back of the bytes just
// transferred"
void take_value(Access &a, qemu_plugin_meminfo_t info)
{
    const int whole = qemu_plugin_mem_get_bytes(info, a.value);
    uint64_t halves[2] = { 0, 0 };

    if (whole >= 0) {
        a.value_len = static_cast<uint8_t>(whole);
        return;
    }
    if (a.size == 0 || a.size > sizeof(halves)) {
        return;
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
}

// T3.2: open an entry where execution is in its block: at the block's start, or at the index
// a cut block resumes at or a context is gated at.
// PLAN 03 §T4: "the next `after` opens an entry at its index (a continuation of that block by
// the entry rule, `lo = i`)"
void open_entry(Vcpu &self)
{
    VcpuBuild &build = self.build;
    Entry &opened = build.open.emplace(&self.arena);

    opened.first = opened.last = build.index;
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
    self.build.ran.push_back(insn);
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

// The cut blocks of the execution `t`'s vCPU is in.  A handler excluded from the thread is not
// the thread's execution: the blocks it is cut in are kept with the exclusion.
// PLAN 02 §4: "The handler and everything it runs are excluded, from delivery to the return to
// the interrupted PC"
std::unordered_map<uint64_t, Cut> &cuts_of(Thread &t)
{
    return t.exclusion ? t.exclusion->cuts : t.cuts;
}

// T3.2: where the arriving instruction stands in its block, whether its context is gated or
// not.  Execution goes on in the block while the instruction is the one after the last that
// retired there.  Anything else shows that execution left the block: the entry open there is
// sealed as cut, and where the block would have gone on is kept for the thread as a cut of it.
// An instruction that does not go on a block begins the rest of a block cut at its PC, or a
// block of its own.
// PLAN 02 §0: "If the block resumes at that PC, the rest is a **continuation entry** of the
// same template at the next index"
// PLAN 03 §T3: "record `cuts[thread][pc_i] = (template, i)`; the event stream carries the
// exception (T4)."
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
    auto &cuts = cuts_of(*self.ctx.thread);
    auto resumed = cuts.find(insn->pc);

    build.start_pc = insn->pc;
    build.system = build.tb_system;
    if (resumed != cuts.end()) {
        build.start_pc = resumed->second.start_pc;
        build.index = resumed->second.index;
        cuts.erase(resumed);
    }
}

// The instruction has retired: execution is one instruction further in its block, or, where
// the delivery ends the block, between blocks.  Says whether it does.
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
        return true;
    }
    return false;
}

// The block of an instruction that executed, decoded from there to its end.  The emulator
// translates no further than it has come: a block may run on behind an instruction that always
// raises, over a page's end, or into the slot of a branch that annulled it.  Where execution
// goes elsewhere from there (a handler that does not return to the block) no translation brings
// the rest, and the block has it all the same; no entry of the block can be written before its
// length is known.  So what the log does not hold is decoded from its bytes: after a branch,
// the branch again, which brings its slot.  The Tracer's lock is released for it, since a
// decode takes the emulator's translation lock and a translation takes the Tracer's under
// that.  What no fetch would reach stays out, and its block open, until one does.
// PLAN 02 §0: "its extent follows from its bytes, it is never minted at another length"
// PLAN 04 §2.1: "returns the facts up to and including the first `kind != NONE` instruction
// and, on MIPS, its slot"
void decode_rest(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn *insn)
{
    Decoded &log = tracer().decoded;
    InsnFacts facts[32];

    if (!hold.owns_lock()) {
        hold.lock();
    }
    for (const Insn *last = log.reach(insn); !last->ends_block(); last = log.reach(last)) {
        const int slot = last->slot_follows ? 1 : 0;

        hold.unlock();
        const int n = qemu_plugin_decode_at(vcpu, slot ? last->pc : last->next_pc(),
                                            slot ? 2 : 32, facts);

        hold.lock();
        if (n <= slot || facts[slot].delay_slot != (slot == 1)) {
            return;
        }
        decoded_at(&facts[slot], n - slot);
    }
    insn->whole_at = log.changes.load();
}

// An instruction of an ungated context makes no entry; the position goes on.  An entry still
// open from while the context was gated ends where the context turned.  Execution stays in
// the block, so no cut is kept: the position continues it.
// PLAN 03 §T4: "if `was && !gated`: seal `open` as CUT (unresolved; the block departed into
// an untraced span)"
// START's own block is one: the window's first entry is the next.  An END in it ends the run at
// its terminator all the same.
// PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its
// start, so a window's first entry is a whole block (§8.5)."
void untraced(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn *insn,
              const InsnExec *exec)
{
    Vcpu &self = vcpu_of(vcpu);

    if (self.build.open) {
        seal_locked(hold, vcpu, SealHow::CUT);
    }
    self.accesses.clear();
    if (advance(self.build, insn, exec) && self.refresh_owed && end_closes(hold, vcpu)) {
        close_at_end(hold, vcpu);
    }
}

// An instruction of a gated context goes into the entry its block has open, or opens one; the
// one that ends its block closes the entry, with where control went.
// PLAN 03 §T3: "`how ∈ {TERMINATOR, CUT}`; a CUT entry has no `outcome` and no wrong path."
void traced(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn *insn,
            const InsnExec *exec)
{
    const bool regdata = tracer().options.regdata;
    Vcpu &self = vcpu_of(vcpu);

    if (!self.build.open) {
        if (insn->whole_at != tracer().decoded.changes) {
            decode_rest(hold, vcpu, insn);
        }
        open_entry(self);
    }
    record(self, insn, exec, regdata);
    if (!advance(self.build, insn, exec)) {
        return;
    }
    self.build.open->outcome = outcome_of(insn, exec);
    // Where an END in the block closes the last window, the entry is its thread's last.
    // PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
    const bool closes = end_closes(hold, vcpu);

    self.build.thread_ends = self.build.thread_ends || closes;
    seal_locked(hold, vcpu, SealHow::TERMINATOR);
    // What a completed system call changed beside its stated destinations has no place in the
    // block's template: it follows the call's entry as its thread's update.
    // PLAN 02 §3.2: "return value and whatever else it wrote) are recorded as the syscall's
    // destinations"
    if (exec->n_changed != 0 && regdata) {
        emit::regfile(*self.ctx.thread,
                      register_rows(exec->changed, exec->changed_values, exec->n_changed), 0);
    }
    // PLAN 02 §8.5: "END closes on the whole block it fired in"
    if (closes) {
        close_at_end(hold, vcpu);
    }
}

} // namespace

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
        build.ran.pop_back();
        if (--build.open->last == build.open->first) {
            build.open.reset();
        }
    }
}

// PLAN 03 §P2: "An address-only operation (prefetch, cache or TLB maintenance by address) fires
// one memory callback with `size = 0` and the synthesized address."
void mem(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr, void *)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    Access a = {};

    if (!self.ctx.gated) {
        return;
    }
    a.dir = qemu_plugin_mem_is_store(info) ? ACCESS_STORE : ACCESS_LOAD;
    a.addr = vaddr;
    // PLAN 02 §1.2: "One access per architectural access, with its true address and size"
    a.size = qemu_plugin_mem_size(info);
    take_value(a, info);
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
// The entry's template is looked up here, in each open segment's store: the block from its
// start PC as the log holds it now, which is the block that ran.  An entry of a pending span's
// thread is held in the span with what names its block and the segments open at its seal:
// where its thread was cut, the block it begins may be the rest of one, so it is named once
// its thread is known.
// PLAN 03 §T3: "The sealed entry goes to T9, or, inside a pending kernel span (T4), to the span."
void seal(unsigned int vcpu, SealHow how)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    VcpuBuild &build = self.build;

    if (!build.open) {
        return;
    }
    Entry &entry = *build.open;
    const bool held = self.span && entry.ctx.thread == &self.span->provisional;
    SpanRecord record;

    // The outcome is taken at the terminator, ahead of its seal (T3.5): a cut entry has none.
    assert(how == SealHow::TERMINATOR || !entry.outcome);
    // PLAN 03 §T3: "`thread_end` is set when the thread's exit was reported in this `after`
    // (02 §3.5)"
    entry.thread_end = build.thread_ends;
    for (size_t s = 0; entry.last != entry.first && s < state.segments.size(); s++) {
        Segment &segment = *state.segments[s];

        if (held) {
            record.segments.push_back(segment.ordinal);
        } else {
            push_in(segment, entry, build.start_pc, build.system, build.ran);
        }
    }
    if (!record.segments.empty()) {
        record.start_pc = build.start_pc;
        record.system = build.system;
        record.ran = build.ran;
        record.entry = std::move(entry);
        self.span->records.push_back(std::move(record));
    }
    build.open.reset();
    build.ran.clear();
}

// PLAN 03 §T3: "record `cuts[thread][pc_i] = (template, i)`; the event stream carries the
// exception (T4)."
void leave_block(unsigned int vcpu)
{
    Vcpu &self = vcpu_of(vcpu);
    VcpuBuild &build = self.build;

    // A block left between a branch and its delay slot is left at the branch.
    branch_restarts(build);
    if (build.index != 0) {
        cuts_of(*self.ctx.thread)[build.expect] = Cut{ build.start_pc, build.index };
        build.index = 0;
    }
    seal(vcpu, SealHow::CUT);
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
    const Thread &thread = *self.ctx.thread;
    const bool goes_on = build.index != 0 && pc == build.expect;
    const bool again = build.index > 1 && build.branch != nullptr && pc == build.branch->pc;

    return !thread.exclusion && !goes_on && !again && thread.cuts.count(pc) == 0;
}

// PLAN 03 §T3: "The sealed entry goes to T9, or, inside a pending kernel span (T4), to the span."
void push_in(Segment &segment, Entry &entry, uint64_t start_pc, bool system,
             const std::vector<const Insn *> &ran)
{
    entry.tmpl = block_in(segment.store, tracer().decoded, start_pc, system, entry.first, ran);
    if (entry.tmpl == nullptr) {
        // Another vCPU decoded changed bytes inside the block while it ran, and the store holds
        // no revision of what did run: the entry cannot be named.
        std::fprintf(stderr, "champsim_tracer: the block at 0x%llx changed under its "
                     "execution; its entry is not recorded\n",
                     static_cast<unsigned long long>(start_pc));
        return;
    }
    emit::push(segment, entry);
}

// PLAN 04 §3.4: "`after(vcpu, const InsnExec *exec, udata)` — 03 T3.1–T3.5 step for step."
void after(unsigned int vcpu, const InsnExec *exec, void *udata)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    VcpuBuild &build = self.build;
    const Insn *insn = static_cast<const Insn *>(udata);

    // The run ended with the block the vCPU ran the closing END in: what the translation block
    // holds behind that block is executed until the emulator stops the vCPU, and not recorded.
    // PLAN 02 §8.5: "END closes on the whole block it fired in"
    if (self.ended) {
        return;
    }
    std::unique_lock<std::mutex> hold(state.lock, std::defer_lock);
    size_t queued = 0;
    const Event *events = qemu_plugin_drain_cpu_events(vcpu, &queued);

    // A system call the host has completed is the one delivery that can arrive while the
    // process's exit, on another thread, seals this vCPU's entry: every other instruction is
    // delivered before its vCPU can stop.  It is made under the lock from its start, and so
    // is one that has events to apply.
    // PLAN 03 §P2: "In user mode a `SYSCALL`'s `after` fires once the host has completed the
    // call"
    if (queued != 0 || (exec->has_outcome && !exec->has_target)) {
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
    // PLAN 04 §3.4: "Step 2: the ungated case (`!ctx.gated`) returns after step 1."
    // So does a thread whose handler is excluded.
    // PLAN 03 §T4: "while present, `after` callbacks for this vCPU only apply events"
    const Insn *branch = build.branch != nullptr ? build.branch : insn;

    if (self.ctx.gated && !self.ctx.thread->exclusion) {
        traced(hold, vcpu, insn, exec);
    } else {
        untraced(hold, vcpu, insn, exec);
    }
    if (exec->has_outcome && exec->has_target && exec->taken) {
        went(hold, vcpu, *branch, insn->next_pc(), exec->target);
    }
}

// The marker is T7's only where the instruction retired: one that raised ran no sequence.
// PLAN 03 §T7: "START's `after` (correct path, `k` is the last instruction of the sequence)"
void after_start(unsigned int vcpu, const InsnExec *exec, void *udata)
{
    after(vcpu, exec, udata);
    if (!exec->raised) {
        marker_start(vcpu, static_cast<const Insn *>(udata));
    }
}

// PLAN 03 §T7: "END's `after` (correct path, `gated`): close the window at the end of the
// block END fired in"
void after_end(unsigned int vcpu, const InsnExec *exec, void *udata)
{
    after(vcpu, exec, udata);
    if (!exec->raised) {
        marker_end(vcpu, static_cast<const Insn *>(udata));
    }
}

} // namespace champsim_tracer
