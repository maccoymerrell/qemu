/*
 * PLAN 04 §1.1: "`champsim_tracer_window.{h,cc}` | T7 | `PositionClock`, `Window`, `Segment`,
 * `Schedule`, tick, open/close, markers, SimPoint, closes, finalize"
 *
 * ChampSim Tracer, part T7: the position clock, windows, markers and segments
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// The life of a segment: it is opened with its own store, encoder and writer, it is closed for
// one reason, and its close finalizes it.  The callers hold the Tracer's lock, except at
// install, before any vCPU runs; the markers and the tick, which are callbacks, take it.
// PLAN 02 §0: "A **segment** is one stand-alone trace: one window, or one SimPoint region."

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <mutex>
#include <string>
#include <vector>

#include <unistd.h>

#include "champsim_tracer_encode_cst.h"
#include "champsim_tracer_window.h"

namespace champsim_tracer {

namespace {

// The run ends here, non-zero, when a segment's bytes did not all reach its container.  It
// leaves by _exit: a close runs inside the emulator's own exit, which cannot be entered twice.
// PLAN 04 §3.11: "a non-zero status or a short write closes the segment with the write error as
// its reason and the run exits non-zero"
[[noreturn]] void fail_run(const std::string &error)
{
    std::fprintf(stderr, "champsim_tracer: the trace is incomplete: %s\n", error.c_str());
    std::fflush(nullptr);
    _exit(EXIT_FAILURE);
}

// One leaf of the instrument's walk, kept as it is reported.
// PLAN 02a §4: "an enumeration of the pages mapped in the current address space, with their
// physical frames where they exist"
void keep_leaf(uint64_t vaddr, uint64_t size, unsigned int perms, bool has_ppage,
               uint64_t ppage, void *list)
{
    Mapping leaf{ vaddr, size, perms, {} };

    if (has_ppage) {
        leaf.ppage = ppage;
    }
    static_cast<Mappings *>(list)->push_back(leaf);
}

} // namespace

// The container takes the user's `outfile` as its name.
// PLAN 02 §8.3: "own header, own templates, own body, carrying nothing from a prior region, no
// branch history, no dictionary state, no counts"
Segment *open_segment(const Window &window)
{
    Tracer &state = tracer();
    auto segment = std::make_unique<Segment>();

    segment->window = window;
    segment->ordinal = ++state.opened;
    segment->writer = std::make_unique<Writer>(state.options.outfile, state.options.compress);
    segment->encoder = std::make_unique<CstEncoder>(*segment->writer, state.options,
                                                    state.target_name);
    state.segments.push_back(std::move(segment));
    return state.segments.back().get();
}

// The walk is made once, on the vCPU that asks, for however many segments wait; its leaves
// are put in ascending order, which the member's encoding counts on.
// PLAN 02 §9.6: "The page mappings in force when the segment opens are recorded as a separate
// member of the trace container"
// PLAN 04 §3.10: "a sorted run-length list of `(vaddr, size, perms, ppage?)` leaves, from
// `walk_mappings` at the segment's open"
//
// The walk is made outside the Tracer's lock, which is held only to see whether a segment
// waits and to hand the leaves over.  A user-mode walk takes the emulator's lock on the
// guest's map, which a translation holds while it calls T2, and T2 takes the Tracer's lock: a
// walk made under it waits on a translation that waits on it.
// PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"
void record_mappings(unsigned int vcpu)
{
    Tracer &state = tracer();
    Mappings list;
    auto waits = [](const std::unique_ptr<Segment> &segment) { return !segment->mapped; };

    {
        std::lock_guard<std::mutex> hold(state.lock);
        if (std::none_of(state.segments.begin(), state.segments.end(), waits)) {
            return;
        }
    }
    qemu_plugin_walk_mappings(vcpu, keep_leaf, &list);
    std::sort(list.begin(), list.end(),
              [](const Mapping &a, const Mapping &b) { return a.vaddr < b.vaddr; });

    std::lock_guard<std::mutex> hold(state.lock);
    for (std::unique_ptr<Segment> &segment : state.segments) {
        if (waits(segment)) {
            segment->encoder->mappings(list);
            segment->mapped = true;
        }
    }
}

// The templates no entry referenced are written here, in id order, so the dictionary a run
// leaves does not depend on how the store happens to hold them.
// PLAN 03 §T7: "the encoder writes the end of the body, the templates not yet written (STATIC
// ones included) and the header"
// PLAN 03 §T7: "counters, alerts and `close` go to the stats sidecar (SHUTDOWN, RESET and
// CEILING read as incomplete); drain the writer; close the container"
void finalize(Segment &segment)
{
    Tracer &state = tracer();
    std::vector<Template *> unwritten;

    // The records that still wait on the rest of a block are written first, as they stand.
    // PLAN 03 §T9: "segment finalize | `END` with the entry count"
    emit::flush(segment);
    segment.encoder->end(segment.emit.entries);
    for (const auto &held : segment.store.by_id) {
        if (!held.second->written) {
            unwritten.push_back(held.second.get());
        }
    }
    std::sort(unwritten.begin(), unwritten.end(),
              [](const Template *a, const Template *b) { return a->id < b->id; });
    for (Template *tmpl : unwritten) {
        segment.encoder->tmpl(*tmpl);
        tmpl->written = true;
    }
    segment.encoder->header(segment, state.options, state.command);
    segment.encoder->finish();
    segment.writer->finish();
}

// PLAN 02 §8.5: "A segment closes by exactly one of: its budget; END; program exit (user mode);"
// BUDGET closes the segments marked for it and leaves the others open; every other reason
// closes every open segment.
void close_segment(Close reason)
{
    Tracer &state = tracer();
    std::vector<std::unique_ptr<Segment>> open;
    std::string error;

    for (std::unique_ptr<Segment> &segment : state.segments) {
        if (reason == Close::BUDGET && segment->close != Close::BUDGET) {
            open.push_back(std::move(segment));
            continue;
        }
        segment->close = reason;
        finalize(*segment);
        if (error.empty()) {
            error = segment->writer->error();
        }
    }
    state.segments = std::move(open);
    if (!error.empty()) {
        fail_run(error);
    }
}

// The START sequence is registered first, so that its pattern is index 0 as in `markers`.  The
// two sequences of a target are one shape around two magics, and so are of one length.
// PLAN 03 §P7: "called by T7 at install with the START and END sequences"
void register_markers()
{
    Tracer &state = tracer();
    const uint32_t magics[2] = { CST_MARKER_MAGIC, CST_MARKER_END_MAGIC };
    uint8_t patterns[2 * CST_MARKER_MAX_BYTES];

    for (int which = 0; which < 2; which++) {
        CstMarkerSeq &seq = state.markers[which];
        if (!cst_marker_seq(state.target_name.c_str(), magics[which], &seq)) {
            refuse("trace_window=marker: %s has no marker sequence", state.target_name.c_str());
        }
        std::memcpy(patterns + which * seq.len, seq.bytes, seq.len);
    }
    qemu_plugin_register_nosplit_sequences(patterns, 2, state.markers[0].len);
}

namespace {
// A latch change makes every vCPU's gate stale; each refreshes its own at its next tick.  A
// vCPU whose record is not made yet refreshes as it starts.
// PLAN 03 §T4: "T7 marks every vCPU `refresh_owed`; the read runs on the owning vCPU through
// its own context"
void owe_refresh()
{
    for (int vcpu = 0; vcpu < qemu_plugin_num_vcpus(); vcpu++) {
        Vcpu *record = vcpu_record(vcpu);
        if (record != nullptr) {
            record->refresh_owed = true;
            // The vCPU is told at its next block's entry (asked).
            qemu_plugin_u64_set(tracer().refreshing, vcpu, 1);
        }
    }
}
} // namespace

// PLAN 03 §T7: "START's `after` (correct path, `k` is the last instruction of the sequence):
// `LatchSet.add(v)` where `v` is the sequence's vaddr; mark every vCPU `refresh_owed`; zero the
// process clock; open the window here"
// Under LATCH a later START, by another process, only latches: the window it would open is
// open, and its clock is counting.
void marker_start(unsigned int vcpu, const Insn *last)
{
    Tracer &state = tracer();
    const char *reason = nullptr;
    uint64_t root = 0;

    // PLAN 03 §T7: "A refusal: the core reports no programmed root → refuse before the window
    // opens (02 §5.4)."
    if (state.system && !qemu_plugin_addr_space_root(vcpu, &root, &reason)) {
        refuse("a START marker ran while the core's address-space root is not programmed (%s); "
               "a record's address space is its page-table root, so START must run with "
               "translation on", reason != nullptr ? reason : "the guest has not set it");
    }
    std::unique_lock<std::mutex> hold(state.lock);
    state.latches.vaddrs.insert(last->next_pc() - state.markers[0].len);
    owe_refresh();
    if (state.segments.empty()) {
        state.clock = PositionClock();
        open_segment(*state.options.window);
    }
    // The segment's page mappings are walked outside the lock (record_mappings).
    // PLAN 03 §4: "guarded by one lock held for the duration of a mutation"
    hold.unlock();
    record_mappings(vcpu);
}

// The gate and the addresses are read here, through the context END ran in, with the lock let
// go, as refresh reads them, on a copy of what is latched.  What the context maps is what the
// END closes, and is owed to the block (`VcpuBuild::ends`): the block may go on under another
// thread's name, in another address space or on another vCPU before it ends.
// PLAN 03 §T7: "END's `after` (correct path, `gated`): close the window at the end of the
// block END fired in: `LatchSet.remove(v')` for every latched `v'` the current context maps"
// PLAN 03 §T7: "An END with nothing latched: hard failure (02 §8.4). END in an ungated context:
// ignored."
void marker_end(unsigned int vcpu, const Insn *)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    std::unique_lock<std::mutex> hold(state.lock);

    if (state.closing) {
        return;
    }
    if (state.latches.vaddrs.empty()) {
        fail_run("an END marker ran with no START latched");
    }
    const std::vector<uint64_t> latched(state.latches.vaddrs.begin(),
                                        state.latches.vaddrs.end());
    const bool every = state.latches.policy == Policy::TRACE_ALL;

    hold.unlock();
    if (self.refresh_owed ? !content_gate() : !self.ctx.gated) {
        return;
    }
    self.build.ends.clear();
    std::copy_if(latched.begin(), latched.end(), std::back_inserter(self.build.ends),
                 maps_start);
    if (self.build.ends.empty() && !every) {
        fail_run("an END marker closed no window: no latched START is mapped where it ran");
    }
}

// The block an END ran in has ended: what the END closes is unlatched.
// PLAN 02 §8.4: "The segment closes when every latched window is closed."
// PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"
bool end_closes(std::unique_lock<std::mutex> &hold, unsigned int vcpu)
{
    Tracer &state = tracer();
    const std::vector<uint64_t> ends = std::exchange(vcpu_of(vcpu).build.ends, {});

    if (ends.empty()) {
        return false;
    }
    if (!hold.owns_lock()) {
        hold.lock();
    }
    if (state.closing) {
        return false;
    }
    for (uint64_t v : ends) {
        state.latches.vaddrs.erase(v);
    }
    state.closing = state.latches.vaddrs.empty();
    if (!state.closing) {
        owe_refresh();
    }
    return state.closing;
}

// PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
void end_run(Close reason)
{
    for (int vcpu = 0; vcpu < qemu_plugin_num_vcpus(); vcpu++) {
        if (vcpu_record(vcpu) != nullptr) {
            end_work(vcpu);
        }
    }
    close_segment(reason);
}

namespace {
// What the emulator calls once it has stopped every vCPU for the END that closed the last
// window: the run's end, and the process's.
// PLAN 03 §T7: "if `LatchSet` is empty → segment close `END`, and the run ends."
void closed_at_end(qemu_plugin_id_t)
{
    {
        std::lock_guard<std::mutex> hold(tracer().lock);

        end_run(Close::END);
    }
    std::fflush(nullptr);
    _exit(EXIT_SUCCESS);
}
} // namespace

// The emulator's reset of a plugin is the stop asked for: its callback runs with every other
// vCPU outside the code it executes, and this one out of it at the end of the translation block
// it is in.  The emulator's own lock is not taken under the Tracer's.
// PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a"
// PLAN 02 §8.4: "program ending in user mode would `[ruling 2026-08-02]`; the block END fired in"
void close_at_end(std::unique_lock<std::mutex> &hold, unsigned int vcpu)
{
    vcpu_of(vcpu).ended = true;
    hold.unlock();
    qemu_plugin_reset(tracer().id, closed_at_end);
    hold.lock();
}

void asked(unsigned int vcpu, void *udata)
{
    set_level(vcpu, static_cast<const BlockHead *>(udata)->pc);
}

// The clock, the window decision and the sweeps are written with the windows that use them.
void tick(unsigned int vcpu, void *udata)
{
    Vcpu &self = vcpu_of(vcpu);
    const BlockHead &head = *static_cast<const BlockHead *>(udata);
    std::unique_lock<std::mutex> hold(tracer().lock, std::defer_lock);
    size_t queued = 0;
    const Event *events = qemu_plugin_drain_cpu_events(vcpu, &queued);
    const Event *taken = std::find_if(events, events + queued, [](const Event &e) {
        return e.type == EVENT_EXC_ENTER || e.type == EVENT_INT_ENTER;
    });

    // Instructions the emulator did not deliver ran up to the PC an exception or interrupt took
    // the vCPU from, where one did before this block; with none they ran up to this block.
    // PLAN 02a §3: "with the departure PC, and the return to that PC in the"
    catch_up(hold, vcpu, taken != events + queued ? taken->pc : head.pc);
    // What happened since the last instruction ran (a delivery, a return, a change of the
    // root) precedes this block, and the vCPU's registers already are as it left them: it is
    // applied before the gate and the thread are read here, so the file read below is of the
    // context as it stands.
    // PLAN 03 §P3: "drains at the start of every `after` callback, so each event is applied
    // before the facts of the"
    if (queued != 0 && !hold.owns_lock()) {
        hold.lock();
    }
    for (size_t i = 0; i < queued; i++) {
        apply(hold, vcpu, &events[i]);
    }
    if (hold.owns_lock()) {
        hold.unlock();
    }
    // A translation block runs in one state from before its first instruction, and the halves
    // of a split lie apart, so the side of its first PC is the side of all of it.
    // PLAN 04 §2.4: "`vaddr_is_kernel(cpu, vaddr)`: the target's own kernel/user split of the
    // virtual address space"
    self.build.tb_system = qemu_plugin_vaddr_is_kernel(vcpu, head.pc);
    // A window begins with a whole block, and this translation block may go on one that began
    // before the latch changed: the refresh owed is made at the first that begins a block.
    // PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its
    // start, so a window's first entry is a whole block (§8.5)."
    if (self.refresh_owed && begins_block(self, head.pc)) {
        self.refresh_owed = false;
        refresh(vcpu);
    }
    // A thread inside a handler excluded from it runs with the handler's registers, which are
    // none of its own: the file it is owed is the one it leaves the handler with.
    // PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
    // PLAN 02 §4: "The handler and everything it runs are excluded, from delivery to the return
    // to the interrupted PC"
    if (self.ctx.gated && self.ctx.thread != nullptr && !self.ctx.thread->exclusion &&
        self.ctx.thread->stated != tracer().opened) {
        state_regfile(vcpu, head.pc);
    }
    set_level(vcpu, head.pc);
}

} // namespace champsim_tracer
