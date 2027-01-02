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
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <sstream>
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

namespace {

// Whether the window's segments are a SimPoint schedule's regions, each a trace of its own name:
// a `simpoint` window's, and a schedule's composed onto a marker.
// PLAN 02 §8.1: "`marker`, in both modes, optionally with a SimPoint schedule composed onto it"
bool scheduled(const Window &window)
{
    return window.mode == WindowMode::SIMPOINT || window.keys.count("simpoints") != 0;
}

// The trace a segment of `window` writes, less its `.cst`.
// PLAN 02 §8.6: "A SimPoint region's file is `<basename>-<positionB>.cst`, the position in
// billions with `_` for the decimal point."
std::string trace_name(const Window &window)
{
    return scheduled(window) ? segment_name(window.start + window.warmup)
                             : tracer().options.outfile;
}

// The window of one region of the schedule: the user's own, at the region's place.
// PLAN 03 §T7: "Segment { window, weight? -- the region it covers; SimPoint weight"
Window window_of(const Region &region)
{
    Window window = *tracer().options.window;

    window.start = region.start;
    window.stop = region.start + region.length;
    window.warmup = region.warmup;
    return window;
}

// The least position at which a tick has a window to decide: the first at which the next region
// opens, an open segment's budget is met, or its warmup is over.  Every change of the open
// segments, of what is left of the schedule or of the clock's origin ends with it.
// PLAN 03 §T7: "if no window open and `c' > start`: open the segment now; this block is traced
// whole"
void set_due()
{
    Tracer &state = tracer();
    const std::vector<Region> &regions = state.schedule.regions;
    uint64_t due = NO_STOP;

    if (state.schedule.next < regions.size()) {
        due = regions[state.schedule.next].start + 1;
    }
    for (const std::unique_ptr<Segment> &segment : state.segments) {
        const Window &window = segment->window;

        if (!segment->close) {
            due = std::min(due, window.stop);
        }
        if (window.warmup != 0 && !segment->warmed) {
            due = std::min(due, window.start + window.warmup + 1);
        }
    }
    state.due = due;
}

// The counts begin again at 0, at position `origin`: a window that opens at an event has its
// budget counted from there, each thread's in user mode by its own count.
// PLAN 02 §8.4: "START latches the marker's virtual address and opens the window there for the
// process that ran it; the position starts counting there."
void restart_clock(uint64_t origin)
{
    PositionClock &clock = tracer().clock;

    for (auto &count : clock.by_thread) {
        count.second = 0;
    }
    clock.process = 0;
    clock.origin = origin;
    clock.restarts++;
}

// What a vCPU is to find at its next block has changed from another: each is asked to run
// `count` there, whatever is delivered to it.  The caller holds the lock.
// PLAN 04 §3.5: "T7 sets the flag on every vCPU at each latch change, so the read always runs
// on the owning vCPU through its own live context, with no cross-vCPU call."
void ask_every_vcpu()
{
    for (int vcpu = 0; vcpu < qemu_plugin_num_vcpus(); vcpu++) {
        if (vcpu_record(vcpu) != nullptr) {
            qemu_plugin_u64_set(tracer().counting, vcpu, 1);
        }
    }
}

} // namespace

// PLAN 02 §8.3: "own header, own templates, own body, carrying nothing from a prior region, no
// branch history, no dictionary state, no counts"
Segment *open_segment(const Window &window)
{
    Tracer &state = tracer();
    auto segment = std::make_unique<Segment>();

    segment->window = window;
    segment->name = trace_name(window);
    segment->since = std::chrono::steady_clock::now();
    // PLAN 02 §7.2: "the remaining shift is measured and reported"
    segment->shift_since = qemu_plugin_time_shift_ns();
    // PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
    if (state.options.histogram != 0) {
        histogram_open(segment->counters.histogram, state.options.histogram,
                       window.stop == NO_STOP ? 0 : window.stop - window.start);
    }
    // PLAN 03 §T2: "if `wp_bytes > wp_limit`, drop `insns` of written WP templates"
    segment->store.wp_limit = state.options.wp_template_limit;
    segment->ordinal = ++state.opened;
    segment->writer = std::make_unique<Writer>(segment->name, state.options.compress);
    // PLAN format §4.1b: "tag names appear in the map only when the disk-I/O hook is active (the"
    segment->encoder = std::make_unique<CstEncoder>(*segment->writer, state.options,
                                                    state.target_name,
                                                    state.system && state.options.devio);
    state.segments.push_back(std::move(segment));
    state.live = state.segments.size();
    set_due();
    ask_every_vcpu();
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
    const auto closing = std::chrono::steady_clock::now();

    // The records that still wait on the rest of a block are written first, as they stand.
    // PLAN 03 §T9: "segment finalize | `END` with the entry count"
    emit::flush(segment);
    segment.encoder->end(segment.emit.entries);
    // PLAN 03 §T8: "STATIC templates are written at finalize; an executed template at the same
    // `start_pc` is written in its place."
    for (const auto &held : segment.store.by_id) {
        if (!held.second->written && !segment.store.shadowed(*held.second)) {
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
    // Whatever ended the segment, bytes that did not reach its container are why it is closed.
    // PLAN 04 §3.11: "the command's exit status is checked at `finish`; a non-zero status or a
    // short write closes the segment with the write error as its reason"
    if (!segment.writer->finish().empty()) {
        segment.close = Close::WRITE_ERROR;
    }

    // PLAN 04 §3.12: "written to `<name>.stats.log` at finalize with the segment's `close`, run
    // time and close time reported separately (01 §3.12)."
    using std::chrono::nanoseconds;
    using std::chrono::duration_cast;
    Times times;

    times.run_ns = duration_cast<nanoseconds>(closing - segment.since).count();
    times.close_ns = duration_cast<nanoseconds>(std::chrono::steady_clock::now() - closing).count();
    // PLAN 04 §2.6: "`time_shift_ns` = the sum of every frozen interval in a run (both freezes)"
    // The segment's is what the clock was held over its life, this close included.
    times.time_shift_ns = qemu_plugin_time_shift_ns() - segment.shift_since;
    segment.counters.closes[static_cast<unsigned int>(*segment.close)]++;
    // PLAN 02 §8.6: "The memory limit on wrong-path-minted templates frees their state rather
    // than letting it grow"
    segment.counters.templates_wp_bytes = segment.store.wp_bytes;
    segment.counters.templates_wp_freed = segment.store.freed;
    segment.counters.templates_wp_restored = segment.store.restored;
    segment.counters.decoded_insns = state.decoded.insns;
    segment.counters.decoded_insns_freed = state.decoded.freed;
    write_stats(segment.name, segment.counters, *segment.close, segment.writer->error(), times);
}

namespace {

// How many entries sealed in the segment are held back from it still: terminators' entries,
// each behind its wrong path.
// PLAN 02 §8.3: "its complete trace, and a region's trace is the same whether traced alone or as
// one of N"
uint64_t held_still(const Segment &segment)
{
    return segment.counters.entries_held - segment.counters.entries_released;
}

} // namespace

// PLAN 02 §8.5: "A segment closes by exactly one of: its budget; END; program exit (user mode);"
// BUDGET closes the segments marked for it whose last block has sealed and leaves the others
// open; every other reason closes every open segment.
void close_segment(Close reason)
{
    Tracer &state = tracer();
    std::vector<std::unique_ptr<Segment>> open;
    std::string error;
    // PLAN 04 §3.11: "a non-zero status or a short write closes the segment with the write error
    // as its reason and the run exits non-zero"
    auto finish = [&error](Segment &segment) {
        finalize(segment);
        if (error.empty()) {
            error = segment.writer->error();
        }
    };

    for (std::unique_ptr<Segment> &segment : state.segments) {
        // PLAN 03 §T7: "this block is the last; after its terminator seals, close with `BUDGET`"
        if (reason == Close::BUDGET && !segment->sealing) {
            open.push_back(std::move(segment));
            continue;
        }
        segment->close = reason;
        // A budget met while entries sealed in the segment are held: the segment takes nothing
        // more but those, and is finalized behind the last of them (entry_released).
        // PLAN 02 §8.3: "its complete trace, and a region's trace is the same whether traced alone
        // or as one of N"
        if (reason == Close::BUDGET && held_still(*segment) != 0) {
            segment->counters.closes_awaited++;
            state.awaited.push_back(std::move(segment));
            continue;
        }
        finish(*segment);
    }
    state.segments = std::move(open);
    state.live = state.segments.size();
    set_due();
    if (!error.empty()) {
        fail_run(error);
    }
}

// PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
// independently"
Segment *taking(uint64_t ordinal)
{
    Tracer &state = tracer();

    for (const std::vector<std::unique_ptr<Segment>> *some : { &state.segments, &state.awaited }) {
        for (const std::unique_ptr<Segment> &segment : *some) {
            if (segment->ordinal == ordinal) {
                return segment.get();
            }
        }
    }
    return nullptr;
}

// PLAN 02 §8.3: "its complete trace, and a region's trace is the same whether traced alone or as
// one of N"
void entry_released(Segment &segment)
{
    Tracer &state = tracer();
    const auto same = [&segment](const std::unique_ptr<Segment> &other) {
        return other.get() == &segment;
    };

    segment.counters.entries_released++;
    auto waits = std::find_if(state.awaited.begin(), state.awaited.end(), same);

    if (waits == state.awaited.end() || held_still(segment) != 0) {
        return;
    }
    std::unique_ptr<Segment> last = std::move(*waits);

    state.awaited.erase(waits);
    finalize(*last);
    if (!last->writer->error().empty()) {
        fail_run(last->writer->error());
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
        }
    }
    ask_every_vcpu();
}

// The host's clock, which the wall-clock dead latch reads and nothing else of the trace does.
// PLAN 02 §9.5: "the interleaving of parallel vCPUs, and the opt-in wall-clock dead latch (§8.5)"
int64_t host_ms()
{
    using namespace std::chrono;

    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}
} // namespace

// PLAN 03 §T7: "START's `after` (correct path, `k` is the last instruction of the sequence):
// `LatchSet.add(v)` where `v` is the sequence's vaddr; mark every vCPU `refresh_owed`; zero the
// process clock; open the window here"
// Under LATCH a later START, by another process, only latches: the window it would open is
// open, and its clock is counting.  A schedule's regions open on the clock, at the ticks.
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
    const uint64_t vaddr = last->next_pc() - state.markers[0].len;

    if (state.closing) {
        return;
    }
    state.latches.vaddrs.insert(vaddr);
    // PLAN 01 §3.7: "the marker supplying the anchor and the offsets positioning on the pinned
    // process's user-instruction clock"
    if (!state.latches.first) {
        state.latches.first = vaddr;
        restart_clock(0);
        // The sweeps begin with the clock whose standing still they watch for.
        // PLAN 02 §8.5: "the stall ceiling `stall_ceiling_any` (the traced program's clock has
        // not advanced for that many guest instructions in any context)"
        state.gated_ms = state.advanced_ms = host_ms();
        state.sweeping = state.system;
        if (!scheduled(*state.options.window)) {
            open_segment(*state.options.window);
        }
    }
    // Every vCPU is told once all of it stands: the latch, and the sweeps its blocks count for.
    // PLAN 03 §T7: "mark every vCPU `refresh_owed`; zero the process clock; open the window here"
    owe_refresh();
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
    if (!state.latches.vaddrs.empty()) {
        owe_refresh();
        return false;
    }
    state.closing = true;
    state.reason = Close::END;
    return true;
}

// The block is named by its start, as an END's is: a handler's blocks, which run between the
// parts of a block it interrupted, are none of the thread's last.
// PLAN 02 §8.5: "closes on the whole block that completes its budget"
// PLAN format §5.2: "a window never ends part-way through one architectural instruction's
// iterations"
bool budget_ends(unsigned int vcpu, const Insn *insn, const InsnExec *exec)
{
    const Vcpu &self = vcpu_of(vcpu);
    bool ends = false;

    for (const std::unique_ptr<Segment> &segment : tracer().segments) {
        if (segment->close != Close::BUDGET || segment->sealing ||
            segment->closer != self.ctx.thread || segment->last_block != self.build.start_pc) {
            continue;
        }
        if (insn->kind == KIND_SELFLOOP && exec->taken) {
            segment->last_block = insn->pc;
        } else {
            segment->sealing = vcpu;
            ends = true;
        }
    }
    return ends;
}

// PLAN 03 §T7: "this block is the last; after its terminator seals, close with `BUDGET`"
// PLAN 02 §8.3: "One pass over a schedule produces one stand-alone, self-contained trace per
// region"
void close_at_budget(std::unique_lock<std::mutex> &hold, unsigned int vcpu)
{
    Tracer &state = tracer();
    auto done = [](const std::unique_ptr<Segment> &segment) {
        return segment->sealing.has_value();
    };

    if (state.schedule.next < state.schedule.regions.size() ||
        !std::all_of(state.segments.begin(), state.segments.end(), done)) {
        close_segment(Close::BUDGET);
    } else if (!state.closing) {
        state.closing = true;
        state.reason = Close::BUDGET;
        close_at_end(hold, vcpu);
    }
}

// PLAN 02 §8.3: "If the run ends before the last scheduled region is traced, the tracer alarms
// loudly, naming the regions not traced"
void alarm_unopened()
{
    Tracer &state = tracer();
    Schedule &schedule = state.schedule;
    const size_t left = schedule.regions.size() - schedule.next;

    if (state.sought.exchange(0) != 0) {
        std::fprintf(stderr, "champsim_tracer: ALARM: the run ended before the window's symbol "
                     "was entered as often as its occurrence asks: nothing is traced\n");
    }
    if (left == 0) {
        return;
    }
    std::fprintf(stderr, "champsim_tracer: ALARM: the run ended before %zu of %zu regions "
                 "opened; not traced:", left, schedule.regions.size());
    for (; schedule.next < schedule.regions.size(); schedule.next++) {
        const Window window = window_of(schedule.regions[schedule.next]);

        std::fprintf(stderr, " %s.cst", trace_name(window).c_str());
    }
    std::fputc('\n', stderr);
    for (const std::unique_ptr<Segment> &segment : state.segments) {
        segment->counters.unopened_regions = left;
    }
}

// PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
// No segment waits past it: with the vCPUs stopped outside the tracer no wrong path runs with
// an entry held behind it.
void end_run(Close reason)
{
    alarm_unopened();
    for (int vcpu = 0; vcpu < qemu_plugin_num_vcpus(); vcpu++) {
        if (vcpu_record(vcpu) != nullptr) {
            end_work(vcpu);
        }
    }
    close_segment(reason);
}

namespace {
// The run's end, and the process's, with every vCPU stopped: what is open closes by `reason`.
// A close no block boundary came for is an error, and names its cause.
// PLAN 02 §8.5: "the segment is finalised by the entry rule (§0), marked incomplete, and the run
// exits with an error naming the cause"
[[noreturn]] void finish(Close reason)
{
    Tracer &state = tracer();
    const unsigned long long ceiling = state.options.stall_ceiling_any;

    {
        std::lock_guard<std::mutex> hold(state.lock);

        end_run(reason);
    }
    if (reason == Close::CEILING) {
        std::fprintf(stderr, "champsim_tracer: the trace is incomplete: the traced program's "
                     "clock stood still while the guest ran more than %llu instructions in any "
                     "context (stall_ceiling_any=%llu)\n", ceiling, ceiling);
    } else if (close_incomplete(reason)) {
        std::fprintf(stderr, "champsim_tracer: the trace is incomplete: the machine was %s with "
                     "a window open\n", reason == Close::RESET ? "reset" : "shut down");
    }
    std::fflush(nullptr);
    _exit(close_incomplete(reason) ? EXIT_FAILURE : EXIT_SUCCESS);
}

// What the emulator calls once it has stopped every vCPU for what closed the last window.
// PLAN 03 §T7: "if `LatchSet` is empty → segment close `END`, and the run ends."
void closed_at_end(qemu_plugin_id_t)
{
    finish(tracer().reason);
}
} // namespace

// The machine shuts down or is reset.  The emulator tells it on a vCPU with every other vCPU
// outside the code it executes, so what each has open is sealed where it stands; an instruction
// in flight on this one has had no `after`, and is in no entry's range.  A window is open from
// its START on, between the regions of a schedule too: the machine that comes back is another
// run's.  A close already under way (an END, a budget) is the run's, and this ends it.
// PLAN 03 §T7: "`SHUTDOWN`, `RESET` hooks: if a window is open → seal every vCPU's `open` as CUT"
// PLAN 03 §T7: "close; exit non-zero naming the cause. With no window open: nothing."
// PLAN 02 §8.5: "guest shutdown; guest reset (the rebooted world is never recorded into the old
// window)"
void machine_ends(Close reason)
{
    Tracer &state = tracer();

    {
        std::lock_guard<std::mutex> hold(state.lock);

        // A segment that waits for a held entry is a window open still.
        if (state.segments.empty() && state.awaited.empty() && state.latches.vaddrs.empty()) {
            return;
        }
        if (state.closing.exchange(true)) {
            reason = state.reason;
        } else {
            state.reason = reason;
        }
    }
    finish(reason);
}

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

namespace {

// The instructions of the blocks the vCPU has entered since it last looked, which the
// translated code added to its slot (Tracer.ahead), are credited to the count of the thread it
// counts for.  Where the counts began again meanwhile the blocks entered before that are none
// of the new count's, and the vCPU runs `count` at the first block it enters after (asked): the
// count is that block's `entered` instructions.
// PLAN 02 §8.2: "In user mode the count is kept per thread, as the BBV plugin keeps it"
// PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
// next boundary"
void credit(Vcpu &self, unsigned int vcpu, uint64_t entered)
{
    Tracer &state = tracer();

    if (!counts_ahead(self)) {
        return;
    }
    const uint64_t slot = qemu_plugin_u64_get(state.ahead, vcpu);
    const uint64_t moved = slot - self.seen;
    const uint64_t restarts = state.clock.restarts;

    self.seen = slot;
    if (self.position == nullptr) {
        return;
    }
    if (self.restarts != restarts) {
        self.restarts = restarts;
        *self.position = entered;
    } else {
        self.position->fetch_add(moved);
    }
}

// What happened to the vCPU since its last instruction ran (a delivery, a return, a change of
// the root) is applied in order, the vCPU having run up to `pc` where no delivery took it from
// another place.  A vCPU with nothing queued is asked where it is (catch_up) only where `asked`
// says so.  Returns whether anything was done.
// PLAN 03 §P3: "drains at the start of every `after` callback, so each event is applied
// before the facts of the"
bool told(unsigned int vcpu, uint64_t pc, bool asked)
{
    std::unique_lock<std::mutex> hold(tracer().lock, std::defer_lock);
    size_t queued = 0;
    const Event *events = qemu_plugin_drain_cpu_events(vcpu, &queued);
    const Event *taken = std::find_if(events, events + queued, [](const Event &e) {
        return e.type == EVENT_EXC_ENTER || e.type == EVENT_INT_ENTER;
    });

    if (queued == 0 && !asked) {
        return false;
    }
    // Instructions the emulator did not deliver ran up to the PC an exception or interrupt took
    // the vCPU from, where one did; with none they ran up to `pc`.
    // PLAN 02a §3: "with the departure PC, and the return to that PC in the"
    catch_up(hold, vcpu, taken != events + queued ? taken->pc : pc);
    if (queued != 0 && !hold.owns_lock()) {
        hold.lock();
    }
    for (size_t i = 0; i < queued; i++) {
        apply(hold, vcpu, &events[i]);
    }
    return true;
}

// The vCPU comes to the translation block at `pc`: what happened since the last instruction ran
// precedes the block, and the vCPU's registers already are as it left them, so it is applied
// before the gate and the thread are read.  A vCPU whose instructions are not delivered and
// that has nothing to be told is where the emulator says once it is asked (catch_up), and is
// not asked at every block.
// PLAN 03 §P3: "The queue never drops. The plugin drains at the start of every `after` callback"
void arrive(unsigned int vcpu, uint64_t pc)
{
    Vcpu &self = vcpu_of(vcpu);

    if (!told(vcpu, pc, self.level == QEMU_PLUGIN_AFTER_ALL || self.refresh_owed ||
                            self.joined != tracer().opened)) {
        return;
    }
    // A translation block runs in one state from before its first instruction, and the halves
    // of a split lie apart, so the side of its first PC is the side of all of it.
    // PLAN 04 §2.4: "`vaddr_is_kernel(cpu, vaddr)`: the target's own kernel/user split of the
    // virtual address space"
    self.build.tb_system = qemu_plugin_vaddr_is_kernel(vcpu, pc);
    // A window begins with a whole block, and this translation block may go on one that began
    // before the latch changed: the refresh owed is made at the first that begins a block.
    // PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its
    // start, so a window's first entry is a whole block (§8.5)."
    if (self.refresh_owed && begins_block(self, pc)) {
        self.refresh_owed = false;
        refresh(vcpu);
    }
}

// The clock advances to behind the block at `head`, which the position counts (counts): in
// system mode by the block's instructions; in user mode by those of every block the vCPU has
// entered since its count was last credited (credit), this one the last of them.  Returns the
// count behind the block.
// PLAN 03 §T7: "user mode: `clock[ctx.thread] += n`; system mode: if `gated && ctx.priv ==
// PRIV_USER`: `clock += n`"
// PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
// next boundary, in user mode; system mode keeps the plain callback"
uint64_t advance_clock(Vcpu &self, unsigned int vcpu, const BlockHead &head)
{
    Tracer &state = tracer();
    PositionClock &clock = state.clock;

    if (state.system) {
        return clock.process.fetch_add(head.insns) + head.insns;
    }
    if (self.counted != self.ctx.thread) {
        std::lock_guard<std::mutex> hold(state.lock);

        self.counted = self.ctx.thread;
        self.position = &clock.by_thread[self.counted];
    }
    credit(self, vcpu, head.insns);
    return clock.origin + *self.position;
}

// The vCPU's slot is set for the position a window is next decided at (Tracer.due), its
// thread's position being the one behind the block entered: the translated code runs `count`
// again at the block whose entry takes the position there, and with no such position at none.
// The position due it was set against is kept (Vcpu.awaited): where that position changes
// after, by a marker this vCPU runs or by another vCPU, the vCPU's next block runs `count`
// (asked), where this is done again.
// PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
// next boundary"
void await_due(Vcpu &self, unsigned int vcpu)
{
    Tracer &state = tracer();
    const uint64_t due = state.due;
    const uint64_t at = state.clock.origin + *self.position;

    self.awaited = due;
    self.seen = due == NO_STOP ? 0 : at + REACHED - due;
    qemu_plugin_u64_set(state.ahead, vcpu, self.seen);
}

// A translation block whose symbol is the `symbol` window's is entered: where it begins a block
// it is one occurrence more, and the last sought opens the window, whose budget is counted from
// there.  `at` is the position behind the translation block.
// PLAN 03 §T7: "The `symbol` window counts block entries whose template's `symbol` is the named
// one and opens at the Nth."
void at_symbol(unsigned int vcpu, const BlockHead &head, uint64_t at)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    Window window = *state.options.window;

    {
        std::unique_lock<std::mutex> hold(state.lock);

        catch_up(hold, vcpu, head.pc);
        if (!begins_block(self, head.pc) || state.sought == 0 || --state.sought != 0) {
            return;
        }
        window.start = at - head.whole;
        window.stop = window.stop == NO_STOP ? NO_STOP : window.start + window.stop;
        restart_clock(window.start);
        *self.position = head.insns;
        self.restarts = state.clock.restarts;
        open_segment(window);
    }
    record_mappings(vcpu);
}

// The position behind the translation block entered is one a window waits for.  Regions whose
// start it passes open here where it begins a block; a segment whose warmup it passes goes on
// to its SimPoint with the block that begins here, which an iteration of a bulk-memory
// instruction in its loop is not taken for; and a segment whose stop it reaches has its last
// block in the one execution is in.
// PLAN 03 §T7: "if a window is open and `c' >= stop`: this block is the last; after its
// terminator seals, close with `BUDGET`"
// PLAN format §Step2: "Boundary rule (fan-out atomicity): the boundary never splits one
// architectural instruction's records across the warmup/measure line."
void decide_windows(unsigned int vcpu, const BlockHead &head, uint64_t at)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    Schedule &schedule = state.schedule;
    std::unique_lock<std::mutex> hold(state.lock);

    catch_up(hold, vcpu, head.pc);
    if (state.closing) {
        return;
    }
    const bool begins = begins_block(self, head.pc);

    while (begins && schedule.next < schedule.regions.size() &&
           at > schedule.regions[schedule.next].start) {
        const Region &region = schedule.regions[schedule.next++];

        open_segment(window_of(region))->weight = region.weight;
    }
    for (std::unique_ptr<Segment> &segment : state.segments) {
        const Window &window = segment->window;

        if (window.warmup != 0 && !segment->warmed && begins && !self.build.looping &&
            at > window.start + window.warmup) {
            segment->warmed = true;
            segment->encoder->warmup_over();
        }
        if (!segment->close && at >= window.stop) {
            segment->close = Close::BUDGET;
            segment->closer = self.ctx.thread;
            segment->last_block = begins ? head.pc : self.build.start_pc;
        }
    }
    set_due();
    hold.unlock();
    record_mappings(vcpu);
}

// The run ends where the guest stands, with no block of its own to wait for: the vCPU records
// nothing more, and what each has open is cut once the emulator has stopped them all.
// PLAN 02 §0: "Whatever takes execution away mid-block (a fault, an interrupt, an address-space
// change, a close with no boundary coming, a wrong-path fetch fault) ends the entry there."
void end_here(unsigned int vcpu, Close reason)
{
    Tracer &state = tracer();
    std::unique_lock<std::mutex> hold(state.lock);

    if (!state.closing) {
        state.closing = true;
        state.reason = reason;
        close_at_end(hold, vcpu);
    }
}

// Whether the standing still of the traced program's clock, `stalled` instructions and `still`
// milliseconds long, asks for a vCPU's gate to be read again.  A context can stop mapping the
// marker's bytes with no change of its address space to say so: its program ends, and the kernel
// goes on in the tables left behind, a traced context for ever to the dead latch.  So where the
// clock has stood still for the latch's threshold, since it advanced and since the gate was last
// read for it, a gated vCPU reads its gate at its next block, as after a latch change: the
// reading confirms the gate or turns it off.  While the program's clock advances no gate is read
// again, and none where no dead latch is set.
// PLAN 02 §5.1: "The traced program is whatever maps the marker's bytes at the latched virtual
// address"
// PLAN 02 §8.5: "which closes the segment once no traced context has executed for the threshold"
bool stale(Vcpu &self, const Options &options, uint64_t stalled, int64_t still)
{
    self.read_at = std::min(self.read_at, stalled);
    self.read_ms = std::min(self.read_ms, still);
    const bool owed =
        (options.latch_idle_insns != 0 && stalled - self.read_at > options.latch_idle_insns) ||
        (options.latch_timeout != 0 &&
         still - self.read_ms > static_cast<int64_t>(options.latch_timeout));

    if (owed) {
        self.read_at = stalled;
        self.read_ms = still;
    }
    return owed;
}

// The sweeps of a tick, whatever context it is in: `n` instructions more are entered since the
// process clock advanced, unless this block `advanced` it, and since a gated context executed,
// unless this one is.  Between two regions of a schedule they stand guard as inside one.
// PLAN 03 §T7: "`IDLE`: `latch_idle_insns` (any-context instructions since a gated context last
// executed) or wall-clock `latch_timeout` → close `IDLE` (not a hard error: it is the configured
// expectation)."
// PLAN 02 §8.5: "a dead latch (`latch_idle_insns`, or the opt-in wall-clock `latch_timeout`),
// which closes the segment once no traced context has executed for the threshold"
void sweep(unsigned int vcpu, uint64_t n, bool advanced)
{
    Tracer &state = tracer();
    const Options &options = state.options;
    Vcpu &self = vcpu_of(vcpu);
    const bool gated = self.ctx.gated;
    const uint64_t stalled = advanced ? (state.stalled = 0) : (state.stalled += n);
    const uint64_t idle = gated ? (state.idle = 0) : (state.idle += n);
    bool dead = options.latch_idle_insns != 0 && idle > options.latch_idle_insns;
    int64_t still = 0;

    if (options.latch_timeout != 0) {
        const int64_t now = host_ms();

        if (gated) {
            state.gated_ms = now;
        }
        if (advanced) {
            state.advanced_ms = now;
        }
        still = now - state.advanced_ms;
        dead = dead || now - state.gated_ms > static_cast<int64_t>(options.latch_timeout);
    }
    if (stale(self, options, stalled, still) && gated) {
        self.refresh_owed = true;
    }
    if (dead) {
        end_here(vcpu, Close::IDLE);
    } else if (options.stall_ceiling_any != 0 && stalled > options.stall_ceiling_any) {
        end_here(vcpu, Close::CEILING);
    }
}

} // namespace

// The run's schedule: the regions of the user's file, or an `icount` window as the one region it
// is.  A region's trace is written where nothing but a file is, as `outfile` is.
// PLAN 02 §8.1: "With no `trace_window` a user-mode run is traced whole, from process start to
// exit."
// PLAN 04 §3.11: "`outfile` must therefore be a seekable file; a pipe is refused at install."
void arm_window()
{
    Tracer &state = tracer();

    if (!state.options.window) {
        Window whole;

        whole.stop = NO_STOP;
        open_segment(whole);
        return;
    }
    const Window &window = *state.options.window;
    auto count = [&window](const char *key) {
        return std::strtoull(window.keys.at(key).c_str(), nullptr, 10);
    };

    if (window.mode == WindowMode::ICOUNT) {
        state.schedule.regions = { Region{ window.start, window.stop - window.start } };
    } else if (window.mode == WindowMode::SYMBOL) {
        state.sought = count("occurrence");
    } else if (scheduled(window)) {
        const bool composed = window.mode == WindowMode::MARKER;

        state.schedule = schedule_load(window.keys.at(composed ? "simpoints" : "file"),
                                       count("interval"), count("warmup"), count("simulation"));
        for (const Region &region : state.schedule.regions) {
            const std::string name = trace_name(window_of(region)) + ".cst";

            if (!outfile_seekable(name)) {
                refuse("%s is not a regular file, and a region's trace is to be written there",
                       name.c_str());
            }
        }
    }
    set_due();
}

namespace {
// What a block's entry leaves the vCPU with, once the windows are decided: the segments opened
// up to the block it begins are the ones it records into, and a traced thread's register file
// goes to those that lack it.  A thread inside a handler excluded from it runs with the
// handler's registers, which are none of its own: the file it is owed is the one it leaves the
// handler with.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
// PLAN 02 §4: "The handler and everything it runs are excluded, from delivery to the return
// to the interrupted PC"
void settle(unsigned int vcpu, const BlockHead &head)
{
    Vcpu &self = vcpu_of(vcpu);
    const uint64_t opened = tracer().opened;

    if (self.joined != opened && begins_block(self, head.pc)) {
        self.joined = opened;
    }
    if (records(self) && self.ctx.thread != nullptr && self.joined == opened &&
        self.ctx.thread->stated != opened) {
        state_regfile(vcpu, head.pc);
    }
    set_level(vcpu, head.pc);
}
} // namespace

// A delivery's handler could not be fetched: the vCPU is delivered to again with no block
// entered and no instruction run, so neither a tick nor an `after` comes to apply the delivery
// queued, and the emulator says that it waits.  Each is applied here, where it happened; a
// delivery is among them, and the vCPU ran up to where that took it from.
// PLAN 02 §3.1: "An **instruction-fetch fault** inside a block has no instruction"
// PLAN 03 §P3: "The queue never drops. The plugin drains at the start of every `after` callback"
void waiting(qemu_plugin_id_t, unsigned int vcpu)
{
    const Vcpu &self = vcpu_of(vcpu);

    if (!self.ended && self.build.session == nullptr) {
        told(vcpu, 0, false);
    }
}

// A session's blocks are the wrong path's: the context, the segments the vCPU records into and
// what it is delivered stay as the terminator left them.
// PLAN 03 §T6: "Inside the session the context does not change (02 §6.3): `ctx` is read, never
// written, by wrong-path callbacks"
void tick(unsigned int vcpu, void *udata)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    const BlockHead &head = *static_cast<const BlockHead *>(udata);

    if (self.ended) {
        return;
    }
    arrive(vcpu, head.pc);
    if (self.build.session != nullptr) {
        return;
    }
    // A segment lost bytes: the run ends where the guest stands, as it does at the ceiling, and
    // records nothing more.
    // PLAN 03 §T9: "a write error is reported and closes the segment with that error as its reason"
    if (state.failing && !state.closing) {
        end_here(vcpu, Close::WRITE_ERROR);
    } else {
        settle(vcpu, head);
    }
}

// In order, as 04 has them: the clock, the windows, the sweeps.  It follows `tick` where both
// are made, so the events that precede the block are applied when the clock asks whose it is; a
// vCPU `tick` is not made for is told here what another vCPU left for it.
// PLAN 03 §T6: "the position clock does not advance; a marker match on the wrong path is ignored."
void count(unsigned int vcpu, void *udata)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    const BlockHead &head = *static_cast<const BlockHead *>(udata);

    const bool ahead = counts_ahead(self);

    // Both of the block's conditions held, and its entry is counted: the slot is where the first
    // call left it.  A session's blocks move the slot and are not counted.
    // PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
    // next boundary"
    if (self.ended || (ahead && self.build.session == nullptr &&
                       qemu_plugin_u64_get(state.ahead, vcpu) == self.seen)) {
        return;
    }
    arrive(vcpu, head.pc);
    if (self.build.session != nullptr) {
        return;
    }
    // The rest of a block the emulator cut for its host code is counted as execution comes to
    // it; the windows are decided by the count the BBV plugin has at the block's entry.
    // PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size and host load change
    // nothing on the correct path"
    const uint64_t counted = counts(self) ? advance_clock(self, vcpu, head) : 0;
    const uint64_t at = counted == 0 ? 0 : counted + head.whole - head.insns;

    if (counted != 0 && head.named && state.sought != 0) {
        at_symbol(vcpu, head, at);
    }
    if (counted != 0 && at >= state.due) {
        decide_windows(vcpu, head, at);
    }
    // The sweeps follow the clock and the window decision, in the order 04 §3.7 gives them.
    // PLAN 03 §T7: "`CEILING`: a sweep at every tick:
    // `insns_any_context_since_clock_advanced > stall_ceiling_any`"
    if (state.sweeping && !state.closing) {
        sweep(vcpu, head.insns, counted != 0);
    }
    // The slot is set against the position due ahead of the vCPU's flag (settle), which is
    // written from what stands then (asked): a position another vCPU brings nearer after this
    // is not the one awaited, and the next block runs this again.
    // PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
    // next boundary"
    if (ahead) {
        await_due(self, vcpu);
    }
    settle(vcpu, head);
}

// The vCPU counts for no thread yet and has entered no block: the first it enters finds whose
// it is (advance_clock).  qemu-user gives a new thread the index of a vCPU that has ended, and
// nothing the ended thread's blocks left in the slot is the new one's.
// PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
void count_starts(unsigned int vcpu)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);

    self.counted = nullptr;
    self.position = nullptr;
    self.seen = 0;
    qemu_plugin_u64_set(state.ahead, vcpu, 0);
    qemu_plugin_u64_set(state.counting, vcpu, 1);
}

uint64_t count_kept(unsigned int vcpu)
{
    return qemu_plugin_u64_get(tracer().ahead, vcpu);
}

// PLAN 03 §T6: "the position clock does not advance; a marker match on the wrong path is ignored."
void count_put_back(unsigned int vcpu, uint64_t kept)
{
    qemu_plugin_u64_set(tracer().ahead, vcpu, kept);
}

namespace {

// The lines of one of the SimPoint tool's files as their columns; a blank line and one that
// begins with `#` have none.  False where the file cannot be read.
// PLAN 02 §8.3: "The schedule file, `interval`, `warmup`, `simulation` and the sibling weights
// file are the golden's, as `quickstart` documents them."
bool read_columns(const std::string &path, std::vector<std::vector<std::string>> &lines)
{
    std::ifstream file(path);
    std::string line;

    while (std::getline(file, line)) {
        std::istringstream words(line);
        std::vector<std::string> columns{ std::istream_iterator<std::string>(words),
                                          std::istream_iterator<std::string>() };

        if (!columns.empty() && columns[0][0] != '#') {
            lines.push_back(std::move(columns));
        }
    }
    return file.eof();
}

// PLAN 04 §3.1: "An unknown key, a malformed value, a window key from another mode → refuse."
uint64_t interval_of(const std::string &path, const std::string &word)
{
    if (word.size() > 19 || word.find_first_not_of("0123456789") != std::string::npos) {
        refuse("%s: `%s` is not the number of an interval or a cluster", path.c_str(),
               word.c_str());
    }
    return std::strtoull(word.c_str(), nullptr, 10);
}

// The weights beside a schedule, by cluster: the schedule's name with a trailing `.simpoints`
// replaced by `.weights`, and any other name with `.weights` behind it.  None where there is no
// such file.
// PLAN 02 §8.3: "and the sibling weights file are the golden's, as `quickstart` documents them."
std::map<uint64_t, double> weights_of(const std::string &path)
{
    static const std::string suffix = ".simpoints";
    const bool named = path.size() > suffix.size() &&
                       path.compare(path.size() - suffix.size(), suffix.size(), suffix) == 0;
    const std::string beside =
        (named ? path.substr(0, path.size() - suffix.size()) : path) + ".weights";
    std::vector<std::vector<std::string>> lines;
    std::map<uint64_t, double> weights;

    if (!read_columns(beside, lines)) {
        return weights;
    }
    for (const std::vector<std::string> &columns : lines) {
        char *end = nullptr;
        const double weight = std::strtod(columns[0].c_str(), &end);

        if (columns.size() != 2 || *end != '\0') {
            refuse("%s: a line is `<weight> <cluster>`, not `%s ...`", beside.c_str(),
                   columns[0].c_str());
        }
        weights[interval_of(beside, columns[1])] = weight;
    }
    return weights;
}

} // namespace

// A line is `<interval> [<cluster>]`, and with no cluster the line's own number is one.
// PLAN 03 §T7: "`warmup` moves the open earlier by `warmup` instructions (clamped at 0,
// recorded)"
Schedule schedule_load(const std::string &path, uint64_t interval, uint64_t warmup,
                       uint64_t simulation)
{
    std::vector<std::vector<std::string>> lines;
    Schedule schedule;

    if (!read_columns(path, lines)) {
        refuse("the SimPoint schedule %s cannot be read", path.c_str());
    }
    const std::map<uint64_t, double> weights = weights_of(path);

    for (size_t i = 0; i < lines.size(); i++) {
        const uint64_t number = interval_of(path, lines[i][0]);
        const uint64_t cluster = lines[i].size() > 1 ? interval_of(path, lines[i][1]) : i;
        const auto weight = weights.find(cluster);
        uint64_t position = 0;
        uint64_t end = 0;
        Region region;

        if (lines[i].size() > 2 || __builtin_mul_overflow(number, interval, &position) ||
            __builtin_add_overflow(position, simulation ? simulation : interval, &end) ||
            end == NO_STOP) {
            refuse("%s: `%s ...` is no line `<interval> [<cluster>]` of a run that can be "
                   "counted", path.c_str(), lines[i][0].c_str());
        }
        region.warmup = std::min(warmup, position);
        region.start = position - region.warmup;
        region.length = end - region.start;
        region.weight = weight != weights.end() ? weight->second : 0.0;
        schedule.regions.push_back(region);
    }
    auto simpoint = [](const Region &region) { return region.start + region.warmup; };

    std::sort(schedule.regions.begin(), schedule.regions.end(),
              [&](const Region &a, const Region &b) { return simpoint(a) < simpoint(b); });
    for (size_t i = 1; i < schedule.regions.size(); i++) {
        if (simpoint(schedule.regions[i - 1]) == simpoint(schedule.regions[i])) {
            refuse("%s: interval %llu is given twice", path.c_str(),
                   static_cast<unsigned long long>(simpoint(schedule.regions[i]) / interval));
        }
    }
    if (schedule.regions.empty()) {
        refuse("no valid simpoints in: %s", path.c_str());
    }
    return schedule;
}

// PLAN 02 §8.6: "A SimPoint region's file is `<basename>-<positionB>.cst`, the position in
// billions with `_` for the decimal point."
std::string segment_name(uint64_t position)
{
    const uint64_t billion = 1000000000;
    std::string part = std::to_string(billion + position % billion).substr(1);

    part.erase(part.find_last_not_of('0') + 1);
    return tracer().options.outfile + "-" + std::to_string(position / billion) +
           (part.empty() ? "" : "_" + part) + "B";
}

} // namespace champsim_tracer
