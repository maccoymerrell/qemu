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
// install, before any vCPU runs.
// PLAN 02 §0: "A **segment** is one stand-alone trace: one window, or one SimPoint region."

#include <algorithm>
#include <cstdio>
#include <cstdlib>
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

} // namespace champsim_tracer
