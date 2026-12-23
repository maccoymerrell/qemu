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
