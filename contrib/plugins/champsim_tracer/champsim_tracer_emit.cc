/*
 * PLAN 04 §1.1: "`champsim_tracer_emit.{h,cc}` | T9 emitter | commit-order queue,
 * template-first-reference, context-change detection"
 *
 * ChampSim Tracer, part T9: the emitter
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "champsim_tracer_emit.h"

#include <algorithm>
#include <iterator>
#include <memory>

#include "champsim_tracer_window.h"

namespace champsim_tracer {

namespace {

// Whether the entry can be encoded: its block is decoded to its end, or is on the wire already,
// so its length there is the one it will keep.
// PLAN format §4.2a: "with baseline defaults ``0`` and the template's ``num_insns``, so an
// entry that ran the whole block declares nothing and costs nothing"
// A block of a wrong path is waited for by nothing: the path is not gone on with, so one a
// fetch that would fault ended short of its terminator has all of the block it will ever
// have, and its template is written as far as it was decoded.  A template so written keeps
// that length (T2), and an entry of it can be encoded.
// PLAN format §6: "is a block whose continuation was never translated, which leaves what was
// translated as a template of its own"
// PLAN 02 §9.5: "The body streams to disk as records are produced and is never buffered whole."
bool encodable(const Entry &entry)
{
    return entry.tmpl->complete() || entry.tmpl->written;
}

// PLAN 04 §3.9: "if `!entry.template.written` → `encoder.template(t)`, mark written (and for
// each block in `wrong_path.blocks` likewise)"
void define(Segment &segment, Template &tmpl)
{
    if (!tmpl.written) {
        segment.encoder->tmpl(tmpl);
        tmpl.written = true;
    }
}

// The switches a record of `thread` in `space` needs ahead of it.  The body's first record
// finds neither stated, so the body opens on the two.
// PLAN 04 §3.9: "if `entry.ctx.space != last_space` → `encoder.space_switch(space, root if
// first sighting)`; if `entry.ctx.thread != last_thread` → `encoder.thread_switch(thread)`"
// PLAN format §4: "It opens with a mandatory context declaration — a ``BODY_TAG_ASID_SWITCH``"
void context(Segment &segment, const Thread &thread, uint32_t space)
{
    EmitState &state = segment.emit;

    if (state.last_space != space) {
        std::optional<uint64_t> root;

        if (state.space_seen.size() <= space) {
            state.space_seen.resize(space + 1);
        }
        if (!state.space_seen[space]) {
            root = tracer().spaces.spaces[space];
            state.space_seen[space] = true;
        }
        segment.encoder->space_switch(space, root);
        state.last_space = space;
    }
    if (state.last_thread != &thread) {
        segment.encoder->thread_switch(thread);
        state.last_thread = &thread;
    }
}

// PLAN 04 §3.9: "`encoder.entry(entry)`; `entries++`; every `iframe_rate`-th observation of a
// template → `encoder.iframe(entry)`"
void write_entry(Segment &segment, const Entry &entry)
{
    EmitState &state = segment.emit;
    uint64_t rate = tracer().options.iframe_rate;

    define(segment, *entry.tmpl);
    if (entry.wrong_path) {
        for (const Entry &block : entry.wrong_path->blocks) {
            define(segment, *block.tmpl);
        }
    }
    context(segment, *entry.ctx.thread, entry.ctx.space);
    segment.encoder->entry(entry);
    state.entries++;
    account(segment.counters, entry);
    if (rate != 0 && ++state.observations[entry.tmpl->id] % rate == 0) {
        segment.encoder->iframe(entry);
    }
    // Written, the entry reads its templates no more.
    // PLAN 03 §T2: "drop `insns` of written WP templates (keep `start_pc`, `hash`, `id`)"
    entry.tmpl->flying--;
    if (entry.wrong_path) {
        for (const Entry &block : entry.wrong_path->blocks) {
            block.tmpl->flying--;
        }
    }
}

// A register file names its thread itself; only one that opens the body needs the context
// stated ahead of it.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
// wherever its registers change with no instruction to show it"
void write_regfile(Segment &segment, const Thread &thread, const RegFile &regs)
{
    if (segment.emit.last_thread == nullptr) {
        context(segment, thread, thread.space);
    }
    segment.encoder->regfile(thread, regs);
}

// A register file keeps its place among its thread's records: in a segment where they wait it
// waits with them.
void place_regfile(Segment &segment, const Thread &thread, const RegFile &regs)
{
    auto held = segment.emit.waiting.find(thread.id);

    if (held != segment.emit.waiting.end()) {
        held->second.push_back(Waiting{ &thread, std::nullopt, regs });
    } else {
        write_regfile(segment, thread, regs);
    }
}

// Write, oldest first, the records of every thread that can go: all of a thread's up to its
// first entry that cannot be encoded yet, or all of them at the close.
// PLAN format §4.2a: "A block is emitted when execution leaves it, at the extent that ran, so
// the prefix of an interrupted block is on the wire *before* the handler"
void drain(Segment &segment, bool closing)
{
    auto &waiting = segment.emit.waiting;

    for (auto thread = waiting.begin(); thread != waiting.end();) {
        std::deque<Waiting> &records = thread->second;

        while (!records.empty()) {
            const Waiting &next = records.front();

            if (next.entry && !closing && !encodable(*next.entry)) {
                break;
            }
            if (next.entry) {
                write_entry(segment, *next.entry);
            } else {
                write_regfile(segment, *next.thread, next.regs);
            }
            records.pop_front();
        }
        thread = records.empty() ? waiting.erase(thread) : std::next(thread);
    }
}

} // namespace

namespace emit {

// PLAN 04 §3.9: "`push(entry)`: lock the encoder; if `!entry.template.written` →
// `encoder.template(t)`, mark written"
// A block can be completed by any vCPU's translation, so every push looks at what waits.
void push(Segment &segment, const Entry &entry)
{
    auto &waiting = segment.emit.waiting;
    uint32_t thread = entry.ctx.thread->id;

    if (waiting.count(thread) != 0 || !encodable(entry)) {
        waiting[thread].push_back(Waiting{ entry.ctx.thread, entry, {} });
    } else {
        write_entry(segment, entry);
    }
    drain(segment, false);
    // The writer thread finds a failed write behind the producer; the run is told here, and
    // ends at the next block a vCPU comes to (tick).
    // PLAN 03 §T9: "a write error is reported and closes the segment with that error as its reason"
    if (segment.writer->failed()) {
        tracer().failing = true;
    }
}

// PLAN 04 §3.9: "`regfile(thread, regs)`, `devio_start(req, owner?)`, `devio_stop(id)`: straight
// through."
// PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
// independently"
void regfile(const Thread &thread, const RegFile &regs, uint64_t after, uint64_t upto)
{
    for (const std::unique_ptr<Segment> &segment : tracer().segments) {
        if (segment->ordinal > after && segment->ordinal <= upto) {
            place_regfile(*segment, thread, regs);
        }
    }
}

// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
// wherever its registers change with no instruction to show it"
// An update is for the segments that hold the thread's file.  One opened since is owed the whole
// file (`Thread::stated`), which states what changed: an update ahead of it there would be the
// thread's first record in the segment, and no full file.
void update(Segment &segment, const Thread &thread, const RegFile &rows)
{
    if (!rows.empty() && segment.ordinal <= thread.stated) {
        place_regfile(segment, thread, rows);
    }
}

// PLAN 02 §9.4: "wherever its registers change with no instruction to show it (§3.4, §4)"
void update(const Thread &thread, const RegFile &rows)
{
    for (const std::unique_ptr<Segment> &segment : tracer().segments) {
        update(*segment, thread, rows);
    }
}

// PLAN 02 §5.5: "A request whose publishing store was not observed (a device path that bypasses
// the vCPU) has an absent owner"
void devio_start(Segment &segment, const DevioRequest &req, const Thread *owner)
{
    segment.counters.devio_requests++;
    segment.counters.devio_unowned += owner == nullptr;
    segment.encoder->devio_start(req, owner);
}

// PLAN 04 §3.9: "`regfile(thread, regs)`, `devio_start(req, owner?)`, `devio_stop(id)`: straight
// through."
void devio_start(const DevioRequest &req, const Thread *owner)
{
    for (const std::unique_ptr<Segment> &segment : tracer().segments) {
        devio_start(*segment, req, owner);
    }
}

void devio_stop(uint64_t id)
{
    for (const std::unique_ptr<Segment> &segment : tracer().segments) {
        segment->encoder->devio_stop(id);
    }
}

// PLAN 03 §T7: "the encoder writes the end of the body, the templates not yet written (STATIC
// ones included) and the header"
// Nothing more will be decoded for the segment, so every block is as long as it will be.  The
// last entry that waits of a thread is its last in the segment.
// PLAN format §4.2a: "The segment close stamps it on the final entry it emits for a context —
// the pending block the close put on the wire at its measured extent."
void flush(Segment &segment)
{
    for (auto &held : segment.emit.waiting) {
        std::deque<Waiting> &records = held.second;
        auto last = std::find_if(records.rbegin(), records.rend(),
                                 [](const Waiting &record) { return record.entry.has_value(); });

        if (last != records.rend()) {
            last->entry->thread_end = true;
        }
    }
    drain(segment, true);
}

} // namespace emit

} // namespace champsim_tracer
