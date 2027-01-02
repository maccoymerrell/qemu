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

// The emitter is where the vCPU threads meet: each hands over what it sealed, and the emitter
// passes it to a segment's encoder with whatever the encoder must see first.
// PLAN 03 §T9: "receives sealed entries, register files and device requests, orders them per
// vCPU in commit order, and hands them to the encoder"
//
// It never reorders the records of a thread.
// PLAN 04 §3.9: "entries arrive from each vCPU's thread in its commit order; the lock serialises
// the stream; no reordering across vCPUs is attempted"
// PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is claimed."
//
// One thing makes a record wait.  The wire places a block's own records by the block's
// length, and a block's dictionary entry is written once, so an entry can be encoded only when
// its block is decoded to its end.
// PLAN format §Step6: "where BLOCK_POS = template.num_insns and the cells' baseline"
// An entry can be sealed before that: a fault or a transfer takes execution out of a block
// whose terminator no translation has reached yet.  The block is still one block.
// PLAN 02 §3.1: "the block's template, known only up to there, is completed under the same id
// when the rest is fetched"
// So such an entry waits for the rest of its block, and every later record of its thread
// waits behind it, in order; the records of other threads pass.  A segment's close writes what
// still waits, with each block as far as it was decoded.
// PLAN format §6: "is a block whose continuation was never translated, which leaves what was
// translated as a template of its own"

#ifndef CHAMPSIM_TRACER_EMIT_H
#define CHAMPSIM_TRACER_EMIT_H

#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <unordered_map>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_context.h"
#include "champsim_tracer_encode.h"
#include "champsim_tracer_entry.h"

namespace champsim_tracer {

// One record of a thread that waits: an entry, or a register file where `entry` is absent.
// The entry is the emitter's own copy; the vCPU that sealed it keeps nothing the copy needs.
struct Waiting {
    const Thread *thread = nullptr;
    std::optional<Entry> entry;
    RegFile regs;
};

// What the emitter remembers of one segment's stream.  A segment's is its own: nothing of it
// survives into another segment.
struct EmitState {
    // PLAN 04 §3.9: "if `entry.ctx.thread != last_thread` → `encoder.thread_switch(thread)`"
    const Thread *last_thread = nullptr;
    // PLAN 04 §3.9: "if `entry.ctx.space != last_space` → `encoder.space_switch(space, root if
    // first sighting)`"
    std::optional<uint32_t> last_space;
    std::vector<bool> space_seen;           // by SpaceTable index: its root has been written
    uint64_t entries = 0;                   // entries written; the count the body ends with
    // PLAN 04 §3.9: "every `iframe_rate`-th observation of a template → `encoder.iframe(entry)`"
    std::unordered_map<uint32_t, uint64_t> observations;    // by template id
    // The records that wait, oldest first, by the id of their thread.  A thread is here only
    // while it has one.
    std::map<uint32_t, std::deque<Waiting>> waiting;
};

namespace emit {

// The callers hold the Tracer's lock, as T7's do: one hold covers what a caller changes in
// the stores and the tables and what it hands over here, so an entry's template and its
// segment cannot be let go of in between.
// PLAN 04 §3.9: "`push(entry)`: lock the encoder; if `!entry.template.written` →
// `encoder.template(t)`, mark written"
// PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"

// Hand one sealed entry to the encoder of `segment`, whose store holds the entry's template.
// In this order: the template of the entry and of each wrong-path block where it has not been
// written yet; a space switch and a thread switch where the context differs from the previous
// record's; the entry; an IFRAME when the template's observation count calls for one.  The
// entry waits instead where its block is neither decoded to its end nor on the wire yet, or
// where its thread already has a record waiting; whatever can be written once this entry is in
// is then written.  A block of its wrong path is waited for by nothing: the path is not gone
// on with, and its template is written as far as it was decoded.
// PLAN 03 §T9: "with the template of any entry whose template is not yet `written` ahead of it
// (planned change (f))"
void push(Segment &segment, const Entry &entry);

// PLAN 04 §3.9: "`regfile(thread, regs)`, `devio_start(req, owner?)`, `devio_stop(id)`: straight
// through."
// These are no segment's own: every open segment takes them, a register file every segment
// opened after the `after`-th of the run (0: every one) and up to the `upto`-th.  A register
// file keeps its place among its thread's records, so in a segment where they wait it waits
// with them.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
void regfile(const Thread &thread, const RegFile &regs, uint64_t after,
             uint64_t upto = UINT64_MAX);
// The registers of a thread that changed with no instruction to show it, for the segments that
// hold the thread's file: one opened since is owed the whole file instead.  What a call changed
// follows the call's entry in each segment that took the entry, one at a time; with no row
// there is nothing to write.
// PLAN 02 §9.4: "wherever its registers change with no instruction to show it (§3.4, §4)"
void update(const Thread &thread, const RegFile &rows);
void update(Segment &segment, const Thread &thread, const RegFile &rows);
// A device request's start, with the thread whose store published it or none, in every open
// segment or in one segment; and its completion, in the segments that hold its start.
// PLAN 02 §5.5: "Each disk request is recorded at its start (id, direction, length, block number)
// and at its completion, attributed to the thread whose store published it."
void devio_start(const DevioRequest &req, const Thread *owner);
void devio_start(Segment &segment, const DevioRequest &req, const Thread *owner);
void devio_stop(uint64_t id);

// At the segment's close: every record that still waits is written, each thread's in order,
// the threads by id.
void flush(Segment &segment);

} // namespace emit

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_EMIT_H
