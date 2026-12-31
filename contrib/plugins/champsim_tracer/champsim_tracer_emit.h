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
// passes it to the segment's encoder with whatever the encoder must see first.
// PLAN 03 §T9: "receives sealed entries, register files and device requests, orders them per
// vCPU in commit order, and hands them to the encoder"
//
// It never reorders.
// PLAN 04 §3.9: "entries arrive from each vCPU's thread in its commit order; the lock serialises
// the stream; no reordering across vCPUs is attempted"
// PLAN 02 §5.2: "Program order is strict within a thread; no order across threads is claimed."
//
// SKELETON: declarations only.  Part T9 writes champsim_tracer_emit.cc behind them.

#ifndef CHAMPSIM_TRACER_EMIT_H
#define CHAMPSIM_TRACER_EMIT_H

#include <cstdint>
#include <optional>
#include <unordered_map>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_context.h"
#include "champsim_tracer_encode.h"
#include "champsim_tracer_entry.h"

namespace champsim_tracer {

// What the emitter remembers of one segment's stream, so that it can tell what changed since
// the entry before.  A segment's is its own: nothing of it survives into another segment.
struct EmitState {
    // PLAN 04 §3.9: "if `entry.ctx.thread != last_thread` → `encoder.thread_switch(thread)`"
    const Thread *last_thread = nullptr;
    // PLAN 04 §3.9: "if `entry.ctx.space != last_space` → `encoder.space_switch(space, root if
    // first sighting)`"
    std::optional<uint32_t> last_space;
    std::vector<bool> space_seen;           // by SpaceTable index: its root has been written
    uint64_t entries = 0;                   // entries pushed; the count the body ends with
    // PLAN 04 §3.9: "every `iframe_rate`-th observation of a template → `encoder.iframe(entry)`"
    std::unordered_map<uint32_t, uint64_t> observations;    // by template id
};

namespace emit {

// Hand one sealed entry to the encoder, under the lock, in this order: the template of the
// entry and of each wrong-path block where it has not been written yet; a space switch and a
// thread switch where the context differs from the previous entry's; the entry; an IFRAME when
// the template's observation count calls for one.
// PLAN 03 §T9: "with the template of any entry whose template is not yet `written` ahead of it
// (planned change (f))"
// PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"
void push(const Entry &entry);

// PLAN 04 §3.9: "`regfile(thread, regs)`, `devio_start(req, owner?)`, `devio_stop(id)`: straight
// through."
void regfile(const Thread &thread, const RegFile &regs);
void devio_start(const DevioRequest &req, const Thread *owner);
void devio_stop(uint64_t id);

} // namespace emit

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_EMIT_H
