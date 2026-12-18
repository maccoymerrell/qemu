/*
 * PLAN 04 §1.1: "`champsim_tracer_static.{h,cc}` | T8 | the static-template minter"
 *
 * ChampSim Tracer, part T8: the static-template minter
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// With `static_templates=1` the dictionary also holds blocks the run never executed, so that a
// consumer steering its own wrong paths can decode what it fetches.
// PLAN 02 §9.2: "A consumer that builds its own wrong paths from its own branch predictor
// fetches code the traced run never executed, and needs its templates to decode it."
//
// A minted template is decoded, never run, and changes nothing a run without the option
// records.
// PLAN 02 §9.2: "Nothing is executed: a minted template is exactly a block that never ran, with
// no entry and no flag."
// PLAN 02 §9.2: "Its id comes from above the executed blocks', so the body is byte-identical
// with the option on or off, and one template exists per start PC."
//
// SKELETON: declarations only.  Part T8 writes champsim_tracer_static.cc behind them.

#ifndef CHAMPSIM_TRACER_STATIC_H
#define CHAMPSIM_TRACER_STATIC_H

#include "champsim_tracer_common.h"
#include "champsim_tracer_entry.h"

namespace champsim_tracer {

// At a terminator seal, on either path: mint the block on the side `entry`'s terminator did
// not take, then the blocks its statically known successors start, `static_depth` levels deep.
//
// The untaken side is the side not taken for DIRECT|CONDITIONAL and the fall-through for every
// other kind.  From each block minted, the fall-through and, for a DIRECT terminator, the
// static target are followed.
// PLAN 03 §T8: "If no template at `u` exists in `by_start` and `fetchable(u, ctx.priv)`"
// PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an address that would fault
// is skipped and counted."
// PLAN 04 §3.8: "`decode_at` through P4; recursion to `static_depth` with a visited set per
// call; a `fetchable` false → counter"
//
// A minted template takes its id from the store's next_static_id and waits for the segment's
// close.
// PLAN 03 §T8: "STATIC templates are written at finalize; an executed template at the same
// `start_pc` is written in its place."
void mint_untaken(unsigned int vcpu, const Entry &entry);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_STATIC_H
