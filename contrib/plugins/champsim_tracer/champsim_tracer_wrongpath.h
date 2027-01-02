/*
 * PLAN 04 §1.1: "`champsim_tracer_wrongpath.{h,cc}` | T6 | `choose`, `run`"
 *
 * ChampSim Tracer, part T6: the wrong-path driver
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// The wrong path of a block is the stream a mispredicting frontend would have fetched from its
// terminator.  T6 picks where that stream starts from the execution's own facts and drives the
// instrument's speculative session down it.
// PLAN 01 §1: "The wrong path is a single, execution-resolved direction — no branch predictor,
// no BTB, no replacement policy."
// PLAN 02 §6.2: "Exactly one wrong path per block, at its terminator"

#ifndef CHAMPSIM_TRACER_WRONGPATH_H
#define CHAMPSIM_TRACER_WRONGPATH_H

#include <optional>

#include "champsim_tracer_common.h"
#include "champsim_tracer_entry.h"
#include "champsim_tracer_template.h"

namespace champsim_tracer {

// Where the wrong path of `entry` starts, or nothing when it has none (03 T6.choose).
// `insn` is the terminator and `outcome` what it did.
// PLAN 04 §3.6: "03 T6.choose, one arm per bullet, evaluated in the order written (the `NONE`
// conditions first)"
//
// The arms, in order:
//  - none: wp=0; the entry's range does not include the terminator; a SELFLOOP terminator; the
//    user-mode exit block; whatever `wpprune` omits;
//  - DIRECT|CONDITIONAL: the side not taken, or none when both sides are one PC;
//  - DIRECT unconditional: the fall-through (a BTB miss);
//  - INDIRECT: the most common target of this branch other than the one it went to, the
//    earliest seen on a tie; the fall-through when it has no other target;
//  - SYSCALL without CONDITIONAL, and ERET: the fall-through;
//  - SYSCALL|CONDITIONAL: fired, the fall-through; not fired, the handler from kernel code and
//    none from user code.
//
// The last arm reads two facts beside the three 03 names as parameters, and both are passed in:
// `vcpu` names the executing vCPU, whose Context holds the privilege in force, and `vector` is
// the handler the instrument delivered for a conditional trap that did not fire
// (InsnExec.vector), absent for every other terminator.
// PLAN 03 §T6: "if `ctx.priv == PRIV_USER` → `NONE` else `exec.vector` (the handler, same
// privilege)"
// `next` is the PC after the entry's block: the fall-through of the block as the entry ran it.
// PLAN 03 §1: "`fall_through_pc` of a template is the PC after the terminator, after the delay
// slot where there is one."
// The history the choice is made from is one segment's, and `store` is that segment's.
// PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
// independently (their histories differ, so their wrong paths may differ: each gets its own)"
std::optional<uint64_t> choose(unsigned int vcpu, const TemplateStore &store,
                               const Entry &entry, const Insn &insn, const Outcome &outcome,
                               std::optional<uint64_t> vector, uint64_t next);

// Run the excursion that starts at `start` and attach it to `entry` (03 T6.run).  The budget
// `wpdepth` counts the instructions the wrong path executes, each SELFLOOP iteration as one.
// PLAN 03 §T6: "A wrong path ends for exactly two reasons (02 §6.4): the budget, or a fetch
// that would fault"
// PLAN 03 §T6: "the block ran out to its terminator; the budget never cuts a block"
// PLAN 02 §6.4: "No host reason (contention, a buffer, host time, a host limit) ever stops a
// wrong path."
//
// The steps of 03 T6.run: no excursion while address translation is off; an unfetchable `start`
// is an empty wrong path with fetch_faulted set; otherwise begin a session at `start` and
// execute block after block, each sealed by T3's callbacks into the wrong path, until the
// budget is spent or the next fetch would fault; a RERUN ends the session and starts over from
// `start`; end the session.
//
// The session translates wrong-path code, and what it translates takes no part in the
// correct path's unfinished blocks: a template takes the rest of its block where an entry of
// the block is sealed (TemplateStore::find_or_create), never at a translation.
// PLAN 04 §3.6: "a session translates wrong-path code and must not extend a correct-path open
// template"
// PLAN 03 §T6: "Inside the session the context does not change (02 §6.3): `ctx` is read, never
// written, by wrong-path callbacks"
void run(unsigned int vcpu, Entry &entry, uint64_t start);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_WRONGPATH_H
