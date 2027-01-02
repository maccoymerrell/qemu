/*
 * PLAN 04 §1.1: "`champsim_tracer_wrongpath.{h,cc}` | T6 | `choose`, `run`"
 *
 * ChampSim Tracer, part T6: the wrong-path driver
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "champsim_tracer_wrongpath.h"

#include <algorithm>
#include <mutex>

#include "champsim_tracer_window.h"

namespace champsim_tracer {

namespace {

// The history of the branch with this execution in it: an entry held for a thread not yet known
// is added to the history when it is handed over, after its wrong path was chosen.
// PLAN 03 §T6: "with `H` = the sum of `targets` over `by_terminator[insn.pc]`"
Targets history_with(const TemplateStore &store, const Insn &insn, const Outcome &outcome)
{
    Targets seen = history_sum(store, insn.pc);
    const bool known = std::any_of(seen.begin(), seen.end(), [&outcome](const auto &target) {
        return target.first == outcome.target;
    });

    if (!known) {
        seen.emplace_back(outcome.target, 1);
    }
    return seen;
}

// Whether `wpprune` omits the wrong path of this branch, whose block ends at `next`.
// PLAN 03 §T6: "level 1: a `DIRECT` branch never seen taken, or an `INDIRECT` with `|H| < 2`;
// level 2: also a `CONDITIONAL` branch seen going only one way"
bool pruned(const Insn &insn, const Targets &seen, uint64_t next)
{
    const unsigned int level = tracer().options.wpprune;
    const bool taken = std::any_of(seen.begin(), seen.end(), [next](const auto &target) {
        return target.first != next;
    });

    if (level >= 1 && insn.kind == KIND_DIRECT && !taken) {
        return true;
    }
    if (level >= 1 && insn.kind == KIND_INDIRECT && seen.size() < 2) {
        return true;
    }
    return level >= 2 && (insn.flags & FLAG_CONDITIONAL) != 0 && seen.size() < 2;
}

// PLAN 03 §T6: "`cands = {t ∈ H : t != outcome.target}`; if empty → `fall_through_pc`; else the
// `t` with the highest count; a tie goes to the earliest seen."
uint64_t other_target(const Targets &seen, const Outcome &outcome, uint64_t next)
{
    uint64_t best = next;
    uint64_t count = 0;

    for (const auto &target : seen) {
        if (target.first != outcome.target && target.second > count) {
            best = target.first;
            count = target.second;
        }
    }
    return best;
}

// The arms of 03 T6.choose for a branch whose wrong path is not omitted.
// PLAN 03 §T6: "`alt = outcome.taken ? fall_through_pc : static_target`; if `alt ==
// outcome.target` (both sides one PC) → `NONE`; else `alt`."
// PLAN 03 §T6: "fired (`outcome.taken`) → `fall_through_pc`; not fired → if `ctx.priv ==
// PRIV_USER` → `NONE` else `exec.vector` (the handler, same privilege)."
std::optional<uint64_t> other_side(unsigned int vcpu, const Insn &insn, const Outcome &outcome,
                                   std::optional<uint64_t> vector, const Targets &seen,
                                   uint64_t next)
{
    const bool conditional = (insn.flags & FLAG_CONDITIONAL) != 0;

    if (insn.kind == KIND_DIRECT && conditional) {
        const uint64_t alt = outcome.taken ? next : insn.static_target;

        if (!insn.has_static_target || alt == outcome.target) {
            return std::nullopt;
        }
        return alt;
    }
    if (insn.kind == KIND_INDIRECT) {
        return other_target(seen, outcome, next);
    }
    if (insn.kind == KIND_SYSCALL && conditional && !outcome.taken) {
        return priv_is_user(vcpu_of(vcpu).ctx.priv) ? std::nullopt : vector;
    }
    // PLAN 03 §T6: "`DIRECT` unconditional (jump or call): `fall_through_pc` (BTB miss)."
    // PLAN 03 §T6: "`SYSCALL` without `CONDITIONAL`, and `ERET`: `fall_through_pc`."
    return next;
}

// Where the wrong path goes on from the block it executed last, or nothing where that block's
// evaluated path cannot be fetched: in user mode a system call, or a trap that fires, goes to an
// OS outside the trace.  The caller holds the Tracer's lock.
// PLAN 02 §6.3: "a user wrong path stops at a syscall, and a kernel wrong path stops at an
// exception return whose target is user"
// PLAN 04 §2.5: "and exits the block; user mode: `outcome.target = NONE`."
std::optional<uint64_t> onward(const Entry &block)
{
    const Insn *terminator = block.tmpl->terminator();

    if (!block.outcome || terminator == nullptr) {
        return std::nullopt;
    }
    if (!tracer().system && terminator->kind == KIND_SYSCALL &&
        ((terminator->flags & FLAG_CONDITIONAL) == 0 || block.outcome->taken)) {
        return std::nullopt;
    }
    return block.outcome->target;
}

// The session ends, and the vCPU's builder is between blocks again, as the correct path's
// sealed block left it.
void leave(Vcpu &self, Session session)
{
    qemu_plugin_spec_end(session);
    self.build.session = nullptr;
    self.build.wrong_path = nullptr;
    self.build.open.reset();
    self.build.block.clear();
    self.build.index = 0;
    self.build.branch = nullptr;
    self.accesses.clear();
}

// One more session that ended by RERUN, counted in the segment its excursion is recorded in.
// Nothing of it is written, so its blocks read their templates no more (`Template::flying`).
// PLAN 04 §3.12: "(overflowed access slots, excluded handlers, alerts, unopened regions,
// static-template skips, rerun sessions, …)"
void count_rerun(const Vcpu &self, const Entry::WrongPath &wp)
{
    std::lock_guard<std::mutex> hold(tracer().lock);

    for (const Entry &block : wp.blocks) {
        block.tmpl->flying--;
    }
    if (Segment *segment = taking(self.build.recorded)) {
        segment->counters.rerun_sessions++;
    }
}

// The instructions an excursion that has executed `used` may still execute.  The block in
// flight when the budget is spent runs out to its terminator where that is within another
// budget's length: the bytes a wrong path meets need hold no terminator (zero-filled
// executable memory), and nothing but the budget ends such a block.
// PLAN 01 §3.5: "execution-resolved alternate direction, bounded by `wpdepth` instructions"
// PLAN 02a §5: "the session's host memory is bounded by the plugin's budget, not by a guard."
uint64_t left(uint64_t used)
{
    const uint64_t depth = tracer().options.wpdepth;

    return depth - used + std::min(depth, UINT64_MAX - depth);
}

// Step 4 of 03 T6.run, after one block: whether the excursion goes on, with the session at the
// PC it goes on from.  A fetch that raised leaves what its block executed to be sealed as cut,
// and so does a block that reached no terminator in the instructions left to it (left()): that
// one ended by the budget.
// PLAN 03 §T6: "`used >= wpdepth`: break (the block ran out to its terminator; the budget never
// cuts a block)."
// PLAN 03 §T6: "`next = b.outcome.target`; if `!fetchable(next, priv)`: `wp.fetch_faulted =
// true`; break."
bool goes_on(unsigned int vcpu, Session session, Entry::WrongPath &wp, const Result &result,
             uint64_t used, size_t had, PRIV priv)
{
    std::optional<uint64_t> next;

    if (result.ended_by != SPEC_END_TERMINATOR) {
        // A block stopped inside by the instructions left to it has its rest all the same; one
        // a fetch that raised cut has what was fetched, and no more.
        // PLAN format §6: "is a block whose continuation was never translated, which leaves what
        // was translated as a template of its own"
        if (result.ended_by != SPEC_END_IFETCH_FAULT) {
            decode_whole(vcpu);
        }
        std::lock_guard<std::mutex> hold(tracer().lock);

        seal(vcpu, SealHow::CUT);
        wp.fetch_faulted = result.ended_by == SPEC_END_IFETCH_FAULT;
        return false;
    }
    if (used >= tracer().options.wpdepth) {
        return false;
    }
    if (wp.blocks.size() != had) {
        std::lock_guard<std::mutex> hold(tracer().lock);

        next = onward(wp.blocks.back());
    }
    if (!next || !qemu_plugin_fetchable(vcpu, *next, priv)) {
        wp.fetch_faulted = true;
        return false;
    }
    qemu_plugin_spec_set_pc(session, *next);
    return true;
}

// Steps 2 to 5 of 03 T6.run, once.  False where the session ended by RERUN: it is ended and
// the excursion is run again from `start`, and nothing of it is kept.
// PLAN 03 §T6: "`r.ended_by == RERUN`: `spec_end(s)`; go to 2 (same `start`)."
//
// The session is begun before the first fetch is judged.  A terminator that left its privilege
// (a system call, an exception return) is delivered with the machine at the other one, and the
// events of the transfer applied; the session runs from the state that instruction began in,
// and inside it the machine's privilege and translation are the terminator's own.  So the
// privilege is asked of the machine there, and the fetch is judged there.
// PLAN 02 §6.3: "Privilege and translation regime stay as they were at the terminator."
// PLAN 02 §6.4: "while address translation is off (the pre-paging boot path, RISC-V bare mode)
// there is no wrong path"
// The session refuses to begin where translation is off at the terminator: no excursion.
bool excursion(unsigned int vcpu, Entry &entry, uint64_t start)
{
    Vcpu &self = vcpu_of(vcpu);
    Entry::WrongPath wp(&self.arena);
    uint64_t used = 0;
    const Session session = qemu_plugin_spec_begin(vcpu);
    Result result;

    if (session == nullptr) {
        return true;
    }
    const PRIV priv = qemu_plugin_priv_level(vcpu);

    // PLAN 03 §T6: "If `!fetchable(start, priv)`: `wp.fetch_faulted = true`; `entry.wrong_path =
    // wp`; return."
    if (!qemu_plugin_fetchable(vcpu, start, priv)) {
        qemu_plugin_spec_end(session);
        wp.fetch_faulted = true;
        entry.wrong_path = std::move(wp);
        return true;
    }
    qemu_plugin_spec_set_pc(session, start);
    // PLAN 04 §3.6: "between steps 3 and 4 the per-vCPU access buffer is cleared"
    self.accesses.clear();
    self.build.session = session;
    self.build.wrong_path = &wp;
    for (size_t had = 0;; had = wp.blocks.size()) {
        // A session translates here and nowhere else, and what it decodes is not the correct
        // path's.
        // PLAN 03 §T6: "templates first seen here are created with `origin = WP`"
        session_translates = true;
        result = qemu_plugin_spec_exec_block(session, left(used));
        session_translates = false;
        used += result.insns_executed;
        if (result.ended_by == SPEC_END_RERUN ||
            !goes_on(vcpu, session, wp, result, used, had, priv)) {
            break;
        }
    }
    leave(self, session);
    if (result.ended_by == SPEC_END_RERUN) {
        count_rerun(self, wp);
        return false;
    }
    entry.wrong_path = std::move(wp);
    return true;
}

} // namespace

// The caller holds the Tracer's lock: the history is read.
// PLAN 04 §3.6: "03 T6.choose, one arm per bullet, evaluated in the order written (the `NONE`
// conditions first)"
std::optional<uint64_t> choose(unsigned int vcpu, const TemplateStore &store,
                               const Entry &entry, const Insn &insn, const Outcome &outcome,
                               std::optional<uint64_t> vector, uint64_t next)
{
    const Tracer &state = tracer();

    // PLAN 03 §T6: "`NONE` if `wp=0`; if the entry's range does not include the terminator; if
    // `insn.kind == SELFLOOP`; if this is the user-mode exit block"
    if (!state.options.wp || !entry.outcome || insn.kind == KIND_NONE ||
        insn.kind == KIND_SELFLOOP) {
        return std::nullopt;
    }
    if (!state.system && insn.kind == KIND_SYSCALL && entry.thread_end) {
        return std::nullopt;
    }
    const Targets seen = history_with(store, insn, outcome);

    if (pruned(insn, seen, next)) {
        return std::nullopt;
    }
    return other_side(vcpu, insn, outcome, vector, seen, next);
}

// The caller does not hold the Tracer's lock, and the vCPU's builder is between blocks: the
// session's instructions build the wrong path's blocks with it (T3 under a session).
// PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"
// PLAN 04 §3.6: "`run(vcpu, entry, start)`: 03 T6.run step for step; between steps 3 and 4 the
// per-vCPU access buffer is cleared"
void run(unsigned int vcpu, Entry &entry, uint64_t start)
{
    // PLAN 03 §T6: "If `!paging_enabled` → no excursion (02 §6.4). `priv = ctx.priv`; `space` as
    // the entry's."
    // Both are the terminator's, and excursion() has them of the session it begins.
    // The session's blocks are entered through the translated code that counts a block's
    // instructions to the vCPU's position (Tracer.ahead): what they add is taken off again.
    // PLAN 03 §T6: "the position clock does not advance; a marker match on the wrong path is
    // ignored."
    const uint64_t kept = count_kept(vcpu);

    while (!excursion(vcpu, entry, start)) {
    }
    count_put_back(vcpu, kept);
}

} // namespace champsim_tracer
