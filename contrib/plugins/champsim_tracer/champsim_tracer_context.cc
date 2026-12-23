/*
 * PLAN 04 §1.1: "`Thread`, `ThreadTable`, `SpaceTable`, `Context`, `Exclusion`, `PendingSpan`,
 * `LatchSet`, `refresh`, `apply`, return-to-user, mint"
 *
 * ChampSim Tracer, part T4: the context tracker
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// What T4 keeps: the list of address spaces, the threads, each with its register file where it
// first appears in a segment, and the content gate; and what the events of either mode do to
// them.  In user mode the OS is outside the trace and what it does to a thread arrives as an
// event.  In system mode the kernel is traced: an entry to the kernel is a level of the thread
// that entered, a return to user names the thread it resumes, the work after a kernel write of
// the per-thread pointer register waits in a span until its thread is known, and a handler the
// options leave out is excluded from its thread.

#include "champsim_tracer_context.h"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <mutex>

#include "champsim_tracer_emit.h"
#include "champsim_tracer_vocab.h"
#include "champsim_tracer_window.h"

namespace champsim_tracer {

namespace {

// The target's map from a register as the instrument states it to its generic id.
// PLAN 04 §3.2: "`RegMap::generic(RegRef) → id`: per ISA, by `role`"
const RegMap &reg_map()
{
    static const RegMap map(tracer().target_name.c_str());

    return map;
}

// The registers of the calling vCPU: every register its target declares that its CPU has, in
// the order declared, each under its generic id and as wide as the CPU has it now.  Registers
// that share a generic id each have their row.
// PLAN 04 §2.4: "enumerate and read the declared regfile (P1's `insn_facts_regfile_role` table)
// — one register declaration serves the op-walk, the `after` values and the register-file
// records"
// A register wider than a value can be has its low bytes here, as many as a value holds.
// PLAN 01 §3.10: "64-byte (512-bit) value/register-snapshot width"
RegFile register_file()
{
    const RegMap &map = reg_map();
    GArray *declared = qemu_plugin_get_registers();
    GByteArray *bytes = g_byte_array_new();
    RegFile regs;

    regs.reserve(declared->len);
    for (guint i = 0; i < declared->len; i++) {
        const qemu_plugin_reg_descriptor &reg =
            g_array_index(declared, qemu_plugin_reg_descriptor, i);
        ::RegRef stated{ reg.arch_id, reg.role, reg.width, reg.width };
        RegValue held;
        int size;

        g_byte_array_set_size(bytes, 0);
        size = qemu_plugin_read_register(reg.handle, bytes);
        held.reg = RegRef{ static_cast<uint8_t>(map.generic(stated)), reg.width, reg.width };
        if (size > 0) {
            held.value.len = static_cast<uint8_t>(std::min(size, QEMU_PLUGIN_VALUE_MAX));
            std::memcpy(held.value.bytes, bytes->data, held.value.len);
        }
        regs.push_back(held);
    }
    g_byte_array_free(bytes, TRUE);
    g_array_free(declared, TRUE);
    return regs;
}

// The registers of the calling vCPU where a block begins at `pc`, which the caller names: the
// emulator's own copy of the program counter is written by translated code only where it needs
// it, and a block entered from another by a direct jump finds it behind.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
RegFile register_file_at(uint64_t pc)
{
    RegFile regs = register_file();

    for (RegValue &row : regs) {
        if (row.reg.id == REG_PC) {
            std::memcpy(row.value.bytes, &pc, std::min<size_t>(row.value.len, sizeof(pc)));
        }
    }
    return regs;
}

// Every register at an event's instant, as the event carries them.  The event is applied at the
// callback after it, when an instruction may already have run, so the file is the event's.
// PLAN 02 §5.3: "A thread first seen at a return to user with no matching entry (exec, clone, a
// reused stack) is recorded with its full register file."
RegFile event_file(const Event *e)
{
    return register_rows(e->regs, e->reg_values, e->n_regs);
}

// The rows of `now` whose values differ from `was`'s.  Both are full files, row for row; a file
// of another shape differs in every row.
// PLAN 02 §4: "every register that differs from the departure state is recorded as a
// register-file update"
RegFile changed_rows(const RegFile &was, const RegFile &now)
{
    RegFile rows;

    if (was.size() != now.size()) {
        return now;
    }
    for (size_t i = 0; i < now.size(); i++) {
        const Value &a = was[i].value;
        const Value &b = now[i].value;

        if (a.len != b.len || std::memcmp(a.bytes, b.bytes, b.len) != 0) {
            rows.push_back(now[i]);
        }
    }
    return rows;
}

// Each open segment counts one more of `which`, or raises the alert.
// PLAN 04 §3.12: "(overflowed access slots, excluded handlers, alerts, unopened regions,"
// PLAN 04 §3.5: "Alerts (03 T4) each increment a counter (T10) and print one line per segment."
void count(Counter Counters::*which)
{
    for (const std::unique_ptr<Segment> &segment : tracer().segments) {
        (segment->counters.*which)++;
    }
}

void raise_alert(Alert which)
{
    for (const std::unique_ptr<Segment> &segment : tracer().segments) {
        alert(segment->counters, which);
    }
}

// Whether `t` is the thread that stands in for the vCPU's pending span.
bool provisional(const Vcpu &self, const Thread &t)
{
    return self.span && &t == &self.span->provisional;
}

// A register file of `t` for the segments opened after the `after`-th: into the vCPU's pending
// span where `t` is the span's, when a segment is open to take it, and to T9 otherwise.
// PLAN 03 §T3: "The sealed entry goes to T9, or, inside a pending kernel span (T4), to the span."
void state_file(Vcpu &self, const Thread &t, const RegFile &regs, uint64_t after)
{
    if (!provisional(self, t)) {
        emit::regfile(t, regs, after);
    } else if (!tracer().segments.empty()) {
        self.span->records.push_back(SpanRecord{ std::nullopt, regs, after, false });
    }
}

// A new thread in `space`, its id the next.  The caller holds the Tracer's lock.
// PLAN 03 §T4: "**mint thread**: `t = Thread{ id = next_id++, space }`"
Thread &new_thread(uint32_t space)
{
    ThreadTable &table = tracer().threads;
    Thread &thread = table.threads.emplace_back();

    thread.id = table.next_id++;
    thread.space = space;
    return thread;
}

// The thread is not inside the kernel any more: where it entered is forgotten.
// PLAN 03 §T4: "If found: `t.entry_sp = none`; remove `by_entry[key]`."
void forget_entry(Thread &t)
{
    auto &by_entry = tracer().threads.by_entry;

    if (t.entry_sp) {
        auto at = by_entry.find(EntryKey{ t.space, *t.entry_sp });
        if (at != by_entry.end() && at->second == &t) {
            by_entry.erase(at);
        }
        t.entry_sp.reset();
    }
}

// The calling vCPU's register `id`, as the instrument reads it; none where its CPU model does
// not have the register.
// PLAN 02 §5.2: "shared by a `clone` without a new TLS, absent on MIPS without `UserLocal`"
qemu_plugin_register *declared_register(GenericRegId id)
{
    GArray *declared = qemu_plugin_get_registers();
    qemu_plugin_register *handle = nullptr;

    for (guint i = 0; i < declared->len; i++) {
        const qemu_plugin_reg_descriptor &reg =
            g_array_index(declared, qemu_plugin_reg_descriptor, i);

        if (reg_map().generic(::RegRef{ reg.arch_id, reg.role, reg.width, reg.width }) == id) {
            handle = reg.handle;
        }
    }
    g_array_free(declared, TRUE);
    return handle;
}

// The address the calling vCPU's register `reg` holds: its first eight bytes, where an x86
// segment has its base.
uint64_t held_now(const Context &ctx, qemu_plugin_register *reg)
{
    uint64_t held = 0;

    g_byte_array_set_size(ctx.read, 0);
    qemu_plugin_read_register(reg, ctx.read);
    std::memcpy(&held, ctx.read->data, std::min<size_t>(ctx.read->len, sizeof(held)));
    return held;
}

// The address register `id` held at the event's instant: where an exception was taken, before
// it changed the register, or where a return from one left it.
uint64_t held_at(const Event *e, GenericRegId id)
{
    uint64_t held = 0;

    for (unsigned int i = 0; i < e->n_regs; i++) {
        if (reg_map().generic(e->regs[i]) == id) {
            std::memcpy(&held, e->reg_values[i],
                        std::min<size_t>(e->regs[i].width, sizeof(held)));
        }
    }
    return held;
}

// The stack pointer where call `call`, which left it at `sp`, returns to: a call that stores its
// return address moves the stack pointer down by the address, and the return moves it back.
uint64_t returns_at(const Insn &call, uint64_t sp)
{
    for (const RegRef &written : call.dst) {
        if (written.id == REG_SP) {
            return sp + written.width;
        }
    }
    return sp;
}

// The vCPU's kernel work leaves `place` open: the span's, or the vCPU's thread's.  The caller
// holds the Tracer's lock.
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
void leave_open(Vcpu &self, const Place &place)
{
    if (self.span) {
        self.span->open.insert(place);
    } else {
        tracer().threads.open[place] = Left{ self.ctx.thread };
    }
}

// The vCPU's kernel work makes a call, which leaves `place` open: the one the work left last,
// and its outermost where it has none.
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
void call_from(Vcpu &self, const Place &place)
{
    Calls &calls = self.ctx.calls;

    leave_open(self, place);
    calls.last = place;
    if (!calls.outer) {
        calls.outer = place;
    }
}

// The span's thread is known to be `t`, and what the span has open is `t`'s, or the thread's
// switched out where the work may have been on its stack still (`Left`).
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
void hand_on(PendingSpan &span, Thread &t)
{
    for (const Place &place : span.open) {
        tracer().threads.open[place] = Left{ &t, span.out, span.under };
    }
    span.open.clear();
    span.out = nullptr;
}

// The thread that left place `to` open, where the work that goes back there is at event `e`, or
// with none at the calling vCPU's registers as they stand; none where no thread did.
// PLAN 02 §5.2: "The per-thread pointer register only locates a switch; it never names a thread."
Thread *left_by(const Context &ctx, const Place &to, const Event *e)
{
    const auto &open = tracer().threads.open;
    auto at = open.find(to);

    if (at == open.end()) {
        return nullptr;
    }
    const Left &left = at->second;

    if (left.out == nullptr) {
        return left.thread;
    }
    const uint64_t held = e != nullptr ? held_at(e, reg_map().thread_pointer())
                                       : held_now(ctx, ctx.thread_pointer);
    return held == left.under ? left.out : left.thread;
}

// The work of the vCPU's span goes back to `to`, which a thread is known to have left or not.
// Returns whether the span has the place open: the place itself, or one at the same stack
// pointer whose return address the work has written over.  Where that is the outermost call the
// work left, it has none left.
bool closes_own(Vcpu &self, const Place &to, bool known)
{
    PendingSpan &span = *self.span;
    auto at = span.open.find(to);

    if (at == span.open.end() && !known) {
        at = span.open.lower_bound(Place{ 0, to.sp });
    }
    if (at == span.open.end() || at->sp != to.sp) {
        return false;
    }
    if (self.ctx.calls.outer == *at) {
        self.ctx.calls.outer.reset();
    }
    span.open.erase(at);
    return true;
}

// The place a call's return to `to` goes back to: `to`, or where neither the vCPU's span nor any
// thread has that open the place `last` the vCPU's work left last, which the callee changed
// under its own return: it wrote over the return address (the same stack pointer, another
// address), or it moved the frame (the same address, another stack pointer).
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
Place gone_to(const Vcpu &self, const Place &to, const std::optional<Place> &last)
{
    const bool open = (self.span && self.span->open.count(to) != 0) ||
                      tracer().threads.open.count(to) != 0;

    return last && !open && (last->sp == to.sp || last->pc == to.pc) ? *last : to;
}

// The calls the kernel work at place `to` had left when an exception took it there, where an
// exception returns to `to`: they are that work's again, whichever exception's return brings it
// back, and are kept no more.  A return to a place no exception left open (a fixup) goes on as
// work that has left no call: the next it makes is the outermost it knows of.
// PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a fixup, a
// signal, another task) still ends its level"
Calls interrupted_at(const Place &to)
{
    auto kept = tracer().threads.interrupted.extract(to);

    return kept ? kept.mapped() : Calls{};
}

// The vCPU's kernel work goes back to `to`, a place no thread has open, from a call or at event
// `e` from an exception.  The thread a kernel begins starts at a call's return that goes back to
// no call: to an address none of the kernel's calls left (a return to an address some call left
// is that call's, its frame moved under it).  The thread it took the vCPU from waits where it
// was switched out, inside a call it has not gone back to (`Calls::outer`): where that is the
// thread the vCPU's work is known to be (the vCPU's own with no span pending, or the one whose
// place a span's work went back to) the switch is here, and what is returned holds no thread.
// Work that has gone back to every call it made was not switched out: a handler the kernel
// jumps to, with a return address made for it, returns so.  Under a span whose thread is not
// known the switch was the span's start, and the span is the thread's the kernel began.
// Any other work goes on as it was, and a span's has left the stack it began on.
// PLAN 02 §5.2: "equal thread-pointer values switched in the kernel, a CPU model with no
// per-thread register"
std::optional<Thread *> left_by_none(Vcpu &self, const Place &to, const Event *e)
{
    const Thread *known = self.span ? self.span->link : self.ctx.thread;
    const bool no_call = e == nullptr && tracer().threads.called.count(to.pc) == 0;
    const bool waits = known != nullptr && self.ctx.calls.outer.has_value();

    if (no_call && waits) {
        return std::optional<Thread *>(nullptr);
    }
    if (self.span) {
        self.span->moved = true;
        self.span->born = self.span->born || (no_call && known == nullptr);
    }
    return std::nullopt;
}

// The vCPU's kernel work goes back to `to`, from a call or, at event `e`, from an exception, and
// whoever left that place open goes on there.  Returns that thread where it is not the one the
// vCPU's work is known to be, and nothing where the work goes on as it was.  The work after a
// switch whose thread is not known yet is the thread's that left the place, and work known to be
// another's was switched from where no write of the per-thread pointer register showed it (two
// threads the register holds one value for).  A thread the kernel began since goes back to
// nothing any thread left, though the register's value and the stack may be those of a thread
// that ended (`left_by_none`).  A span that goes on as it was, at a place it did not open, has
// left the stack it began on.  Work that goes back to the outermost call it left has none left.
// A call's return goes back to the place of the call it returns from (`gone_to`).
// The caller holds the Tracer's lock.
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
// PLAN 02 §5.2: "The per-thread pointer register only locates a switch; it never names a thread."
std::optional<Thread *> goes_back(Vcpu &self, const Place &to, const Event *e)
{
    const std::optional<Place> last = std::exchange(self.ctx.calls.last, std::nullopt);
    const Place at = e == nullptr ? gone_to(self, to, last) : to;
    Thread *left = left_by(self.ctx, at, e);

    if (self.span && closes_own(self, at, left != nullptr)) {
        return std::nullopt;
    }
    if (left == nullptr) {
        return left_by_none(self, at, e);
    }
    tracer().threads.open.erase(at);
    if (self.ctx.calls.outer == at) {
        self.ctx.calls.outer.reset();
    }
    if (left == (self.span ? self.span->link : self.ctx.thread)) {
        return std::nullopt;
    }
    // A thread another vCPU holds goes on there.
    if (left->live) {
        if (self.span) {
            self.span->moved = true;
        }
        return std::nullopt;
    }
    return left;
}

// The vCPU's work from here is a thread's that is not known yet: a span begins, whose thread
// stands in until it is, with every register as the span begins ahead of its first entry.
// The work has left no call since the switch.  Under an ungated context the file is owed until
// the context is gated.
// PLAN 03 §T4: "then `PendingSpan = []`; entries sealed from now are appended to it instead of
// going to T9."
void start_span(Vcpu &self, const RegFile &regs)
{
    self.span.emplace();
    self.ctx.calls = Calls{};
    Thread &stand_in = self.span->provisional;

    stand_in.space = self.ctx.space;
    self.ctx.thread = &stand_in;
    if (self.ctx.gated && !regs.empty()) {
        state_file(self, stand_in, regs, 0);
        stand_in.stated = tracer().opened;
    }
}

// Thread `t` leaves the handler excluded from it, every register as `regs`: the rows that differ
// from the departure are its update, and a segment that holds no file of it has the whole file.
// Nothing is written for an ungated context.
// PLAN 02 §4: "The handler's return can go elsewhere (a signal, a thread change): the thread
// continues at the actual target, and every register that differs from the departure state is
// recorded as a register-file update."
void leave_exclusion(Vcpu &self, Thread &t, const RegFile &regs)
{
    if (self.ctx.gated) {
        state_file(self, t, changed_rows(t.exclusion->departure, regs), 0);
        state_file(self, t, regs, t.stated);
        t.stated = tracer().opened;
    }
    t.exclusion.reset();
}

// The span's records up to the return that leaves `t`'s excluded levels are the handler's;
// there the thread leaves it, with the registers that return left.  The return that resolves
// the span is its last record, so a thread whose levels outlast the span's crossings leaves
// there.  Returns the index of the first record that is the thread's own.
// PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts: a
// level is entered where one is saved and left at the return that consumes it."
size_t leave_in_span(Vcpu &self, Thread &t)
{
    const std::vector<SpanRecord> &records = self.span->records;
    size_t at = 0;

    if (records.empty()) {
        t.exclusion.reset();
        return 0;
    }
    for (uint32_t seen = 0; at + 1 < records.size(); at++) {
        if (records[at].crossing && ++seen == t.exclusion->levels) {
            break;
        }
    }
    leave_exclusion(self, t, records[at].regs);
    return at + 1;
}

// An entry held in a span goes to each segment it was sealed in that is still open, as the
// block it ran there.
void push_held(SpanRecord &record)
{
    for (uint64_t ordinal : record.segments) {
        for (const std::unique_ptr<Segment> &segment : tracer().segments) {
            if (segment->ordinal == ordinal) {
                push_in(*segment, *record.entry, record.start_pc, record.system, record.ran);
            }
        }
    }
}

// The PC a span's block began at, where the block is the rest of one `t` was cut in: the block
// and the index its first instruction has there.  The span's own cuts of that rest, and the
// entries that continue them, name the PC as their block's start.
using Rebased = std::unordered_map<uint64_t, Cut>;

// Where `t` was cut, a held entry that begins a block is the rest of the block the cut left: its
// block is that one, from the index the cut left it at, and the cut is taken.  An entry that
// continues the rest, from a cut made inside the span, is of that block too.  A block begun at
// the PC where `t` has no cut is a block of its own.
// PLAN 03 §T3: "if `cuts[ctx.thread]` has `template.insns[i].pc` → `open = Entry{template,
// first = i, last = i}` (a **continuation**), remove the cut"
void resume_cut(Thread &t, SpanRecord &record, Rebased &rebased)
{
    Entry &entry = *record.entry;

    if (entry.first == 0) {
        auto cut = t.cuts.find(record.start_pc);

        if (cut == t.cuts.end()) {
            rebased.erase(record.start_pc);
            return;
        }
        rebased[record.start_pc] = cut->second;
        t.cuts.erase(cut);
    }
    auto base = rebased.find(record.start_pc);

    if (base != rebased.end()) {
        record.start_pc = base->second.start_pc;
        entry.first += base->second.index;
        entry.last += base->second.index;
    }
}

// The span's cuts not resumed inside it become `t`'s, each of the block it was made in.
// PLAN 03 §T3: "record `cuts[thread][pc_i] = (template, i)`; the event stream carries the
// exception (T4)."
void take_cuts(Thread &t, const PendingSpan &span, const Rebased &rebased)
{
    for (const auto &[pc, cut] : span.provisional.cuts) {
        auto base = rebased.find(cut.start_pc);

        t.cuts[pc] = base == rebased.end()
                         ? cut
                         : Cut{ base->second.start_pc, base->second.index + cut.index };
    }
}

// The span's records become `t`'s, in order: its register files, and its entries restamped,
// their depth counted from the lowest the span reached and their blocks named where `t` was
// cut; then its cut blocks.  A thread whose handler is excluded owns none of the span up to the
// return that leaves the handler.  The span ends.
// PLAN 03 §T4: "If a `PendingSpan` is present: stamp its entries with `t`, emit them, clear it."
void resolve(Vcpu &self, Thread &t)
{
    PendingSpan &span = *self.span;
    const bool excluded = t.exclusion.has_value();
    const size_t first = excluded ? leave_in_span(self, t) : 0;
    Rebased rebased;

    for (size_t i = first; i < span.records.size(); i++) {
        SpanRecord &record = span.records[i];

        if (record.entry) {
            EntryCtx &ctx = record.entry->ctx;
            ctx.thread = &t;
            ctx.depth = static_cast<uint32_t>(static_cast<int32_t>(ctx.depth) - span.lowest);
            resume_cut(t, record, rebased);
            push_held(record);
        } else if (!record.crossing) {
            emit::regfile(t, record.regs, record.after);
        }
    }
    take_cuts(t, span, rebased);
    if (!excluded) {
        t.stated = span.provisional.stated;
    }
    self.span.reset();
}

// A pending span reached another switch with no return to user: its work is the thread's that
// had left open the place it went back to, which ran here inside the kernel and is switched
// out again.  Work that has never left the stack it began on is still the thread's the kernel
// had switched from (the kernel wrote its pointer twice); with neither it is a thread's of its
// own, first met here.  What the span's work has open is open for the thread.  The thread goes
// on from the span: at the levels it held where it was switched out, less those the span left
// and more those it entered; and inside the handler excluded from it, where the span's returns
// did not leave it (everything the span holds is then the handler's, and the levels it is above
// its lowest are the handler's too), or inside one begun in the span.
// Returns the thread.
// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
// PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it"
Thread &switched_out(Vcpu &self)
{
    PendingSpan &span = *self.span;
    Thread &stand_in = span.provisional;
    Thread *stayed = !span.moved && span.out != nullptr && !span.out->live ? span.out : nullptr;
    Thread *known = span.link != nullptr ? span.link : stayed;
    Thread &t = known != nullptr ? *known : new_thread(stand_in.space);
    const int32_t depth = static_cast<int32_t>(stand_in.depth);
    const int32_t left = static_cast<int32_t>(
        std::count_if(span.records.begin(), span.records.end(),
                      [](const SpanRecord &record) { return record.crossing; }));
    const int32_t handler = t.exclusion ? static_cast<int32_t>(t.exclusion->levels) : 0;
    std::optional<Exclusion> begun = std::move(stand_in.exclusion);

    hand_on(span, t);
    if (left < handler) {
        t.exclusion->levels += static_cast<uint32_t>(depth - span.lowest - left) +
                               (begun ? begun->levels : 0);
        t.exclusion->cuts.merge(stand_in.cuts);
        self.span.reset();
        return t;
    }
    span.lowest = -std::max(static_cast<int32_t>(t.depth) + handler, -span.lowest);
    const int32_t base = -span.lowest;
    resolve(self, t);
    t.depth = static_cast<uint32_t>(base + depth);
    t.exclusion = std::move(begun);
    return t;
}

// The thread that entered the kernel at stack pointer `sp` in the vCPU's address space and is
// inside it still; none where no thread did.
// PLAN 02 §5.2: "The return to user at stack pointer S resumes the thread that most recently
// entered the kernel at S."
// PLAN 03 §T4: "`key = (ctx.space, sp)`; `t = by_entry[key]`."
Thread *entered_at(const Vcpu &self, uint64_t sp)
{
    const auto &by_entry = tracer().threads.by_entry;
    auto found = by_entry.find(EntryKey{ self.ctx.space, sp });

    return found != by_entry.end() ? found->second : nullptr;
}

// The thread a return to user at stack pointer `sp` resumes after a switch.  It is the one that
// went on in the span, wherever the kernel moved its stack; a program that thread began in
// another address space is a thread of its own.  Work that went back to no place a thread left
// open is the thread's that entered the kernel at the stack pointer, and with none a new
// thread's.  The thread that entered there may be another vCPU's, where no switch was seen: one
// of the two is not that thread, and the architecture does not tell which.  It stays the vCPU's
// that holds it, and what resumes here is a thread of its own: the alert's.  Where no write of
// the per-thread pointer register showed a switch since a thread entered the kernel, and the
// one that resumes is another, the architecture did not tell the two apart: the alert's too,
// for a thread met before, and for one first seen while the thread that entered is inside the
// kernel still.
// PLAN 02 §5.2: "A stack-pointer change the kernel makes (a signal frame, `sigaltstack`,
// `sigreturn`) is never a new thread"
// PLAN 02 §5.3: "A thread first seen at a return to user with no matching entry (exec, clone, a
// reused stack) is recorded with its full register file."
// PLAN 03 §T4: "appearing live on two vCPUs at once; a CPU model with no per-thread pointer
// register"
Thread &resumed(Vcpu &self, uint64_t sp)
{
    Thread *link = self.span->link;
    const Thread *entered = self.span->unseen;

    if (link != nullptr && link->space == self.ctx.space) {
        // PLAN 03 §T4: "If `t != ctx.thread` and no `TP_WRITE` was seen since the entry: alert"
        if (entered != nullptr && entered != link) {
            raise_alert(Alert::RESUME_WITHOUT_SWITCH);
        }
        return *link;
    }
    if (link != nullptr) {
        link->live = false;
        forget_entry(*link);
        return new_thread(self.ctx.space);
    }
    Thread *t = entered_at(self, sp);

    if (t != nullptr && t->live) {
        raise_alert(Alert::THREAD_ON_TWO_VCPUS);
        t = nullptr;
    }
    // PLAN 03 §T4: "If the vCPU's previous thread still has an `entry_sp` and no switch was
    // seen: alert."
    if (entered != nullptr && entered != t && (t != nullptr || entered->entry_sp)) {
        raise_alert(Alert::RESUME_WITHOUT_SWITCH);
    }
    return t != nullptr ? *t : new_thread(self.ctx.space);
}

// The thread a return to user resumes with no switch seen: the vCPU's own, wherever the kernel
// moved its stack.  Where another entered the kernel at the stack pointer, or the address space
// is another program's, a switch went unseen, the alert's: the vCPU's thread is still inside
// the kernel and keeps its levels, and the one that resumes ran there under its name, so its
// whole file states it.  On a vCPU whose CPU model has no per-thread pointer register most
// switches go unseen, and what resumes at a stack pointer no thread entered at is a thread of
// its own.
// PLAN 03 §T4: "If `t != ctx.thread` and no `TP_WRITE` was seen since the entry: alert"
// PLAN 02 §5.2: "Splitting one thread in two is the lesser error; two live threads under one id
// is never acceptable."
Thread &resumed_unseen(Vcpu &self, const Event *e)
{
    Thread &was = *self.ctx.thread;
    Thread *t = entered_at(self, e->user_sp);
    const bool elsewhere = t != nullptr && t != &was && t->live;

    if (t == &was ||
        (t == nullptr && was.space == self.ctx.space && self.ctx.thread_pointer)) {
        return was;
    }
    was.live = false;
    if (elsewhere) {
        raise_alert(Alert::THREAD_ON_TWO_VCPUS);
    }
    // PLAN 03 §T4: "If the vCPU's previous thread still has an `entry_sp` and no switch was
    // seen: alert."
    if (was.entry_sp) {
        raise_alert(Alert::RESUME_WITHOUT_SWITCH);
    }
    if (t == nullptr || elsewhere) {
        return *mint_thread(self.ctx.space, event_file(e));
    }
    if (self.ctx.gated) {
        emit::regfile(*t, event_file(e), 0);
        t->stated = tracer().opened;
    }
    t->exclusion.reset();
    return *t;
}

// The thread that resumes is out of every level it entered: at depth 0, and a handler excluded
// from it ends at this return, whose saved context was its own.  It is inside the kernel no
// more, with no work open there, and neither is where it entered it.
// PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it"
// PLAN 03 §T4: "If found: `t.entry_sp = none`; remove `by_entry[key]`."
void return_to_user(unsigned int vcpu, const Event *e)
{
    Vcpu &self = vcpu_of(vcpu);
    const Thread *was = self.ctx.thread;
    Thread *t = self.span ? &resumed(self, e->user_sp) : &resumed_unseen(self, e);

    forget_entry(*t);
    if (self.span) {
        hand_on(*self.span, *t);
        resolve(self, *t);
    } else if (t->exclusion) {
        leave_exclusion(self, *t, event_file(e));
    } else if (t == was && t->depth == 0) {
        count(&Counters::returns_without_level);
    }
    t->depth = 0;
    self.ctx.calls = Calls{};
    t->live = true;
    self.ctx.thread = t;
}

// EXC_ENTER and INT_ENTER: the thread enters a level, at whatever stack pointer it entered from
// user.  The delivery takes execution out of the block it is in, which is left there, before
// the level is entered: the cut is of the execution that was delivered to.  Kernel work an
// exception takes leaves the place it was at open, and the calls it had left are kept with the
// place (`ThreadTable::interrupted`); the handler has left no call yet.  A
// level entered inside an excluded handler is the handler's; a handler the options exclude
// starts its exclusion; any other is traced one level deeper, after the registers the delivery
// changed.
// PLAN 03 §T4: "`EXC_ENTER`: seal `open` as CUT if it is open and `e.kind == REEXEC`"
// PLAN 03 §T4: "`INT_ENTER`: seal `open` as CUT; `cuts[thread][departure_pc] = (template,
// last)`."
// PLAN 03 §T4: "If `ctx.priv == PRIV_USER` (entered from user): `t.entry_sp = e.user_sp;
// by_entry[(ctx.space, e.user_sp)] = t`."
// PLAN 04 §3.5: "`EXC_ENTER` with `faults=0` and `INT_ENTER` with `interrupts=0` set
// `Exclusion`."
// PLAN 03 §T4: "`interrupts=1`: `t.depth++`, handler entries traced under `t`."
void enter(unsigned int vcpu, const Event *e)
{
    const Options &options = tracer().options;
    Vcpu &self = vcpu_of(vcpu);
    Thread &t = *self.ctx.thread;
    const bool excluded = e->type == EVENT_INT_ENTER
                              ? !options.interrupts
                              : !options.faults && e->exc_kind == RAISE_REEXEC;

    leave_block(vcpu);
    self.ctx.priv = e->stamp.priv;
    if (e->has_user_sp) {
        t.entry_sp = e->user_sp;
        tracer().threads.by_entry[EntryKey{ self.ctx.space, e->user_sp }] = &t;
    } else {
        const Place place{ e->pc, held_at(e, REG_SP) };

        leave_open(self, place);
        tracer().threads.interrupted[place] = std::exchange(self.ctx.calls, Calls{});
    }
    if (t.exclusion) {
        t.exclusion->levels++;
    } else if (excluded) {
        t.exclusion = Exclusion{ e->pc, 1, event_file(e), {} };
        count(&Counters::excluded_handlers);
    } else {
        t.depth++;
        if (self.ctx.gated) {
            state_file(self, t, register_rows(e->changed, e->changed_values, e->n_changed), 0);
        }
    }
}

// The kernel switched threads here.  What ran before is the thread's that ran it, and no
// vCPU's from here: that thread waits where it has kernel work open.  A span already pending
// reached no return to user, and its thread is the one switched out (`switched_out`).  The work
// after the switch is held in a new span, which begins with the registers `regs`.  Returns the
// thread switched out.
// PLAN 03 §T4: "if a `PendingSpan` is already present, its entries become a new thread (**mint
// thread** below) and are emitted"
Thread &switch_out(unsigned int vcpu, const RegFile &regs)
{
    Vcpu &self = vcpu_of(vcpu);

    seal(vcpu, SealHow::CUT);
    Thread &out = self.span ? switched_out(self) : *self.ctx.thread;

    out.live = false;
    start_span(self, regs);
    return out;
}

// The vCPU's kernel work went back to a place thread `t` had left open, with the registers
// `regs`: it is that thread's, from the last switch, or from here where the work was another
// thread's: a switch no write of the per-thread pointer register showed.  A span the kernel
// began a thread in was that thread's where its work has left a call, as a thread switched out
// has, and it is switched out here; with none left its work was the switch's own, a return used
// as a jump in it.  The thread that entered the kernel is kept across a switch no write showed.
// The work is `t`'s from here, and has left no call of its own.
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
void go_on(unsigned int vcpu, Thread &t, const RegFile &regs)
{
    Vcpu &self = vcpu_of(vcpu);
    const bool begun = self.span && self.span->born && self.ctx.calls.outer;

    if (!self.span || self.span->link != nullptr || begun) {
        const Thread *entered = self.span ? self.span->unseen : self.ctx.thread;

        switch_out(vcpu, regs);
        self.span->unseen = entered;
    }
    hand_on(*self.span, t);
    self.span->link = &t;
    self.ctx.calls = Calls{};
    t.live = true;
}

// The vCPU's kernel work went back to a place no call left, with the registers `regs`, while
// the thread it was waits inside the kernel (`left_by_none`): the kernel begins a thread there,
// and switched to it where no write of the per-thread pointer register showed it.  The work
// from here is held in a span as after any switch, off the stack the vCPU's work was on.
// PLAN 02 §5.2: "the work after it belongs to the thread the next return to user resumes.
// Kernel work that reaches no return to user is a thread of its own."
void begin(unsigned int vcpu, const RegFile &regs)
{
    Vcpu &self = vcpu_of(vcpu);
    const Thread *entered = self.span ? self.span->unseen : self.ctx.thread;

    switch_out(vcpu, regs);
    self.span->moved = true;
    self.span->born = true;
    self.span->unseen = entered;
}

// EXC_RETURN: the thread leaves a level, after the thread that had the place open goes on
// where the return is to kernel work.  Inside an excluded handler the level is the handler's,
// and the last of them ends the exclusion.  A span's thread counts its levels from the span's
// start, so its returns go below it: each that goes lower than any before is a crossing, kept
// with the registers it left.  A return at user privilege resumes a thread.
// With no span pending the saved context it consumes is that thread's, which its stack pointer
// names and the vCPU's thread need not be: no level is counted before the thread is named.
// PLAN 03 §T4: "`EXC_RETURN`: `t = ctx.thread`; if `t.depth > 0` `t.depth--` else count
// "return with no open level" (02 §3.3)."
// PLAN 03 §T4: "If `ctx.priv == PRIV_USER`: **return to user** (below) with `e.user_sp`,
// `e.target_pc`."
// PLAN 02 §5.2: "The return to user at stack pointer S resumes the thread that most recently
// entered the kernel at S."
void exc_return(unsigned int vcpu, const Event *e)
{
    Vcpu &self = vcpu_of(vcpu);

    self.ctx.priv = e->stamp.priv;
    if (e->stamp.priv == PRIV_USER && !self.span) {
        return_to_user(vcpu, e);
        return;
    }
    if (e->stamp.priv != PRIV_USER) {
        // No thread begins at an exception's return (`left_by_none`): what goes on is one's,
        // with the calls it had left when the exception took it.
        const Place to{ e->pc, held_at(e, REG_SP) };
        const std::optional<Thread *> left = goes_back(self, to, e);

        if (left) {
            go_on(vcpu, **left, event_file(e));
        }
        self.ctx.calls = interrupted_at(to);
    }
    Thread &t = *self.ctx.thread;

    if (t.exclusion) {
        if (--t.exclusion->levels == 0) {
            leave_exclusion(self, t, event_file(e));
        }
    } else if (provisional(self, t)) {
        t.depth--;
        if (static_cast<int32_t>(t.depth) < self.span->lowest) {
            self.span->lowest = static_cast<int32_t>(t.depth);
            self.span->records.push_back(SpanRecord{ std::nullopt, event_file(e), 0, true });
        }
    } else if (t.depth > 0) {
        t.depth--;
    } else {
        count(&Counters::returns_without_level);
    }
    if (e->stamp.priv == PRIV_USER) {
        return_to_user(vcpu, e);
    }
}

// AS_CHANGE: the context is in another address space, and the gate is read again there, with
// the Tracer's lock let go for the reads.  The change is recorded where it happens: the open
// entry ends there, and the block goes on in an entry of the new space; where the context turns
// ungated the block departs into an untraced span.
// PLAN 03 §T4: "`AS_CHANGE`: `ctx.space = index of new_root in SpaceTable.spaces` (appended if
// new); `was = gated`; `refresh(vcpu)`; if `was && !gated`: seal `open` as CUT"
// PLAN 02 §5.4: "A change is recorded where it happens, so a consumer re-establishes its TLB
// model there"
// A context a latch change will gate stays ungated until the vCPU's next block, where the tick
// makes the refresh owed: the change of space may lie in START's own block.
// PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its start,
// so a window's first entry is a whole block (§8.5)."
void as_change(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Event *e)
{
    Vcpu &self = vcpu_of(vcpu);
    Context &ctx = self.ctx;
    const uint32_t space = ctx.space;
    const bool was = ctx.gated;

    ctx.space = space_index(e->value);
    hold.unlock();
    refresh(vcpu);
    ctx.gated = ctx.gated && (was || !self.refresh_owed);
    hold.lock();
    if (ctx.space != space || (was && !ctx.gated)) {
        seal(vcpu, SealHow::CUT);
    }
}

} // namespace

// PLAN 02 §3.4: "Each is recorded as a register-file update of every register the OS changed,
// plus the redirect to its target."
// A register wider than a value can be has its low bytes in its row, as many as a value holds.
// PLAN 01 §3.10: "64-byte (512-bit) value/register-snapshot width"
RegFile register_rows(const ::RegRef *regs, const uint8_t (*values)[QEMU_PLUGIN_VALUE_MAX],
                      unsigned int n)
{
    RegFile rows;

    rows.reserve(n);
    for (unsigned int i = 0; i < n; i++) {
        const ::RegRef &stated = regs[i];
        RegValue held;

        held.reg = RegRef{ static_cast<uint8_t>(reg_map().generic(stated)), stated.width,
                           stated.width };
        held.value.len = static_cast<uint8_t>(std::min<unsigned>(stated.width,
                                                                  QEMU_PLUGIN_VALUE_MAX));
        std::memcpy(held.value.bytes, values[i], held.value.len);
        rows.push_back(held);
    }
    return rows;
}

// PLAN 03 §T4: "`ctx.space = index of new_root in SpaceTable.spaces` (appended if new)"
uint32_t space_index(uint64_t root)
{
    std::vector<uint64_t> &spaces = tracer().spaces.spaces;
    auto known = std::find(spaces.begin(), spaces.end(), root);

    if (known == spaces.end()) {
        spaces.push_back(root);
        return static_cast<uint32_t>(spaces.size() - 1);
    }
    return static_cast<uint32_t>(known - spaces.begin());
}

// The registers are the vCPU's own and are read before the lock is taken.
// PLAN 03 §T4: "It is called at every `AS_CHANGE`, at vCPU start, and at the vCPU's next tick
// after a latch change"
void start_context(unsigned int vcpu)
{
    Tracer &state = tracer();
    Context &ctx = vcpu_of(vcpu).ctx;
    const char *reason = nullptr;
    uint64_t root = 0;
    RegFile regs = register_file();

    qemu_plugin_addr_space_root(vcpu, &root, &reason);
    if (state.system) {
        ctx.stack_pointer = declared_register(REG_SP);
        ctx.thread_pointer = declared_register(reg_map().thread_pointer());
        ctx.read = g_byte_array_new();
        assert(ctx.stack_pointer != nullptr);
    }
    {
        std::lock_guard<std::mutex> hold(state.lock);

        ctx.space = space_index(root);
        if (state.system) {
            ctx.priv = qemu_plugin_priv_level(vcpu);
            // The segments open now have the alert here; one opened later, at its open.
            // PLAN 03 §T4: "appearing live on two vCPUs at once; a CPU model with no
            // per-thread pointer register."
            if (ctx.thread_pointer == nullptr) {
                raise_alert(Alert::NO_THREAD_POINTER);
            }
            start_span(vcpu_of(vcpu), regs);
        } else if (state.threads.threads.empty()) {
            // The process's first thread, which no clone makes; every other one is its
            // THREAD_CREATE's, ahead of its first instruction.
            // PLAN 03 §T4: "`THREAD_CREATE` (user mode): new `Thread` for the handle"
            ctx.thread = mint_thread(ctx.space, regs);
        }
    }
    refresh(vcpu);
}

// A block left between a branch and its delay slot is left at the branch, as anywhere.  The
// span's thread is the one a switch would find it to be.  A span with no entry is no event and
// makes no thread.
// PLAN 02 §0: "Whatever takes execution away mid-block (a fault, an interrupt, an address-space
// change, a close with no boundary coming, a wrong-path fetch fault) ends the entry there."
void end_work(unsigned int vcpu)
{
    Vcpu &self = vcpu_of(vcpu);

    self.build.thread_ends = true;
    leave_block(vcpu);
    if (!self.span) {
        return;
    }
    std::vector<SpanRecord> &records = self.span->records;
    auto last = std::find_if(records.rbegin(), records.rend(),
                             [](const SpanRecord &record) { return record.entry.has_value(); });

    if (last != records.rend()) {
        last->entry->thread_end = true;
        self.ctx.thread = &switched_out(self);
    }
}

// A read that fails, where nothing is mapped at the address, is no START there.
bool maps_start(uint64_t vaddr)
{
    const CstMarkerSeq &start = tracer().markers[0];
    GByteArray *read = g_byte_array_new();
    bool same = qemu_plugin_read_memory_vaddr(vaddr, read, start.len) &&
                read->len == start.len && std::memcmp(read->data, start.bytes, start.len) == 0;

    g_byte_array_free(read, TRUE);
    return same;
}

// The latched addresses are copied under the Tracer's lock and read outside it.  A user-mode
// debug read takes the emulator's lock on the guest's map, which a translation holds while it
// calls T2, and T2 takes the Tracer's lock: a read made under it waits on a translation that
// waits on it.  A latch that changes after the copy owes this vCPU another refresh.
// PLAN 03 §4: "guarded by one lock held for the duration of a mutation, never across a session"
bool content_gate()
{
    Tracer &state = tracer();
    std::vector<uint64_t> latched;

    {
        std::lock_guard<std::mutex> hold(state.lock);
        latched.assign(state.latches.vaddrs.begin(), state.latches.vaddrs.end());
    }
    return state.latches.policy == Policy::TRACE_ALL
               ? !latched.empty()
               : std::any_of(latched.begin(), latched.end(), maps_start);
}

// With no marker window there is nothing to gate on: every context of the run is the traced
// program's.  A marker window gates by content.
// PLAN 02 §8.4: "In a user-mode window that is not a marker window, the marker bytes are
// ordinary instructions"
void refresh(unsigned int vcpu)
{
    Tracer &state = tracer();
    Context &ctx = vcpu_of(vcpu).ctx;

    ctx.gated = !marker_window(state.options) || content_gate();
    // What the thread runs ungated changes its registers where no traced instruction shows it,
    // so every open segment is owed its file again once it is gated.
    // PLAN 02 §9.4: "wherever its registers change with no instruction to show it"
    if (!ctx.gated && ctx.thread != nullptr) {
        std::lock_guard<std::mutex> hold(state.lock);
        ctx.thread->stated = 0;
    }
}

// PLAN 04 §3.5: "the per-type arms of 03 T4.apply, in that order, each one block of code"
// Each system-mode arm is a function above; INT_RETURN has none.  The level an interrupt
// entered is left at the exception return that consumes it, as any level is: the instrument's
// INT_RETURN, made where the departed context runs again, follows that return.
// PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it"
void apply(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Event *e)
{
    Vcpu &self = vcpu_of(vcpu);

    switch (e->type) {
    case EVENT_EXC_ENTER:
    case EVENT_INT_ENTER:
        enter(vcpu, e);
        break;
    case EVENT_EXC_RETURN:
        exc_return(vcpu, e);
        break;
    case EVENT_AS_CHANGE:
        as_change(hold, vcpu, e);
        break;
    case EVENT_TP_WRITE:
        // The value written says that a switch is here, and names no thread.
        // PLAN 02 §5.2: "Where the kernel writes the per-thread pointer register to a different
        // value, a switch happened there"
        // PLAN 02 §5.2: "The per-thread pointer register only locates a switch; it never names
        // a thread."
        {
            Thread &out = switch_out(vcpu, event_file(e));

            self.span->out = &out;
            self.span->under = e->old_value;
        }
        break;
    case EVENT_THREAD_CREATE:
        // PLAN 03 §T4: "its full register file goes to T9 before its first entry"
        // One that starts ungated is owed its file again, as refresh() leaves it.
        self.ctx.thread = mint_thread(self.ctx.space, event_file(e));
        self.ctx.thread->stated = self.ctx.gated ? self.ctx.thread->stated : 0;
        break;
    case EVENT_THREAD_EXIT:
        // The event is drained in the delivery of the call the thread ends with, which seals
        // its block.
        // PLAN 03 §T4: "`THREAD_EXIT`: the thread's current entry seals with `thread_end`."
        self.build.thread_ends = true;
        break;
    case EVENT_SIGNAL:
        // A signal taken between a branch and its delay slot returns to the branch.
        // PLAN 02 §2: "fault in a slot re-executes the branch: neither retires, and the
        // entry's range"
        branch_restarts(self.build);
        [[fallthrough]];
    case EVENT_SIGRETURN:
        // Execution left the block the thread was in, if it was in one: its entry ends there,
        // ahead of the registers the OS changed.
        // PLAN 03 §T4: "the changed registers go to T9 as a register-file update; the next
        // `after` at `target_pc` is a continuation if `cuts` has it, else a block start"
        seal(vcpu, SealHow::CUT);
        emit::regfile(*self.ctx.thread,
                      register_rows(e->changed, e->changed_values, e->n_changed), 0);
        break;
    default:
        break;
    }
}

// The registers are read with the lock let go, as every read of the vCPU's own is.  The thread
// whose place it was waits on no vCPU meanwhile.
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
void went(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn &branch,
          uint64_t next, uint64_t target)
{
    Vcpu &self = vcpu_of(vcpu);

    if (self.ctx.priv == PRIV_USER || (branch.flags & (FLAG_CALL | FLAG_RETURN)) == 0) {
        return;
    }
    const uint64_t sp = held_now(self.ctx, self.ctx.stack_pointer);

    if (!hold.owns_lock()) {
        hold.lock();
    }
    const std::optional<Thread *> left =
        branch.flags & FLAG_RETURN ? goes_back(self, Place{ target, sp }, nullptr) : std::nullopt;

    if (left) {
        hold.unlock();
        const RegFile regs = register_file_at(target);
        hold.lock();
        if (*left != nullptr) {
            go_on(vcpu, **left, regs);
        } else {
            begin(vcpu, regs);
        }
    }
    if (branch.flags & FLAG_CALL) {
        tracer().threads.called.insert(next);
        call_from(self, Place{ next, returns_at(branch, sp) });
    }
}

// PLAN 04 §3.5: "`mint_thread(vcpu, space) → Thread*`: `next_id++`; `qemu_plugin_get_registers` /
// `qemu_plugin_read_register` over the declared regfile → `emit::regfile(thread, full)`."
// The registers are the caller's to give: a system-mode thread's first instant is an event's,
// applied after it, so they are the event's file and not the vCPU's registers as they stand.
Thread *mint_thread(uint32_t space, const RegFile &regs)
{
    Thread &thread = new_thread(space);

    emit::regfile(thread, regs, 0);
    thread.stated = tracer().opened;
    return &thread;
}

// The registers are the calling vCPU's own and are read before the lock is taken; the file
// then enters the segments that lack it under one hold.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
void state_regfile(unsigned int vcpu, uint64_t pc)
{
    Tracer &state = tracer();
    const RegFile regs = register_file_at(pc);
    std::lock_guard<std::mutex> hold(state.lock);
    Vcpu &self = vcpu_of(vcpu);
    Thread &thread = *self.ctx.thread;

    state_file(self, thread, regs, thread.stated);
    thread.stated = state.opened;
}

} // namespace champsim_tracer
