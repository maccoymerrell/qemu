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
// that entered; what goes on from a place a thread left, in the kernel or at a return to user,
// is that thread's, and what goes on from a place none left is a thread the kernel begins, so
// the thread is known at every instant; and a handler the options leave out is excluded from
// its thread.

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

// The stack pointer the delivery of `e` itself left, where the delivery moved it: the hardware
// put the handler on a stack of its choosing (x86 from the task-state segment, AArch64 on the
// level's own stack pointer).  None where the architecture leaves the register as the
// interrupted work held it.
// PLAN 02 §9.4: "wherever its registers change with no instruction to show it (§3.4, §4)"
std::optional<uint64_t> delivered_at(const Event *e)
{
    for (unsigned int i = 0; i < e->n_changed; i++) {
        if (reg_map().generic(e->changed[i]) == REG_SP) {
            uint64_t sp = 0;

            std::memcpy(&sp, e->changed_values[i],
                        std::min<size_t>(e->changed[i].width, sizeof(sp)));
            return sp;
        }
    }
    return std::nullopt;
}

// How far call or return `branch` moves the stack pointer: a call that stores its return
// address moves it down by the address, and the return moves it back.  A call that left the
// stack pointer at `sp` is returned from at `sp` and this more; a return that left it at `sp`
// read its address this much below.
uint64_t stored_address(const Insn &branch)
{
    return branch.sp_dst >= 0 ? branch.dst[branch.sp_dst].width : 0;
}

// The kernel work at place `to` an exception took there, where an exception returns to `to`: its
// last call's place and its block are that work's again, whichever exception's return brings it
// back, and are kept no more.  A return to a place no exception left (a fixup) goes on as work
// that has left no call and is in no block.
// PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a fixup, a
// signal, another task) still ends its level"
Interrupted interrupted_at(const Place &to)
{
    auto kept = tracer().threads.interrupted.extract(to);

    return kept ? kept.mapped() : Interrupted{};
}

// Whether thread `t`, which was left where the vCPU's work goes on, is another vCPU's still:
// the alert's.  One of the two is not that thread; it stays the vCPU's that holds it, and what
// goes on here goes on as the thread it was.
// PLAN 03 §T4: "appearing live on two vCPUs at once; a CPU model with no per-thread pointer
// register"
// PLAN 02 §5.2: "the tracer **alerts loudly** at the condition, continues, and counts it"
bool elsewhere(const Thread &t)
{
    if (t.live) {
        raise_alert(Alert::THREAD_ON_TWO_VCPUS);
    }
    return t.live;
}

// Whether a return made from a frame at `frame` is made from one that stood on its stack before
// the vCPU's work came there: a load brought the work to a stack no thread was known to rest
// on (`Context::arrived`), and the frame is at or above where it arrived.  What the work has
// put on that stack itself is below.
// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
bool stood_before(const Context &ctx, std::optional<uint64_t> frame)
{
    return ctx.arrived && frame && *frame >= *ctx.arrived;
}

// Whether the kernel begins a thread where return `by` goes to `to`: it is made from a frame
// that stood on the stack before the work came there (`stood_before`), to an address none of
// the kernel's calls left.  The kernel runs a thread for the first time so, from a frame it
// made for it; the thread the work was rests where the load left it.  Work on a stack that is
// no thread's returns from the frames it made there, and a return at the stack pointer the
// work's last call left is that call's own, the address written over by the callee.  The
// caller holds the Tracer's lock.
// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
// PLAN 02 §5.3: "A thread first seen at a return to user with no matching entry (exec, clone, a
// reused stack) is recorded with its full register file."
bool begins(Vcpu &self, const Insn &by, const Place &to)
{
    const std::optional<Place> last = std::exchange(self.ctx.last, std::nullopt);
    const bool own = last && last->sp == to.sp;

    return stood_before(self.ctx, to.sp - stored_address(by)) && !own &&
           tracer().threads.called.count(to.pc) == 0;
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
        emit::update(t, changed_rows(t.exclusion->departure, regs));
        emit::regfile(t, regs, t.stated, self.joined);
        t.stated = self.joined;
    }
    t.exclusion.reset();
}

// The block thread `t`'s program was cut in at `place`, which the return there takes up, last
// cut first; none where it was cut in none there.
// PLAN 03 §T3: "if `cuts[ctx.thread]` has `template.insns[i].pc` → `open = Entry{template,
// first = i, last = i}` (a **continuation**), remove the cut"
std::optional<Cut> take_cut(Thread &t, const Place &place)
{
    auto at = t.cuts.find(place);

    if (at == t.cuts.end()) {
        return std::nullopt;
    }
    const Cut cut = at->second.back();

    at->second.pop_back();
    if (at->second.empty()) {
        t.cuts.erase(at);
    }
    return cut;
}

// Thread `t` leaves a level at an exception's return: the handler's where one is excluded from
// it, and its own otherwise.  Returns whether the level was the excluded handler's last, which
// the thread is then to leave (leave_exclusion).
// PLAN 02 §3.3: "Depth is per thread and follows the architecture's saved return contexts: a
// level is entered where one is saved and left at the return that consumes it."
// PLAN 03 §T4: "`EXC_RETURN`: `t = ctx.thread`; if `t.depth > 0` `t.depth--` else count
// "return with no open level" (02 §3.3)."
bool leave_level(Thread &t)
{
    if (t.exclusion) {
        return --t.exclusion->levels == 0;
    }
    if (t.depth > 0) {
        t.depth--;
    } else {
        count(&Counters::returns_without_level);
    }
    return false;
}

// Thread `t` rests nowhere: a load took its work up where it rested, its work is back on the
// stack it was left on, or it goes on in user, where no thread rests inside the kernel.  The
// caller holds the Tracer's lock.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
void rests_no_more(Thread &t)
{
    auto &rested = tracer().threads.rested;

    if (t.rests) {
        auto at = rested.find(*t.rests);

        if (at != rested.end() && at->second == &t) {
            rested.erase(at);
        }
    }
    t.rests.reset();
}

// A load took the stack pointer from `was`, where thread `t`'s work was, known to stand as high
// as `stood` on that stack: the thread rests there, and nowhere else.  A stack the work was on
// before, which nothing showed it back from, is one it left for good or one it came back from
// by no load; and a thread left at this very stack pointer before rests there no more, since
// the stack is this one's now.  The caller holds the Tracer's lock.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
void rests_at(Thread &t, uint64_t was, std::optional<uint64_t> stood)
{
    rests_no_more(t);
    Thread *&there = tracer().threads.rested[was];

    if (there != nullptr) {
        there->rests.reset();
    }
    there = &t;
    t.rests = was;
    t.stood = stood;
}

// The thread that goes on where the vCPU's kernel work loads the stack pointer to `now`: the
// one a load left there, where it is not the vCPU's own; none where no thread rests there, or
// the one that does is another vCPU's still.  The caller holds the Tracer's lock.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
// PLAN 02 §5.2: "the tracer **alerts loudly** at the condition, continues, and counts it"
Thread *rests_there(const Vcpu &self, uint64_t now)
{
    const auto &rested = tracer().threads.rested;
    auto at = rested.find(now);
    Thread *t = at != rested.end() ? at->second : nullptr;

    return t != nullptr && t != self.ctx.thread && !elsewhere(*t) ? t : nullptr;
}

// The vCPU's work from here is thread `to`'s, or with none that of a thread the kernel begins
// here.  The thread it was is no vCPU's from here, and the one that goes on rests nowhere: it
// is on its stack, where the work has left no call yet, in a level the vCPU did not see it
// enter (`Context::entered`).  A thread the kernel begins is one level deep, in the level the
// kernel made for it, which its first return to user leaves.
// Returns the thread.  The caller holds the Tracer's lock.
// PLAN 03 §T4: "**mint thread**: `t = Thread{ id = next_id++, space }`"
// PLAN 02 §5.2: "A thread keeps its id across CPU migration `[01 §3.6]`."
// PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it"
Thread &change_thread(unsigned int vcpu, Thread *to)
{
    Vcpu &self = vcpu_of(vcpu);
    Thread &was = *self.ctx.thread;
    Thread &t = to != nullptr ? *to : new_thread(self.ctx.space);

    seal(vcpu, SealHow::CUT);
    was.live = false;
    t.live = true;
    rests_no_more(t);
    if (to == nullptr) {
        t.depth = 1;
    }
    self.ctx.thread = &t;
    self.ctx.last.reset();
    self.ctx.arrived.reset();
    self.ctx.entered.reset();
    return t;
}

// Thread `t`, which the vCPU's work has just become, has every register as `regs`: what the
// kernel did with its registers ran under another thread's name, so its whole file states it,
// in every open segment.  Under an ungated context, or inside a handler excluded from the
// thread, the file is owed until the thread is traced.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
// wherever its registers change with no instruction to show it"
void state_whole(Vcpu &self, Thread &t, const RegFile &regs)
{
    t.stated = 0;
    if (self.ctx.gated && !t.exclusion) {
        emit::regfile(t, regs, 0, self.joined);
        t.stated = self.joined;
    }
}

// Thread `t`, which the vCPU's kernel work has just become, is stated whole as its registers
// stand at `pc`, the instruction its work goes on from.  The read is the vCPU's own, made in a
// gated context with the Tracer's lock let go.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
// wherever its registers change with no instruction to show it"
void state_from(std::unique_lock<std::mutex> &hold, Vcpu &self, Thread &t, uint64_t pc)
{
    RegFile regs;

    if (self.ctx.gated) {
        hold.unlock();
        regs = register_file_at(pc);
        hold.lock();
    }
    state_whole(self, t, regs);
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

// The thread a return to user at stack pointer `sp` goes on in, where it is not the vCPU's:
// that thread, or none where it is a thread not met before.  The vCPU's own goes on wherever
// the kernel moved its stack, its first return to user included, whatever tables the kernel
// ran it under before.  Another does where
//  - another thread entered the kernel at the stack pointer, and neither rests inside the
//    kernel (`Thread::rests`) nor is another vCPU's still: the kernel took up that thread's
//    saved context from here;
//  - the vCPU's own did not enter there, and the return is made from a frame that stood on its
//    stack before the work came (`made`): the kernel runs a thread for the first time from a
//    frame it made for it, or, doing every thread's work on one stack, goes out to a program
//    by loading the stack pointer it kept for it elsewhere;
//  - the thread that entered there is another vCPU's still, and the vCPU's is inside the kernel
//    from an entry at another stack pointer: the context the kernel took up is neither's;
//  - the program the vCPU's thread entered from ran in another address space: the kernel began
//    a program in place of it, a thread of its own.
// PLAN 02 §5.2: "The return to user at stack pointer S resumes the thread that most recently
// entered the kernel at S."
// PLAN 02 §5.2: "A stack-pointer change the kernel makes (a signal frame, `sigaltstack`,
// `sigreturn`) is never a new thread"
// PLAN 02 §5.3: "A thread first seen at a return to user with no matching entry (exec, clone, a
// reused stack) is recorded with its full register file."
std::optional<Thread *> resumed(const Vcpu &self, uint64_t sp, bool made)
{
    const auto &by_entry = tracer().threads.by_entry;
    const Thread &was = *self.ctx.thread;
    auto at = by_entry.find(EntryKey{ self.ctx.space, sp });
    Thread *t = at != by_entry.end() ? at->second : nullptr;
    const bool other = t != nullptr && t != &was;
    const bool held = other && elsewhere(*t);

    if (other && !held && !t->rests) {
        return t;
    }
    if (made && t != &was) {
        return std::optional<Thread *>(nullptr);
    }
    if (!was.entry_sp) {
        return std::nullopt;
    }
    const bool met = (held && *was.entry_sp != sp) || was.space != self.ctx.space;

    return met ? std::optional<Thread *>(nullptr) : std::nullopt;
}

// A return to user at `sp` consumes the record of the entry the thread made there.  Where the
// kernel moved the thread's stack in between, for a signal's frame, the return is made at another
// stack pointer and the record stays: the return the handler asks for is made at the first, and
// finds its thread by it.  A thread whose record at `sp` was consumed has no entry on record
// any more, and neither has one that changed its address space: its entries were the old one's.
// PLAN 03 §T4: "If found: `t.entry_sp = none`; remove `by_entry[key]`."
void returned_at(const Vcpu &self, Thread &t, uint64_t sp)
{
    auto &by_entry = tracer().threads.by_entry;
    auto at = by_entry.find(EntryKey{ self.ctx.space, sp });
    const bool own = at != by_entry.end() && at->second == &t;

    if (own) {
        by_entry.erase(at);
    }
    if (own || t.space != self.ctx.space) {
        forget_entry(t);
    } else {
        t.entry_sp.reset();
    }
}

// A return to user at the stack pointer `e->user_sp`, in the vCPU's address space, made from
// the frame at `frame`.  A kernel that left its stack by loading the very stack pointer the
// program goes on at (`loaded`) does every thread's work on that stack, and a return made from
// a frame that stood on its stack before the work came there (`stood_before`) takes up what
// the kernel kept there for a thread: either way the load showed a switch (`made`).  Where the
// thread that goes on is not the vCPU's (`resumed`) and no load showed it, nothing inside the
// kernel did: the alert's, where the context was the traced program's as the first entered or
// is as the other goes on.  The thread the vCPU's work was rests where a load left it while
// another goes on, on the stack that is its own; it rests nowhere where it goes on itself, in
// user, or the stack it was left on is every thread's.
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
// The thread that goes on is out of every level it entered: at depth 0, and a handler excluded
// from it ends at this return, whose saved context was its own.  It has no kernel work open,
// and where its program was cut at the place it returns to, the block goes on there.
// PLAN 03 §T4: "a return resuming a different thread with no switch seen"
// PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it"
void return_to_user(unsigned int vcpu, const Event *e, std::optional<uint64_t> frame)
{
    Vcpu &self = vcpu_of(vcpu);
    const bool traced = std::exchange(self.ctx.entered_gated, false) || self.ctx.gated;
    const bool loaded = std::exchange(self.ctx.came, std::nullopt) == e->user_sp;
    const bool made = loaded || stood_before(self.ctx, frame);
    Thread &was = *self.ctx.thread;
    const std::optional<Thread *> other = resumed(self, e->user_sp, made);

    if (loaded || !other) {
        rests_no_more(was);
    }
    if (other) {
        if (traced && !made) {
            raise_alert(Alert::RESUME_WITHOUT_SWITCH);
        }
        state_whole(self, change_thread(vcpu, *other), event_file(e));
    } else if (!was.exclusion && was.depth == 0) {
        count(&Counters::returns_without_level);
    }
    Thread &t = *self.ctx.thread;

    returned_at(self, t, e->user_sp);
    if (t.exclusion) {
        leave_exclusion(self, t, event_file(e));
    }
    t.depth = 0;
    t.left.clear();
    t.space = self.ctx.space;
    self.ctx.last.reset();
    self.ctx.arrived.reset();
    resume_block(self.build, e->pc, take_cut(t, Place{ e->pc, e->user_sp }));
}

// EXC_ENTER and INT_ENTER: the thread enters a level, at whatever stack pointer it entered from
// user.  The delivery takes execution out of the block it is in, which is left there, before
// the level is entered, and the cut is kept by the place the return comes back to: the
// program's with its thread, the last departure's at that place alone, and the kernel's, with
// the thread and the place the work's last call left, by the place the exception leaves
// (`ThreadTable::interrupted`); the handler has left no call yet and loaded the stack pointer
// nowhere.  An entry from user is the record a return to user at that stack pointer finds its
// thread by.  The stack pointer the level is entered at is kept for the handler's loads of it
// (`Context::entered`), and that of kernel work for the return there (`Thread::left`).  The
// handler stands on its stack where the delivery left the stack pointer (`Context::stood`): on
// the stack the hardware chose, at the program's stack pointer where an entry from user moves
// none, and as high as the kernel work it interrupts was known to stand where that work's
// stack pointer is left as it was.  A level entered inside
// an excluded handler is the handler's; a handler the options exclude starts its exclusion; any
// other is traced one level deeper, after the registers the delivery changed.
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
    const std::optional<uint64_t> put = delivered_at(e);
    std::optional<Cut> cut = leave_block(vcpu);

    if (self.build.expect != e->pc) {
        cut.reset();
    }
    self.ctx.priv = e->stamp.priv;
    if (e->has_user_sp) {
        const Place place{ e->pc, e->user_sp };

        self.ctx.entered_gated = self.ctx.gated;
        t.space = self.ctx.space;
        t.entry_sp = e->user_sp;
        tracer().threads.by_entry[EntryKey{ t.space, e->user_sp }] = &t;
        t.cuts.erase(place);
        if (cut) {
            t.cuts[place].push_back(*cut);
        }
    } else {
        const Place place{ e->pc, held_at(e, REG_SP) };

        tracer().threads.interrupted[place] = Interrupted{
            &t, std::exchange(self.ctx.last, std::nullopt), cut, self.ctx.entered,
            std::exchange(self.ctx.arrived, std::nullopt), self.ctx.stood
        };
        t.left.push_back(place.sp);
    }
    self.ctx.entered = Entered{ e->has_user_sp ? e->user_sp : t.left.back(),
                                e->has_user_sp && put, 0 };
    if (put || e->has_user_sp) {
        self.ctx.stood = put ? *put : e->user_sp;
    }
    self.ctx.from.reset();
    self.ctx.came.reset();
    if (t.exclusion) {
        t.exclusion->levels++;
    } else if (excluded) {
        t.exclusion = Exclusion{ e->pc, 1, event_file(e) };
        count(&Counters::excluded_handlers);
    } else {
        t.depth++;
        if (self.ctx.gated) {
            emit::update(t, register_rows(e->changed, e->changed_values, e->n_changed));
        }
    }
}

// The most an exception return takes off the stack it is made on: the five words of an x86-64
// `iretq`.
constexpr uint64_t RETURN_FRAME = 5 * sizeof(uint64_t);

// How a return to kernel work goes on where it is made aside of every level: to a place no
// exception left (`again` holds no thread), at a stack pointer `sp` other than the one the
// thread's innermost level was left at.  A return to another place on the stack the level left
// (a fixup) is not aside, nor one made where the thread is in no level.
//  - OWN: the return took no more than its own frame off the stack it stood on (`ahead`, the
//    stack pointer ahead of the returning instruction).  It ends no level and is no other
//    thread's: a kernel returns to its own next instruction so to serialise the processor, and
//    firmware returns from a far call so.
//  - BEGINS: the return leaves the stack the work stood on (a stack pointer the hardware held
//    aside, replaced while the level was away; a frame that names another stack), or is made
//    from a frame that stood there before the work came (`stood_before`): it takes up a context
//    the handler made for a thread that has not run.
// PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it"
// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
enum class Aside { NO, OWN, BEGINS };

Aside returns_aside(const Context &ctx, const Interrupted &again, uint64_t sp,
                    std::optional<uint64_t> ahead, std::optional<uint64_t> frame)
{
    const Thread &t = *ctx.thread;

    if (again.thread != nullptr || t.left.empty() || t.left.back() == sp) {
        return Aside::NO;
    }
    const bool own = ahead && sp >= *ahead && sp - *ahead <= RETURN_FRAME;

    return own && !stood_before(ctx, frame) ? Aside::OWN : Aside::BEGINS;
}

// The thread a return to kernel work goes on in, where it is not the vCPU's: the thread whose
// work an exception left at that place (`again`), where it is another and no vCPU's still, or
// none where the kernel begins a thread there (`begins`).  A handler that swaps the saved
// contexts of two threads returns to the place the other was left at.
// PLAN 02 §5.2: "The return to user at stack pointer S resumes the thread that most recently
// entered the kernel at S."
// PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a fixup, a
// signal, another task) still ends its level"
std::optional<Thread *> returned_to(const Vcpu &self, const Interrupted &again, bool begins)
{
    const Thread &was = *self.ctx.thread;

    if (again.thread != nullptr) {
        return again.thread != &was && !elsewhere(*again.thread)
                   ? std::optional<Thread *>(again.thread)
                   : std::nullopt;
    }
    return begins ? std::optional<Thread *>(nullptr) : std::nullopt;
}

// EXC_RETURN: a return at user privilege is the thread's that goes on there (return_to_user),
// out of every level.  A return to kernel work goes back to the place the exception left: the
// thread whose work it was goes on there (`returned_to`), with the place its last call left,
// the level it was in, the stack a load had brought it to, how high it stood there and the
// block it was cut in, as the exception found them, and leaves a level; a thread the kernel
// begins there is in
// the level made for it, and a return that is the work's own (`returns_aside`) goes on as it
// was, in the level it was in.  Where the return is made at the stack pointer a load left the
// thread at, the work is back on the thread's stack, from one that is no thread's (firmware's).
// Inside an excluded handler the level is the handler's, and the last of them ends the
// exclusion.  Either return is made from the frame the stack pointer was taken up from last
// (`Context::from`), or stood at ahead of the returning instruction.
// PLAN 03 §T4: "`EXC_RETURN`: `t = ctx.thread`; if `t.depth > 0` `t.depth--` else count
// "return with no open level" (02 §3.3)."
// PLAN 03 §T4: "If `ctx.priv == PRIV_USER`: **return to user** (below) with `e.user_sp`,
// `e.target_pc`."
// PLAN 02 §4: "Its handler can preempt the task; other threads run; the task is resumed
// later, possibly on another CPU."
void exc_return(unsigned int vcpu, const Event *e)
{
    Vcpu &self = vcpu_of(vcpu);
    const std::optional<uint64_t> ahead = std::exchange(self.ctx.sp_before, std::nullopt);
    const std::optional<uint64_t> from = std::exchange(self.ctx.from, std::nullopt);

    self.ctx.priv = e->stamp.priv;
    if (e->stamp.priv == PRIV_USER) {
        self.ctx.entered.reset();
        return_to_user(vcpu, e, from ? from : ahead);
        return;
    }
    const Place to{ e->pc, held_at(e, REG_SP) };
    const Interrupted again = interrupted_at(to);
    const Aside aside = returns_aside(self.ctx, again, to.sp, ahead, from ? from : ahead);

    if (aside == Aside::OWN) {
        resume_block(self.build, to.pc, again.cut);
        return;
    }
    const std::optional<Thread *> other = returned_to(self, again, aside == Aside::BEGINS);

    if (other) {
        state_whole(self, change_thread(vcpu, *other), event_file(e));
    }
    Thread &t = *self.ctx.thread;

    self.ctx.entered = again.entered;
    self.ctx.arrived = again.arrived;
    self.ctx.stood = again.stood;
    if (t.rests == to.sp) {
        rests_no_more(t);
        self.ctx.arrived.reset();
    }
    self.ctx.last = again.last;
    resume_block(self.build, to.pc, again.cut);
    if (other && *other == nullptr) {
        return;
    }
    if (!t.left.empty()) {
        t.left.pop_back();
    }
    if (leave_level(t)) {
        leave_exclusion(self, t, event_file(e));
    }
}

// SIGNAL and SIGRETURN: execution left the block the thread was in, if it was in one, and its
// entry ends there, ahead of the registers the OS changed.  A signal's delivery keeps the cut
// for the `sigreturn` that goes back to it; a `sigreturn` takes up the one at its target.
// A delivery leaves its place anew: a cut an earlier delivery left there, whose handler went
// elsewhere by no `sigreturn`, is no block's to resume, and a `sigreturn` to the place a thread
// was taken from between two blocks begins a block.  The update is a traced thread's, in the
// segments that hold its file.
// PLAN 03 §T4: "the changed registers go to T9 as a register-file update; the next `after` at
// `target_pc` is a continuation if `cuts` has it, else a block start"
// PLAN 02 §3.4: "A `sigreturn` to the PC where an entry was cut continues that block."
void os_transfer(unsigned int vcpu, const Event *e)
{
    Vcpu &self = vcpu_of(vcpu);
    Thread &t = *self.ctx.thread;
    std::optional<Cut> cut = leave_block(vcpu);
    const Place from{ self.build.expect, 0 };
    const bool back = e->type == EVENT_SIGRETURN;

    if (!back) {
        t.cuts.erase(from);
    }
    if (!back && cut) {
        t.cuts[from].push_back(std::move(*cut));
    }
    if (self.ctx.gated) {
        emit::update(t, register_rows(e->changed, e->changed_values, e->n_changed));
    }
    resume_block(self.build, e->pc, back ? take_cut(t, Place{ e->pc, 0 }) : std::nullopt);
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
    ctx.clocked = ctx.clocked && ctx.gated;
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
    const RegFile regs = state.system ? RegFile{} : register_file();

    qemu_plugin_addr_space_root(vcpu, &root, &reason);
    if (state.system) {
        ctx.stack_pointer = declared_register(REG_SP);
        ctx.read = g_byte_array_new();
        assert(ctx.stack_pointer != nullptr);
    }
    {
        std::lock_guard<std::mutex> hold(state.lock);

        ctx.space = space_index(root);
        if (state.system) {
            ctx.priv = qemu_plugin_priv_level(vcpu);
            // A processor may never leave the kernel: its work is a thread's from its start.
            // PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
            ctx.thread = &new_thread(ctx.space);
            ctx.thread->live = true;
        } else if (state.threads.threads.empty()) {
            // The process's first thread, which no clone makes; every other one is its
            // THREAD_CREATE's, ahead of its first instruction.
            // PLAN 03 §T4: "`THREAD_CREATE` (user mode): new `Thread` for the handle"
            ctx.thread = mint_thread(ctx.space, regs);
        }
    }
    refresh(vcpu);
}

// A block left between a branch and its delay slot is left at the branch, as anywhere.
// PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
void end_work(unsigned int vcpu)
{
    vcpu_of(vcpu).build.thread_ends = true;
    leave_block(vcpu);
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

namespace {
// Whether the calling vCPU's gated context is the first marker process's: what a START of its own
// latches later is another's.
// PLAN 03 §T7: "(`TRACE_ALL`: only the first marker process's user instructions)"
bool first_process()
{
    Tracer &state = tracer();
    std::optional<uint64_t> first;

    {
        std::lock_guard<std::mutex> hold(state.lock);
        first = state.latches.first;
    }
    return first && maps_start(*first);
}
} // namespace

// With no marker window there is nothing to gate on: every context of the run is the traced
// program's.  A marker window gates by content.
// PLAN 02 §8.4: "In a user-mode window that is not a marker window, the marker bytes are
// ordinary instructions"
// A traced context stays traced to the end of a block END ran in, whatever it maps by then: a
// change of the address space behind END is one more space of the block's entries.
// PLAN 02 §8.4: "the block END fired in is recorded whole"
// PLAN 02 §8.2: "In system mode it counts the marked process's user instructions only:"
void refresh(unsigned int vcpu)
{
    Tracer &state = tracer();
    Vcpu &self = vcpu_of(vcpu);
    Context &ctx = self.ctx;
    const bool whole = ctx.gated && !self.build.ends.empty();

    ctx.gated = !marker_window(state.options) || content_gate() || whole;
    ctx.clocked = ctx.gated && (state.latches.policy == Policy::LATCH || first_process());
    // What the thread runs ungated changes its registers where no traced instruction shows it,
    // so every open segment is owed its file again once it is gated.
    // PLAN 02 §9.4: "wherever its registers change with no instruction to show it"
    if (!ctx.gated && ctx.thread != nullptr) {
        std::lock_guard<std::mutex> hold(state.lock);
        ctx.thread->stated = 0;
    }
}

// PLAN 04 §3.5: "the per-type arms of 03 T4.apply, in that order, each one block of code"
// Each system-mode arm is a function above.  The level an interrupt entered is left at the
// exception return that consumes it, as any level is, and the instrument makes no other event
// of the departed context running again.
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
    case EVENT_SIGRETURN:
        os_transfer(vcpu, e);
        break;
    default:
        break;
    }
}

// The stack pointer is read with the lock not held, as every read of the vCPU's own registers
// is.  A return where the kernel begins a thread (`begins`) changes the vCPU's thread under the
// lock; the thread's registers are read after that, with the lock let go, where the context is
// traced.  A call leaves its place behind whatever its block's return did.
// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
void went(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn &branch,
          uint64_t next, uint64_t target)
{
    Vcpu &self = vcpu_of(vcpu);

    if (self.ctx.priv == PRIV_USER || (branch.flags & (FLAG_CALL | FLAG_RETURN)) == 0) {
        return;
    }
    const uint64_t sp = held_now(self.ctx, self.ctx.stack_pointer);

    if (self.ctx.entered) {
        self.ctx.entered->calls += ((branch.flags & FLAG_CALL) != 0) -
                                   ((branch.flags & FLAG_RETURN) != 0);
    }
    if (!hold.owns_lock()) {
        hold.lock();
    }
    self.ctx.from.reset();
    if ((branch.flags & FLAG_RETURN) != 0 && begins(self, branch, Place{ target, sp })) {
        state_from(hold, self, change_thread(vcpu, nullptr), target);
    }
    if (branch.flags & FLAG_CALL) {
        tracer().threads.called.insert(next);
        self.ctx.last = Place{ next, sp + stored_address(branch) };
    }
}

// The read is the vCPU's own, made with no lock held, and kept in the vCPU's context, which
// that vCPU alone writes.  A program's own writes of its stack pointer are no kernel's, and
// nothing reads the register for them.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
void sp_ahead(unsigned int vcpu)
{
    Vcpu &self = vcpu_of(vcpu);

    if (self.ctx.priv != PRIV_USER) {
        self.ctx.sp_before = held_now(self.ctx, self.ctx.stack_pointer);
    }
}

// The stack pointer instruction `insn` left, where it wrote the register and the value is seen.
// PLAN 02a §2: "available at the instruction's completion and not later"
std::optional<uint64_t> sp_after(const Insn &insn, const InsnExec *exec)
{
    uint64_t sp = 0;

    if (exec->raised || exec->dst_value_len[insn.sp_dst] == 0) {
        return std::nullopt;
    }
    std::memcpy(&sp, exec->dst_values[insn.sp_dst],
                std::min<size_t>(exec->dst_value_len[insn.sp_dst], sizeof(sp)));
    return sp;
}

// Whether a write of the stack pointer from `was` to `now` lands among the frames the vCPU's
// work stands on: above the stack pointer it leaves, and no higher than the work is known to
// stand on its stack (`Context::stood`).
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
bool lands_inside(const Context &ctx, std::optional<uint64_t> was, std::optional<uint64_t> now)
{
    return ctx.stood && was && now && *was < *now && *now <= *ctx.stood;
}

// A write that lands where the vCPU's thread rests shows the work back on the stack a load
// took it from: it was away on a stack that is no thread's (an interrupt stack), and no switch
// was made.  A value the stack itself held leaves the frame it was taken up from on record
// (`Context::from`), for a return from an exception made next.
// A write that lands among the work's own frames (`lands_inside`) moves the work along its
// stack: a function that realigns its frame gives its caller the stack pointer back from
// another register, by an instruction that is a load to look at.  Nothing is left behind and
// no thread goes on; a thread on record as resting where it lands is one that ended, whose
// stack the kernel has since given to this one, and rests there no more.  Any other write
// brings the work to a place nothing was known of, where it stands no higher than it lands;
// but work that is back where its thread rests, or goes on as the thread a load left there,
// stands as high as that thread's did when it was left (`Thread::stood`).
// A load from `was` to another stack pointer takes the work to another stack.  The thread it
// was rests where the load left it.  What goes on is the thread a load left at the stack
// pointer loaded, named from the instruction after the load, where its registers are stated
// whole in a traced context (the read is the vCPU's own, made with the lock let go); where no
// thread rests there the work goes on as the thread it was, on a stack no thread was known to
// rest on (`Context::arrived`).  A load that lands where no thread rests is judged by how the
// level was entered (`Entered::places`): where it is the handler putting the work it was
// handed on the stack it is to run on, or giving it its stack back, the thread rests nowhere,
// and the stack the work is put on is its own.  A load that lands where a thread rests is a
// switch whatever the level, but for one that comes back to the stack pointer the level was
// entered at: the vCPU's thread stood at that very place when the exception came, so the stack
// is its own, and a thread on record as resting there is one whose stack the kernel has since
// given to this one (a task that ended, never taken up again), which rests there no more.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
// PLAN 02 §4: "The handler is recorded under the interrupted thread, one level deeper."
// PLAN 02 §9.4: "wherever its registers change with no instruction to show it"
void moved(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn &insn,
           const InsnExec *exec)
{
    Vcpu &self = vcpu_of(vcpu);

    if (insn.sp_write < SpWrite::FRAME || self.ctx.priv == PRIV_USER) {
        return;
    }
    const std::optional<uint64_t> now = sp_after(insn, exec);
    const std::optional<uint64_t> was = std::exchange(self.ctx.sp_before, std::nullopt);
    Thread &left = *self.ctx.thread;
    const bool back = now && left.rests == now;
    const bool along = !back && lands_inside(self.ctx, was, now);
    const bool load = insn.sp_write == SpWrite::LOAD && now && was && was != now;
    const std::optional<uint64_t> stood = self.ctx.stood;

    self.ctx.from = insn.sp_write == SpWrite::STACKED ? was : std::nullopt;
    if (!along) {
        self.ctx.stood = back && left.stood ? left.stood : now;
    }
    if (!back && !load) {
        return;
    }
    if (!hold.owns_lock()) {
        hold.lock();
    }
    if (back) {
        rests_no_more(left);
        self.ctx.arrived.reset();
        return;
    }
    std::optional<Entered> &level = self.ctx.entered;
    Thread *to = rests_there(self, *now);

    if (to != nullptr && (along || (level && level->at == *now))) {
        rests_no_more(*to);
        to = nullptr;
    }
    if (along) {
        return;
    }
    const bool placed = to == nullptr && level && level->places(*was, *now);

    if (level) {
        level->delivered = false;
    }
    self.ctx.came = now;
    self.ctx.last.reset();
    self.ctx.arrived = to == nullptr && !placed ? now : std::nullopt;
    if (!placed) {
        rests_at(left, *was, stood);
    }
    if (to != nullptr) {
        self.ctx.stood = to->stood ? to->stood : now;
        state_from(hold, self, change_thread(vcpu, to), insn.next_pc());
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

    emit::regfile(thread, regs, thread.stated, self.joined);
    thread.stated = self.joined;
}

// The store is traced work where the vCPU's context is the traced program's, a segment is open
// and no handler left out of its thread is running: the doorbell is then its thread's, and no
// traced work's otherwise.
// PLAN 02 §5.5: "attributed to the thread whose store published it"
void doorbell_rung(unsigned int vcpu, uint64_t number)
{
    Tracer &state = tracer();
    std::lock_guard<std::mutex> hold(state.lock);
    Vcpu &self = vcpu_of(vcpu);
    const bool traced = records(self);

    state.doorbells.rung[number % Doorbells::KEPT] =
        Doorbells::Rung{ number, traced ? self.ctx.thread : nullptr };
}

// A request that names no doorbell, or one no longer kept, has no owner.
// PLAN 04 §2.7: "owner absent when no doorbell was observed"
void request_starts(const DevioRequest &req)
{
    Tracer &state = tracer();
    std::lock_guard<std::mutex> hold(state.lock);
    const Doorbells::Rung &rung = state.doorbells.rung[req.doorbell % Doorbells::KEPT];
    const bool rang = req.has_doorbell && rung.number == req.doorbell;

    if (!state.segments.empty()) {
        emit::devio_start(req, rang ? rung.thread : nullptr);
    }
}

// PLAN 02 §5.5: "Each disk request is recorded at its start (id, direction, length, block number)
// and at its completion"
void request_completes(uint64_t id)
{
    std::lock_guard<std::mutex> hold(tracer().lock);

    emit::devio_stop(id);
}

} // namespace champsim_tracer
