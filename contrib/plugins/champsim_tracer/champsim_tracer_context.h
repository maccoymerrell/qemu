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

// T4 keeps, per vCPU, whose instructions are executing and whether they are traced, from the
// instrument's event stream and the kernel's calls and returns.
// PLAN 02 §5.2: "A thread is named by its user stack pointer at the true endpoints of its
// kernel excursions, in its address space."
// PLAN 02 §5.2: "The per-thread pointer register only locates a switch; it never names a
// thread."
//
// What is traced is decided by content, never by an address-space value.
// PLAN 01 §3.6: "No page-table root, ASID, or process id is ever stored or compared as the
// identity of what is traced"
//
#ifndef CHAMPSIM_TRACER_CONTEXT_H
#define CHAMPSIM_TRACER_CONTEXT_H

#include <deque>
#include <functional>
#include <memory_resource>
#include <mutex>
#include <optional>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_encode.h"
#include "champsim_tracer_entry.h"

namespace champsim_tracer {

// A handler the thread is in that the trace leaves out: from its delivery to the return that
// leaves the level it entered.  It is the thread's, not the vCPU's: what the handler runs in
// between belongs to whichever threads run, and the thread may resume on another vCPU.
// PLAN 02 §4: "The handler and everything it runs are excluded, from delivery to the return to
// the interrupted PC"
// PLAN 02 §4: "What runs in between belongs to whichever threads run (§5)."
// PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes it"
struct Exclusion {
    uint64_t departure_pc = 0;
    uint32_t levels = 1;                    // levels entered since the departure, not yet left
    // Every register as the departure left it: at the end, the rows that differ are the update.
    // PLAN 02 §4: "every register that differs from the departure state is recorded as a
    // register-file update"
    RegFile departure;
    // The blocks the handler itself is cut in, by the PC each resumes at.  They are the
    // handler's and end with it: the handler neither takes up a block its thread was cut in nor
    // leaves the thread one of its own.
    // PLAN 03 §T4: "while present, `after` callbacks for this vCPU only apply events"
    std::unordered_map<uint64_t, Cut> cuts;
};

// A place kernel work goes back to: the address a call returns to, or the one an exception
// taken inside the kernel departed from, with the stack pointer there.  The stack is that of
// the thread whose work it is, so no two threads have one place open.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
struct Place {
    uint64_t pc = 0;
    uint64_t sp = 0;

    bool operator==(const Place &other) const
    {
        return pc == other.pc && sp == other.sp;
    }

    bool operator<(const Place &other) const
    {
        return sp != other.sp ? sp < other.sp : pc < other.pc;
    }
};

struct PlaceHash {
    size_t operator()(const Place &place) const
    {
        return std::hash<uint64_t>()(place.sp) ^ (std::hash<uint64_t>()(place.pc) << 1);
    }
};

// One guest thread (03 T4 `Thread`).  `id` is the trace's thread_id: a guest-thread identity,
// never a vCPU index.
struct Thread {
    uint32_t id = 0;
    uint32_t space = 0;                     // index into SpaceTable.spaces
    // PLAN 03 §T4: "entry_sp present while the thread is inside the kernel"
    std::optional<uint64_t> entry_sp;
    uint32_t depth = 0;                     // exception-nesting depth (02 §3.3)
    // How many segments had opened when the thread's full register file was last written: a
    // segment opened after that holds none for it.  0 once the thread has run untraced, since
    // then every open segment's file for it is stale.
    // PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
    // wherever its registers change with no instruction to show it"
    uint64_t stated = 0;
    // The thread's cut blocks, by the PC each resumes at.  They are the thread's, so a block cut
    // on one vCPU continues on the vCPU the thread resumes on.
    // PLAN 03 §T3: "cuts: thread → (resume_pc → (template, index)) -- cut entries awaiting their
    // continuation"
    // PLAN 02 §5.2: "A thread keeps its id across CPU migration `[01 §3.6]`."
    std::unordered_map<uint64_t, Cut> cuts;
    std::optional<Exclusion> exclusion;     // present while a handler of the thread is excluded
    // Whether a system-mode vCPU's context holds the thread: it runs there, or the kernel does
    // on its behalf with no switch seen.  A thread is one vCPU's at a time, and that vCPU alone
    // writes it, so a return to user never resumes on one vCPU a thread another still holds.
    // PLAN 03 §T4: "appearing live on two vCPUs at once; a CPU model with no per-thread pointer
    // register"
    bool live = false;
};

// The key of ThreadTable.by_entry: an address space and a user stack pointer.
struct EntryKey {
    uint32_t space = 0;
    uint64_t sp = 0;

    bool operator==(const EntryKey &other) const
    {
        return space == other.space && sp == other.sp;
    }
};

struct EntryKeyHash {
    size_t operator()(const EntryKey &key) const
    {
        return std::hash<uint64_t>()(key.sp) ^ (std::hash<uint32_t>()(key.space) << 1);
    }
};

// Whose a place left open is.  What kernel work calls after it writes the per-thread pointer
// register may be on either thread's stack, since a kernel may write the register before it
// changes the stack or after.  Which it was shows where the work goes back to the place: the
// register holds again what it held ahead of the write (`under`) where the thread switched out
// (`out`) runs again, and something else where the place is `thread`'s.
// PLAN 02 §5.2: "The per-thread pointer register only locates a switch; it never names a thread."
struct Left {
    Thread *thread = nullptr;
    Thread *out = nullptr;
    uint64_t under = 0;
};

// The calls a vCPU's kernel work has left since it came to be where it is: since its thread
// entered the kernel, an exception took its kernel work, or a switch brought the work here.
// Work an exception interrupted has its own again when the exception returns to it.
struct Calls {
    // The place the work left last, while it has gone back to none since.  A call the callee
    // changes under its own return goes back here: one whose return address is written over, to
    // the stack pointer it left at another address; one whose frame is moved, to the address it
    // left at another stack pointer.
    // PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
    // taking over a thread never changes its id"
    std::optional<Place> last;
    // The outermost call the work has left and not gone back to.  While there is one the kernel
    // can switch the work's thread out, inside that call; and work that then goes on from a
    // place no call left is another thread's, which the kernel begins: the switch is there,
    // though no write of the per-thread pointer register shows it.  A handler the kernel jumps
    // to returns to no call with none left: it is the handler's own return.
    // PLAN 02 §5.2: "Splitting one thread in two is the lesser error; two live threads under one
    // id is never acceptable."
    std::optional<Place> outer;
};

// Every thread of the run (03 T4 `ThreadTable`).
struct ThreadTable {
    std::deque<Thread> threads;             // a deque: a Thread never moves
    // The threads inside the kernel, by where they entered it.
    // PLAN 04 §3.5: "`by_entry` is a hash map keyed by `(space, sp)`"
    std::unordered_map<EntryKey, Thread *, EntryKeyHash> by_entry;
    // The places the threads' kernel work has open, each the thread's that goes on there: the
    // calls made and the exceptions taken inside the kernel that were not returned from.  A
    // thread the kernel switches out goes back to one of its own when it is switched in again,
    // so they are kept whether the work is traced or not.  One that is never returned to (the
    // last calls of a thread that ended) stays until the thread that has the stack next opens it.
    // PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
    // taking over a thread never changes its id"
    std::unordered_map<Place, Left, PlaceHash> open;
    // The addresses the kernel's calls have left to go back to.  A return to one of them that
    // finds no place open is a call's own, its frame moved under it; a return to any other
    // address goes back to no call, and where the kernel begins a thread it is such a return.
    // PLAN 02 §5.2: "The per-thread pointer register only locates a switch; it never names a
    // thread."
    std::unordered_set<uint64_t> called;
    // The calls kernel work had left where an exception interrupted it, by the place the
    // exception left open.  The handler starts with none of its own; the work it interrupted has
    // its own again when an exception returns to the place, on whichever vCPU that is: the call
    // it made last is still the one its next return goes back to, and its outermost the one it
    // waits inside where the kernel switches it out.
    // PLAN 02 §4: "Its handler can preempt the task; other threads run; the task is resumed
    // later, possibly on another CPU."
    std::unordered_map<Place, Calls, PlaceHash> interrupted;
    uint32_t next_id = 0;
};

// PLAN 03 §T4: "an address space is its page-table root; `space` indexes this list"
struct SpaceTable {
    std::vector<uint64_t> spaces;
};

// Per vCPU (03 T4 `Context`).
// PLAN 03 §T4: "Only a gated context is traced (entries, excursions, clock); an ungated
// context's `after` callbacks apply events and return."
struct Context {
    Thread *thread = nullptr;
    uint32_t space = 0;                     // index into SpaceTable.spaces
    PRIV priv = PRIV_USER;                  // the privilege in force, from the last event's stamp
    bool gated = false;                     // the content gate; recomputed by refresh()
    // In system mode, the vCPU's per-thread pointer register, its stack pointer register, and the
    // buffer they are read into.  A CPU model can be without the first, and then no switch
    // inside the kernel is ever seen on the vCPU: the alert's, in every segment the vCPU runs in.
    // PLAN 03 §T4: "a CPU model with no per-thread pointer register. Each: one line per
    // segment, a counter, a flag in the segment-close record."
    qemu_plugin_register *thread_pointer = nullptr;
    qemu_plugin_register *stack_pointer = nullptr;
    GByteArray *read = nullptr;
    Calls calls;                            // what its kernel work has left by calls
};

// One record of a pending span, in the order made: a register file, for the segments opened
// after the `after`-th; the registers a return left where it went below every level the span
// had been at; or an entry, with what names its block (where it starts, its side, the
// instructions that ran) and the ordinals of the segments open at its seal.  An entry's block
// is named once its thread is known: an entry that begins a block where its thread was cut is
// the rest of the block the cut left.
// PLAN 02 §0: "If the block resumes at that PC, the rest is a **continuation entry** of the
// same template at the next index"
struct SpanRecord {
    std::optional<Entry> entry;
    RegFile regs;
    uint64_t after = 0;
    bool crossing = false;
    uint64_t start_pc = 0;
    bool system = false;
    std::vector<const Insn *> ran{};
    std::vector<uint64_t> segments{};
};

// The kernel work since the kernel switched threads, held until the next return to user or the
// next switch.  Its thread stands in until then; its depth counts from the switch, and the
// returns below that are the crossings.  The thread it belongs to is the one that had left open
// the place the work went back to, once it has (`link`); one that went back to none is met here
// for the first time, or is a thread a return to user names.
// PLAN 03 §T4: "per vCPU; present after a TP_WRITE until resolved"
// PLAN 02 §5.2: "the work after it belongs to the thread the next return to user resumes.
// Kernel work that reaches no return to user is a thread of its own."
struct PendingSpan {
    Thread provisional;
    Thread *link = nullptr;
    // The thread switched out, and what the per-thread pointer register held for it, until the
    // work goes back to a place a thread is known to have left: till then what the span opens
    // may be that thread's.
    Thread *out = nullptr;
    uint64_t under = 0;
    // The thread that entered the kernel on the vCPU, while no write of the per-thread pointer
    // register has shown a switch since; none once a write has.  It is the alert's, where the
    // thread that resumes in user is not that one.
    // PLAN 03 §T4: "If `t != ctx.thread` and no `TP_WRITE` was seen since the entry: alert"
    const Thread *unseen = nullptr;
    bool moved = false;                     // it has gone back to a place it did not open
    // Its work went back to an address no call left, at a place no thread left: the first work
    // of a thread the kernel begins, where the work has left a call when it is switched out.
    // PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
    bool born = false;
    std::set<Place> open;                   // what the span's own work has open
    int32_t lowest = 0;                     // the lowest depth the span has been at
    std::vector<SpanRecord> records;
};

enum class Policy : uint8_t { LATCH, TRACE_ALL };

// The latched marker addresses (03 T4 `LatchSet`); shared, owned by T7.
// PLAN 02 §8.4: "identity is content, so an END closes the window for every context that maps
// the same bytes at that address"
struct LatchSet {
    std::set<uint64_t> vaddrs;
    Policy policy = Policy::LATCH;
};

// The index of the address space whose page-table root is `root`: a new one where the root
// has not been seen before.  The caller holds the Tracer's lock.
// PLAN 03 §T4: "an address space is its page-table root; `space` indexes this list"
uint32_t space_index(uint64_t root);

// The vCPU's first context, as it starts: its address space, and its thread.  A user-mode vCPU
// is one guest thread, minted here with the registers the loader or the clone call left it.  A
// system-mode vCPU starts in a span whose thread is known at its first return to user.  It
// takes the Tracer's lock.
// PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
// PLAN 03 §T4: "**Mint thread for a span** (a kernel thread that reached another `TP_WRITE`
// before any return to user)"
void start_context(unsigned int vcpu);

// Recompute the vCPU's content gate: under TRACE_ALL any latch gates every context; otherwise
// the context is gated when the START sequence's bytes are readable at a latched address.
// It runs at every AS_CHANGE, at vCPU start, and at the vCPU's next tick after a latch change,
// on the vCPU itself.  The caller does not hold the Tracer's lock: the reads are made outside
// it, and it is taken only to copy the latched addresses and to change the thread.
// PLAN 04 §3.5: "so the read always runs on the owning vCPU through its own live context, with
// no cross-vCPU call"
void refresh(unsigned int vcpu);

// Whether the content gate is up for the context of the vCPU making the call, as the latched
// addresses stand: what refresh sets the gate to under a marker window.  The caller does not
// hold the Tracer's lock.
// PLAN 03 §T4: "`gated = (policy == TRACE_ALL && vaddrs ≠ ∅) || ∃ v ∈ LatchSet.vaddrs :
// read_memory_vaddr(v, buf, len(START)) && buf == START_pattern`"
bool content_gate();

// The vCPU's work ends with the run.  No boundary is coming for the block it is in, so what it
// has open is sealed where it stands, as its thread's last; and work held in a span reaches no
// return to user, so it goes to its thread, whose last its last entry is.  The caller holds the
// Tracer's lock and the vCPU is stopped.
// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
// PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
void end_work(unsigned int vcpu);

// Whether the context of the vCPU making the call holds the START sequence at `vaddr`: the
// debug read of the sequence's length there, compared with its bytes.
// PLAN 04 §3.5: "the debug read of `len(START)` bytes at each latched vaddr through
// `qemu_plugin_read_memory_vaddr`"
bool maps_start(uint64_t vaddr);

// Apply one event of the instrument's queue to the vCPU's context.  The caller holds the
// Tracer's lock through `hold`; an address-space change lets it go for the gate's reads and
// holds it again.
// PLAN 04 §3.5: "the per-type arms of 03 T4.apply, in that order, each one block of code"
void apply(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Event *e);

// A block of the vCPU's thread, its entry sealed, went on at `target` by way of `branch`, where
// a call returns to `next`: the calls and returns of kernel work are followed
// (ThreadTable.open), and one that returns where another thread left off is that thread's from
// here.  The Tracer's lock is taken through `hold` for kernel work.
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
void went(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn &branch,
          uint64_t next, uint64_t target);

// Registers the instrument reports changed, with their values, as the rows of a register
// file: each under its generic id.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
// wherever its registers change with no instruction to show it"
RegFile register_rows(const ::RegRef *regs, const uint8_t (*values)[QEMU_PLUGIN_VALUE_MAX],
                      unsigned int n);

// A new thread in `space`, with its full register file `regs` sent to T9 ahead of its first
// entry, in every segment open then.  The registers are those of the thread's first instant: a
// starting vCPU's own, or those an event carries.  The caller holds the Tracer's lock.  A
// segment that opens later is given the file by state_regfile.
// PLAN 03 §T4: "A thread's full register file is emitted when the thread is minted, so no flag
// records it."
Thread *mint_thread(uint32_t space, const RegFile &regs);

// The full register file of the calling vCPU's thread, to every open segment that has opened
// since the thread's file was last written, or into the vCPU's pending span where the thread
// is the span's.  The caller is at the entry of the block that starts at `pc`, before its
// first instruction, so the registers are the state the thread's execution there begins with,
// and `pc` is its program counter.  It takes the Tracer's lock.
// PLAN 04 §3.5: "`qemu_plugin_get_registers` / `qemu_plugin_read_register` over the declared
// regfile → `emit::regfile(thread, full)`."
void state_regfile(unsigned int vcpu, uint64_t pc);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_CONTEXT_H
