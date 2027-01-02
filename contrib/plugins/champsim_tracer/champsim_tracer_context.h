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
// instrument's event stream and the kernel's loads of the stack pointer.
// PLAN 02 §5.2: "A thread is named by its user stack pointer at the true endpoints of its
// kernel excursions, in its address space."
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
//
// What is traced is decided by content, never by an address-space value.
// PLAN 01 §3.6: "No page-table root, ASID, or process id is ever stored or compared as the
// identity of what is traced"
//
#ifndef CHAMPSIM_TRACER_CONTEXT_H
#define CHAMPSIM_TRACER_CONTEXT_H

#include <array>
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
};

// A place execution goes back to: the address a call of the kernel's returns to, or the one an
// exception departed from, with the stack pointer there.  The stack is that of the thread whose
// work it is, so no two threads leave one place; and two departures of one thread at one
// address, a program's and its handler's, are two places.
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
// never a vCPU index.  A thread is one context of execution from its beginning to its end: what
// goes on, on the stack the thread was left on, from where it was left.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
struct Thread {
    uint32_t id = 0;
    // Index into SpaceTable.spaces: the address space its program runs in, as its last entry
    // from user or return there had it; while it has done neither, the one it was met in, which
    // under KPTI is the kernel's own tables and says nothing of its program's.
    // PLAN 02 §5.4: "Kernel work a thread does under KPTI's kernel tables stays that thread's."
    uint32_t space = 0;
    // PLAN 03 §T4: "entry_sp present while the thread is inside the kernel"
    std::optional<uint64_t> entry_sp;
    uint32_t depth = 0;                     // exception-nesting depth (02 §3.3)
    // How many segments had opened when the thread's full register file was last written: a
    // segment opened after that holds none for it.  0 once the thread has run untraced, since
    // then every open segment's file for it is stale.
    // PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
    // wherever its registers change with no instruction to show it"
    uint64_t stated = 0;
    // The blocks the thread's program is cut in, by the place each resumes at: the PC with the
    // stack pointer execution left user at, so that a signal handler that comes by its own
    // branch to a PC its program was cut at begins a block there.  In user mode no event tells
    // the stack pointer a signal was taken at: it is 0, and a PC cut again inside its handler
    // has the later cut last, which a `sigreturn` goes back to first.  They are the thread's, so
    // a block cut on one vCPU continues on the vCPU the thread resumes on.
    // PLAN 03 §T3: "cuts: thread → (resume_pc → (template, index)) -- cut entries awaiting their
    // continuation"
    // PLAN 02 §5.2: "A thread keeps its id across CPU migration `[01 §3.6]`."
    std::unordered_map<Place, std::vector<Cut>, PlaceHash> cuts;
    std::optional<Exclusion> exclusion;     // present while a handler of the thread is excluded
    // Whether a system-mode vCPU's context holds the thread: it runs there.  A thread is one
    // vCPU's at a time, and that vCPU alone writes it, so nothing takes up on one vCPU a thread
    // another still holds.
    // PLAN 03 §T4: "appearing live on two vCPUs at once; a CPU model with no per-thread pointer
    // register"
    bool live = false;
    // The stack pointers the thread's kernel work stood at where exceptions took it, innermost
    // last, while none has returned there: a return to kernel work at the innermost goes back
    // onto the stack the thread left, whatever place the handler made it go on at.
    // PLAN 02 §3.3: "a level is entered where one is saved and left at the return that consumes
    // it"
    std::vector<uint64_t> left;
    // Where the kernel loaded the stack pointer away from the thread's work last
    // (`ThreadTable::rested`), while no load has come back there and the thread has not
    // returned to user: the thread is suspended there, or its work goes on meanwhile on a stack
    // that is no thread's.  A thread that rests is suspended inside the kernel, so a return to
    // user at the stack pointer it entered from is not its own: another runs on its stack.
    // PLAN 02 §5.3: "A vfork child runs on its parent's stack while the parent is suspended"
    // PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
    // address space enter or leave the kernel at the same stack pointer"
    std::optional<uint64_t> rests;
    // How high its work was known to stand on that stack as the load left it
    // (`Context::stood`): nothing moves a resting thread's stack, so the work stands as high
    // again where it is taken up.
    std::optional<uint64_t> stood;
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

// A level of kernel work as it was entered, kept while the work is the thread's that entered
// it.  A load of the stack pointer is the handler's own, putting the work it was handed on the
// stack it is to run on or giving it its stack back, and no thread is left behind by it, where
// the load leaves the stack pointer the level was entered at (`at`: a handler that takes its
// stack from memory) or comes back to it (a handler that tried the stack pointer and took it
// up again; firmware that gives the interrupted work its stack pointer back by a load before
// it returns), at any point of the level.  So is the level's first load where it leaves the
// stack the hardware itself delivered an entry from user on (`delivered`) with nothing the
// handler called still to return (`calls`): the frame the hardware made there is carried
// along, and nothing of the level stays behind on that stack.  A load made inside calls leaves
// their frames standing: a thread left where it will go on.
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
// PLAN 02 §5.2: "only true endpoints are read, never a trampoline"
struct Entered {
    uint64_t at = 0;
    bool delivered = false;
    int32_t calls = 0;

    bool places(uint64_t was, uint64_t now) const
    {
        return was == at || now == at || (delivered && calls == 0);
    }
};

// Kernel work an exception interrupted, as the return to it takes it up: the thread whose work
// it was, the place its last call left, where it has not gone back there (`Context::last`),
// the level it was in (`Context::entered`), the stack a load had brought it to, where nothing
// had shown it back on its thread's own (`Context::arrived`), how high on its stack it was
// known to stand (`Context::stood`), and the block it was cut in, where it was inside one.  The
// handler's own loads and calls are not the work's.
// PLAN 02 §0: "If the block resumes at that PC, the rest is a **continuation entry** of the
// same template at the next index"
// PLAN 02 §4: "Its handler can preempt the task; other threads run; the task is resumed
// later, possibly on another CPU."
struct Interrupted {
    Thread *thread = nullptr;
    std::optional<Place> last;
    std::optional<Cut> cut;
    std::optional<Entered> entered;
    std::optional<uint64_t> arrived;
    std::optional<uint64_t> stood;
};

// Every thread of the run (03 T4 `ThreadTable`), and where the kernel left each: the kernel
// goes from one thread's work to another's by loading the stack pointer or by returning from
// an exception with another's saved context, and what goes on where a load arrives, or a
// return is made to, is the thread's that was left there.
struct ThreadTable {
    std::deque<Thread> threads;             // a deque: a Thread never moves
    // The user contexts exceptions took, each the thread's that entered the kernel there last:
    // a return to user at that stack pointer, in that address space, goes on in it.  A thread's
    // own return there ends the record; one it never returns at (a signal's frame moved it, the
    // thread ended) stays until a thread enters there again.
    // PLAN 02 §5.2: "The return to user at stack pointer S resumes the thread that most recently
    // entered the kernel at S."
    // PLAN 04 §3.5: "`by_entry` is a hash map keyed by `(space, sp)`"
    std::unordered_map<EntryKey, Thread *, EntryKeyHash> by_entry;
    // The stack pointers the kernel loaded the stack pointer away from, each the thread's whose
    // work was on that stack: a load of the stack pointer back to one goes on in that thread.
    // They are kept whether the work is traced or not, since the kernel takes a thread up on
    // whichever vCPU; one that is never loaded back to (a thread that ended) stays until a
    // thread is left at that stack pointer again.
    // PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
    // address space enter or leave the kernel at the same stack pointer"
    std::unordered_map<uint64_t, Thread *> rested;
    // The addresses the kernel's calls have left to go back to.  A return to any other address
    // goes back to no call: where it is made from a frame that stood on a stack before a load
    // brought the work there (`Context::arrived`), the kernel begins a thread, from a frame it
    // made for it (`went`).
    // PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
    std::unordered_set<uint64_t> called;
    // The kernel work exceptions interrupted, by the place each left; a later one at the same
    // place is another's, and takes the earlier's.  The handler starts between blocks; the work
    // it interrupted has its thread, its last call's place and its block again when an
    // exception returns there, on whichever vCPU that is: a handler that swaps the saved
    // contexts of two threads, loading no stack pointer of its own, goes from one thread's
    // work to the other's so.
    // PLAN 02 §4: "Its handler can preempt the task; other threads run; the task is resumed
    // later, possibly on another CPU."
    std::unordered_map<Place, Interrupted, PlaceHash> interrupted;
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
    // Whether its user instructions advance the process clock: a gated context's do, and under
    // TRACE_ALL, which gates every one, those of the process that ran the first START.
    // PLAN 02 §8.2: "Under `policy=trace-all` the first marker process's clock positions the
    // capture."
    bool clocked = false;
    // In system mode, the vCPU's stack pointer register and the buffer it is read into: the
    // stack pointer is read ahead of an instruction that writes it otherwise than by arithmetic
    // on it or returns from an exception, and where kernel work calls and returns.
    // PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
    // address space enter or leave the kernel at the same stack pointer"
    qemu_plugin_register *stack_pointer = nullptr;
    GByteArray *read = nullptr;
    // The stack pointer as it stood ahead of such an instruction, read there by the vCPU itself
    // (`sp_ahead`) and taken by the instruction's delivery (`moved`) or by the return it makes
    // from an exception.
    // PLAN 02a §2: "available at the instruction's completion and not later"
    std::optional<uint64_t> sp_before;
    // The level its work is in, as it was entered (`Entered`), while the work is the thread's
    // that entered it: the loads the level's handler makes are judged by it.
    // PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
    // taking over a thread never changes its id"
    std::optional<Entered> entered;
    // Where the level's last load put the stack pointer: a kernel that leaves by loading the
    // program's own stack pointer is seen by it at the return (`return_to_user`).
    std::optional<uint64_t> came;
    // The frame the stack pointer stood at where the work's last instruction took it up from
    // the stack itself (`SpWrite::STACKED`): a return from an exception made next is made from
    // that frame, with the stack pointer the program's already.
    std::optional<uint64_t> from;
    // Where a load of the stack pointer brought its kernel work, to a stack no thread was known
    // to rest on, with nothing since that shows the work back on its thread's own.  It is on a
    // stack that is no thread's (an interrupt stack, the stack a kernel leaves by), where all
    // it returns from are frames it makes below this; or the kernel runs a thread for the first
    // time, from a frame that stood at or above this before the work came (`went`,
    // `return_to_user`).
    // PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
    std::optional<uint64_t> arrived;
    // The highest stack pointer its kernel work is known to stand at on the stack it is on:
    // where the work came onto that stack by the delivery of an exception or by a write of the
    // stack pointer that landed outside what was known of it, and for work taken up where it
    // rested, what was known as it was left (`Thread::stood`).  From the stack pointer of the
    // moment up to this one the stack holds the work's own frames, which are no other live
    // thread's memory: a write of the stack pointer that lands among them moves the work along
    // its stack, whatever the instruction made the value of, and a thread on record as resting
    // there is one that ended, whose stack the kernel has given to this one (`moved`).
    // PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
    // address space enter or leave the kernel at the same stack pointer"
    std::optional<uint64_t> stood;
    // The place its kernel work's last call left, while the work has gone back to none since
    // and loaded the stack pointer nowhere.  A return at that stack pointer to another address
    // is that call's own, the address written over by the callee, and goes back to no frame the
    // kernel made for a thread.
    std::optional<Place> last;
    // Whether the context was the traced program's as its thread entered the kernel from user
    // last.  The alert of a return to user that goes on in another thread is a trace's: it is
    // raised where the work of one of the two threads is in the trace, and threads of the
    // guest's other programs, which the trace holds nothing of, raise none.
    // PLAN 03 §T4: "an ungated context's `after` callbacks apply events and return."
    bool entered_gated = false;
};

// there; an entry that was cut has none in any.
// The doorbells the emulator told, each under the number it gave it, and whose store each was:
// a thread's, or no traced work's (an ungated context, a handler left out).  The last KEPT are
// kept: a request that names an older doorbell has no owner.
// PLAN 02 §5.5: "attributed to the thread whose store published it. A request whose publishing
// store was not observed (a device path that bypasses the vCPU) has an absent owner; an owner is
// never guessed from stream position"
struct Doorbells {
    static constexpr size_t KEPT = 4096;
    struct Rung {
        uint64_t number = 0;                // the emulator's, which is never 0
        const Thread *thread = nullptr;
        uint64_t upto = 0;                  // the last segment opened as it was issued
    };
    std::array<Rung, KEPT> rung{};
};

enum class Policy : uint8_t { LATCH, TRACE_ALL };

// The latched marker addresses (03 T4 `LatchSet`); shared, owned by T7.
// PLAN 02 §8.4: "identity is content, so an END closes the window for every context that maps
// the same bytes at that address"
struct LatchSet {
    std::set<uint64_t> vaddrs;
    std::optional<uint64_t> first;          // the first of the run, latched still or not
    Policy policy = Policy::LATCH;
};

// The index of the address space whose page-table root is `root`: a new one where the root
// has not been seen before.  The caller holds the Tracer's lock.
// PLAN 03 §T4: "an address space is its page-table root; `space` indexes this list"
uint32_t space_index(uint64_t root);

// The vCPU's first context, as it starts: its address space, and its thread.  A user-mode vCPU
// is one guest thread, minted here with the registers the loader or the clone call left it.  A
// system-mode vCPU starts in a thread of the kernel's own, which a vCPU that never leaves the
// kernel stays in; its register file is owed until the thread is traced.  It takes the Tracer's
// lock.
// PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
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
// has open is sealed where it stands, as its thread's last.  The caller holds the Tracer's lock
// and the vCPU is stopped.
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
// a call returns to `next`: the calls and returns of kernel work are followed for the one
// return that goes back to no call, from a frame that stood on its stack before a load brought
// the work there, where the kernel begins a thread (`ThreadTable::called`,
// `Context::arrived`).  The Tracer's lock is taken through `hold` for kernel work.
// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
void went(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn &branch,
          uint64_t next, uint64_t target);

// The calling vCPU is about to execute an instruction that takes its stack pointer off the
// frame it stands at (`SpWrite::STACKED`, `SpWrite::LOAD`) or returns from an exception: the
// stack pointer is read as it stands, for the delivery of that instruction (`moved`) or for the
// return.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
void sp_ahead(unsigned int vcpu);

// Instruction `insn` of the vCPU's kernel work wrote the stack pointer by other than arithmetic
// on it (`Insn::sp_write`), `exec` its execution.  Where it loaded the register
// (`SpWrite::LOAD`) to another value, the work goes on on another stack: the thread's that was
// left there (`ThreadTable::rested`), from this instruction on, and the vCPU's own where none
// was; the thread the vCPU had rests on the stack the load left.  The kernel goes from one
// thread's work to another's so, whatever else it does around the load.  The Tracer's lock is
// taken through `hold` where a thread's rest changes.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
// PLAN 02 §5.2: "Kernel work entered from user belongs to the entering thread; the kernel
// taking over a thread never changes its id"
void moved(std::unique_lock<std::mutex> &hold, unsigned int vcpu, const Insn &insn,
           const InsnExec *exec);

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
// since the thread's file was last written.  The caller is at the entry of the block that starts
// at `pc`, before its first instruction, so the registers are the state the thread's execution
// there begins with, and `pc` is its program counter.  It takes the Tracer's lock.
// PLAN 04 §3.5: "`qemu_plugin_get_registers` / `qemu_plugin_read_register` over the declared
// regfile → `emit::regfile(thread, full)`."
void state_regfile(unsigned int vcpu, uint64_t pc);

// The device hook's events (P8).  Each takes the Tracer's lock; none is called under it.
// vCPU `vcpu` is inside a store that rang doorbell `number`: the requests the ring publishes are
// its thread's, where the store is traced work.
// PLAN 04 §2.7: "owner absent when no doorbell was observed"
void doorbell_rung(unsigned int vcpu, uint64_t number);

// A request starts, on any thread of the emulator's, and completes.  With a segment open the
// start is recorded with its owner.
// PLAN 02 §5.5: "Each disk request is recorded at its start (id, direction, length, block number)
// and at its completion"
void request_starts(const DevioRequest &req);
void request_completes(uint64_t id);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_CONTEXT_H
