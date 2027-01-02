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
// SKELETON: space_index, mint_thread, the gate of a run with no marker window and apply's
// user-mode arms are written; the content gate, the system-mode events and return_to_user
// land with the markers.

#ifndef CHAMPSIM_TRACER_CONTEXT_H
#define CHAMPSIM_TRACER_CONTEXT_H

#include <deque>
#include <functional>
#include <memory_resource>
#include <optional>
#include <set>
#include <unordered_map>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_encode.h"
#include "champsim_tracer_entry.h"

namespace champsim_tracer {

// One guest thread (03 T4 `Thread`).  `id` is the trace's thread_id: a guest-thread identity,
// never a vCPU index.  A thread is one context of execution from its beginning to its end: what
// goes on, on the stack the thread was left on, from where it was left.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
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
    // In system mode, the vCPU's stack pointer register and the buffer it is read into: the
    // stack pointer is read ahead of an instruction that writes it otherwise than by arithmetic
    // on it or returns from an exception, and where kernel work calls and returns.
    // PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
    // address space enter or leave the kernel at the same stack pointer"
    qemu_plugin_register *stack_pointer = nullptr;
    GByteArray *read = nullptr;
};

// PLAN 03 §T4: "per vCPU, interrupts=0; present while excluding"
struct Exclusion {
    uint64_t departure_pc = 0;
};

// The entries sealed since a kernel write of the per-thread pointer register, held until the
// thread they belong to is known.
using PendingSpan = std::pmr::vector<Entry>;

enum class Policy : uint8_t { LATCH, TRACE_ALL };

// The latched marker addresses (03 T4 `LatchSet`); shared, owned by T7.
// PLAN 02 §8.4: "identity is content, so an END closes the window for every context that maps
// the same bytes at that address"
struct LatchSet {
    std::set<uint64_t> vaddrs;
    Policy policy = Policy::LATCH;
};

// The index of the address space whose page-table root is `root`: a new one where the root
// has not been seen before.  It takes the Tracer's lock.
// PLAN 03 §T4: "an address space is its page-table root; `space` indexes this list"
uint32_t space_index(uint64_t root);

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
// Tracer's lock.
// PLAN 04 §3.5: "the per-type arms of 03 T4.apply, in that order, each one block of code"
void apply(unsigned int vcpu, const Event *e);

// A return to user at stack pointer `sp`: the thread that entered the kernel there in this
// address space resumes; with no such entry a thread is minted.  A pending span is attributed
// to the thread either way.
void return_to_user(unsigned int vcpu, uint64_t sp, uint64_t target_pc);

// Registers the instrument reports changed, with their values, as the rows of a register
// file: each under its generic id.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
// wherever its registers change with no instruction to show it"
RegFile register_rows(const ::RegRef *regs, const uint8_t (*values)[QEMU_PLUGIN_VALUE_MAX],
                      unsigned int n);

// A new thread in `space`, with its full register file sent to T9 ahead of its first entry,
// in every segment open then.  The registers are those of the calling vCPU, as they stand; it
// takes the Tracer's lock.  A segment that opens later is given the file by state_regfile.
// PLAN 03 §T4: "A thread's full register file is emitted when the thread is minted, so no flag
// records it."
Thread *mint_thread(unsigned int vcpu, uint32_t space);

// The full register file of the calling vCPU's thread, to every open segment that has opened
// since the thread's file was last written.  The caller is at the entry of the block that
// starts at `pc`, before its first instruction, so the registers are the state the thread's
// execution there begins with, and `pc` is its program counter.  It takes the Tracer's lock.
// PLAN 04 §3.5: "`qemu_plugin_get_registers` / `qemu_plugin_read_register` over the declared
// regfile → `emit::regfile(thread, full)`."
void state_regfile(unsigned int vcpu, uint64_t pc);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_CONTEXT_H
