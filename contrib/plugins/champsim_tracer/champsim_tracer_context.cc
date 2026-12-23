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

// What is written of T4: the list of address spaces, the minting of a thread with its
// register file, the gate of a run with no marker window, and the events of user mode.  The
// content gate, the system-mode events and the return to user land with the markers.

#include "champsim_tracer_context.h"

#include <algorithm>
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
    Tracer &state = tracer();
    std::lock_guard<std::mutex> hold(state.lock);
    std::vector<uint64_t> &spaces = state.spaces.spaces;
    auto known = std::find(spaces.begin(), spaces.end(), root);

    if (known == spaces.end()) {
        spaces.push_back(root);
        return static_cast<uint32_t>(spaces.size() - 1);
    }
    return static_cast<uint32_t>(known - spaces.begin());
}

// With no marker window there is nothing to gate on: every context of the run is the traced
// program's.  A marker window gates by content, and until the markers land it gates
// everything out.
// PLAN 02 §8.4: "In a user-mode window that is not a marker window, the marker bytes are
// ordinary instructions"
void refresh(unsigned int vcpu)
{
    const Options &options = tracer().options;

    vcpu_of(vcpu).ctx.gated = !(options.window && options.window->mode == WindowMode::MARKER);
}

// PLAN 04 §3.5: "the per-type arms of 03 T4.apply, in that order, each one block of code"
// The arms written are user mode's, where the OS is outside the trace and what it does to a
// thread arrives as an event.  The caller holds the Tracer's lock.
void apply(unsigned int vcpu, const Event *e)
{
    Vcpu &self = vcpu_of(vcpu);

    switch (e->type) {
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
                      register_rows(e->changed, e->changed_values, e->n_changed));
        break;
    default:
        break;
    }
}

// The registers are the calling vCPU's own and are read before the lock is taken; the thread
// and its register file then enter the tables and the open segments under one hold.
// PLAN 04 §3.5: "`mint_thread(vcpu, space) → Thread*`: `next_id++`; `qemu_plugin_get_registers` /
// `qemu_plugin_read_register` over the declared regfile → `emit::regfile(thread, full)`."
Thread *mint_thread(unsigned int, uint32_t space)
{
    Tracer &state = tracer();
    RegFile regs = register_file();
    std::lock_guard<std::mutex> hold(state.lock);
    Thread &thread = state.threads.threads.emplace_back();

    thread.id = state.threads.next_id++;
    thread.space = space;
    emit::regfile(thread, regs);
    return &thread;
}

} // namespace champsim_tracer
