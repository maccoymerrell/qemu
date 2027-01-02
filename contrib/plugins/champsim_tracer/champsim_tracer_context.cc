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

// What is written of T4: the list of address spaces, and the minting of a thread with its
// register file.  The gate, the events and the return to user land with the instrument's
// event queue.

#include "champsim_tracer_context.h"

#include <algorithm>
#include <cstring>
#include <mutex>

#include "champsim_tracer_emit.h"
#include "champsim_tracer_vocab.h"
#include "champsim_tracer_window.h"

namespace champsim_tracer {

namespace {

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
    static const RegMap map(tracer().target_name.c_str());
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
