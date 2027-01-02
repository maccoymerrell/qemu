/*
 * ChampSim Tracer instrument, part P5: the session's store buffer
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

/*
 * PLAN 04 §2.5: "per vCPU, a hash of 64-byte lines `{bytes[64], valid[64]}`;
 * `spec_store(cpu, addr, bytes, n)` writes lines;"
 *
 * What a session writes stays here.  A line is 64 bytes of guest memory,
 * found by the host address its memory begins at, so that every guest
 * address that names the same memory finds the same line; a byte of it is
 * valid once a store of the session has written it, and until then the
 * byte is memory's.  The lines last as long as the session does.
 *
 * PLAN 04 §2.5: "No cap and no soft budget: the session's footprint is
 * bounded by the plugin's budget (02a §5)."
 *
 * Beside the lines are the interrupt-line changes that arrive from outside
 * the vCPU while its session is open, which wait here for the session to
 * end.
 */

#include "qemu/osdep.h"
#include "qemu/memalign.h"
#include "hw/core/cpu.h"
#include "qemu/plugin.h"

#define SPEC_LINE 64

typedef struct SpecLine {
    uint8_t bytes[SPEC_LINE];
    uint8_t valid[SPEC_LINE];
} SpecLine;

/*
 * The line that holds the host address @base, a multiple of SPEC_LINE, or
 * NULL where the session has none and @make does not ask for one.  A line
 * is aligned as its memory is, so a host atomic operation on a part of it
 * meets the alignment it would have met in memory.
 */
static SpecLine *spec_line(CPUState *cpu, uintptr_t base, bool make)
{
    SpecLine *line = NULL;

    if (cpu->plugin_spec_store) {
        line = g_hash_table_lookup(cpu->plugin_spec_store, (gpointer)base);
    }
    if (!line && make) {
        if (!cpu->plugin_spec_store) {
            cpu->plugin_spec_store = g_hash_table_new_full(NULL, NULL, NULL,
                                                           qemu_vfree);
        }
        line = qemu_memalign(SPEC_LINE, sizeof(*line));
        memset(line, 0, sizeof(*line));
        g_hash_table_insert(cpu->plugin_spec_store, (gpointer)base, line);
    }
    return line;
}

void spec_store(CPUState *cpu, void *addr, const void *bytes, size_t n)
{
    uintptr_t at = (uintptr_t)addr;
    const uint8_t *from = bytes;

    while (n) {
        size_t off = at % SPEC_LINE;
        size_t len = MIN(n, SPEC_LINE - off);
        SpecLine *line = spec_line(cpu, at - off, true);

        memcpy(line->bytes + off, from, len);
        memset(line->valid + off, 1, len);
        at += len;
        from += len;
        n -= len;
    }
}

/*
 * PLAN 04 §2.5: "`spec_load(cpu, addr, n, out)` fills from valid line bytes
 * and then memory."
 * Memory is read for the bytes no store of the session wrote, and for no
 * other.
 */
void spec_load(CPUState *cpu, void *addr, size_t n, void *out)
{
    uintptr_t at = (uintptr_t)addr;
    uint8_t *to = out;

    while (n) {
        size_t off = at % SPEC_LINE;
        size_t len = MIN(n, SPEC_LINE - off);
        SpecLine *line = spec_line(cpu, at - off, false);
        const uint8_t *mem = (const uint8_t *)at;

        if (!line) {
            memcpy(to, mem, len);
        } else {
            for (size_t i = 0; i < len; i++) {
                to[i] = line->valid[off + i] ? line->bytes[off + i] : mem[i];
            }
        }
        at += len;
        to += len;
        n -= len;
    }
}

/*
 * PLAN 04 §2.5: "`atomic_mmu_lookup` returns a pointer into a line
 * pre-filled from memory (aligned so host atomics work)."
 * The operation is on @n bytes at @addr, @n a power of two no greater than
 * a line and @addr a multiple of it, so the bytes are of one line.  What
 * the operation leaves there is the session's, as a store's bytes are.
 * With no memory behind the access (@addr NULL) the read is not made: the
 * bytes are zero, and the operation works on a line of no address, which
 * no load finds.
 * PLAN 04 §2.5: "an unmapped page: no access, value 0, the load position
 * recorded in `cpu->plugin_spec_absent` for the instruction;"
 */
void *spec_atomic(CPUState *cpu, void *addr, size_t n)
{
    uintptr_t at = (uintptr_t)addr;
    size_t off = at % SPEC_LINE;
    SpecLine *line = spec_line(cpu, at - off, true);

    g_assert(n <= SPEC_LINE && off % n == 0);
    spec_loaded(cpu, !addr);
    if (!addr) {
        memset(line, 0, sizeof(*line));
        return line->bytes;
    }
    for (size_t i = 0; i < n; i++) {
        if (!line->valid[off + i]) {
            line->bytes[off + i] = ((const uint8_t *)at)[i];
            line->valid[off + i] = 1;
        }
    }
    return line->bytes + off;
}

/*
 * PLAN 04 §2.5: "value 0, the load position recorded in
 * `cpu->plugin_spec_absent` for the instruction;"
 * The loads of the instruction in flight are counted as they are made, and
 * one the session did not read is marked by its count.  A load counted
 * past the set's end is marked by the set's last bit.
 */
static unsigned int spec_load_bit(const CPUState *cpu, unsigned int count)
{
    return MIN(count, ARRAY_SIZE(cpu->plugin_spec_absent) * 64 - 1);
}

void spec_loaded(CPUState *cpu, bool absent)
{
    unsigned int load = spec_load_bit(cpu, cpu->plugin_spec_loads);

    if (absent) {
        cpu->plugin_spec_absent[load / 64] |= 1ull << (load % 64);
    }
    if (cpu->plugin_spec_loads < UINT16_MAX) {
        cpu->plugin_spec_loads++;
    }
}

/*
 * PLAN 02 §6.3: "A load from a page that is absent or unreadable has no
 * value."
 * Whether the load the instruction in flight made last is one its session
 * did not read: what the memory callback that follows the load is told of
 * its value.
 */
bool spec_load_absent(const CPUState *cpu)
{
    unsigned int load;

    if (!cpu->plugin_spec_mode || !cpu->plugin_spec_loads) {
        return false;
    }
    load = spec_load_bit(cpu, cpu->plugin_spec_loads - 1);
    return cpu->plugin_spec_absent[load / 64] >> (load % 64) & 1;
}

/*
 * PLAN 04 §2.5: "restore; invalidate the logged TLB entries; discard the
 * buffer; thaw and resync the clock (P6);"
 */
void spec_discard(CPUState *cpu)
{
    if (cpu->plugin_spec_store) {
        g_hash_table_remove_all(cpu->plugin_spec_store);
    }
}

/*
 * PLAN 04 §2.5: "`Cause.IP7..2` during a session are logged outside the
 * snapshot and re-applied over the restore;"
 * A change is one a device or another vCPU makes: what the vCPU's own
 * execution writes in its session is the guest's, and rolls back.  The
 * session opens and ends with the big lock held, as every change arrives,
 * so each change is before the session, in it, or after it.
 */
typedef struct SpecLineChange {
    PluginSpecLineFn *replay;
    uint64_t a, b;
} SpecLineChange;

bool cpu_plugin_spec_defer_line(CPUState *cpu, PluginSpecLineFn *replay,
                                uint64_t a, uint64_t b)
{
    SpecLineChange change = { .replay = replay, .a = a, .b = b };

    if (!cpu->plugin_spec_mode || current_cpu == cpu) {
        return false;
    }
    if (!cpu->plugin_spec_lines) {
        cpu->plugin_spec_lines = g_array_new(false, false, sizeof(change));
    }
    g_array_append_val(cpu->plugin_spec_lines, change);
    return true;
}

/*
 * PLAN 04 §2.5: "replay deferred interrupt-line changes; clear the mode"
 * Each change is made as it would have been had it arrived now, in the
 * order they arrived, by the function that makes it outside a session:
 * the mode is clear as the first is made, so that none of them meets a
 * gate of the session's.
 */
void spec_lines_replay(CPUState *cpu)
{
    GArray *lines = cpu->plugin_spec_lines;

    g_assert(!cpu->plugin_spec_mode);
    for (guint i = 0; lines && i < lines->len; i++) {
        SpecLineChange *change = &g_array_index(lines, SpecLineChange, i);

        change->replay(cpu, change->a, change->b);
    }
    if (lines) {
        g_array_set_size(lines, 0);
    }
}
