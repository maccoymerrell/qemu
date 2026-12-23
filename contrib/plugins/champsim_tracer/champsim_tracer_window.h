/*
 * PLAN 04 §1.1: "`champsim_tracer_window.{h,cc}` | T7 | `PositionClock`, `Window`, `Segment`,
 * `Schedule`, tick, open/close, markers, SimPoint, closes, finalize"
 *
 * ChampSim Tracer, part T7: the position clock, windows, markers and segments
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// T7 decides when the trace is being written: it keeps the position windows are placed on,
// opens a segment where a window starts, and closes it for exactly one reason.  A segment is
// one stand-alone trace and shares nothing with another.
// PLAN 02 §8.3: "own header, own templates, own body, carrying nothing from a prior region, no
// branch history, no dictionary state, no counts"
//
// This header also puts the state of the run together.  It sits above every structure the
// other parts declare, so it is where the parsed options, the record of one vCPU and the
// tables the vCPUs share are declared for all of them; the storage is champsim_tracer.cc's.
// The refusals that read the options are T7's.
// PLAN 03 §T7: "Install refusals (02 §8.1, §8.6): unknown option; a window key from another
// mode"
//
// SKELETON: open_segment, record_mappings, close_segment and finalize are written; the
// clock's tick, the markers, the schedule and segment_name are declarations only.  What
// another part brings to a segment's close lands with that part: the cuts of a close with no
// boundary coming (T3), the sidecar (T10).

#ifndef CHAMPSIM_TRACER_WINDOW_H
#define CHAMPSIM_TRACER_WINDOW_H

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <memory_resource>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_context.h"
#include "champsim_tracer_emit.h"
#include "champsim_tracer_encode.h"
#include "champsim_tracer_entry.h"
#include "champsim_tracer_stats.h"
#include "champsim_tracer_template.h"
#include "champsim_tracer_writer.h"

namespace champsim_tracer {

// The count windows and SimPoint regions are placed on (03 T7 `PositionClock`).
// PLAN 02 §8.2: "The position counts correct-path instructions exactly as the BBV plugin counts
// them, never wrong-path ones"
// PLAN 03 §T7: "user mode: thread → count; system mode: process clock count"
struct PositionClock {
    std::unordered_map<const Thread *, uint64_t> by_thread;     // user mode
    uint64_t process = 0;                                       // system mode
};

enum class WindowMode : uint8_t { ICOUNT, SYMBOL, SIMPOINT, MARKER };

// One window (03 T7 `Window`).
// PLAN 03 §T7: "mode ∈ {ICOUNT, SYMBOL, SIMPOINT, MARKER}, start, stop (budget end), keys"
struct Window {
    WindowMode mode = WindowMode::ICOUNT;
    uint64_t start = 0;                     // the position the window opens past
    uint64_t stop = 0;                      // the budget's end
    std::map<std::string, std::string> keys;    // the mode's keys, as the user gave them
};

// One stand-alone trace (03 T7 `Segment`).
// PLAN 03 §T7: "store: TemplateStore, encoder, writer, counters"
struct Segment {
    Window window;                          // the region the segment covers
    std::optional<double> weight;           // the SimPoint weight
    TemplateStore store;
    std::unique_ptr<Encoder> encoder;
    std::unique_ptr<Writer> writer;
    Counters counters;
    // What the emitter remembers of the segment's stream, the count its body ends with
    // among it.
    // PLAN 03 §T9: "segment finalize | `END` with the entry count"
    EmitState emit;
    std::optional<Close> close;             // the reason, once the segment is to close
    // Whether the page mappings in force at the open are with the encoder.  A segment opened
    // where no vCPU runs yet is owed them until one starts.
    // PLAN 02 §9.6: "The page mappings in force when the segment opens are recorded as a
    // separate member of the trace container"
    bool mapped = false;
};

// One region of a SimPoint schedule.
struct Region {
    uint64_t start = 0;
    uint64_t length = 0;
    double weight = 0.0;
};

// PLAN 03 §T7: "regions in ascending start; each region a fresh `Segment` (new store, history,
// encoder)"
struct Schedule {
    std::vector<Region> regions;
};

// What the user set (04 §3.1 `Options`): every plugin argument reference.rst lists under
// "Plugin arguments", by its own name and with its documented default.
// PLAN 04 §3.1: "Parse options into `Options` (the golden's surface, 02 §8.6"
// PLAN 02 §8.6: "Two are removed: the SMC revision cap (§1.7) and `curtask_off` (a Linux tie,
// §5.2)."
struct Options {
    std::string outfile = "champsim_tracer_out";    // basename of the trace and its sidecars
    std::string compress;                   // per-member compressor command; empty: none
    bool wp = true;
    uint64_t wpdepth = 64;                  // the wrong-path budget, in instructions
    unsigned int wpprune = 0;               // 0, 1 or 2
    bool memdata = false;
    bool regdata = false;
    bool wp_memdata = false;                // memdata's value unless given
    bool wp_regdata = false;                // regdata's value unless given
    uint64_t histogram = 0;                 // buckets; 0: none
    bool faults = true;
    bool interrupts = false;
    bool devio = true;
    bool physaddr = false;
    bool static_templates = false;
    unsigned int static_depth = 4;
    uint64_t iframe_rate = 100000;          // 0 disables
    uint64_t latch_timeout = 0;             // wall-clock milliseconds; 0 disables
    uint64_t latch_idle_insns = 0;          // 0 disables
    uint64_t stall_ceiling_any = 2000000000;    // 0 disables
    std::optional<Window> window;           // trace_window; absent: the whole run is traced
    std::string program;                    // stamped into the header
    std::string comment;                    // stamped into the header
};

// Everything one vCPU owns (04 §3.1's per-vCPU record).  Only that vCPU's thread touches it,
// with one exception: refresh_owed, which T7 sets from the vCPU that changed the latch set.
// PLAN 04 §3.1: "allocate the per-vCPU record: `VcpuDecode`, `VcpuBuild`, `Context`,
// `Exclusion`, the access buffer"
// PLAN 03 §4: "Per-vCPU structures are touched only by their vCPU's thread."
struct Vcpu {
    // The arena the vCPU's entries, and the vectors inside them, are allocated from.
    // PLAN 04 §0.4: "Hot-path allocation only from per-vCPU arenas."
    std::pmr::unsynchronized_pool_resource arena;
    // No VcpuDecode: a block whose terminator is not decoded yet is found through its
    // segment's store, by the PC it expects next (TemplateStore::expecting).
    VcpuBuild build;
    Context ctx;
    std::optional<Exclusion> exclusion;     // present while a handler is being excluded
    std::optional<PendingSpan> span;        // present after a TP_WRITE until resolved
    std::vector<Access> accesses;           // the access buffer: mem fills it, after empties it
    // PLAN 04 §3.5: "T7 sets the flag on every vCPU at each latch change"
    std::atomic<bool> refresh_owed{false};
};

// The record of vCPU `vcpu`.  The table is champsim_tracer.cc's, which allocates a record in
// the vCPU's init callback, before the vCPU translates or executes anything.
Vcpu &vcpu_of(unsigned int vcpu);

// Everything the vCPUs share: what was fixed at install, the tables that live for the run, and
// the open segments.
// PLAN 03 §4: "`ThreadTable`, `SpaceTable`, `LatchSet` and the encoder are guarded by one lock
// held for the duration of a mutation, never across a session."
struct Tracer {
    Options options;
    bool system = false;                    // a *-softmmu run
    std::string target_name;                // the ISA, as QEMU names it
    std::string command;                    // the QEMU command line, for the header
    std::mutex lock;                        // the one lock
    Decoded decoded;                        // the facts of every translated instruction
    ThreadTable threads;
    SpaceTable spaces;
    LatchSet latches;
    PositionClock clock;
    Schedule schedule;                      // the SimPoint regions still to open
    // The open segments: one, except where SimPoint regions overlap.
    // PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and
    // excursion independently"
    std::vector<std::unique_ptr<Segment>> segments;
};

// The one Tracer of the run, defined in champsim_tracer.cc.
Tracer &tracer();

// The block-entry callback of every translation block; `udata` carries the block's
// instruction count.
// PLAN 04 §3.7: "the `vcpu_tb_exec` callback registered per translation block with `udata =
// n_insns`"
//
// In order: advance the clock (user mode: the thread's count; system mode: the process clock,
// for a gated context at user privilege); decide the window; run the ceiling and idle sweeps.
// With c the count before and c' the count after:
// PLAN 03 §T7: "if no window open and `c' > start`: open the segment now; this block is traced
// whole"
// PLAN 03 §T7: "if a window is open and `c' >= stop`: this block is the last; after its
// terminator seals, close with `BUDGET`"
// For the second, tick records BUDGET in the segment's `close`; the close itself waits for the
// block's terminator.
void tick(unsigned int vcpu, void *udata);

// The START and END sequences, when instruction `k` of `tmpl`, the last of the sequence,
// retires.  T3.after calls them, and only for a marker that is one.
// PLAN 04 §3.7: "retires on the correct path with `exec.key.index == k` and the block was
// entered at its first instruction"
// PLAN 02 §8.4: "a jump into the middle of the sequence is not a marker, and a wrong path never
// fires one"
//
// START latches the sequence's address, marks every vCPU's gate for a refresh, zeroes the
// process clock and opens the window; it refuses first when the core reports no programmed
// address-space root.
void marker_start(unsigned int vcpu, Template *tmpl, uint32_t k);

// END, in a gated context, unlatches every latched address the context maps; with nothing left
// latched the segment closes END at the end of the block and the run ends.
// PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a program ending in
// user mode would"
// PLAN 03 §T7: "An END with nothing latched: hard failure (02 §8.4). END in an ungated context:
// ignored."
void marker_end(unsigned int vcpu, Template *tmpl, uint32_t k);

// Open a segment for `window` and add it to the open segments: a fresh store, encoder, writer
// and counters.  Its page mappings are record_mappings's to hand over.
Segment *open_segment(const Window &window);

// The page mappings in force, as vCPU `vcpu` has them, to every open segment that has none
// yet.  The vCPU that opens a segment calls it at the open; a segment opened at install, where
// no vCPU runs and no program is loaded, has them from the first vCPU that starts.  The
// caller does not hold the Tracer's lock: the walk is made outside it.
// PLAN 04 §3.10: "a sorted run-length list of `(vaddr, size, perms, ppage?)` leaves, from
// `walk_mappings` at the segment's open"
void record_mappings(unsigned int vcpu);

// Close for `reason` and finalize.  BUDGET closes the segments tick marked, once the block that
// completed their budget has sealed; every other reason closes every open segment.
// PLAN 04 §3.7: "`close_segment` with no boundary coming (SHUTDOWN/RESET/CEILING) seals every
// vCPU's `open` as CUT first"
// PLAN 02 §8.5: "A close that stops a thread where no block boundary is coming (the ceiling, a
// shutdown or a reset with a window open) is a hard error"
void close_segment(Close reason);

// PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
// Then the encoder writes the end of the body, the templates not yet written and the header.
// PLAN 03 §T7: "counters, alerts and `close` go to the stats sidecar (SHUTDOWN, RESET and
// CEILING read as incomplete); drain the writer; close the container"
void finalize(Segment &segment);

// Read a SimPoint schedule file into regions sorted by start.
// PLAN 03 §T7: "`warmup` moves the open earlier by `warmup` instructions (clamped at 0,
// recorded)"
// PLAN 02 §8.3: "If the run ends before the last scheduled region is traced, the tracer alarms
// loudly, naming the regions not traced"
Schedule schedule_load(const std::string &path, uint64_t interval, uint64_t warmup,
                       uint64_t simulation);

// The file name of the region at `position`.
// PLAN 04 §3.7: "`<basename>-<positionB>.cst` with `_` for the decimal point"
std::string segment_name(uint64_t position);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_WINDOW_H
