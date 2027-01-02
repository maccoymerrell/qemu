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
// The closes a machine's shutdown and reset make are made at P8's hooks.
// PLAN 03 §T7: "`SHUTDOWN`, `RESET` hooks: if a window is open → seal every vCPU's `open` as CUT"

#ifndef CHAMPSIM_TRACER_WINDOW_H
#define CHAMPSIM_TRACER_WINDOW_H

#include <atomic>
#include <chrono>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <memory_resource>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_context.h"
#include "champsim_tracer_emit.h"
#include "champsim_tracer_encode.h"
#include "champsim_tracer_entry.h"
#include "champsim_tracer_marker.h"
#include "champsim_tracer_stats.h"
#include "champsim_tracer_template.h"
#include "champsim_tracer_writer.h"

namespace champsim_tracer {

// The count windows and SimPoint regions are placed on (03 T7 `PositionClock`).
// PLAN 02 §8.2: "The position counts correct-path instructions exactly as the BBV plugin counts
// them, never wrong-path ones"
// PLAN 03 §T7: "user mode: thread → count; system mode: process clock count"
// A count is its thread's own, except where a window that opens at an event sets them all to 0;
// a map's element never moves, so each vCPU keeps the place of its thread's.
struct PositionClock {
    std::unordered_map<const Thread *, std::atomic<uint64_t>> by_thread;    // user mode
    std::atomic<uint64_t> process{ 0 };     // system mode
    // The position at which the counts were last set to 0: a position is this and a count.
    std::atomic<uint64_t> origin{ 0 };
    // How many times the counts were set to 0: a vCPU that has blocks still to credit to its
    // thread's count (Tracer.ahead) finds here that they were entered before the counts began
    // again.
    std::atomic<uint64_t> restarts{ 0 };
};

// The largest count: a window with no stop never reaches it.
constexpr uint64_t NO_STOP = std::numeric_limits<uint64_t>::max();

// What a vCPU's slot of Tracer.ahead holds where its thread's position is the one a window is
// next decided at; the emulator's test of the slot is unsigned.
// PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
// next boundary"
constexpr uint64_t REACHED = uint64_t{ 1 } << 63;

enum class WindowMode : uint8_t { ICOUNT, SYMBOL, SIMPOINT, MARKER };

// One window (03 T7 `Window`).
// PLAN 03 §T7: "mode ∈ {ICOUNT, SYMBOL, SIMPOINT, MARKER}, start, stop (budget end), keys"
struct Window {
    WindowMode mode = WindowMode::ICOUNT;
    uint64_t start = 0;                     // the position the window opens past
    uint64_t stop = 0;                      // the budget's end
    // How many instructions after its start are a SimPoint region's warmup; its SimPoint is
    // where they end.
    // PLAN 03 §T7: "`warmup` moves the open earlier by `warmup` instructions (clamped at 0,
    // recorded)"
    uint64_t warmup = 0;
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
    // Under BUDGET, the thread whose block is the segment's last and where that block starts;
    // then, from that block's end to the close, the vCPU that seals it: its entry of the block
    // is the thread's last in the segment, and the close that follows its seal is the
    // segment's.  What another vCPU seals up to that close is the segment's as well.
    // PLAN 03 §T7: "this block is the last; after its terminator seals, close with `BUDGET`"
    const Thread *closer = nullptr;
    std::optional<unsigned int> sealing;
    uint64_t last_block = 0;
    bool warmed = false;                    // the position has crossed the end of the warmup
    std::string name;                       // the trace's file, less its `.cst`
    std::chrono::steady_clock::time_point since;    // when it opened, on the host's clock
    // How long plugin work had held the guest's clock still when the segment opened.
    // PLAN 04 §2.6: "`time_shift_ns` = the sum of every frozen interval in a run (both freezes)"
    uint64_t shift_since = 0;
    // Whether the page mappings in force at the open are with the encoder.  A segment opened
    // where no vCPU runs yet is owed them until one starts.
    // PLAN 02 §9.6: "The page mappings in force when the segment opens are recorded as a
    // separate member of the trace container"
    bool mapped = false;
    // Its place among the run's segments, from 1: a thread's register file is owed to the
    // segments opened since it was last written.
    // PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
    uint64_t ordinal = 0;
};

// One region of a SimPoint schedule: it opens `warmup` instructions ahead of its SimPoint, and
// its length holds them.
struct Region {
    uint64_t start = 0;
    uint64_t length = 0;
    double weight = 0.0;
    uint64_t warmup = 0;
};

// PLAN 03 §T7: "regions in ascending start; each region a fresh `Segment` (new store, history,
// encoder)"
// An `icount` window is a schedule of one region.
struct Schedule {
    std::vector<Region> regions;
    size_t next = 0;                        // the first region that has not opened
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
    // The bytes of wrong-path-minted templates a segment holds before those on the wire give
    // their content up; 0: no limit.  A named option: nothing reaches the tracer unnamed.
    // PLAN 04 §0.4: "No environment variable changes behaviour (02 §8.6, 02a §10)."
    uint64_t wp_template_limit = 256ull << 20;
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

// Whether the user picked a marker window: the one mode whose capture is gated by content.
// PLAN 02 §8.4: "In a user-mode window that is not a marker window, the marker bytes are
// ordinary instructions"
inline bool marker_window(const Options &options)
{
    return options.window && options.window->mode == WindowMode::MARKER;
}

// Everything one vCPU owns (04 §3.1's per-vCPU record).  Only that vCPU's thread touches it,
// with two exceptions: refresh_owed, which T7 sets from the vCPU that changed the latch set, and
// the end of the run (end_run), which seals what every vCPU has open once the emulator has
// stopped them all.
// PLAN 04 §3.1: "allocate the per-vCPU record: `VcpuDecode`, `VcpuBuild`, `Context`,
// `Exclusion`, the access buffer"
// PLAN 03 §4: "Per-vCPU structures are touched only by their vCPU's thread."
struct Vcpu {
    // The vCPU ran the END that closes the last window: what it executes from the end of that
    // block until the emulator has stopped it is no part of the trace.
    // PLAN 02 §8.5: "END closes on the whole block it fired in"
    bool ended = false;
    // The arena the vCPU's entries, and the vectors inside them, are allocated from.
    // PLAN 04 §0.4: "Hot-path allocation only from per-vCPU arenas."
    std::pmr::unsynchronized_pool_resource arena;
    // No VcpuDecode: a block whose terminator is not decoded yet is found through its
    // segment's store, by the instructions it has (TemplateStore::find_or_create), where an
    // entry of the block is next sealed.
    VcpuBuild build;
    Context ctx;
    // No Exclusion: an excluded handler is its thread's (Thread.exclusion), as the thread may
    // resume on another vCPU while other threads run on this one.
    // PLAN 02 §4: "What runs in between belongs to whichever threads run (§5)."
    std::vector<Access> accesses;           // the access buffer: mem fills it, after empties it
    // PLAN 04 §3.5: "T7 sets the flag on every vCPU at each latch change"
    std::atomic<bool> refresh_owed{false};
    // How long the traced program's clock had stood still when the gate was last read again
    // for it, in instructions and in milliseconds (the sweeps).
    uint64_t read_at = 0;
    int64_t read_ms = 0;
    // Which of the vCPU's instructions the instrument was last told to deliver (set_level).
    qemu_plugin_after_level level = QEMU_PLUGIN_AFTER_ALL;
    // How many segments had opened when the vCPU last began a block: what it records goes to
    // those alone.  A segment another vCPU opened while this one was inside a block has from it
    // the next block on.
    // PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its
    // start, so a window's first entry is a whole block (§8.5)."
    uint64_t joined = 0;
    // User mode: the thread the vCPU counts for, and the place of its count.
    // PLAN 02 §8.2: "In user mode the count is kept per thread, as the BBV plugin keeps it"
    const Thread *counted = nullptr;
    std::atomic<uint64_t> *position = nullptr;
    // What the vCPU's slot of Tracer.ahead held when the blocks entered were last credited to
    // the count, how many times the counts had begun again by then, and the position due
    // (Tracer.due) the slot was then set against.  Where the counts have begun again since, or
    // the position due is another, the vCPU's next block runs `count` (asked).
    // PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
    // next boundary"
    uint64_t seen = 0;
    uint64_t restarts = 0;
    uint64_t awaited = 0;
};

// The record of vCPU `vcpu`.  The table is champsim_tracer.cc's, which allocates a record in
// the vCPU's init callback, before the vCPU translates or executes anything.
Vcpu &vcpu_of(unsigned int vcpu);

// The record of vCPU `vcpu`, or none where its init callback has not run yet.
Vcpu *vcpu_record(unsigned int vcpu);

// What the block-entry callback of a translation block is told of it: where it starts and how
// many instructions it holds.  The start is where a thread's execution at the entry begins,
// the count what the position advances by.
// PLAN 04 §3.7: "the `vcpu_tb_exec` callback registered per translation block with `udata =
// n_insns`"
struct BlockHead {
    uint64_t pc = 0;
    uint64_t insns = 0;
    // Whether QEMU's symbol at `pc` is the one a `symbol` window names.
    // PLAN 03 §T7: "The `symbol` window counts block entries whose template's `symbol` is the
    // named one and opens at the Nth."
    bool named = false;
    // How many the BBV plugin counts as execution enters here: more than `insns` where the
    // tracer's own callbacks made the host's code of the block too long, and the emulator cut
    // the block in two for it, which the emulator states (qemu_plugin_tb_n_insns_uncut).  A
    // window opens and closes as though it had not.
    // PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size and host load change
    // nothing on the correct path"
    uint64_t whole = 0;

    bool operator<(const BlockHead &other) const
    {
        return pc != other.pc         ? pc < other.pc
               : insns != other.insns ? insns < other.insns
                                      : whole < other.whole;
    }
};

// Everything the vCPUs share: what was fixed at install, the tables that live for the run, and
// the open segments.
// PLAN 03 §4: "`ThreadTable`, `SpaceTable`, `LatchSet` and the encoder are guarded by one lock
// held for the duration of a mutation, never across a session."
struct Tracer {
    // One slot a vCPU: the vCPU's next block is to run `count`.  The vCPU writes its own
    // (set_level); another turns it on where it changes what this one is to find there (a
    // latch, a segment opened), and the emulator tests it at each block's entry.
    // PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
    // next boundary"
    qemu_plugin_u64 counting = {};
    // One slot a vCPU, in a user-mode run with a window: the translated code adds each block's
    // instructions to it as the block is entered, and the emulator runs `count` where it has
    // reached REACHED.  The vCPU sets it to its thread's position less the one a window is
    // next decided at (Tracer.due), and REACHED more, so `count` runs at the block whose entry
    // takes the position there and at none before it; with no such position it is set to 0.
    // What the slot has advanced by since the vCPU last looked (Vcpu.seen) is the instructions
    // of the blocks entered since, which are credited to the thread's count there.
    // PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
    // next boundary"
    // PLAN 02 §8.2: "In user mode the count is kept per thread, as the BBV plugin keeps it"
    qemu_plugin_u64 ahead = {};
    qemu_plugin_id_t id = 0;                // the plugin, as the emulator names it
    Options options;
    bool system = false;                    // a *-softmmu run
    std::string target_name;                // the ISA, as QEMU names it
    std::string command;                    // the QEMU command line, for the header
    std::mutex lock;                        // the one lock
    Decoded decoded;                        // the facts of every translated instruction
    // Every translation's head, once however often it is translated: a set's element never
    // moves, so each is its translations' callback data for the run.
    std::set<BlockHead> heads;
    ThreadTable threads;
    SpaceTable spaces;
    // PLAN 04 §2.7: "owner absent when no doorbell was observed"
    Doorbells doorbells;
    LatchSet latches;
    // The target's START ([0]) and END ([1]) sequences, under a marker window.
    // PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach`
    // writes)"
    CstMarkerSeq markers[2] = {};
    // Whether the run is ending, by an END that closed the last window or for want of a window
    // still to open, and as what: an END or a budget another vCPU completes meanwhile ends
    // nothing more.
    // PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a"
    std::atomic<bool> closing{ false };
    Close reason = Close::EXIT;
    // Whether a segment's writer has failed (emit::push): the run ends at the next block a vCPU
    // that records comes to, as it does where no block boundary is coming.
    // PLAN 04 §3.11: "a non-zero status or a short write closes the segment with the write error
    // as its reason and the run exits non-zero"
    std::atomic<bool> failing{ false };
    PositionClock clock;
    Schedule schedule;                      // the regions a count window opens
    // How many more times the block of a `symbol` window's symbol is to be entered.
    // PLAN 02 §8.1: "`icount` (start/stop), `symbol` (Nth occurrence), `simpoint` (a schedule"
    std::atomic<uint64_t> sought{ 0 };
    // The least position at which a window is to open or close or a warmup ends: a tick short
    // of it has no window to decide.  It changes under the lock and is read without it.
    std::atomic<uint64_t> due{ NO_STOP };
    // The sweeps of a system-mode run, from the first START on: the instructions every context
    // has entered since the process clock last advanced, and since a gated context last
    // executed; and when that was, in milliseconds of the host's clock, under latch_timeout.
    // PLAN 03 §T7: "`CEILING`: a sweep at every tick:
    // `insns_any_context_since_clock_advanced > stall_ceiling_any`"
    std::atomic<bool> sweeping{ false };
    std::atomic<uint64_t> stalled{ 0 };
    std::atomic<uint64_t> idle{ 0 };
    std::atomic<int64_t> gated_ms{ 0 };
    std::atomic<int64_t> advanced_ms{ 0 };  // when the clock last advanced, under latch_timeout
    // The open segments: one, except where SimPoint regions overlap.
    // PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and
    // excursion independently"
    std::vector<std::unique_ptr<Segment>> segments;
    // The segments whose budget closed while entries sealed in them were held (a terminator's
    // during its excursion): closed to everything but those entries, and finalized behind the
    // last of them.
    // PLAN 02 §8.3: "its complete trace, and a region's trace is the same whether traced alone or
    // as one of N"
    std::vector<std::unique_ptr<Segment>> awaited;
    // The segments opened so far.  It changes under the lock and is read at every tick without
    // it.
    std::atomic<uint64_t> opened{ 0 };
    std::atomic<size_t> live{ 0 };          // how many are open, likewise
};

// The one Tracer of the run, defined in champsim_tracer.cc.
Tracer &tracer();

// Whether what the vCPU executes is recorded: its context is gated and a segment is open.
// PLAN 03 §T4: "Only a gated context is traced (entries, excursions, clock); an ungated
// context's `after` callbacks apply events and return."
// PLAN 02 §8.5: "Before a window opens nothing is recorded, but the position and thread
// identity are kept exactly."
inline bool traces(const Vcpu &self)
{
    return self.ctx.gated && tracer().live != 0;
}

// Whether the instruction the vCPU retires is recorded: what it executes is traced, and it is no
// part of a handler left out of its thread.  What is not recorded is not delivered one
// instruction at a time either (set_level).
// PLAN 02 §4: "The handler and everything it runs are excluded, from delivery to the return to
// the interrupted PC"
inline bool records(const Vcpu &self)
{
    return traces(self) && !(self.ctx.thread != nullptr && self.ctx.thread->exclusion);
}

// Whether the position counts the block the vCPU comes to: every thread's under a window of a
// user-mode run, and in system mode the user instructions of a context the clock is kept for.
// PLAN 03 §T7: "user mode: `clock[ctx.thread] += n`; system mode: if `gated && ctx.priv ==
// PRIV_USER`: `clock += n`"
inline bool counts(const Vcpu &self)
{
    const Tracer &state = tracer();

    return state.system ? self.ctx.clocked && priv_is_user(self.ctx.priv)
                        : state.options.window.has_value();
}

// Whether the vCPU's blocks are counted by the translated code itself (Tracer.ahead): a
// user-mode run's, under a window.
// PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
// next boundary, in user mode; system mode keeps the plain callback"
inline bool counts_ahead(const Vcpu &self)
{
    return !tracer().system && counts(self);
}

// Whether the vCPU's next block is to run `count` whatever its position: in system mode the
// position counts it; in user mode `count` has something of the vCPU's own to settle, which is
// that its thread is not the one its count is kept for yet, that the counts have begun again
// since its blocks were last credited, or that its slot stands against a position due that is
// no longer the one; the sweeps count every context's; or another vCPU left the vCPU something
// to find there (a gate to read again, a segment to join).  The vCPU's flag (Tracer.counting)
// is written from this and from nothing else (set_level), at `tick` as at `count`: what only
// `count` settles is therefore stated here, so that a `tick` ahead of it takes nothing away.
// PLAN 04 §3.5: "at the vCPU's next `tick` when its `refresh_owed` flag is set"
// PLAN 03 §T7: "`CEILING`: a sweep at every tick:
// `insns_any_context_since_clock_advanced > stall_ceiling_any`"
// PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
// next boundary"
inline bool asked(const Vcpu &self)
{
    const Tracer &state = tracer();
    const bool unsettled = self.counted != self.ctx.thread ||
                           self.restarts != state.clock.restarts || self.awaited != state.due;
    const bool clock = state.system ? counts(self) : counts(self) && unsettled;

    return clock || state.sweeping || self.refresh_owed || self.joined != state.opened;
}

// The block-entry callbacks of every translation block; `udata` is the block's BlockHead.
// PLAN 04 §3.7: "the `vcpu_tb_exec` callback registered per translation block with `udata =
// n_insns`"
//
// `tick` goes with the deliveries: the emulator makes it where the vCPU's instructions are
// delivered or an event waits to be drained, and makes no call for it on a vCPU that has
// neither.  `count` follows it on a vCPU whose slot is on (Tracer.counting), delivered to or
// not: an untraced stretch the position does not count runs with no call at its blocks.  In a
// user-mode run with a window the translated code counts each block itself (Tracer.ahead), and
// `count` runs at the block that takes the thread's position to the one a window is next
// decided at, at every block of a `symbol` window's symbol, and where the vCPU's slot is on: a
// stretch with no window to decide runs with no call at its blocks either.  Where both of its
// conditions hold at one entry it is called twice, and the second call finds the slot where
// the first left it and does nothing.
// PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
// next boundary, in user mode; system mode keeps the plain callback"
//
// `count`, in order: advance the clock (user mode: the thread's count, by the blocks entered
// since it last ran; system mode: the process clock, for a gated context at user privilege);
// decide the window; run the ceiling and idle sweeps.  With c the count before and c' the count
// after:
// PLAN 03 §T7: "if no window open and `c' > start`: open the segment now; this block is traced
// whole"
// PLAN 03 §T7: "if a window is open and `c' >= stop`: this block is the last; after its
// terminator seals, close with `BUDGET`"
// For the second, tick records BUDGET in the segment's `close`; the close itself waits for the
// block's terminator.  A translation block that goes on a block begun before it opens nothing:
// the window opens at the next that begins one.
// Before all of these, in either callback, the events that precede the block are applied and a
// vCPU whose gate a latch change made stale has it refreshed at the first that is a block's
// entry; after them, a traced context's thread has its register file written to the segments
// that lack it: the block's first instruction has not run, so it is the state the block begins
// with, at the block's start.  Both are registered reading the registers.
// PLAN 04 §3.5: "at the vCPU's next `tick` when its `refresh_owed` flag is set"
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
void tick(unsigned int vcpu, void *udata);
void count(unsigned int vcpu, void *udata);

// A vCPU starts, a new thread's or one given an ended thread's index: its first block runs
// `count`, and the blocks it enters from here are its thread's.
// PLAN 02 §8.2: "In user mode the count is kept per thread, as the BBV plugin keeps it"
void count_starts(unsigned int vcpu);

// The vCPU's slot of Tracer.ahead as it stands, and put back as it stood: a session's blocks
// are entered through the same translated code, and the position is none of theirs.
// PLAN 03 §T6: "the position clock does not advance; a marker match on the wrong path is ignored."
uint64_t count_kept(unsigned int vcpu);
void count_put_back(unsigned int vcpu, uint64_t kept);

// The emulator's word that a vCPU's events wait with no block entry and no instruction coming
// to apply them: a delivery whose handler cannot be fetched.  They are applied where it is made.
// PLAN 03 §P3: "The queue never drops. The plugin drains at the start of every `after` callback"
void waiting(qemu_plugin_id_t id, unsigned int vcpu);

// What install does of the window: with none the whole run is one, and its segment opens; a
// count window's regions are laid out, and a `symbol` window's occurrences are to be counted.
// PLAN 04 §3.1: "Open the first `Segment` when the window is "whole run" (no `trace_window`);
// otherwise the window opens by T7."
void arm_window();

// Fill the Tracer's START and END sequences for the target and register them with the
// instrument as never-split sequences.  Install calls it for a marker window.
// PLAN 04 §3.1: "nosplit sequences (T7 markers, system mode or `marker` window)"
void register_markers();

// The START and END sequences, when `last`, the sequence's last instruction, retires.  T3.after
// calls them, and only where T2.6 found the sequence whole in the translation that ran it: a
// translation is entered at its first instruction and P7 keeps a sequence inside one, so the
// instruction was reached from the sequence's first.
// PLAN 04 §3.7: "retires on the correct path with `exec.key.index == k` and the block was
// entered at its first instruction"
// PLAN 02 §8.4: "a jump into the middle of the sequence is not a marker, and a wrong path never
// fires one"
//
// START latches the sequence's address and marks every vCPU's gate for a refresh; the first
// zeroes the clock and opens the window, or, with a schedule composed onto it, leaves the
// schedule's regions to open on the clock that begins there.  It refuses first when the core
// reports no programmed address-space root.  The vCPU that ran it is gated at its next block
// entry, where the window's first entry begins.
// PLAN 02 §0: "A window opens at the block entry at which the position (§8.2) crosses its
// start, so a window's first entry is a whole block (§8.5)."
void marker_start(unsigned int vcpu, const Insn *last);

// END with nothing latched ends the run as a defect.  In a context that maps a latched START it
// owes its thread's block a close, resolved at that block's terminator (end_closes); in any other
// it is ignored.  A context whose gate a latch change made stale is judged by what is latched
// now, so an END in START's own block is START's process's.
// PLAN 02 §8.4: "the block END fired in is recorded whole `[ruling 2026-08-15]`"
// PLAN 03 §T7: "An END with nothing latched: hard failure (02 §8.4). END in an ungated context:
// ignored."
void marker_end(unsigned int vcpu, const Insn *last);

// T7's part at a block's terminator, from its delivery and ahead of its seal.  Where the thread
// ran END in that block, every latched address the context maps is unlatched.  Returns whether
// nothing is left latched, and the run ends with this block (close_at_end), so that the entry
// about to be sealed is its thread's last.  An END that unlatches nothing ends the run as a
// defect; under TRACE_ALL an END in a process that latched nothing is not looked for.  The
// Tracer's lock is taken through `hold`, let go while the addresses are read, and held on
// return.
// PLAN 03 §T7: "`LatchSet.remove(v')` for every latched `v'` the current context maps (all
// contexts mapping those bytes are un-gated: identity is content)"
// PLAN 01 §3.7: "A detected correct-path END finalizes and terminates. An END that closes no
// window is a trace-invalidating defect, not a benign no-op."
// PLAN 02 §8.4: "END is looked for only in a latched process `[ruling 2026-11-04]`"
bool end_closes(std::unique_lock<std::mutex> &hold, unsigned int vcpu);

// Whether the block that ends with `insn` is the last of a segment whose budget it completed;
// its entry, sealed next, is then its thread's last there.  A bulk-memory instruction whose
// loop goes on ends no window: the last block is its next iteration's.  The caller holds the
// Tracer's lock.
// PLAN 02 §8.5: "closes on the whole block that completes its budget"
// PLAN format §5.2: "a window never ends part-way through one architectural instruction's
// iterations"
bool budget_ends(unsigned int vcpu, const Insn *insn, const InsnExec *exec);

// The segments that block was the last of close, the block sealed.  Where another is open or a
// region is still to open the run goes on, and what the other threads have of a block then is
// of no use to the closed segment, which has each of them up to the last block it ended.  Where
// none is, the run ends here as at an END: a traced run does not outlive its trace.
// PLAN 02 §8.1: "The user picks exactly one, as the golden's `quickstart` documents them, with
// the defaults and refusals stated there"
void close_at_budget(std::unique_lock<std::mutex> &hold, unsigned int vcpu);

// The run ends at the block that closed the last window, once that is sealed, as it ends where a
// program exits: the emulator is asked to stop every vCPU, and the close is made when it has
// (end_run, for the Tracer's `reason`), after which the process exits.  Until then the other
// vCPUs execute and are recorded; vCPU `vcpu`, whose callback the caller is in, records nothing
// more.  `hold` holds the Tracer's lock, which is let go while the emulator is asked and held
// again on return.
// PLAN 02 §8.4: "**END kills the tracer**, regardless of SimPoints, just as a"
// PLAN 02 §8.4: "program ending in user mode would `[ruling 2026-08-02]`; the block END fired in"
// PLAN 03 §T7: "if `LatchSet` is empty → segment close `END`, and the run ends."
void close_at_end(std::unique_lock<std::mutex> &hold, unsigned int vcpu);

// The run ends for `reason` with every vCPU stopped by the emulator: none is in a callback of the
// tracer and none begins one.  What each vCPU has open is its thread's last (end_work), and
// every open segment closes.  A window that never opened is alarmed.  The caller holds the
// Tracer's lock.
// PLAN 04 §3.7: "`close_segment` with no boundary coming (SHUTDOWN/RESET/CEILING) seals every
// vCPU's `open` as CUT first"
// PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
void end_run(Close reason);

// The machine shuts down (`SHUTDOWN`) or is reset (`RESET`), told by the emulator on a vCPU with
// every other vCPU outside the code it executes.  With a window open, a segment's or a START's
// whose regions are still to come, the run ends here as an error that names the cause and the
// call does not return; with none it does nothing.  It takes the Tracer's lock.
// PLAN 03 §T7: "close; exit non-zero naming the cause. With no window open: nothing."
void machine_ends(Close reason);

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

// A segment holds every entry sealed while it was open, and an entry is not always written
// where it is sealed: a terminator's entry waits for its wrong path, which runs without the
// lock.  A budget met while such an entry is held does not finalize the segment: the segment
// leaves the open ones and waits.  It is found by its ordinal as an open one is (taking); and
// where an entry held for `segment` has been written or left out (entry_released) one that
// waits is finalized once nothing is held for it.  `segment` may be gone on return.  The caller
// holds the Tracer's lock.
// PLAN 02 §8.3: "its complete trace, and a region's trace is the same whether traced alone or as
// one of N"
Segment *taking(uint64_t ordinal);
void entry_released(Segment &segment);

// PLAN 03 §T7: "every thread still live ends here (`thread_end` on its final entry)"
// Then the encoder writes the end of the body, the templates not yet written and the header.
// PLAN 03 §T7: "counters, alerts and `close` go to the stats sidecar (SHUTDOWN, RESET and
// CEILING read as incomplete); drain the writer; close the container"
void finalize(Segment &segment);

// Say, once, which regions the run ended before opening, and count them against the segments
// that are open.  The caller holds the Tracer's lock.
// PLAN 02 §8.3: "If the run ends before the last scheduled region is traced, the tracer alarms
// loudly, naming the regions not traced"
void alarm_unopened();

// Read a SimPoint schedule file into regions sorted by start.  A `simulation` of 0 is one
// interval.  The weights are those of the file beside it, where there is one.
// PLAN 02 §8.3: "The schedule file, `interval`, `warmup`, `simulation` and the sibling weights
// file are the golden's, as `quickstart` documents them."
// PLAN 03 §T7: "`warmup` moves the open earlier by `warmup` instructions (clamped at 0,
// recorded)"
// PLAN 02 §8.3: "If the run ends before the last scheduled region is traced, the tracer alarms
// loudly, naming the regions not traced"
Schedule schedule_load(const std::string &path, uint64_t interval, uint64_t warmup,
                       uint64_t simulation);

// The file name of the region whose SimPoint is at `position`, less the `.cst` the writer gives
// it.
// PLAN 04 §3.7: "`<basename>-<positionB>.cst` with `_` for the decimal point"
std::string segment_name(uint64_t position);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_WINDOW_H
