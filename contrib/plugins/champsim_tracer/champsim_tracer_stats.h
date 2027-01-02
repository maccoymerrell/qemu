/*
 * PLAN 04 §1.1: "`champsim_tracer_stats.{h,cc}` | T10 | counters, alerts, the stats sidecar"
 *
 * ChampSim Tracer, part T10: statistics and alerts
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// Every condition the tracer counts instead of refusing has one counter here.  A segment's
// counters are its own, and they are written beside its trace when the segment is finalized.
// PLAN 04 §3.12: "written to `<name>.stats.log` at finalize with the segment's `close`, run time
// and close time reported separately"
//
// The sidecar is the one place a reader learns why a segment closed and whether its trace is
// whole; nothing in it is part of the trace.
// PLAN 02 §8.6: "a trace that lost bytes never presents as complete"
//
// Beside the counters the sidecar says what executed: the summary, and under `histogram=N` the
// same account slice by slice.
// PLAN 03 §T10: "Written to the stats sidecar with the segment's `close`."

#ifndef CHAMPSIM_TRACER_STATS_H
#define CHAMPSIM_TRACER_STATS_H

#include <atomic>
#include <string>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_entry.h"
#include "champsim_tracer_vocab.h"

namespace champsim_tracer {

// Why a segment closed (03 T7 `Segment.close`).
// PLAN 02 §8.5: "A segment closes by exactly one of: its budget; END; program exit (user mode);"
// A segment whose bytes did not all reach its container closed by that, whatever else ended it.
// PLAN 03 §T9: "a write error is reported and closes the segment with that error as its reason"
enum class Close : uint8_t { BUDGET, END, EXIT, SHUTDOWN, RESET, CEILING, IDLE, WRITE_ERROR };
constexpr unsigned int CLOSE_COUNT = 8;

// A close that stopped a thread where no block boundary was coming leaves the segment
// incomplete, and so does one that lost bytes; the sidecar says so.
// PLAN 03 §T7: "SHUTDOWN, RESET, CEILING with a window open are the incomplete closes"
// PLAN 02 §8.6: "a trace that lost bytes never presents as complete"
inline bool close_incomplete(Close close)
{
    return close == Close::SHUTDOWN || close == Close::RESET || close == Close::CEILING ||
           close == Close::WRITE_ERROR;
}

// The conditions under which the architecture cannot tell threads apart (03 T4 "Alerts").
// PLAN 02 §5.2: "the tracer **alerts loudly** at the condition, continues, and counts it"
enum class Alert : uint8_t {
    RESUME_WITHOUT_SWITCH,      // work resumes as a different thread, no switch seen before it
    THREAD_ON_TWO_VCPUS,        // a thread appears live on two vCPUs at once
};
constexpr unsigned int ALERT_COUNT = 2;

// What executed, by class: the body of the statistics summary and of each histogram interval.
// It is summed from the entries the emitter pushes, so it is touched only under the emitter's
// lock.
struct Usage {
    uint64_t insns = 0;
    uint64_t loads = 0;
    uint64_t stores = 0;
    uint64_t by_opcode[GEN_OP_VEC_ALU_LONG + 1] = {};
    uint64_t by_kind[KIND_SELFLOOP + 1] = {};
    uint64_t by_src[256] = {};              // indexed by generic register id
    uint64_t by_dst[256] = {};
};

// One Usage for each path.
struct Profile {
    Usage cp;                               // the correct path
    Usage wp;                               // the wrong path
};

// `histogram=N`: the segment's correct-path instructions, in the order the trace holds them, cut
// into slices of one width, each with the Profile of what executed in it.  A window with a stop
// starts with N slices of its span, and one more for what runs past them (the block that
// completes a budget does), which is reported with the Nth.  A segment that outgrows its slices
// has them joined in pairs, at twice the width, so that whatever its length it is reported in N
// slices at most, each exact.  Empty when the option is off.
// PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
struct Histogram {
    uint64_t interval = 0;                  // correct-path instructions per slice
    std::vector<Profile> buckets;           // N + 1 slices
};

// The most slices a histogram is asked for: each holds a Profile.
constexpr unsigned int HISTOGRAM_MOST = 4096;

// Set a segment's histogram up at its open: `slices` of them over a window of `span`
// correct-path instructions, or of one instruction each where the window has no stop (0).
void histogram_open(Histogram &histogram, uint64_t slices, uint64_t span);

// A counter any vCPU's thread may bump.
using Counter = std::atomic<uint64_t>;

// The counters of one segment (03 T7 `Segment.counters`).
struct Counters {
    // PLAN 02 §1.2: "its record states the number it carries and the number it made, and the
    // overflow is counted"
    Counter access_overflows{0};
    Counter excluded_handlers{0};           // handler excursions excluded (02 §4)
    Counter returns_without_level{0};       // an exception return with no open level (03 T4)
    // The entries sealed in the segment and held back from it (a terminator's while its wrong
    // path runs), and those of them written since; and whether its budget closed while one was
    // held still.
    // No entry was lost where the first two agree.
    // PLAN 02 §8.3: "its complete trace, and a region's trace is the same whether traced alone or
    // as one of N"
    Counter entries_held{0};
    Counter entries_released{0};
    Counter closes_awaited{0};
    // PLAN 03 §T4: "Each: one line per segment, a counter, a flag in the segment-close record."
    Counter alerts[ALERT_COUNT]{};
    // PLAN 02 §8.3: "If the run ends before the last scheduled region is traced, the tracer
    // alarms loudly, naming the regions not traced"
    Counter unopened_regions{0};
    // PLAN 02 §9.2: "an address that would fault is skipped and counted"
    Counter static_skips{0};
    Counter rerun_sessions{0};              // sessions ended by RERUN and run again (03 T6.run)
    // The wrong-path-minted templates at the close: the bytes of host memory those with content
    // take, how many gave their content up to the memory limit over the segment, and how many
    // of those a block was seen again as.
    // PLAN 02 §8.6: "a block whose state was freed is the same template when seen again, and
    // nothing on the correct path changes"
    uint64_t templates_wp_bytes = 0;
    uint64_t templates_wp_freed = 0;
    uint64_t templates_wp_restored = 0;
    // The run's decodes at the close, which every segment's templates are made of: the
    // instructions held, and those freed once no template had them.
    // PLAN 02 §8.6: "The memory limit on wrong-path-minted templates frees their state rather
    // than letting it grow"
    uint64_t decoded_insns = 0;
    uint64_t decoded_insns_freed = 0;
    // The device requests started in the segment, and those of them with no owner.
    // PLAN 02 §5.5: "A request whose publishing store was not observed (a device path that
    // bypasses the vCPU) has an absent owner"
    Counter devio_requests{0};
    Counter devio_unowned{0};
    Counter closes[CLOSE_COUNT]{};          // one per close reason

    Profile total;                          // the statistics summary
    Histogram histogram;
};

// Count one alert against the segment and, the first time it occurs in the segment, print its
// line on stderr.
void alert(Counters &counters, Alert which);

// Add one entry the trace holds, with its wrong path, to the segment's summary and to the
// histogram slice its position falls in.  Called by the emitter under its lock, as the entry
// goes to the encoder.
// PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
void account(Counters &counters, const Entry &entry);

// The times a segment reports.
// PLAN 04 §2.6: "reported in the stats sidecar beside run and close time"
struct Times {
    uint64_t run_ns = 0;                    // from the segment's open to the start of its close
    uint64_t close_ns = 0;                  // the close itself: finalize, drain, container
    uint64_t time_shift_ns = 0;             // the measured shift of guest-visible time (02 §7.2)
};

// Write `<name>.stats.log`: the close reason and whether it leaves the segment incomplete, the
// counters, one flag per alert, the times, the summary and the histogram.  `write_error` is the
// writer's error when one closed the segment, empty otherwise.  The summary's lines are
// `<path>_insns`, `_loads` and `_stores` with a count, and `<path>_branch_<name>`,
// `_opcode_<name>`, `_src_<name>` and `_dst_<name>` with a count, `<name>` the one the trace's
// maps give the branch type, the opcode or the register, one line for each that occurred;
// `<path>` is `cp` or `wp`.  The histogram's are `histogram_interval`, `histogram_slices`, and
// the summary's lines under `histogram_` with one count for each slice.
// PLAN 03 §T10: "Written to the stats sidecar with the segment's `close`."
// PLAN 03 §T9: "a write error is reported and closes the segment with that error as its reason"
void write_stats(const std::string &name, const Counters &counters, Close close,
                 const std::string &write_error, const Times &times);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_STATS_H
