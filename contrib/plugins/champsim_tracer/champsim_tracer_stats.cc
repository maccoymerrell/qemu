/*
 * PLAN 04 §1.1: "`champsim_tracer_stats.{h,cc}` | T10 | counters, alerts, the stats sidecar"
 *
 * ChampSim Tracer, part T10: statistics and alerts
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// What is written of T10: the alerts, which T4 raises, and of the sidecar the close, the
// counters and the times, which T7's finalize hands over.  The summary, the histogram and the
// time shift have no source yet, and the sidecar has no line for them.
// PLAN 03 §T7: "counters, alerts and `close` go to the stats sidecar (SHUTDOWN, RESET and
// CEILING read as incomplete)"

#include "champsim_tracer_stats.h"

#include <cerrno>
#include <cstdio>
#include <cstring>

#include <fcntl.h>

namespace champsim_tracer {

// PLAN 03 §T4: "Each: one line per segment, a counter, a flag in the segment-close record."
// PLAN 02 §5.2: "the tracer **alerts loudly** at the condition, continues, and counts it"
void alert(Counters &counters, Alert which)
{
    static const char *const lines[ALERT_COUNT] = {
        "work resumes as a different thread with no switch seen before it",
        "a thread appears live on two vCPUs at once",
    };
    const unsigned int at = static_cast<unsigned int>(which);

    if (counters.alerts[at]++ == 0) {
        std::fprintf(stderr, "champsim_tracer: ALERT: %s: the architecture cannot tell the "
                     "threads apart there\n", lines[at]);
    }
}

namespace {

// The names the sidecar gives the closes, in the order of Close.
// PLAN 03 §T9: "a write error is reported and closes the segment with that error as its reason"
const char *const CLOSE_NAMES[CLOSE_COUNT] = {
    "BUDGET", "END", "EXIT", "SHUTDOWN", "RESET", "CEILING", "IDLE", "WRITE_ERROR",
};

const char *const ALERT_NAMES[ALERT_COUNT] = {
    "resume_without_switch", "thread_on_two_vcpus",
};

// The sidecar's lines, each a name and what it is, as one text.
// PLAN 04 §3.12: "(overflowed access slots, excluded handlers, alerts, unopened regions,
// static-template skips, rerun sessions, …) and per close reason"
std::string stats_text(const Counters &counters, Close close, const std::string &write_error,
                       const Times &times)
{
    std::string text;
    auto line = [&text](const char *name, const std::string &what) {
        text += std::string(name) + " " + what + "\n";
    };

    line("close", CLOSE_NAMES[static_cast<unsigned int>(close)]);
    // PLAN 02 §8.6: "a trace that lost bytes never presents as complete"
    line("complete", close_incomplete(close) ? "no" : "yes");
    if (!write_error.empty()) {
        line("write_error", write_error);
    }
    line("run_ns", std::to_string(times.run_ns));
    line("close_ns", std::to_string(times.close_ns));
    // PLAN 04 §2.6: "reported in the stats sidecar beside run and close time"
    line("time_shift_ns", std::to_string(times.time_shift_ns));
    line("access_overflows", std::to_string(counters.access_overflows));
    line("excluded_handlers", std::to_string(counters.excluded_handlers));
    line("returns_without_level", std::to_string(counters.returns_without_level));
    // PLAN 04 §3.12: "written to `<name>.stats.log` at finalize with the segment's `close`, run
    // time and close time reported separately (01 §3.12)."
    line("entries_held", std::to_string(counters.entries_held));
    line("entries_released", std::to_string(counters.entries_released));
    line("closes_awaited", std::to_string(counters.closes_awaited));
    line("unopened_regions", std::to_string(counters.unopened_regions));
    line("static_skips", std::to_string(counters.static_skips));
    line("rerun_sessions", std::to_string(counters.rerun_sessions));
    // PLAN 02 §5.5: "an owner is never guessed from stream position"
    line("devio_requests", std::to_string(counters.devio_requests));
    line("devio_unowned", std::to_string(counters.devio_unowned));
    for (unsigned int i = 0; i < ALERT_COUNT; i++) {
        line(ALERT_NAMES[i], std::to_string(counters.alerts[i]));
    }
    return text;
}

} // namespace

// In user mode the guest's descriptors are the emulator's own, and a region closes while the
// guest runs: the sidecar's is held out of its way as the writer's are.
// PLAN 02a §10: "the environment the guest sees is the user's, not the harness's"
void write_stats(const std::string &name, const Counters &counters, Close close,
                 const std::string &write_error, const Times &times)
{
    const std::string path = name + ".stats.log";
    const std::string text = stats_text(counters, close, write_error, times);
    const int made = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    const int fd = made < 0 ? -1 : qemu_plugin_hold_fd(made);
    const bool whole = fd >= 0 && dprintf(fd, "%s", text.c_str()) == static_cast<int>(text.size());

    if ((fd >= 0 && qemu_plugin_release_fd(fd) != 0) || !whole) {
        std::fprintf(stderr, "champsim_tracer: %s is not whole: %s\n", path.c_str(),
                     std::strerror(errno));
    }
}

} // namespace champsim_tracer
