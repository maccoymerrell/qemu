/*
 * PLAN 04 §1.1: "`champsim_tracer_stats.{h,cc}` | T10 | counters, alerts, the stats sidecar"
 *
 * ChampSim Tracer, part T10: statistics and alerts
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// What is written of T10: the alerts, which T4 raises.  The summary, the histogram and the
// sidecar they are written to land with the sidecar.

#include "champsim_tracer_stats.h"

#include <cstdio>

namespace champsim_tracer {

// PLAN 03 §T4: "Each: one line per segment, a counter, a flag in the segment-close record."
// PLAN 02 §5.2: "the tracer **alerts loudly** at the condition, continues, and counts it"
void alert(Counters &counters, Alert which)
{
    static const char *const lines[ALERT_COUNT] = {
        "a return to user resumes a different thread with no switch seen",
        "a thread appears live on two vCPUs at once",
        "the CPU model has no per-thread pointer register",
    };
    const unsigned int at = static_cast<unsigned int>(which);

    if (counters.alerts[at]++ == 0) {
        std::fprintf(stderr, "champsim_tracer: ALERT: %s: the architecture cannot tell the "
                     "threads apart there\n", lines[at]);
    }
}

} // namespace champsim_tracer
