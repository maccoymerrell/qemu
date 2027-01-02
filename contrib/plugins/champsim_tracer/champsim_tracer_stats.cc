/*
 * PLAN 04 §1.1: "`champsim_tracer_stats.{h,cc}` | T10 | counters, alerts, the stats sidecar"
 *
 * ChampSim Tracer, part T10: statistics and alerts
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// What T10 writes: the alerts, which T4 raises, and the sidecar, which T7's finalize hands its
// close, its counters and its times: the summary and the histogram are of the entries the
// segment took (account), and the time shift is the instrument's.
// PLAN 03 §T7: "counters, alerts and `close` go to the stats sidecar (SHUTDOWN, RESET and
// CEILING read as incomplete)"

#include "champsim_tracer_stats.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <functional>

#include "champsim_tracer_encode_cst.h"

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

// What one entry's instructions are, added to a path's Usage: the static part from the
// block's template, the accesses as this execution made them.
// PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
void count(Usage &usage, const Entry &entry)
{
    for (uint32_t i = entry.first; i < entry.last; i++) {
        const Insn &insn = *entry.tmpl->insns[i];

        usage.insns++;
        usage.by_opcode[insn.opcode]++;
        usage.by_kind[insn.kind]++;
        for (const RegRef &reg : insn.src) {
            usage.by_src[reg.id]++;
        }
        for (const RegRef &reg : insn.dst) {
            usage.by_dst[reg.id]++;
        }
        for (const Access &access : entry.insn[i - entry.first].accesses) {
            (access.dir == ACCESS_LOAD ? usage.loads : usage.stores)++;
        }
    }
}

// The accesses one instruction made past the slots a record has for a direction: they are
// counted, and the first instruction of a segment to make any is named.
// PLAN 02 §1.2: "carries the first 512, its record states the number it carries and the
// number it made, and the overflow is counted"
void overflow(Counters &counters, const Entry &entry)
{
    for (uint32_t i = entry.first; i < entry.last; i++) {
        const auto &accesses = entry.insn[i - entry.first].accesses;
        uint64_t made[2] = { 0, 0 };

        if (accesses.size() <= CST_FID_SLOT_COUNT) {
            continue;
        }
        for (const Access &access : accesses) {
            made[access.dir == ACCESS_STORE]++;
        }
        for (uint64_t n : made) {
            if (n > CST_FID_SLOT_COUNT &&
                counters.access_overflows.fetch_add(n - CST_FID_SLOT_COUNT) == 0) {
                std::fprintf(stderr, "champsim_tracer: the instruction at 0x%llx made %llu "
                             "accesses in one direction and its record carries %u: the rest "
                             "are counted (access_overflows)\n",
                             static_cast<unsigned long long>(entry.tmpl->insns[i]->pc),
                             static_cast<unsigned long long>(n), CST_FID_SLOT_COUNT);
            }
        }
    }
}

template <size_t N> void add(uint64_t (&to)[N], const uint64_t (&from)[N])
{
    for (size_t i = 0; i < N; i++) {
        to[i] += from[i];
    }
}

void add(Usage &to, const Usage &from)
{
    to.insns += from.insns;
    to.loads += from.loads;
    to.stores += from.stores;
    add(to.by_opcode, from.by_opcode);
    add(to.by_kind, from.by_kind);
    add(to.by_src, from.by_src);
    add(to.by_dst, from.by_dst);
}

// Join the slices in pairs: half as many, each twice as wide, each still exact.
// PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
void fold(Histogram &histogram)
{
    std::vector<Profile> &slices = histogram.buckets;

    for (size_t i = 0; i < slices.size(); i++) {
        if (i % 2 == 0) {
            slices[i / 2] = slices[i];
        } else {
            add(slices[i / 2].cp, slices[i].cp);
            add(slices[i / 2].wp, slices[i].wp);
        }
    }
    for (size_t i = (slices.size() + 1) / 2; i < slices.size(); i++) {
        slices[i] = Profile{};
    }
    histogram.interval *= 2;
}

} // namespace

void histogram_open(Histogram &histogram, uint64_t slices, uint64_t span)
{
    histogram.interval = std::max<uint64_t>(1, (span + slices - 1) / slices);
    histogram.buckets.assign(slices + 1, Profile{});
}

// An entry's slice is that of the correct-path instructions the trace held before it, so a
// wrong path is counted where the entry it rides is.
// PLAN 02 §0: "with each block's wrong path attached to the entry that retired its terminator"
void account(Counters &counters, const Entry &entry)
{
    Histogram &histogram = counters.histogram;
    Profile *slice = nullptr;

    if (!histogram.buckets.empty()) {
        while (counters.total.cp.insns / histogram.interval >= histogram.buckets.size()) {
            fold(histogram);
        }
        slice = &histogram.buckets[counters.total.cp.insns / histogram.interval];
    }
    overflow(counters, entry);
    if (entry.wrong_path) {
        for (const Entry &block : entry.wrong_path->blocks) {
            overflow(counters, block);
        }
    }
    for (Profile *profile : { &counters.total, slice }) {
        if (profile == nullptr) {
            continue;
        }
        count(profile->cp, entry);
        if (entry.wrong_path) {
            for (const Entry &block : entry.wrong_path->blocks) {
                count(profile->wp, block);
            }
        }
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

// One line of the table of what executed: a name and one count for each slice.  A line of what
// never occurred is left out, unless it is a total.
using Pick = std::function<uint64_t(const Usage &)>;

void row(std::string &text, const std::string &name, const std::vector<const Usage *> &slices,
         const Pick &pick, bool always)
{
    std::string counts;
    uint64_t sum = 0;

    for (const Usage *slice : slices) {
        counts += " " + std::to_string(pick(*slice));
        sum += pick(*slice);
    }
    if (always || sum != 0) {
        text += name + counts + "\n";
    }
}

// What executed on one path, in the names the trace's own maps give it: the totals, then one
// line for each branch type, opcode, source register and destination register that occurred.
// A line's name is its own in the sidecar, so a reader takes the sidecar as names and values.
// PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
void table(std::string &text, const std::string &stem, const std::vector<const Usage *> &slices)
{
    row(text, stem + "insns", slices, [](const Usage &usage) { return usage.insns; }, true);
    row(text, stem + "loads", slices, [](const Usage &usage) { return usage.loads; }, true);
    row(text, stem + "stores", slices, [](const Usage &usage) { return usage.stores; }, true);
    for (unsigned int kind = KIND_DIRECT; kind <= KIND_SELFLOOP; kind++) {
        row(text, stem + "branch_" + branch_type_name(static_cast<Kind>(kind)), slices,
            [kind](const Usage &usage) { return usage.by_kind[kind]; }, false);
    }
    for (unsigned int opcode = 0; opcode <= GEN_OP_VEC_ALU_LONG; opcode++) {
        row(text, stem + "opcode_" + opcode_name(static_cast<GenericOpcode>(opcode)), slices,
            [opcode](const Usage &usage) { return usage.by_opcode[opcode]; }, false);
    }
    for (unsigned int id = 0; id < 256; id++) {
        row(text, stem + "src_" + reg_name(id), slices,
            [id](const Usage &usage) { return usage.by_src[id]; }, false);
    }
    for (unsigned int id = 0; id < 256; id++) {
        row(text, stem + "dst_" + reg_name(id), slices,
            [id](const Usage &usage) { return usage.by_dst[id]; }, false);
    }
}

// The summary is the table of the segment as one slice; the histogram is the table of its
// slices, as many as hold an entry.  The slice past the Nth is told with the Nth.
// PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
void profile_text(std::string &text, const Counters &counters)
{
    const Histogram &histogram = counters.histogram;
    const Usage Profile::*const paths[] = { &Profile::cp, &Profile::wp };
    const char *const names[] = { "cp_", "wp_" };
    std::vector<Profile> slices(histogram.buckets);

    for (unsigned int path = 0; path < 2; path++) {
        table(text, names[path], { &(counters.total.*paths[path]) });
    }
    if (slices.empty()) {
        return;
    }
    add(slices[slices.size() - 2].cp, slices.back().cp);
    add(slices[slices.size() - 2].wp, slices.back().wp);
    slices.pop_back();
    while (!slices.empty() && slices.back().cp.insns == 0) {
        slices.pop_back();
    }
    text += "histogram_interval " + std::to_string(histogram.interval) + "\n";
    text += "histogram_slices " + std::to_string(slices.size()) + "\n";
    for (unsigned int path = 0; path < 2; path++) {
        std::vector<const Usage *> column;

        for (const Profile &slice : slices) {
            column.push_back(&(slice.*paths[path]));
        }
        table(text, std::string("histogram_") + names[path], column);
    }
}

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
    // PLAN 02 §8.6: "The memory limit on wrong-path-minted templates frees their state rather
    // than letting it grow"
    line("templates_wp_bytes", std::to_string(counters.templates_wp_bytes));
    line("templates_wp_freed", std::to_string(counters.templates_wp_freed));
    line("templates_wp_restored", std::to_string(counters.templates_wp_restored));
    line("decoded_insns", std::to_string(counters.decoded_insns));
    line("decoded_insns_freed", std::to_string(counters.decoded_insns_freed));
    // PLAN 02 §5.5: "an owner is never guessed from stream position"
    line("devio_requests", std::to_string(counters.devio_requests));
    line("devio_unowned", std::to_string(counters.devio_unowned));
    for (unsigned int i = 0; i < ALERT_COUNT; i++) {
        line(ALERT_NAMES[i], std::to_string(counters.alerts[i]));
    }
    // PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
    profile_text(text, counters);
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
