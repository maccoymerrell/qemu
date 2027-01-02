/*
 * PLAN 04 §1.1: "`champsim_tracer_encode.h` | T9 encoder interface | `Encoder` abstract: one
 * method per fact row of 03 T9's table"
 *
 * ChampSim Tracer, part T9: the encoder interface
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// Capture ends at this interface.  Everything above it holds facts under plain names; how a
// fact becomes bytes belongs to the backend behind it, and a backend can be replaced without
// touching capture.
// PLAN 01 §3.2: "Capture produces records; how they are encoded is a separate, replaceable
// layer."
// PLAN 03 §T9: "It owns everything that is encoding and not fact: delta state, field ids, tags,
// validation records (`iframe_rate`), encoding maps, the derived header counters"
//
// SKELETON: the interface only.  Backend 1 is champsim_tracer_encode_cst.h.

#ifndef CHAMPSIM_TRACER_ENCODE_H
#define CHAMPSIM_TRACER_ENCODE_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_entry.h"
#include "champsim_tracer_template.h"

namespace champsim_tracer {

struct Options;     // the parsed plugin options (04 §3.1)
struct Segment;     // T7, champsim_tracer_window.h
struct Thread;      // T4, champsim_tracer_context.h

// One register of a register-file record and the value it holds.
struct RegValue {
    RegRef reg;
    Value value;
};

// A register file: every register of a thread, or the registers an OS transfer changed.
// PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment and
// wherever its registers change with no instruction to show it"
using RegFile = std::vector<RegValue>;

// One leaf of the page mappings in force when a segment opens.
struct Mapping {
    uint64_t vaddr = 0;
    uint64_t size = 0;
    uint32_t perms = 0;
    std::optional<uint64_t> ppage;          // the physical frame, where there is one
};

// PLAN 04 §3.10: "a sorted run-length list of `(vaddr, size, perms, ppage?)` leaves, from
// `walk_mappings` at the segment's open"
using Mappings = std::vector<Mapping>;

// PLAN 04 §3.10: "`Encoder` has one virtual method per row of 03 T9's table"
//
// Every call is made under the emitter's lock, in the order the trace carries the facts.
class Encoder {
public:
    virtual ~Encoder() = default;

    // The segment's header: its window and weight, the options, and the command line.
    // PLAN 04 §3.10: "`command` (the QEMU command line with the plugin option string)"
    virtual void header(const Segment &segment, const Options &options,
                        const std::string &command) = 0;

    // A template, ahead of the first entry that references it.  The plan's `template(t)`;
    // `template` is a keyword here.
    // PLAN 03 §T2: "A template is **written** (handed to the encoder) the first time an entry
    // references it (T9)"
    virtual void tmpl(const Template &t) = 0;

    // A sealed entry, with its wrong path where it has one.
    virtual void entry(const Entry &e) = 0;

    // An absolute copy of an entry just encoded.
    // PLAN 02 §8.6: "every Nth observation of a template is followed by an absolute copy of its
    // entry, so a decoder checks its own state"
    virtual void iframe(const Entry &e) = 0;

    // The entries that follow belong to `thread`.
    virtual void thread_switch(const Thread &thread) = 0;

    // The entries that follow run in address space `space`; `root` is given the first time the
    // space is seen in the segment.
    // PLAN 03 §T9: "`THREAD_SWITCH`; `SPACE_SWITCH` with the root on a space's first sighting"
    virtual void space_switch(uint32_t space, std::optional<uint64_t> root) = 0;

    // A register file of `thread`.
    virtual void regfile(const Thread &thread, const RegFile &regs) = 0;

    // A device request's issue and completion.  `owner` is the thread whose store published
    // the request, null where that store was not observed.
    // PLAN 02 §5.5: "an owner is never guessed from stream position"
    virtual void devio_start(const DevioRequest &req, const Thread *owner) = 0;
    virtual void devio_stop(uint64_t id) = 0;

    // The page mappings at the segment's open.
    virtual void mappings(const Mappings &list) = 0;

    // The clock has crossed the end of the segment's warmup: the next entry is the first the
    // consumer measures.
    // PLAN 04 §3.10: "`warmup_end_trace_insn_idx` counted by the encoder as the correct-path
    // instruction count emitted before the clock crossed `warmup_insns`."
    virtual void warmup_over() = 0;

    // The end of the body.
    // PLAN 03 §T9: "segment finalize | `END` with the entry count"
    virtual void end(uint64_t entries) = 0;

    // Write whatever is written last and hand the final bytes to the writer.
    virtual void finish() = 0;
};

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_ENCODE_H
