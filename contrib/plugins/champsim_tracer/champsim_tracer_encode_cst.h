/*
 * PLAN 04 §1.1: "`champsim_tracer_encode_cst.{h,cc}` | T9 backend 1 | the `.cst` encoder: field
 * deltas, tags, maps, header, templates, mappings member, profile sums, IFRAME"
 *
 * ChampSim Tracer, part T9: encoder backend 1, the .cst format
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// The wire is docs/format.rst, and that document is the only statement of it: every tag, field
// id, flag bit and layout this backend writes is taken from there.
// PLAN 04 §3.10: "Backend 1 (`CstEncoder`) implements `format.rst` Part II with the planned
// changes (f)–(k)"

#ifndef CHAMPSIM_TRACER_ENCODE_CST_H
#define CHAMPSIM_TRACER_ENCODE_CST_H

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#include "champsim_tracer_encode.h"
#include "champsim_tracer_writer.h"

namespace champsim_tracer {

// The .cst encoder of one segment.  It turns each fact into bytes of a container member and
// hands them to the segment's writer.
// PLAN 04 §3.10: "three members, body (`body.cst[.codec]`) streamed from the first entry,
// templates (`templates.cst[.codec]`, planned change (f)) streamed as templates are first
// referenced"
//
// What it keeps is encoding state, never a fact of the run:
//  - the delta state;
//    PLAN 04 §3.10: "one table per field id for the correct path, one overlay for the wrong
//    path, lookup `wp → cp → default`, the overlay cleared per chain"
//  - the sums it writes last.
//    PLAN 04 §8: "The profile block and `warmup_end_trace_insn_idx` are the encoder's sums (03
//    T9), not captured state."
class CstEncoder final : public Encoder {
public:
    // `writer` is the segment's and outlives the encoder.  `options` selects what is captured
    // (memdata, regdata, physaddr and their wrong-path forms).  `target_name` is the ISA the
    // header records; it also selects the bit map that derives the canonical flags byte.
    // `devio` says the device hook is active: the run can hold device requests, and the header
    // names their tags.
    // PLAN 04 §3.10: "`METAFLAGS` from the `FLAGS`-role destination's value by the per-ISA bit
    // map"
    // PLAN format §4.1b: "tag names appear in the map only when the disk-I/O hook is active (the"
    CstEncoder(Writer &writer, const Options &options, const std::string &target_name,
               bool devio);
    ~CstEncoder() override;

    CstEncoder(const CstEncoder &) = delete;
    CstEncoder &operator=(const CstEncoder &) = delete;

    void header(const Segment &segment, const Options &options,
                const std::string &command) override;

    // The template's header fields and instructions go to the templates member now; its
    // targets and profile wait for finish().
    // PLAN 04 §3.10: "`target_pc[]` and the profile block are written at `finish` in the
    // templates trailer (they are sums), keyed by `template_id`."
    void tmpl(const Template &t) override;

    // The correct-path delta section of the entry, then its wrong-path chain against the
    // overlay.
    // PLAN 01 §3.2: "so a consumer that does not want the wrong path never decodes it, and
    // decodes it only when needed"
    // PLAN 04 §3.10: "Field ids as `format` §5.1, branch singletons in the low range (tester
    // (a))."
    void entry(const Entry &e) override;

    // PLAN 04 §3.10: "an `IFRAME` re-encodes against fresh scratch tables and advances nothing"
    void iframe(const Entry &e) override;

    void thread_switch(const Thread &thread) override;
    void space_switch(uint32_t space, std::optional<uint64_t> root) override;
    void regfile(const Thread &thread, const RegFile &regs) override;
    void devio_start(const DevioRequest &req, const Thread *owner) override;
    void devio_stop(uint64_t id) override;

    // The mappings member, written once at the segment's open.
    // PLAN 04 §3.10: "the plugin keeps no mapping table of its own and resets nothing between
    // segments"
    void mappings(const Mappings &list) override;

    // PLAN 04 §3.10: "`warmup_end_trace_insn_idx` counted by the encoder as the correct-path
    // instruction count emitted before the clock crossed `warmup_insns`."
    void warmup_over() override;

    void end(uint64_t entries) override;

    // The templates trailer (targets, profile sums) and the header member with the encoding
    // maps.
    void finish() override;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// The names the encoding maps give a generic opcode, a branch kind and a generic register, for
// a part that reports beside the trace in the trace's own words.
// PLAN format §Stability: "A writer MUST emit a map entry for every numeric value that appears
// anywhere in the trace; a value with no entry is malformed."
std::string opcode_name(GenericOpcode opcode);
std::string branch_type_name(Kind kind);
std::string reg_name(uint8_t id);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_ENCODE_CST_H
