/*
 * PLAN 04 §1.1: "`champsim_tracer_writer.{h,cc}` | T9 writer | bounded queue, writer thread,
 * container (ustar) assembly, compressor"
 *
 * ChampSim Tracer, part T9: the writer
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// The writer takes the encoder's bytes off the vCPU threads and puts them in the segment's
// container file.  It knows members and bytes, and nothing of what the bytes mean.
// PLAN 01 §3.12: "The body **streams to disk** as records are produced and is never buffered
// whole in memory."
//
// Output never loses a byte without saying so.
// PLAN 02 §8.6: "a sink that reads slowly slows the run; a write that fails (a full filesystem,
// a compressor that exits) is reported"
//
// SKELETON: declarations only.  Part T9 writes champsim_tracer_writer.cc behind them.

#ifndef CHAMPSIM_TRACER_WRITER_H
#define CHAMPSIM_TRACER_WRITER_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "champsim_tracer_common.h"

namespace champsim_tracer {

// The members of a container, in the order they lie in it.
// PLAN 04 §3.11: "members are written in the order body, templates, header, mappings"
enum class Member : uint8_t { BODY, TEMPLATES, HEADER, MAPPINGS };
constexpr unsigned int MEMBER_COUNT = 4;

// Bytes of a member, handed over whole: a record, or a run of them.
using Buffer = std::vector<uint8_t>;

// Whether `path` can be the container: the writer seeks back into it, so it must be a file a
// seek works on.  Asked at install, where a path that cannot is refused.
// PLAN 04 §3.11: "`outfile` must therefore be a seekable file; a pipe is refused at install."
bool outfile_seekable(const std::string &path);

// The writer of one segment (03 T7 `Segment.writer`).
// PLAN 04 §3.11: "One writer thread per segment; a bounded SPSC queue of buffers; `write(member,
// buf)` blocks when full"
class Writer {
public:
    // Create `<name>.cst`, open every member's sink and start the writer thread.  `compress`
    // is the user's compressor command, empty for none.  What the writer holds open while the
    // guest runs is opened here, by the thread that opens the segment, and held at the top of
    // the process's descriptor numbers: in user mode a guest's descriptors are the emulator's
    // own, and none of the writer's takes a number a guest would be given.
    // PLAN 02 §9.5: "The only channels through which the host reaches the trace are the measured
    // time shift (§7.2), the interleaving of parallel vCPUs, and the opt-in wall-clock dead latch
    // (§8.5)."
    // PLAN 03 §T9: "the compressor command is applied per member"
    // PLAN 04 §3.11: "one `popen` per member; the command's exit status is checked at `finish`"
    Writer(const std::string &name, const std::string &compress);
    ~Writer();

    Writer(const Writer &) = delete;
    Writer &operator=(const Writer &) = delete;

    // Take `buf` as the next bytes of `member`.  A member's bytes are gathered and queued for
    // the writer thread a run at a time; a call that completes a run blocks while the queue is
    // full.  The producers are serialised by the emitter's lock, so the queue has one producer
    // at a time.  False once a write has failed: the bytes are dropped.
    bool write(Member member, const Buffer &buf);

    // Whether a write has failed.  The failure is the writer thread's to find, behind the
    // producer; the producer asks here, without the writer's lock, and closes the segment.
    // PLAN 04 §3.11: "a non-zero status or a short write closes the segment with the write
    // error as its reason and the run exits non-zero"
    bool failed() const;

    // The first write error, empty while there has been none.
    // PLAN 03 §T9: "a write error is reported and closes the segment with that error as its
    // reason"
    std::string error() const;

    // Drain the queue, end every member, collect each compressor's exit status, patch the
    // member headers, close the file and join the thread.  Returns error().
    // PLAN 04 §3.11: "for each member the writer reserves the 512-byte header, streams the
    // (compressed) bytes, and at `finish` seeks back to patch the size and checksum"
    // PLAN 04 §3.11: "a non-zero status or a short write closes the segment with the write
    // error as its reason and the run exits non-zero"
    std::string finish();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_WRITER_H
