/*
 * ChampSim Tracer offline tools: the one reading of a .cst container
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// The walk of a trace's bytes, shared by every offline tool so that the wire is read once.  It
// follows format.rst Part I step by step, with the planned changes (f) to (k), and hands what it
// reads to a Visitor.  It runs after the trace exists and never inside the emulator.
// PLAN 03 §T11: "consume the container; they never run in-process"
// PLAN 04 §4.2: "**`cst_decode`** (new, from `format.rst` Part I step by step, with planned
// changes (f)–(k)):"
//
// Every byte of every member is charged to exactly one budget slot, so an audit only prints.
// PLAN 04 §4.2: "**`cst_audit`** (new): byte budget by section, rolling up to 100 %."
//
// The body is streamed: nothing but the dictionary and its field state is held.
// PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
// judged the same way."

#ifndef CST_READER_H
#define CST_READER_H

#include <algorithm>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <cerrno>
#include <fcntl.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

namespace cst {

// PLAN format §2: "``CST_MAGIC`` and ``CST_FID_SLOT_COUNT`` are the only numerically-fixed
// constants in the format"
constexpr uint32_t MAGIC = 0x1E545343u;
constexpr uint64_t SLOT_COUNT = 512;

// A malformed trace ends the walk with its cause on stderr and a non-zero status.
// PLAN format §Step2: "Reject the trace if any read attempts to read past the end of the header
// member, or if @magic does not match."
// The name of the tool driving the reader: every message is the tool's own.
inline const char *&tool_name()
{
    static const char *name = "cst_reader";
    return name;
}

[[noreturn]] __attribute__((format(printf, 1, 2)))
inline void reject(const char *format, ...)
{
    va_list args;

    std::fprintf(stderr, "%s: malformed trace: ", tool_name());
    va_start(args, format);
    std::vfprintf(stderr, format, args);
    va_end(args);
    std::fputc('\n', stderr);
    std::exit(1);
}

// A value of up to 512 bits, eight little-endian limbs.
// PLAN format §Step6.9: "Update the per-template field-state cell at (template_id, ipos, fid)
// by adding the decoded delta modulo 2^512."
struct U512 {
    uint64_t l[8] = {};

    bool operator==(const U512 &o) const { return std::memcmp(l, o.l, sizeof(l)) == 0; }
    bool operator!=(const U512 &o) const { return !(*this == o); }
};

inline U512 u512(uint64_t v)
{
    U512 r;
    r.l[0] = v;
    return r;
}

inline U512 add(const U512 &a, const U512 &b)
{
    U512 r;
    unsigned __int128 carry = 0;
    for (int i = 0; i < 8; i++) {
        carry += (unsigned __int128)a.l[i] + b.l[i];
        r.l[i] = (uint64_t)carry;
        carry >>= 64;
    }
    return r;
}

inline bool fits64(const U512 &v)
{
    for (int i = 1; i < 8; i++) {
        if (v.l[i]) {
            return false;
        }
    }
    return true;
}

// The value as hex, most significant limb first, no leading zeros.
inline std::string hex(const U512 &v)
{
    char buf[24];
    std::string out = "0x";
    int top = 7;
    while (top > 0 && v.l[top] == 0) {
        top--;
    }
    std::snprintf(buf, sizeof(buf), "%llx", (unsigned long long)v.l[top]);
    out += buf;
    for (int i = top - 1; i >= 0; i--) {
        std::snprintf(buf, sizeof(buf), "%016llx", (unsigned long long)v.l[i]);
        out += buf;
    }
    return out;
}

// --- byte sources ---------------------------------------------------------------------------
//
// PLAN format §Step1: "for each member, look at the filename suffix:"
// PLAN format §Step1: "OR stream the decompressor's stdout into Step 4's body walker."

class Source {
public:
    virtual ~Source() = default;
    virtual size_t read(uint8_t *buf, size_t n) = 0;    // 0 at the end
    virtual void close(const std::string &member) = 0;
};

// An uncompressed member: its bytes inside the container file.
class RangeSource final : public Source {
public:
    RangeSource(int fd, uint64_t off, uint64_t size) : fd_(fd), off_(off), left_(size) {}

    size_t read(uint8_t *buf, size_t n) override
    {
        size_t want = n < left_ ? n : (size_t)left_;
        ssize_t got = want ? pread(fd_, buf, want, (off_t)off_) : 0;
        if (got < 0) {
            reject("read error: %s", std::strerror(errno));
        }
        off_ += (uint64_t)got;
        left_ -= (uint64_t)got;
        return (size_t)got;
    }

    void close(const std::string &) override {}

private:
    int fd_;
    uint64_t off_;
    uint64_t left_;
};

// Feed a member's bytes into a decompressor's stdin, from a thread of its own.
inline void feed_member(int file, uint64_t off, uint64_t size, int pipe_in)
{
    std::vector<uint8_t> buf(1 << 20);
    while (size) {
        size_t want = size < buf.size() ? (size_t)size : buf.size();
        ssize_t got = pread(file, buf.data(), want, (off_t)off);
        if (got <= 0) {
            break;
        }
        for (ssize_t done = 0; done < got;) {
            ssize_t w = write(pipe_in, buf.data() + done, (size_t)(got - done));
            if (w <= 0) {
                ::close(pipe_in);
                return;                 // the decompressor stopped reading; its status says why
            }
            done += w;
        }
        off += (uint64_t)got;
        size -= (uint64_t)got;
    }
    ::close(pipe_in);
}

// A compressed member: the decompressor Step 1.3 names for its suffix, stdout streamed.
// PLAN format §Step7: "this is also the right moment to call wait() on the child and require a
// zero exit status."
class ProcSource final : public Source {
public:
    ProcSource(int file, uint64_t off, uint64_t size, const char *tool)
    {
        int in[2];
        int out[2];
        if (pipe(in) != 0 || pipe(out) != 0) {
            reject("pipe: %s", std::strerror(errno));
        }
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_adddup2(&fa, in[0], 0);
        posix_spawn_file_actions_adddup2(&fa, out[1], 1);
        posix_spawn_file_actions_addclose(&fa, in[1]);
        posix_spawn_file_actions_addclose(&fa, out[0]);
        char *argv[] = {const_cast<char *>(tool), const_cast<char *>("-d"),
                        const_cast<char *>("-c"), nullptr};
        if (posix_spawnp(&pid_, tool, &fa, nullptr, argv, environ) != 0) {
            reject("cannot run the decompressor %s", tool);
        }
        posix_spawn_file_actions_destroy(&fa);
        ::close(in[0]);
        ::close(out[1]);
        fd_ = out[0];
        feeder_ = std::thread(feed_member, file, off, size, in[1]);
    }

    // PLAN format §Step1: "the body member can be very large; either decompress eagerly OR
    // stream"
    ~ProcSource() override
    {
        if (feeder_.joinable()) {
            feeder_.join();
        }
    }

    size_t read(uint8_t *buf, size_t n) override
    {
        ssize_t got;
        do {
            got = ::read(fd_, buf, n);
        } while (got < 0 && errno == EINTR);
        if (got < 0) {
            reject("read error: %s", std::strerror(errno));
        }
        return (size_t)got;
    }

    void close(const std::string &member) override
    {
        int status = 0;
        ::close(fd_);
        feeder_.join();
        waitpid(pid_, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            reject("member %s: the decompressor exited with status %d", member.c_str(),
                   WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        }
    }

private:
    pid_t pid_ = -1;
    int fd_ = -1;
    std::thread feeder_;
};

// --- the stream with its byte budget ---------------------------------------------------------

// Where the bytes of a member go.  Every byte read is charged to exactly one slot.
// PLAN 04 §4.2: "**`cst_audit`** (new): byte budget by section, rolling up to 100 %."
enum Slot : int {
    S_MAGIC, S_FIXED, S_STRINGS, S_MAPS, S_WARMUP, S_TRAILER_COUNT, S_TRAILER_TARGETS,
    S_TRAILER_PROFILE, S_TPL_FRAMING, S_TPL_HEADER, S_TPL_INSN, S_TPL_DEP, S_LEAVES,
    S_SPACE_SWITCH, S_THREAD_SWITCH, S_REGFILE, S_DEVIO, S_ENTRY_HEAD, S_IFRAME_HEAD,
    S_SECTION_FRAMING, S_WP_HEAD, S_END, S_FIELD_BASE
};

class Stream {
public:
    Stream(std::unique_ptr<Source> src, std::string member)
        : src_(std::move(src)), member_(std::move(member)), buf_(1 << 20) {}

    const std::string &member() const { return member_; }
    uint64_t pos() const { return pos_; }
    const std::map<int, uint64_t> &budget() const { return budget_; }

    // Charge the bytes read since the last charge to `slot`.
    void charge(int slot)
    {
        if (pos_ > mark_) {
            budget_[slot] += pos_ - mark_;
        }
        mark_ = pos_;
    }

    uint8_t u8()
    {
        if (head_ == tail_ && !fill()) {
            reject("member %s truncated at byte %llu", member_.c_str(),
                   (unsigned long long)pos_);
        }
        pos_++;
        return buf_[head_++];
    }

    uint64_t fixed(int n)
    {
        uint64_t v = 0;
        for (int i = 0; i < n; i++) {
            v |= (uint64_t)u8() << (8 * i);
        }
        return v;
    }

    // PLAN format §Intro: "All multi-byte fixed-width integers are little-endian."
    uint32_t u32() { return (uint32_t)fixed(4); }
    uint64_t u64() { return fixed(8); }

    double f64()
    {
        uint64_t bits = u64();
        double d;
        std::memcpy(&d, &bits, sizeof(d));
        return d;
    }

    uint64_t uleb()
    {
        uint64_t v = 0;
        for (int shift = 0;; shift += 7) {
            uint8_t b = u8();
            if (shift > 63 || (shift == 63 && (b & 0x7e))) {
                reject("member %s: ULEB past 64 bits at byte %llu", member_.c_str(),
                       (unsigned long long)pos_);
            }
            v |= (uint64_t)(b & 0x7f) << shift;
            if (!(b & 0x80)) {
                return v;
            }
        }
    }

    int64_t sleb()
    {
        U512 w = wide(true);
        return (int64_t)w.l[0];
    }

    // PLAN format §Step6.9: "For SLEB_WIDE, if the final byte's 0x40 bit is set, sign-extend
    // the remaining high bits to 1."
    U512 wide(bool is_signed)
    {
        U512 v;
        unsigned shift = 0;
        uint8_t b;
        do {
            b = u8();
            if (shift >= 518) {
                reject("member %s: LEB past 512 bits at byte %llu", member_.c_str(),
                       (unsigned long long)pos_);
            }
            put_bits(v, shift, b & 0x7f);
            shift += 7;
        } while (b & 0x80);
        if (is_signed && (b & 0x40) && shift < 512) {
            for (unsigned bit = shift; bit < 512; bit++) {
                v.l[bit / 64] |= 1ull << (bit % 64);
            }
        }
        return v;
    }

    std::string str()
    {
        uint64_t n = uleb();
        std::string s;
        for (uint64_t i = 0; i < n; i++) {
            s.push_back((char)u8());
        }
        return s;
    }

    std::vector<uint8_t> bytes(uint64_t n)
    {
        std::vector<uint8_t> v;
        for (uint64_t i = 0; i < n; i++) {
            v.push_back(u8());
        }
        return v;
    }

    // Whether the next four bytes are the magic and the member ends right after them: the end of
    // a member that closes on a trailing magic, told from a record that begins with its bytes.
    // PLAN format §f: "CST_MAGIC u32 trailing magic; truncation marker"
    bool at_trailing_magic()
    {
        while (tail_ - head_ < 5) {
            std::memmove(buf_.data(), buf_.data() + head_, tail_ - head_);
            tail_ -= head_;
            head_ = 0;
            size_t got = src_->read(buf_.data() + tail_, buf_.size() - tail_);
            if (got == 0) {
                break;
            }
            tail_ += got;
        }
        if (tail_ - head_ != 4) {
            return false;
        }
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) {
            v |= (uint32_t)buf_[head_ + i] << (8 * i);
        }
        return v == MAGIC;
    }

    // PLAN format §Step7: "the body member's stream must be exhausted at this point (no
    // further bytes).  Reject otherwise."
    void finish()
    {
        if (head_ != tail_ || fill()) {
            reject("member %s: bytes after its end at byte %llu", member_.c_str(),
                   (unsigned long long)pos_);
        }
        src_->close(member_);
    }

private:
    static void put_bits(U512 &v, unsigned shift, uint64_t bits)
    {
        if (shift >= 512) {
            return;
        }
        v.l[shift / 64] |= bits << (shift % 64);
        if (shift % 64 > 57 && shift / 64 < 7) {
            v.l[shift / 64 + 1] |= bits >> (64 - shift % 64);
        }
    }

    bool fill()
    {
        head_ = 0;
        tail_ = src_->read(buf_.data(), buf_.size());
        return tail_ > 0;
    }

    std::unique_ptr<Source> src_;
    std::string member_;
    std::vector<uint8_t> buf_;
    size_t head_ = 0;
    size_t tail_ = 0;
    uint64_t pos_ = 0;
    uint64_t mark_ = 0;
    std::map<int, uint64_t> budget_;
};

// --- the container --------------------------------------------------------------------------

struct Member {
    std::string name;
    uint64_t off = 0;
    uint64_t size = 0;
};

// A member's size: eleven octal digits hold 8 GiB less one, so a larger member carries its size
// in the base-256 form tar writes, the field's first byte 0x80 and the value big-endian in the
// bytes after it.
// PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
// judged the same way."
inline uint64_t member_size(const uint8_t *p, int n)
{
    uint64_t v = 0;
    if (p[0] & 0x80) {
        if (p[0] != 0x80 || p[1] || p[2] || p[3]) {
            reject("container: a base-256 member size past 64 bits or negative");
        }
        for (int i = 4; i < n; i++) {
            v = v << 8 | p[i];
        }
        return v;
    }
    for (int i = 0; i < n && p[i] && p[i] != ' '; i++) {
        if (p[i] < '0' || p[i] > '7') {
            reject("container: a member size is neither octal nor base-256");
        }
        v = v * 8 + (uint64_t)(p[i] - '0');
    }
    return v;
}

// PLAN format §Step1: "Treat the ``.cst`` file as an opaque POSIX ustar archive (512-byte
// header per member, zero-padded to 512-byte boundaries, two trailing zero blocks at end)."
inline std::vector<Member> walk_tar(int fd, uint64_t file_size)
{
    std::vector<Member> out;
    uint8_t h[512];
    uint64_t at = 0;
    for (;;) {
        if (at + 512 > file_size || pread(fd, h, 512, (off_t)at) != 512) {
            reject("container truncated: no end-of-archive blocks");
        }
        static const uint8_t zero[512] = {};
        if (std::memcmp(h, zero, 512) == 0) {
            return out;
        }
        Member m;
        m.name.assign((const char *)h, strnlen((const char *)h, 100));
        m.size = member_size(h + 124, 12);
        m.off = at + 512;
        if (m.size > file_size - m.off) {
            reject("member %s truncated: %llu bytes declared, %llu present", m.name.c_str(),
                   (unsigned long long)m.size, (unsigned long long)(file_size - m.off));
        }
        out.push_back(m);
        at = m.off + (m.size + 511) / 512 * 512;
    }
}

// The decompressor for a member's suffix; null for none.
inline const char *codec_tool(const std::string &suffix)
{
    static const std::pair<const char *, const char *> codecs[] = {
        {".zst", "zstd"}, {".xz", "xz"}, {".gz", "gzip"}, {".bz2", "bzip2"}, {".lz4", "lz4"},
    };
    for (const auto &c : codecs) {
        if (suffix == c.first) {
            return c.second;
        }
    }
    reject("member suffix %s names no codec", suffix.c_str());
}

// --- the encoding maps -----------------------------------------------------------------------

// PLAN format §Step3: "store (value → name) into encoding_maps[map_name]."
struct Maps {
    std::map<std::string, std::map<uint64_t, std::string>> by_value;
    std::map<std::string, std::map<std::string, uint64_t>> by_name;

    const std::string *name(const std::string &map, uint64_t value) const
    {
        auto m = by_value.find(map);
        if (m == by_value.end()) {
            return nullptr;
        }
        auto e = m->second.find(value);
        return e == m->second.end() ? nullptr : &e->second;
    }

    std::optional<uint64_t> value(const std::string &map, const std::string &nm) const
    {
        auto m = by_name.find(map);
        if (m == by_name.end()) {
            return std::nullopt;
        }
        auto e = m->second.find(nm);
        return e == m->second.end() ? std::nullopt : std::optional<uint64_t>(e->second);
    }

    // PLAN format §Stability: "every numeric value that appears anywhere in the
    // trace; a value with no entry is malformed."
    const std::string &must(const std::string &map, uint64_t value) const
    {
        const std::string *n = name(map, value);
        if (!n) {
            reject("value %llu has no entry in the %s map", (unsigned long long)value,
                   map.c_str());
        }
        return *n;
    }

    uint64_t required(const std::string &map, const std::string &nm) const
    {
        std::optional<uint64_t> v = value(map, nm);
        if (!v) {
            reject("the %s map does not name %s, a structural name of this format",
                   map.c_str(), nm.c_str());
        }
        return *v;
    }

    // A flag mask, 0 when the trace does not name the flag (it then sets it nowhere).
    // PLAN format §Stability: "Readers MUST consider only the bits they recognise; an
    // unrecognised bit being set is not by itself an error."
    uint64_t mask(const std::string &map, const std::string &nm) const
    {
        return value(map, nm).value_or(0);
    }
};

// --- field ids --------------------------------------------------------------------------------

// The field families of format §5.1 and (j).  A name the reader does not know is UNKNOWN: its
// records are consumed and skipped.
// PLAN format §Stability: "A reader that does not recognise ``fid`` MUST still
// consume the whole record"
enum Fam : uint8_t {
    F_UNKNOWN, F_N_LOADS, F_N_STORES, F_METAFLAGS, F_LOAD_ADDR, F_STORE_ADDR, F_LOAD_DATA,
    F_STORE_DATA, F_LOAD_SIZE, F_STORE_SIZE, F_DST_REG, F_DST_REG_WIDTH, F_SRC_LANE_MASK,
    F_DST_LANE_MASK, F_LOAD_DATA_LANE_MASK, F_STORE_DATA_LANE_MASK, F_LOAD_PPAGE,
    F_STORE_PPAGE, F_INSN_BYTES_LO, F_INSN_BYTES_HI, F_INSN_OPCODE, F_INSN_BRANCH_TYPE,
    F_INSN_FLAGS, F_INSN_IMMEDIATE, F_INSN_SIZE, F_EXTENDED, F_BRANCH_TAKEN, F_BRANCH_TARGET,
    F_BB_START, F_BB_STOP, F_BB_FLAGS, F_BB_FAULT_DEPTH, F_BB_N_FAULTS, F_BB_FAULT_INSN,
    F_COUNT
};

inline const char *fam_name(int f)
{
    static const char *const names[F_COUNT] = {
        "UNKNOWN", "N_LOADS", "N_STORES", "METAFLAGS", "LOAD_ADDR", "STORE_ADDR", "LOAD_DATA",
        "STORE_DATA", "LOAD_SIZE", "STORE_SIZE", "DST_REG", "DST_REG_WIDTH", "SRC_LANE_MASK",
        "DST_LANE_MASK", "LOAD_DATA_LANE_MASK", "STORE_DATA_LANE_MASK", "LOAD_PPAGE",
        "STORE_PPAGE", "INSN_BYTES_LO", "INSN_BYTES_HI", "INSN_OPCODE", "INSN_BRANCH_TYPE",
        "INSN_FLAGS", "INSN_IMMEDIATE", "INSN_SIZE", "EXTENDED", "BRANCH_TAKEN",
        "BRANCH_TARGET", "BB_START", "BB_STOP", "BB_FLAGS", "BB_FAULT_DEPTH", "BB_N_FAULTS",
        "BB_FAULT_INSN",
    };
    return names[f];
}

inline bool fam_slotted(int f)
{
    return (f >= F_LOAD_ADDR && f <= F_STORE_PPAGE) || f == F_BB_FAULT_INSN;
}

// PLAN format §5.7: "The five ``CST_FID_BB_*`` names in the table below are the complete
// block-level family of this epoch, and they are valid *only* at ``BLOCK_POS``."
inline bool fam_block(int f)
{
    return f >= F_BB_START;
}

struct FieldIds {
    struct Info {
        uint8_t fam = F_UNKNOWN;
        uint16_t slot = 0;
    };
    std::unordered_map<uint64_t, Info> by_fid;
    std::vector<int64_t> by_slot[F_COUNT];      // fid of (family, slot); -1 when not named

    // PLAN format §3.1: "a reader must bound per-slot materialisation by the names actually
    // present, not by its own compile-time ceiling"
    int64_t fid(int fam, uint64_t slot) const
    {
        const std::vector<int64_t> &v = by_slot[fam];
        return slot < v.size() ? v[slot] : -1;
    }
};

// PLAN format §5.1: "carries the (id → name) pair for every field the trace uses, and
// decoders MUST look up fields by name there."
inline FieldIds::Info parse_fid_name(const std::string &name)
{
    FieldIds::Info info;
    const std::string prefix = "CST_FID_";
    if (name.compare(0, prefix.size(), prefix) != 0) {
        return info;
    }
    std::string rest = name.substr(prefix.size());
    size_t digits = rest.find_last_not_of("0123456789") + 1;
    std::string stem = rest.substr(0, digits);
    bool numbered = digits < rest.size() && rest.size() - digits <= 3;
    for (int f = F_N_LOADS; f < F_COUNT; f++) {
        if (stem != fam_name(f) || fam_slotted(f) != numbered) {
            continue;
        }
        info.slot = numbered ? (uint16_t)std::stoul(rest.substr(digits)) : 0;
        if (info.slot < SLOT_COUNT) {
            info.fam = (uint8_t)f;
        }
        break;
    }
    return info;
}

// PLAN format §3.1: "a reader must bound per-slot materialisation by the names actually
// present, not by its own compile-time ceiling"
inline FieldIds build_field_ids(const Maps &maps)
{
    FieldIds ids;
    auto m = maps.by_value.find("field_id");
    if (m == maps.by_value.end()) {
        reject("the trace carries no field_id map");
    }
    for (const auto &e : m->second) {
        FieldIds::Info info = parse_fid_name(e.second);
        ids.by_fid[e.first] = info;
        if (info.fam == F_UNKNOWN) {
            continue;
        }
        std::vector<int64_t> &v = ids.by_slot[info.fam];
        if (v.size() <= info.slot) {
            v.resize(info.slot + 1, -1);
        }
        v[info.slot] = (int64_t)e.first;
    }
    return ids;
}

// --- what the walk produces --------------------------------------------------------------------

// The ISAs whose integer flags register gives the canonical flags byte.  The header's isa is
// the one identifier a trace does not resolve through a map: 1 is x86-64 and 2 is AArch64.
// PLAN format §2: "On ISAs with an integer flags register (x86, AArch64), every insn whose
// template writes that register also emits a canonical"
inline bool isa_has_flags(uint8_t isa)
{
    return isa == 1 || isa == 2;
}

// PLAN format §Step2: "Decode in order; the leading magic doubles as a sanity check."
struct Header {
    uint32_t magic = 0;
    uint8_t isa = 0;
    uint8_t flags = 0;
    uint64_t start_insn = 0;
    uint64_t warmup_insns = 0;
    uint64_t total_target_insns = 0;
    double simpoint_weight = 0.0;
    std::string command;
    std::string datetime;
    std::string comment;
    std::string target_name;
    uint64_t warmup_end_trace_insn_idx = 0;
    uint64_t num_templates = 0;
    Maps maps;
};

// PLAN format §Step4: "Per-insn template descriptor (consumed from tmpl_section):"
struct InsnT {
    uint64_t pc = 0;
    uint8_t opcode = 0;
    uint8_t branch_type = 0;
    uint16_t flags = 0;
    std::vector<uint8_t> src;
    std::vector<uint8_t> dst;
    uint8_t max_loads = 0;
    uint8_t max_stores = 0;
    bool has_imm = false;
    int64_t imm = 0;
    std::vector<uint8_t> bytes;
    bool has_dep = false;
    uint8_t dep_flags = 0;
    std::vector<U512> dst_dep;
    std::vector<U512> store_data_dep;
    std::vector<U512> load_addr_dep;
    std::vector<U512> store_addr_dep;
};

struct TargetProfile {
    uint64_t taken_cp = 0;
    uint64_t nottaken_cp = 0;
    uint64_t taken_wp = 0;
    uint64_t nottaken_wp = 0;
};

struct InsnProfile {
    uint64_t memops_cp = 0;
    uint64_t memops_wp = 0;
    uint8_t pat_flags = 0;
    uint64_t lo_cp = 0;
    uint64_t span_cp = 0;
    uint64_t lo_wp = 0;
    uint64_t span_wp = 0;
};

// One template, joined from the templates member and the header's trailer.
// PLAN format §Step0: "Never resolve a block by ``start_pc`` alone."
struct Tmpl {
    uint64_t id = 0;
    uint64_t start_pc = 0;
    uint64_t num_insns = 0;
    uint64_t fall_through_pc = 0;
    std::string symbol;
    std::vector<InsnT> insns;
    int term = -1;                          // index of the terminating branch, -1 for none
    bool in_trailer = false;
    std::vector<uint64_t> targets;
    bool has_profile = false;
    uint64_t exec_cp = 0;
    uint64_t exec_wp = 0;
    std::vector<TargetProfile> target_profile;
    std::vector<InsnProfile> insn_profile;
};

// PLAN format §h: "first page of this leaf minus the end page of the previous leaf (0 for
// the first)"
struct Leaf {
    uint64_t vpage = 0;
    uint64_t n_pages = 0;
    uint8_t perms = 0;
    bool has_ppage = false;
    uint64_t ppage = 0;
};

struct RegVal {
    uint8_t reg = 0;
    std::vector<uint8_t> bytes;             // little-endian
};

struct Devio {
    uint64_t id = 0;
    uint8_t rw = 0;
    uint64_t bytes = 0;
    uint64_t block = 0;
    uint8_t attr = 0;
    uint64_t owner_thread = 0;
    uint64_t owner_space = 0;
};

// One materialised field value of an executed position.
// PLAN format §5: "Scalar delta records update persistent field state. State is keyed by
// ``(template_id, ins_pos, field_id)``"
struct Cell {
    uint32_t ipos = 0;
    uint8_t fam = 0;
    uint16_t slot = 0;
    U512 v;

    bool operator==(const Cell &o) const
    {
        return ipos == o.ipos && fam == o.fam && slot == o.slot && v == o.v;
    }
};

// One block of an entry, correct path or wrong path, as its whole section defines it.
// PLAN format §5.7: "A consumer therefore MUST apply every record of a delta section before
// interpreting the entry"
struct BlockView {
    const Tmpl *t = nullptr;
    uint64_t bb_start = 0;
    uint64_t bb_stop = 0;
    uint64_t flags = 0;
    uint64_t depth = 0;
    std::vector<uint64_t> faults;           // BB_FAULT_INSN{j}, j < BB_N_FAULTS
    std::vector<Cell> cells;

    bool operator==(const BlockView &o) const
    {
        return t == o.t && bb_start == o.bb_start && bb_stop == o.bb_stop && flags == o.flags &&
               depth == o.depth && faults == o.faults && cells == o.cells;
    }
};

struct EntryView {
    uint64_t seq = 0;
    uint64_t thread = 0;
    uint64_t space = 0;
    BlockView cp;
    std::vector<BlockView> wp;
};

// PLAN 03 §T11: "consume the container; they never run in-process"
// What a tool does with the walk.  Every method has an empty default.
class Visitor {
public:
    virtual ~Visitor() = default;
    virtual void member(const Member &, uint64_t /* data_size */) {}
    virtual void budget(const std::string & /* member */, const std::string & /* slot */,
                        uint64_t /* bytes */) {}
    virtual void header(const Header &) {}
    virtual void dictionary(const std::map<uint64_t, Tmpl> &) {}
    virtual void mappings_absent() {}
    virtual void mappings(uint8_t /* page_shift */, const std::vector<Leaf> &) {}
    virtual void space(uint64_t /* index */, bool /* first */, uint64_t /* root */,
                       uint64_t /* sig */) {}
    virtual void thread(uint64_t /* id */) {}
    virtual void regfile(uint64_t /* thread */, const std::vector<RegVal> &) {}
    virtual void devio_start(const Devio &) {}
    virtual void devio_stop(uint64_t /* id */) {}
    virtual void entry(const EntryView &) {}
    virtual void iframe(uint64_t /* seq */) {}
    virtual void end(uint64_t /* entries */) {}
};

// The oracle of an attribution that cannot be: an execution whose record counts more accesses
// in a direction than its instruction's template states the instruction may make.
// PLAN format §5.2: "the executions it then performs are reported by the impossible-attribution
// oracle"
// PLAN format §6: "ride on ``CST_FID_N_LOADS`` / ``CST_FID_N_STORES`` and can be smaller"
class OverMax final : public Visitor {
public:
    void entry(const EntryView &e) override
    {
        block(e.cp);
        for (const BlockView &b : e.wp) {
            block(b);
        }
    }

    // Print what was found, an instruction to a line and then the sum; false when any was.
    bool report(FILE *to) const
    {
        uint64_t counts = 0;
        for (const auto &i : seen_) {
            for (int store = 0; store < 2; store++) {
                const Over &o = i.second.dir[store];
                counts += o.executions;
                if (o.executions) {
                    std::fprintf(to, "memop-over-max: pc 0x%llx: %s in %llu executions, %llu "
                                 "at most, where the template states %u\n",
                                 (unsigned long long)i.first, store ? "N_STORES" : "N_LOADS",
                                 (unsigned long long)o.executions, (unsigned long long)o.most,
                                 o.stated);
                }
            }
        }
        std::fprintf(to, "memop-over-max: %llu counts of %zu instructions pass what their "
                     "templates state\n", (unsigned long long)counts, seen_.size());
        return seen_.empty();
    }

private:
    struct Over {
        uint64_t executions = 0;
        uint64_t most = 0;
        unsigned stated = 0;
    };
    struct Seen {
        Over dir[2];
    };

    void block(const BlockView &b)
    {
        for (const Cell &c : b.cells) {
            if (c.fam != F_N_LOADS && c.fam != F_N_STORES) {
                continue;
            }
            const InsnT &in = b.t->insns[c.ipos];
            unsigned stated = c.fam == F_N_STORES ? in.max_stores : in.max_loads;
            if (c.v.l[0] > stated) {
                Over &o = seen_[in.pc].dir[c.fam == F_N_STORES];
                o.executions++;
                o.most = std::max<uint64_t>(o.most, c.v.l[0]);
                o.stated = stated;
            }
        }
    }

    std::map<uint64_t, Seen> seen_;
};

inline std::string slot_name(int slot)
{
    static const char *const names[S_FIELD_BASE] = {
        "magic", "fixed_fields", "strings", "encoding_maps", "warmup_index",
        "trailer_count", "trailer_targets", "trailer_profile", "template_framing",
        "template_header", "insn_descriptors", "dependency_blocks", "mapping_leaves",
        "space_switch", "thread_switch", "regfile", "devio", "entry_head", "iframe_head",
        "section_framing", "wp_chain_head", "end",
    };
    if (slot < S_FIELD_BASE) {
        return names[slot];
    }
    static const char *const paths[] = {"cp_field.", "wp_field.", "iframe_field."};
    int f = (slot - S_FIELD_BASE) % F_COUNT;
    return std::string(paths[(slot - S_FIELD_BASE) / F_COUNT]) + fam_name(f);
}

// --- field state ------------------------------------------------------------------------------

// Cells keyed by template, then by (position, field id).
// PLAN format §5: "WP records lookup the WP overlay first, fall back to the CP overlay on miss,
// then to the field's template default."
class Overlay {
public:
    const U512 *find(uint64_t tid, uint64_t key) const
    {
        auto t = cells_.find(tid);
        if (t == cells_.end()) {
            return nullptr;
        }
        auto c = t->second.find(key);
        return c == t->second.end() ? nullptr : &c->second;
    }

    void set(uint64_t tid, uint64_t key, const U512 &v) { cells_[tid][key] = v; }
    void clear() { cells_.clear(); }

private:
    std::unordered_map<uint64_t, std::unordered_map<uint64_t, U512>> cells_;
};

// The overlay a section writes and the one it falls back to (null for the correct path).
// PLAN 04 §3.10: "lookup `wp → cp → default`, the overlay cleared per chain (tester (c))"
struct Layers {
    Overlay *top = nullptr;
    const Overlay *under = nullptr;
};

inline uint64_t cell_key(uint64_t ipos, uint64_t fid)
{
    return ipos << 32 | fid;
}

enum TagKind : int {
    T_END, T_ENTRY, T_THREAD, T_SPACE, T_IFRAME, T_REGFILE, T_DEVIO_START, T_DEVIO_STOP
};

// The names the walk branches on, resolved from the trace's own maps.
// PLAN format §Stability: "A reader MUST resolve every value it acts on through the maps, never
// by a hard-coded number."
struct Ids {
    std::map<uint64_t, int> tag;            // body_tag value -> TagKind
    uint64_t profile = 0;
    uint64_t wp = 0;
    uint64_t mem_data = 0;
    uint64_t reg_data = 0;
    uint64_t physaddr = 0;
    uint64_t has_imm = 0;
    uint64_t has_dep = 0;
    uint64_t vec = 0;
    uint64_t unresolved = 0;
    std::optional<uint64_t> reg_flags;      // the reg value named REG_FLAGS
};

// PLAN format §k: "``BODY_TAG_ASID_SWITCH`` is renamed ``BODY_TAG_SPACE_SWITCH``"
inline Ids resolve_ids(const Maps &m)
{
    static const std::pair<const char *, int> tags[] = {
        {"BODY_TAG_END", T_END}, {"BODY_TAG_ENTRY", T_ENTRY},
        {"BODY_TAG_THREAD_SWITCH", T_THREAD}, {"BODY_TAG_SPACE_SWITCH", T_SPACE},
        {"BODY_TAG_IFRAME", T_IFRAME}, {"BODY_TAG_REGFILE", T_REGFILE},
        {"BODY_TAG_DEVIO_START", T_DEVIO_START}, {"BODY_TAG_DEVIO_STOP", T_DEVIO_STOP},
    };
    Ids ids;
    for (const auto &t : tags) {
        std::optional<uint64_t> v = t.second <= T_SPACE ? m.required("body_tag", t.first)
                                                        : m.value("body_tag", t.first);
        if (v) {
            ids.tag[*v] = t.second;
        }
    }
    ids.profile = m.required("header_flag", "CST_FLAG_PROFILE");
    ids.wp = m.required("header_flag", "CST_FLAG_WP");
    ids.mem_data = m.mask("header_flag", "CST_FLAG_MEM_DATA");
    ids.reg_data = m.mask("header_flag", "CST_FLAG_REG_DATA");
    ids.physaddr = m.mask("header_flag", "CST_FLAG_PHYSADDR");
    ids.has_imm = m.required("insn_flag", "CST_INSN_FLAG_HAS_IMM");
    ids.has_dep = m.required("insn_flag", "CST_INSN_FLAG_HAS_DEP_BLOCK");
    ids.vec = m.mask("insn_flag", "CST_INSN_FLAG_VEC");
    ids.unresolved = m.mask("bb_flag", "CST_BB_FLAG_BRANCH_UNRESOLVED");
    ids.reg_flags = m.value("reg", "REG_FLAGS");
    m.required("field_id", "CST_FID_BB_START");
    m.required("field_id", "CST_FID_BB_STOP");
    return ids;
}

// --- the walk ---------------------------------------------------------------------------------

class Reader {
public:
    Reader(const std::string &path, Visitor &visitor, bool templates_only)
        : path_(path), v_(visitor), templates_only_(templates_only) {}

    ~Reader()
    {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }

    // PLAN format §Step1: "both members are required; reject otherwise."
    void run()
    {
        open_container();
        const Member &hm = need("header.cst");
        const Member &tm = need("templates.cst");
        std::unique_ptr<Stream> hs = open_member(hm, "header.cst");
        read_header_head(*hs);
        std::unique_ptr<Stream> ts = open_member(tm, "templates.cst");
        read_templates(*ts);
        done(*ts, tm);
        read_trailer(*hs);
        done(*hs, hm);
        joined();
        v_.header(h_);
        v_.dictionary(dict_);
        read_mappings();
        if (!templates_only_) {
            const Member &bm = need("body.cst");
            std::unique_ptr<Stream> bs = open_member(bm, "body.cst");
            walk_body(*bs);
            done(*bs, bm);
        }
    }

    const Header &header() const { return h_; }

private:
    void open_container()
    {
        struct stat st;
        fd_ = open(path_.c_str(), O_RDONLY);
        if (fd_ < 0 || fstat(fd_, &st) != 0) {
            std::fprintf(stderr, "%s: cannot open %s: %s\n", tool_name(), path_.c_str(),
                         std::strerror(errno));
            std::exit(2);
        }
        members_ = walk_tar(fd_, (uint64_t)st.st_size);
    }

    const Member *find(const std::string &prefix) const
    {
        for (const Member &m : members_) {
            if (m.name.compare(0, prefix.size(), prefix) == 0) {
                return &m;
            }
        }
        return nullptr;
    }

    // PLAN format §f: "written beside the body and placed second in the archive (body,
    // templates, header, mappings)"
    const Member &need(const std::string &prefix) const
    {
        const Member *m = find(prefix);
        if (!m) {
            reject("the container has no %s member", prefix.c_str());
        }
        return *m;
    }

    std::unique_ptr<Stream> open_member(const Member &m, const std::string &prefix)
    {
        std::string suffix = m.name.substr(prefix.size());
        std::unique_ptr<Source> src;
        if (suffix.empty()) {
            src = std::make_unique<RangeSource>(fd_, m.off, m.size);
        } else {
            src = std::make_unique<ProcSource>(fd_, m.off, m.size, codec_tool(suffix));
        }
        return std::make_unique<Stream>(std::move(src), m.name);
    }

    // The member is over: no byte may follow, and its budget is handed out.
    void done(Stream &s, const Member &m)
    {
        s.finish();
        v_.member(m, s.pos());
        for (const auto &b : s.budget()) {
            v_.budget(m.name, slot_name(b.first), b.second);
        }
    }

    void magic(Stream &s)
    {
        uint32_t got = s.u32();
        s.charge(S_MAGIC);
        if (got != MAGIC) {
            reject("member %s: magic 0x%08x, expected 0x%08x", s.member().c_str(), got, MAGIC);
        }
    }

    // PLAN format §Step2: "2.7 simpoint_weight : f64_le ; raw little-endian IEEE-754"
    void read_header_head(Stream &s)
    {
        h_.magic = s.u32();
        s.charge(S_MAGIC);
        if (h_.magic != MAGIC) {
            reject("member %s: magic 0x%08x, expected 0x%08x", s.member().c_str(), h_.magic,
                   MAGIC);
        }
        h_.isa = s.u8();
        h_.flags = s.u8();
        h_.start_insn = s.uleb();
        h_.warmup_insns = s.uleb();
        h_.total_target_insns = s.uleb();
        h_.simpoint_weight = s.f64();
        s.charge(S_FIXED);
        h_.command = s.str();
        h_.datetime = s.str();
        h_.comment = s.str();
        h_.target_name = s.str();
        s.charge(S_STRINGS);
        read_maps(s);
        h_.warmup_end_trace_insn_idx = s.uleb();
        s.charge(S_WARMUP);
        h_.num_templates = s.uleb();
        s.charge(S_TRAILER_COUNT);
        ids_ = resolve_ids(h_.maps);
        fids_ = build_field_ids(h_.maps);
    }

    // PLAN format §Step3: "store (value → name) into encoding_maps[map_name]."
    void read_maps(Stream &s)
    {
        uint64_t len = s.uleb();
        uint64_t start = s.pos();
        uint64_t n_maps = s.uleb();
        for (uint64_t i = 0; i < n_maps; i++) {
            std::string map = s.str();
            uint64_t n = s.uleb();
            for (uint64_t j = 0; j < n; j++) {
                uint64_t value = s.uleb();
                std::string name = s.str();
                h_.maps.by_value[map][value] = name;
                h_.maps.by_name[map][name] = value;
            }
        }
        if (s.pos() - start != len) {
            reject("the encoding-maps section declares %llu bytes and holds %llu",
                   (unsigned long long)len, (unsigned long long)(s.pos() - start));
        }
        s.charge(S_MAPS);
    }

    // PLAN format §f: "num_templates ULEB equals the member's payload count"
    void read_templates(Stream &s)
    {
        magic(s);
        while (!s.at_trailing_magic()) {
            uint64_t len = s.uleb();
            s.charge(S_TPL_FRAMING);
            uint64_t start = s.pos();
            Tmpl t = read_template(s, start + len);
            if (s.pos() != start + len) {
                reject("template %llu: its section declares %llu bytes and holds %llu",
                       (unsigned long long)t.id, (unsigned long long)len,
                       (unsigned long long)(s.pos() - start));
            }
            if (dict_.count(t.id)) {
                reject("template %llu is defined twice", (unsigned long long)t.id);
            }
            uint64_t id = t.id;
            dict_.emplace(id, std::move(t));
        }
        magic(s);
    }

    // PLAN format §Step4: "After the per-insn descriptors and the optional profile block,
    // tmpl_section must be empty; reject otherwise."
    Tmpl read_template(Stream &s, uint64_t end)
    {
        Tmpl t;
        t.id = s.uleb();
        t.start_pc = s.uleb();
        t.num_insns = s.uleb();
        t.fall_through_pc = s.uleb();
        t.symbol = s.str();
        s.charge(S_TPL_HEADER);
        uint64_t pc = t.start_pc;
        for (uint64_t i = 0; i < t.num_insns; i++) {
            if (s.pos() >= end) {
                reject("template %llu: %llu instructions overrun its section",
                       (unsigned long long)t.id, (unsigned long long)t.num_insns);
            }
            t.insns.push_back(read_insn(s, pc));
            pc = t.insns.back().pc;
            // PLAN 03 §1: "A block runs from its start to and including the first instruction
            // with `kind != NONE` (its **terminator**) and, on MIPS, that terminator's delay
            // slot."
            // A delay slot can have a branch type of its own (a conditional trap).
            if (t.term < 0 &&
                *h_.maps.name("branch_type", t.insns.back().branch_type) != "BRANCH_NONE") {
                t.term = (int)i;
            }
        }
        return t;
    }

    // PLAN format §Step4: "Per-insn template descriptor (consumed from tmpl_section):"
    // The flags are two bytes, little-endian: the maintainer's ruling for the nine flags of (g).
    InsnT read_insn(Stream &s, uint64_t prev_pc)
    {
        InsnT in;
        in.pc = prev_pc + s.uleb();
        in.opcode = s.u8();
        in.branch_type = s.u8();
        h_.maps.must("opcode", in.opcode);
        h_.maps.must("branch_type", in.branch_type);
        in.flags = (uint16_t)s.fixed(2);
        uint8_t n_src = s.u8();
        uint8_t n_dst = s.u8();
        in.src = s.bytes(n_src);
        in.dst = s.bytes(n_dst);
        for (uint8_t r : in.src) {
            h_.maps.must("reg", r);
        }
        for (uint8_t r : in.dst) {
            h_.maps.must("reg", r);
        }
        in.max_loads = s.u8();
        in.max_stores = s.u8();
        in.has_imm = (in.flags & ids_.has_imm) != 0;
        if (in.has_imm) {
            in.imm = s.sleb();
        }
        in.bytes = s.bytes(s.u8());
        s.charge(S_TPL_INSN);
        in.has_dep = (in.flags & ids_.has_dep) != 0;
        if (in.has_dep) {
            read_dep(s, in);
        }
        return in;
    }

    // PLAN format §Step4: "Mask array sizes all come from the outer template header (n_dst,
    // max_dep_loads, max_dep_stores)"
    void read_dep(Stream &s, InsnT &in)
    {
        uint64_t has_reg = h_.maps.required("dep_block_flag", "CST_DEP_BLOCK_HAS_REG");
        uint64_t has_addr = h_.maps.required("dep_block_flag", "CST_DEP_BLOCK_HAS_ADDR");
        auto masks = [&s](std::vector<U512> &out, size_t n) {
            for (size_t i = 0; i < n; i++) {
                out.push_back(s.wide(false));
            }
        };
        in.dep_flags = s.u8();
        if (in.dep_flags & has_reg) {
            masks(in.dst_dep, in.dst.size());
            masks(in.store_data_dep, in.max_stores);
        }
        if (in.dep_flags & has_addr) {
            masks(in.load_addr_dep, in.max_loads);
            masks(in.store_addr_dep, in.max_stores);
        }
        s.charge(S_TPL_DEP);
    }

    // PLAN format §f: "a template present in the member and absent from the trailer, or the
    // reverse, is a malformed trace."
    void read_trailer(Stream &s)
    {
        for (uint64_t i = 0; i < h_.num_templates; i++) {
            uint64_t id = s.uleb();
            auto it = dict_.find(id);
            if (it == dict_.end()) {
                reject("the trailer names template %llu, absent from the templates member",
                       (unsigned long long)id);
            }
            Tmpl &t = it->second;
            if (t.in_trailer) {
                reject("the trailer names template %llu twice", (unsigned long long)id);
            }
            t.in_trailer = true;
            uint64_t n = s.uleb();
            for (uint64_t k = 0; k < n; k++) {
                t.targets.push_back(s.uleb());
            }
            s.charge(S_TRAILER_TARGETS);
            if (h_.flags & ids_.profile) {
                read_profile(s, t);
                s.charge(S_TRAILER_PROFILE);
            }
        }
    }

    // PLAN format §f: "a template present in the member and absent from the trailer, or the
    // reverse, is a malformed trace."
    void joined() const
    {
        for (const auto &e : dict_) {
            if (!e.second.in_trailer) {
                reject("template %llu is present in the templates member and absent from the "
                       "header's trailer", (unsigned long long)e.first);
            }
        }
    }

    // PLAN format §Step4: "exec_cp : ULEB ; #times this BB ran, correct path"
    void read_profile(Stream &s, Tmpl &t)
    {
        t.has_profile = true;
        t.exec_cp = s.uleb();
        t.exec_wp = s.uleb();
        for (size_t k = 0; k < t.targets.size(); k++) {
            TargetProfile p;
            p.taken_cp = s.uleb();
            p.nottaken_cp = s.uleb();
            p.taken_wp = s.uleb();
            p.nottaken_wp = s.uleb();
            t.target_profile.push_back(p);
        }
        for (uint64_t i = 0; i < t.num_insns; i++) {
            InsnProfile p;
            p.memops_cp = s.uleb();
            p.memops_wp = s.uleb();
            p.pat_flags = s.u8();
            if (p.memops_cp) {
                p.lo_cp = s.uleb();
                p.span_cp = s.uleb();
            }
            if (p.memops_wp) {
                p.lo_wp = s.uleb();
                p.span_wp = s.uleb();
            }
            t.insn_profile.push_back(p);
        }
    }

    // The mappings come from the instrument's walk, which a writer may not have; an absent
    // member is said, never read as an empty list.
    // PLAN 01 §4.7: "A fact the tracer could not see is declared absent or unresolved, never
    // guessed."
    // PLAN format §h: "A leaf is a run of pages with equal permissions and, where known,
    // contiguous physical frames."
    void read_mappings()
    {
        const Member *m = find("mappings.cst");
        if (!m) {
            v_.mappings_absent();
            return;
        }
        std::unique_ptr<Stream> s = open_member(*m, "mappings.cst");
        magic(*s);
        uint8_t shift = s->u8();
        uint64_t n = s->uleb();
        s->charge(S_FIXED);
        std::vector<Leaf> leaves;
        uint64_t end = 0;
        for (uint64_t i = 0; i < n; i++) {
            Leaf l;
            l.vpage = end + s->uleb();
            l.n_pages = s->uleb();
            l.perms = s->u8();
            uint8_t has = s->u8();
            if (has > 1) {
                reject("mapping leaf %llu: has_ppage is %u", (unsigned long long)i, has);
            }
            l.has_ppage = has == 1;
            l.ppage = l.has_ppage ? s->uleb() : 0;
            end = l.vpage + l.n_pages;
            leaves.push_back(l);
        }
        s->charge(S_LEAVES);
        magic(*s);
        done(*s, *m);
        v_.mappings(shift, leaves);
    }

    // PLAN format §Step6: "A decoder updates the current thread state when it sees this tag and
    // associates that thread ID with following ``BODY_TAG_ENTRY`` records."
    void walk_body(Stream &s)
    {
        magic(s);
        for (;;) {
            uint8_t tag = s.u8();
            auto k = ids_.tag.find(tag);
            if (k == ids_.tag.end()) {
                reject("unknown body tag %u at byte %llu", tag,
                       (unsigned long long)(s.pos() - 1));
            }
            if (k->second == T_END) {
                read_end(s);
                break;
            }
            body_record(s, k->second);
        }
        magic(s);
    }

    // PLAN format §Stability: "not self-delimiting without knowing the tag, so a reader MUST
    // reject an unknown ``body_tag``."
    void body_record(Stream &s, int kind)
    {
        switch (kind) {
        case T_ENTRY:
            read_entry(s);
            break;
        case T_IFRAME:
            read_iframe(s);
            break;
        case T_THREAD:
            read_thread(s);
            break;
        case T_SPACE:
            read_space(s);
            break;
        case T_REGFILE:
            read_regfile(s);
            break;
        case T_DEVIO_START:
            read_devio_start(s);
            break;
        default:
            v_.devio_stop(s.uleb());
            s.charge(S_DEVIO);
            break;
        }
    }

    void read_thread(Stream &s)
    {
        int64_t id = (int64_t)thread_ + s.sleb();
        s.charge(S_THREAD_SWITCH);
        if (id < 0) {
            reject("a thread switch to a negative thread id");
        }
        thread_ = (uint64_t)id;
        have_thread_ = true;
        v_.thread(thread_);
    }

    // PLAN format §Step6: "A decoder tracks which asid indices it has already seen to know
    // whether to read the two identity words."
    void read_space(Stream &s)
    {
        int64_t index = (int64_t)space_ + s.sleb();
        if (index < 0) {
            reject("a space switch to a negative space index");
        }
        bool first = spaces_seen_.insert((uint64_t)index).second;
        uint64_t root = first ? s.u64() : 0;
        uint64_t sig = first ? s.u64() : 0;
        s.charge(S_SPACE_SWITCH);
        space_ = (uint64_t)index;
        have_space_ = true;
        v_.space(space_, first, root, sig);
    }

    // PLAN format §Step6: "Each `bytes[width]` payload is little-endian (the producer normalises
    // from target byte order before write)"
    void read_regfile(Stream &s)
    {
        uint64_t thread = s.uleb();
        uint64_t n = s.uleb();
        std::vector<RegVal> regs;
        for (uint64_t i = 0; i < n; i++) {
            RegVal r;
            r.reg = s.u8();
            h_.maps.must("reg", r.reg);
            r.bytes = s.bytes(s.u8());
            regs.push_back(std::move(r));
        }
        s.charge(S_REGFILE);
        v_.regfile(thread, regs);
    }

    // PLAN format §i: "**DEVIO ``attr = 0`` means the owner is unknown**"
    void read_devio_start(Stream &s)
    {
        Devio d;
        d.id = s.uleb();
        d.rw = s.u8();
        d.bytes = s.uleb();
        d.block = s.uleb();
        d.attr = s.u8();
        if (d.rw > 2 || d.attr > 1) {
            reject("DEVIO_START %llu: rw %u attr %u", (unsigned long long)d.id, d.rw, d.attr);
        }
        if (d.attr == 1) {
            d.owner_thread = s.uleb();
            d.owner_space = s.uleb();
        }
        s.charge(S_DEVIO);
        v_.devio_start(d);
    }

    // PLAN format §Step6: "must equal the total number of BODY_TAG_ENTRY records seen since the
    // start of the body stream."
    void read_end(Stream &s)
    {
        uint64_t n = s.uleb();
        s.charge(S_END);
        if (n != seq_) {
            reject("END carries %llu entries; the body holds %llu", (unsigned long long)n,
                   (unsigned long long)seq_);
        }
        v_.end(n);
    }

    const Tmpl &tmpl(uint64_t id) const
    {
        auto it = dict_.find(id);
        if (it == dict_.end()) {
            reject("an entry names template %llu, which the trace never defines",
                   (unsigned long long)id);
        }
        return it->second;
    }

    // PLAN format §4.2: "by both, and every entry carries a well-defined ``(asid, thread)``
    // context."
    void read_entry(Stream &s)
    {
        uint64_t id = prev_tid_ + (uint64_t)s.sleb();
        s.charge(S_ENTRY_HEAD);
        const Tmpl &t = tmpl(id);
        prev_tid_ = id;
        if (!have_space_ || !have_thread_) {
            reject("entry %llu precedes the opening space and thread switches",
                   (unsigned long long)(seq_ + 1));
        }
        EntryView e;
        e.seq = ++seq_;
        e.thread = thread_;
        e.space = space_;
        e.cp = read_block(s, t, Layers{&cp_, nullptr}, 0);
        if (h_.flags & ids_.wp) {
            wp_.clear();
            e.wp = read_chain(s, id, Layers{&wp_, &cp_}, 1);
        }
        v_.entry(e);
        last_ = std::move(e);
    }

    // PLAN format §4.5: "IFRAMEs MUST NOT advance ``previous_entry_template`` and MUST NOT
    // update the persistent ``cp_field_state`` / ``wp_field_state`` overlays"
    // PLAN format §Step6: "the values reconstructed must match the immediately-preceding ENTRY
    // exactly"
    void read_iframe(Stream &s)
    {
        s.charge(S_IFRAME_HEAD);
        if (!last_) {
            reject("an IFRAME precedes every entry");
        }
        Overlay cp;
        Overlay wp;
        BlockView b = read_block(s, *last_->cp.t, Layers{&cp, nullptr}, 2);
        std::vector<BlockView> chain;
        if (h_.flags & ids_.wp) {
            chain = read_chain(s, last_->cp.t->id, Layers{&wp, &cp}, 2);
        }
        if (!(b == last_->cp) || chain != last_->wp) {
            reject("the IFRAME after entry %llu disagrees with the running state",
                   (unsigned long long)last_->seq);
        }
        v_.iframe(last_->seq);
    }

    // PLAN format §Step6: "num_wp is the bare block count: nothing is packed into it."
    // A chain's first template delta is taken from the owning entry's template id.
    std::vector<BlockView> read_chain(Stream &s, uint64_t base, Layers layers, int path)
    {
        uint64_t len = s.uleb();
        uint64_t start = s.pos();
        uint64_t n = s.uleb();
        s.charge(S_WP_HEAD);
        std::vector<BlockView> blocks;
        uint64_t id = base;
        for (uint64_t k = 0; k < n; k++) {
            id += (uint64_t)s.sleb();
            s.charge(S_WP_HEAD);
            blocks.push_back(read_block(s, tmpl(id), layers, path));
        }
        if (s.pos() - start != len) {
            reject("a wrong-path chain declares %llu bytes and holds %llu",
                   (unsigned long long)len, (unsigned long long)(s.pos() - start));
        }
        return blocks;
    }

    // PLAN format §4.2a: "position outside ``[bb_start, bb_stop)``, and a reader MUST reject a
    // trace that carries one"
    BlockView read_block(Stream &s, const Tmpl &t, Layers layers, int path)
    {
        std::vector<uint64_t> positions;
        read_records(s, t, layers, path, positions);
        BlockView b = materialize(t, layers);
        for (uint64_t p : positions) {
            if (p < b.bb_start || p >= b.bb_stop) {
                reject("template %llu: a record at instruction %llu, outside the range "
                       "[%llu, %llu)", (unsigned long long)t.id, (unsigned long long)p,
                       (unsigned long long)b.bb_start, (unsigned long long)b.bb_stop);
            }
        }
        return b;
    }

    // PLAN format §Step6: "no position above BLOCK_POS exists in this epoch, and a cursor past it
    // means the decode has desynchronised or the writer is defective."
    void read_records(Stream &s, const Tmpl &t, Layers layers, int path,
                      std::vector<uint64_t> &positions)
    {
        uint64_t len = s.uleb();
        uint64_t start = s.pos();
        uint64_t n = s.uleb();
        s.charge(S_SECTION_FRAMING);
        uint64_t ipos = 0;
        for (uint64_t r = 0; r < n; r++) {
            ipos += s.uleb();
            if (ipos > t.num_insns) {
                reject("template %llu: a record at position %llu, past BLOCK_POS %llu",
                       (unsigned long long)t.id, (unsigned long long)ipos,
                       (unsigned long long)t.num_insns);
            }
            uint64_t fid = s.uleb();
            U512 delta = s.wide(true);
            FieldIds::Info info = field_info(fid);
            if (info.fam == F_EXTENDED) {
                s.uleb();
            }
            s.charge(S_FIELD_BASE + path * F_COUNT + info.fam);
            check_position(t, ipos, info);
            uint64_t key = cell_key(ipos, fid);
            layers.top->set(t.id, key, add(lookup(t, key, info.fam, ipos, layers), delta));
            if (ipos < t.num_insns && info.fam != F_UNKNOWN && info.fam != F_EXTENDED) {
                positions.push_back(ipos);
            }
        }
        if (s.pos() - start != len) {
            reject("template %llu: a delta section declares %llu bytes and holds %llu",
                   (unsigned long long)t.id, (unsigned long long)len,
                   (unsigned long long)(s.pos() - start));
        }
    }

    FieldIds::Info field_info(uint64_t fid) const
    {
        auto it = fids_.by_fid.find(fid);
        if (it == fids_.by_fid.end() || fid >> 32) {
            reject("field id %llu has no entry in the field_id map", (unsigned long long)fid);
        }
        return it->second;
    }

    // PLAN format §Step6: "The reject applies to names the decoder KNOWS, found where they
    // cannot occur."
    void check_position(const Tmpl &t, uint64_t ipos, FieldIds::Info info) const
    {
        if (info.fam == F_UNKNOWN || info.fam == F_EXTENDED) {
            return;
        }
        bool at_block = ipos == t.num_insns;
        if (at_block != fam_block(info.fam)) {
            reject("template %llu: %s%u at %s position %llu", (unsigned long long)t.id,
                   fam_name(info.fam), info.slot, at_block ? "the block" : "an instruction",
                   (unsigned long long)ipos);
        }
    }

    U512 lookup(const Tmpl &t, uint64_t key, int fam, uint64_t ipos, Layers layers) const
    {
        if (const U512 *v = layers.top->find(t.id, key)) {
            return *v;
        }
        if (layers.under) {
            if (const U512 *v = layers.under->find(t.id, key)) {
                return *v;
            }
        }
        return template_default(t, ipos, fam);
    }

    // PLAN format §5: "A decoder that implements ``template_default`` as a lookup against the
    // referenced template, rather than as a table of constants, covers all three cases with one
    // rule."
    static U512 template_default(const Tmpl &t, uint64_t ipos, int fam)
    {
        if (ipos >= t.num_insns) {
            return u512(fam == F_BB_STOP ? t.num_insns : 0);
        }
        const InsnT &in = t.insns[ipos];
        uint64_t lo = 0;
        uint64_t hi = 0;
        for (size_t i = 0; i < in.bytes.size() && i < 16; i++) {
            (i < 8 ? lo : hi) |= (uint64_t)in.bytes[i] << (8 * (i % 8));
        }
        switch (fam) {
        case F_INSN_BYTES_LO:
            return u512(lo);
        case F_INSN_BYTES_HI:
            return u512(hi);
        case F_INSN_OPCODE:
            return u512(in.opcode);
        case F_INSN_BRANCH_TYPE:
            return u512(in.branch_type);
        case F_INSN_FLAGS:
            return u512(in.flags);
        case F_INSN_SIZE:
            return u512(in.bytes.size());
        case F_INSN_IMMEDIATE:
            return add(u512((uint64_t)in.imm), in.imm < 0 ? minus_2_64() : U512());
        default:
            return U512();
        }
    }

    // -(2^64) modulo 2^512: sign-extends a negative 64-bit value to 512 bits.
    static U512 minus_2_64()
    {
        U512 v;
        for (int i = 1; i < 8; i++) {
            v.l[i] = ~0ull;
        }
        return v;
    }

    // PLAN format §5: "For most families it is zero; for the ``INSN_*`` metadata family it is
    // the referenced template's own per-insn descriptor value"
    std::optional<U512> cell(const Tmpl &t, Layers layers, int fam, uint64_t slot,
                             uint64_t ipos) const
    {
        int64_t fid = fids_.fid(fam, slot);
        if (fid < 0) {
            return std::nullopt;
        }
        return lookup(t, cell_key(ipos, (uint64_t)fid), fam, ipos, layers);
    }

    uint64_t small(const Tmpl &t, Layers layers, int fam, uint64_t slot, uint64_t ipos) const
    {
        U512 v = cell(t, layers, fam, slot, ipos).value_or(U512());
        if (!fits64(v)) {
            reject("template %llu: %s at %llu does not fit 64 bits", (unsigned long long)t.id,
                   fam_name(fam), (unsigned long long)ipos);
        }
        return v.l[0];
    }

    // PLAN format §5.7: "A reader MUST reject an entry whose decoded range does not satisfy
    // ``0 <= bb_start < bb_stop <= num_insns``."
    BlockView materialize(const Tmpl &t, Layers layers) const
    {
        BlockView b;
        uint64_t n = t.num_insns;
        b.t = &t;
        b.bb_start = small(t, layers, F_BB_START, 0, n);
        b.bb_stop = small(t, layers, F_BB_STOP, 0, n);
        if (!(b.bb_start < b.bb_stop && b.bb_stop <= n)) {
            reject("template %llu: the range [%llu, %llu) is not inside [0, %llu]",
                   (unsigned long long)t.id, (unsigned long long)b.bb_start,
                   (unsigned long long)b.bb_stop, (unsigned long long)n);
        }
        b.flags = small(t, layers, F_BB_FLAGS, 0, n);
        b.depth = small(t, layers, F_BB_FAULT_DEPTH, 0, n);
        uint64_t n_faults = small(t, layers, F_BB_N_FAULTS, 0, n);
        for (uint64_t j = 0; j < n_faults; j++) {
            if (fids_.fid(F_BB_FAULT_INSN, j) < 0) {
                reject("template %llu: %llu raised positions, and the field_id map does not "
                       "name CST_FID_BB_FAULT_INSN%llu", (unsigned long long)t.id,
                       (unsigned long long)n_faults, (unsigned long long)j);
            }
            b.faults.push_back(small(t, layers, F_BB_FAULT_INSN, j, n));
        }
        for (uint64_t i = b.bb_start; i < b.bb_stop; i++) {
            insn_cells(b, t, layers, (uint32_t)i);
        }
        return b;
    }

    // Whether a record has set the cell of (fam, slot) at `ipos`, on either layer.  A cell no
    // record has set is a fact the trace does not carry, whatever default it would read as.
    // PLAN format §5.3: "by the absence of the ``LOAD_DATA[k]`` / ``STORE_DATA[k]`` field, never
    // by its content"
    bool held(const Tmpl &t, Layers layers, int fam, uint64_t slot, uint64_t ipos) const
    {
        int64_t fid = fids_.fid(fam, slot);
        if (fid < 0) {
            return false;
        }
        uint64_t key = cell_key(ipos, (uint64_t)fid);
        return layers.top->find(t.id, key) || (layers.under && layers.under->find(t.id, key));
    }

    // PLAN format §3.1: "A slot's absence is not an error and is not the same as the slot
    // being present with a zero value."
    // Append the cell of (fam, slot) at `ipos` when the trace names it; its value, else 0.
    uint64_t push(BlockView &b, const Tmpl &t, Layers layers, uint32_t ipos, int fam,
                  uint64_t slot) const
    {
        std::optional<U512> v = cell(t, layers, fam, slot, ipos);
        if (!v) {
            return 0;
        }
        Cell c;
        c.ipos = ipos;
        c.fam = (uint8_t)fam;
        c.slot = (uint16_t)slot;
        c.v = *v;
        b.cells.push_back(c);
        return v->l[0];
    }

    // PLAN format §5.1: "``LOAD_ADDR{k}`` for ``k ≥ N_LOADS`` is meaningless"
    void mem_cells(BlockView &b, const Tmpl &t, Layers layers, uint32_t i, bool load) const
    {
        const InsnT &in = t.insns[i];
        uint64_t n = push(b, t, layers, i, load ? F_N_LOADS : F_N_STORES, 0);
        if (n > SLOT_COUNT) {
            reject("template %llu instruction %u: %llu memory slots", (unsigned long long)t.id,
                   i, (unsigned long long)n);
        }
        int addr = load ? F_LOAD_ADDR : F_STORE_ADDR;
        int size = load ? F_LOAD_SIZE : F_STORE_SIZE;
        int data = load ? F_LOAD_DATA : F_STORE_DATA;
        int page = load ? F_LOAD_PPAGE : F_STORE_PPAGE;
        int lane = load ? F_LOAD_DATA_LANE_MASK : F_STORE_DATA_LANE_MASK;
        // PLAN 01 §3.3: "Addresses and sizes are always recorded even when a wide value
        // cannot be."
        // PLAN format §5.3: "an address and a size are recorded whether or not the value
        // could be"
        for (uint64_t k = 0; k < n; k++) {
            push(b, t, layers, i, addr, k);
            push(b, t, layers, i, size, k);
            // PLAN format §5.3: "A data slot is therefore OPTIONAL independently of its address
            // slot"
            if ((h_.flags & ids_.mem_data) && held(t, layers, data, k, i)) {
                push(b, t, layers, i, data, k);
            }
            if (h_.flags & ids_.physaddr) {
                push(b, t, layers, i, page, k);
            }
            if (in.flags & ids_.vec) {
                push(b, t, layers, i, lane, k);
            }
        }
    }

    // PLAN format §6: "When ``CST_INSN_FLAG_VEC`` is set the writer emits the four lane-mask
    // field families"
    void reg_cells(BlockView &b, const Tmpl &t, Layers layers, uint32_t i) const
    {
        const InsnT &in = t.insns[i];
        bool flags_written = false;
        for (size_t k = 0; k < in.dst.size(); k++) {
            if (h_.flags & ids_.reg_data) {
                push(b, t, layers, i, F_DST_REG, k);
                push(b, t, layers, i, F_DST_REG_WIDTH, k);
            }
            flags_written |= ids_.reg_flags && in.dst[k] == *ids_.reg_flags;
        }
        // The generic id REG_FLAGS names a register on every ISA (RISC-V's mstatus); the
        // byte exists where that register is an integer flags register.
        // PLAN format §2: "on ISAs with no integer flags reg (RISC-V, MIPS) the FID never
        // appears."
        if ((h_.flags & ids_.reg_data) && flags_written && isa_has_flags(h_.isa)) {
            push(b, t, layers, i, F_METAFLAGS, 0);
        }
        if (in.flags & ids_.vec) {
            for (size_t k = 0; k < in.src.size(); k++) {
                push(b, t, layers, i, F_SRC_LANE_MASK, k);
            }
            for (size_t k = 0; k < in.dst.size(); k++) {
                push(b, t, layers, i, F_DST_LANE_MASK, k);
            }
        }
    }

    // PLAN format §5.6: "It stages neither FID and sets ``CST_BB_FLAG_BRANCH_UNRESOLVED`` on
    // that entry's block record"
    // PLAN format §5.6: "a decoder MUST NOT read the two cells for it."
    void insn_cells(BlockView &b, const Tmpl &t, Layers layers, uint32_t i) const
    {
        mem_cells(b, t, layers, i, true);
        mem_cells(b, t, layers, i, false);
        reg_cells(b, t, layers, i);
        if ((int)i == t.term && !(b.flags & ids_.unresolved)) {
            push(b, t, layers, i, F_BRANCH_TAKEN, 0);
            push(b, t, layers, i, F_BRANCH_TARGET, 0);
        }
        for (int f = F_INSN_BYTES_LO; f <= F_INSN_SIZE; f++) {
            std::optional<U512> v = cell(t, layers, f, 0, i);
            if (v && *v != template_default(t, i, f)) {
                push(b, t, layers, i, f, 0);
            }
        }
    }

    std::string path_;
    Visitor &v_;
    bool templates_only_;
    int fd_ = -1;
    std::vector<Member> members_;
    Header h_;
    Ids ids_;
    FieldIds fids_;
    std::map<uint64_t, Tmpl> dict_;
    Overlay cp_;
    Overlay wp_;
    uint64_t prev_tid_ = 0;
    uint64_t thread_ = 0;
    uint64_t space_ = 0;
    uint64_t seq_ = 0;
    bool have_thread_ = false;
    bool have_space_ = false;
    std::set<uint64_t> spaces_seen_;
    std::optional<EntryView> last_;
};

} // namespace cst

#endif // CST_READER_H
