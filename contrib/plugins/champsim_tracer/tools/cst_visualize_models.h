/*
 * ChampSim Tracer offline tools: cst_visualize, what a metric reads of an entry, and the models
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// An entry as the metrics read it, and the consumer-side models some metrics drive over it: a
// branch predictor, a branch target buffer, a cache, a dependency window, sliding working sets,
// a reuse-distance stack and the access-pattern classifier.  They live here, after the trace,
// because the trace carries no predictor and no cache of its own.
// PLAN 01 §1: "The wrong path is a single, execution-resolved direction — no branch predictor,
// no BTB, no replacement policy. Those belong to the consumer's simulator, which this trace
// feeds."
// PLAN 01 §2: "The trace exists to drive a **microarchitectural simulator** (ChampSim and
// peers): cache, branch-prediction, prefetcher, value-prediction, and OoO design-space work."

#ifndef CST_VISUALIZE_MODELS_H
#define CST_VISUALIZE_MODELS_H

#include <algorithm>
#include <array>
#include <cstdint>
#include <deque>
#include <list>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "cst_reader.h"

namespace viz {

// --- the trace's names --------------------------------------------------------------------------

// The branch kinds of the wire, resolved by name.
// PLAN 02 §2: "The kinds: none, direct, indirect, syscall, exception return, and the
// `REP`/MOPS self-loop (§1.4)."
enum class BKind { NONE, DIRECT, INDIRECT, SYSCALL, ERET, REP };

// What the metrics need of a trace's header, every value resolved through its maps.
// PLAN format §Stability: "A reader MUST resolve every value it acts on through the maps, never
// by a hard-coded number."
struct TraceInfo {
    const cst::Header *h = nullptr;
    const std::map<uint64_t, cst::Tmpl> *dict = nullptr;
    uint64_t f_cond = 0;
    uint64_t f_call = 0;
    uint64_t f_ret = 0;
    uint64_t f_system = 0;
    uint64_t bb_tunavail = 0;
    uint64_t bb_first_unavail = 0;
    bool wp = false;
    bool phys = false;
    bool devio = false;
    std::optional<uint64_t> wpdepth;
    std::map<uint64_t, BKind> kinds;
    std::vector<bool> side_regs;        // flags, program counter, the hardwired zero
    std::optional<uint64_t> reg_zero;

    BKind kind(const cst::InsnT &in) const
    {
        auto it = kinds.find(in.branch_type);
        return it == kinds.end() ? BKind::NONE : it->second;
    }

    std::string name(const char *map, uint64_t v, const char *prefix) const
    {
        const std::string *n = h->maps.name(map, v);
        std::string s = n ? *n : std::to_string(v);
        size_t p = std::string(prefix).size();
        return s.compare(0, p, prefix) == 0 ? s.substr(p) : s;
    }
};

// The wrong-path budget, read from the command line the header records.
// PLAN format §4.4: "A chain whose ranges sum to exactly the ``wpdepth`` recorded in the
// header's ``command`` string (§3) spent its budget"
inline std::optional<uint64_t> wpdepth_of(const std::string &command)
{
    size_t at = command.find("wpdepth=");
    if (at == std::string::npos) {
        return std::nullopt;
    }
    const char *p = command.c_str() + at + 8;
    if (*p < '0' || *p > '9') {
        return std::nullopt;
    }
    return std::strtoull(p, nullptr, 10);
}

inline TraceInfo make_info(const cst::Header &h)
{
    TraceInfo ti;
    const cst::Maps &m = h.maps;
    ti.h = &h;
    ti.f_cond = m.mask("insn_flag", "CST_INSN_FLAG_BRANCH_COND");
    ti.f_call = m.mask("insn_flag", "CST_INSN_FLAG_CALL");
    ti.f_ret = m.mask("insn_flag", "CST_INSN_FLAG_RETURN");
    ti.f_system = m.mask("insn_flag", "CST_INSN_FLAG_SYSTEM");
    ti.bb_tunavail = m.mask("bb_flag", "CST_BB_FLAG_TRANSLATION_UNAVAIL");
    ti.bb_first_unavail = m.mask("bb_flag", "CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL");
    ti.wp = (h.flags & m.mask("header_flag", "CST_FLAG_WP")) != 0;
    ti.phys = (h.flags & m.mask("header_flag", "CST_FLAG_PHYSADDR")) != 0;
    ti.devio = m.value("body_tag", "BODY_TAG_DEVIO_START").has_value();
    ti.wpdepth = wpdepth_of(h.command);
    static const std::pair<const char *, BKind> kinds[] = {
        {"BRANCH_DIRECT", BKind::DIRECT}, {"BRANCH_INDIRECT", BKind::INDIRECT},
        {"BRANCH_SYSCALL", BKind::SYSCALL}, {"BRANCH_ERET", BKind::ERET},
        {"BRANCH_REP", BKind::REP},
    };
    for (const auto &k : kinds) {
        if (auto v = m.value("branch_type", k.first)) {
            ti.kinds[*v] = k.second;
        }
    }
    ti.side_regs.assign(256, false);
    for (const char *r : {"REG_FLAGS", "REG_PC", "REG_ZERO"}) {
        if (auto v = m.value("reg", r); v && *v < 256) {
            ti.side_regs[*v] = true;
        }
    }
    ti.reg_zero = m.value("reg", "REG_ZERO");
    return ti;
}

// --- an entry, by instruction -----------------------------------------------------------------

struct Acc {
    uint64_t addr = 0;
    uint64_t size = 0;
    uint64_t ppage = 0;
    bool store = false;
    bool has_ppage = false;
};

// One instruction of an entry's range: its accesses, loads first, and its branch outcome.
struct Obs {
    std::vector<Acc> ld;
    std::vector<Acc> st;
    bool out = false;
    bool taken = false;
    uint64_t target = 0;

    size_t memops() const { return ld.size() + st.size(); }
};

// One block of an entry: the template, the range [lo, hi) that ran, and what each instruction of
// the range carried.
// PLAN format §5.7: "memops and register snapshots exist for the instructions inside the range
// and for no others"
struct Blk {
    const cst::Tmpl *t = nullptr;
    uint64_t lo = 0;
    uint64_t hi = 0;
    uint64_t flags = 0;
    uint64_t depth = 0;
    std::vector<Obs> obs;

    uint64_t n() const { return hi - lo; }
    const Obs &at(uint64_t i) const { return obs[i - lo]; }
    bool has_term() const { return t->term >= 0 && (uint64_t)t->term >= lo &&
                                   (uint64_t)t->term < hi; }
    const cst::InsnT &term() const { return t->insns[(size_t)t->term]; }

    size_t memops() const
    {
        size_t n = 0;
        for (const Obs &o : obs) {
            n += o.memops();
        }
        return n;
    }
};

inline Acc &slot_of(std::vector<Acc> &v, uint64_t k, bool store)
{
    if (v.size() <= k) {
        v.resize(k + 1);
    }
    v[k].store = store;
    return v[k];
}

// A branch's target from its displacement.
// PLAN format §5.6: "A consumer reconstructs the absolute successor as ``branch_pc +
// displacement``, where ``branch_pc`` is the template PC of the terminating branch insn."
inline void cell_into(Obs &o, const cst::Cell &c, uint64_t pc)
{
    uint64_t v = c.v.l[0];
    switch (c.fam) {
    case cst::F_N_LOADS:
        o.ld.resize(v);
        break;
    case cst::F_N_STORES:
        o.st.resize(v);
        break;
    case cst::F_LOAD_ADDR:
    case cst::F_STORE_ADDR:
        slot_of(c.fam == cst::F_LOAD_ADDR ? o.ld : o.st, c.slot, c.fam != cst::F_LOAD_ADDR)
            .addr = v;
        break;
    case cst::F_LOAD_SIZE:
    case cst::F_STORE_SIZE:
        slot_of(c.fam == cst::F_LOAD_SIZE ? o.ld : o.st, c.slot, c.fam != cst::F_LOAD_SIZE)
            .size = v;
        break;
    case cst::F_LOAD_PPAGE:
    case cst::F_STORE_PPAGE: {
        Acc &a = slot_of(c.fam == cst::F_LOAD_PPAGE ? o.ld : o.st, c.slot,
                         c.fam != cst::F_LOAD_PPAGE);
        a.ppage = v;
        a.has_ppage = true;
        break;
    }
    case cst::F_BRANCH_TAKEN:
        o.out = true;
        o.taken = v != 0;
        break;
    case cst::F_BRANCH_TARGET:
        o.out = true;
        o.target = pc + v;
        break;
    default:
        break;
    }
}

inline Blk decompose(const cst::BlockView &b)
{
    Blk k;
    k.t = b.t;
    k.lo = b.bb_start;
    k.hi = b.bb_stop;
    k.flags = b.flags;
    k.depth = b.depth;
    k.obs.resize(k.hi - k.lo);
    for (const cst::Cell &c : b.cells) {
        if (c.ipos >= k.lo && c.ipos < k.hi) {
            cell_into(k.obs[c.ipos - k.lo], c, b.t->insns[c.ipos].pc);
        }
    }
    return k;
}

// The conditional terminator of a block with its observed outcome; null when it has none.
inline const Obs *cond_term(const Blk &b, const TraceInfo &ti)
{
    if (!b.has_term() || !(b.term().flags & ti.f_cond)) {
        return nullptr;
    }
    const Obs &o = b.at((uint64_t)b.t->term);
    return o.out ? &o : nullptr;
}

// --- keys ---------------------------------------------------------------------------------------

// Memory is qualified by the address space it lives in.
// PLAN format §Step6: "Memory is keyed ``(asid, vaddr)`` — identical virtual addresses under
// different asids are distinct physical memory."
struct Key {
    uint64_t a = 0;
    uint64_t b = 0;

    bool operator==(const Key &o) const { return a == o.a && b == o.b; }
    bool operator<(const Key &o) const { return a != o.a ? a < o.a : b < o.b; }
};

struct KeyHash {
    size_t operator()(const Key &k) const
    {
        uint64_t h = k.a * 0x9e3779b97f4a7c15ull ^ (k.b + 0x632be59bd9b4e019ull + (k.a << 6));
        return (size_t)(h ^ (h >> 29));
    }
};

// --- predictors ---------------------------------------------------------------------------------

// A gshare direction predictor: two-bit counters indexed by the branch PC folded with `hist`
// bits of global history; a history of 0 is a bimodal predictor.
class Gshare {
public:
    Gshare(unsigned hist, unsigned bits)
        : pht_((size_t)1 << bits, 1), mask_(((uint64_t)1 << bits) - 1),
          hist_(hist > 63 ? 63 : hist) {}

    bool predict(uint64_t pc) const { return predict_at(pc, ghr); }

    bool predict_at(uint64_t pc, uint64_t g) const { return pht_[index(pc, g)] >= 2; }

    void update(uint64_t pc, bool taken)
    {
        uint8_t &c = pht_[index(pc, ghr)];
        c = taken ? (uint8_t)std::min(c + 1, 3) : (uint8_t)std::max(c - 1, 0);
        ghr = ghr << 1 | (taken ? 1 : 0);
    }

    uint64_t ghr = 0;

private:
    size_t index(uint64_t pc, uint64_t g) const
    {
        uint64_t h = hist_ ? g & (((uint64_t)1 << hist_) - 1) : 0;
        uint64_t p = pc ^ (pc >> 2) ^ (pc >> 17);
        return (size_t)((p ^ h) & mask_);
    }

    std::vector<uint8_t> pht_;
    uint64_t mask_;
    unsigned hist_;
};

// A fully associative branch target buffer of `cap` entries, least recently used out.
class Btb {
public:
    explicit Btb(size_t cap) : cap_(cap ? cap : 1) {}

    // Whether `pc` hit with `target`; the entry is installed or refreshed either way.
    bool access(uint64_t pc, uint64_t target)
    {
        auto it = where_.find(pc);
        bool hit = it != where_.end() && it->second->second == target;
        if (it != where_.end()) {
            lru_.erase(it->second);
        } else if (lru_.size() == cap_) {
            where_.erase(lru_.back().first);
            lru_.pop_back();
        }
        lru_.push_front({pc, target});
        where_[pc] = lru_.begin();
        return hit;
    }

private:
    size_t cap_;
    std::list<std::pair<uint64_t, uint64_t>> lru_;
    std::unordered_map<uint64_t, std::list<std::pair<uint64_t, uint64_t>>::iterator> where_;
};

enum class Policy { LRU, FIFO, RANDOM };

// A set-associative cache of lines qualified by address space.
class Cache {
public:
    Cache(unsigned sets, unsigned assoc, Policy p)
        : sets_(sets ? sets : 1), assoc_(assoc ? assoc : 1), policy_(p),
          ways_((size_t)sets_ * assoc_) {}

    bool access(const Key &line)
    {
        Way *set = &ways_[(size_t)(line.b % sets_) * assoc_];
        clock_++;
        for (unsigned w = 0; w < assoc_; w++) {
            if (set[w].valid && set[w].k == line) {
                if (policy_ == Policy::LRU) {
                    set[w].stamp = clock_;
                }
                return true;
            }
        }
        Way &v = set[victim(set)];
        v = Way{line, clock_, true};
        return false;
    }

private:
    struct Way {
        Key k;
        uint64_t stamp = 0;
        bool valid = false;
    };

    unsigned victim(const Way *set)
    {
        unsigned best = 0;
        for (unsigned w = 0; w < assoc_; w++) {
            if (!set[w].valid) {
                return w;
            }
            best = set[w].stamp < set[best].stamp ? w : best;
        }
        if (policy_ == Policy::RANDOM) {
            rng_ ^= rng_ << 13;
            rng_ ^= rng_ >> 7;
            rng_ ^= rng_ << 17;
            return (unsigned)(rng_ % assoc_);
        }
        return best;
    }

    unsigned sets_;
    unsigned assoc_;
    Policy policy_;
    std::vector<Way> ways_;
    uint64_t clock_ = 0;
    uint64_t rng_ = 0x2545f4914f6cdd1dull;
};

// --- the dependency window --------------------------------------------------------------------

// Wall's ideal machine over a tumbling window of `rob` instructions: every instruction issues one
// cycle after the latest producer of what it reads, through registers and through a store to the
// address a load reads; a producer outside the window is ready.
// PLAN 01 §3.4: "The trace carries the **intra-instruction dependencies** and the **vector lane**
// structure a real OoO machine needs"
class DepWindow {
public:
    explicit DepWindow(unsigned rob) : rob_(rob ? rob : 1) {}

    // The issue cycle of one instruction.
    uint32_t step(uint64_t thread, uint64_t space, const cst::InsnT &in, const Obs &o,
                  const TraceInfo &ti)
    {
        uint32_t d = 0;
        for (uint8_t r : in.src) {
            auto it = regs_.find(Key{thread, r});
            if (!(ti.reg_zero && r == *ti.reg_zero) && it != regs_.end()) {
                d = std::max(d, it->second);
            }
        }
        for (const Acc &a : o.ld) {
            auto it = mem_.find(Key{space, a.addr});
            d = it != mem_.end() ? std::max(d, it->second) : d;
        }
        d++;
        for (uint8_t r : in.dst) {
            if (!(ti.reg_zero && r == *ti.reg_zero)) {
                regs_[Key{thread, r}] = d;
            }
        }
        for (const Acc &a : o.st) {
            mem_[Key{space, a.addr}] = d;
        }
        depth = std::max(depth, d);
        count++;
        return d;
    }

    bool full() const { return count >= rob_; }

    void reset()
    {
        regs_.clear();
        mem_.clear();
        depth = 0;
        count = 0;
    }

    uint32_t depth = 0;
    uint32_t count = 0;

private:
    unsigned rob_;
    std::unordered_map<Key, uint32_t, KeyHash> regs_;
    std::unordered_map<Key, uint32_t, KeyHash> mem_;
};

// --- sets over a sliding window -----------------------------------------------------------------

// The distinct keys touched in the last `window` instructions.
class Sliding {
public:
    explicit Sliding(uint64_t window) : window_(window ? window : 1) {}

    void touch(const Key &k, uint64_t pos)
    {
        expire(pos);
        auto it = last_.find(k);
        if (it != last_.end() && it->second == pos) {
            return;
        }
        last_[k] = pos;
        q_.push_back({pos, k});
    }

    void expire(uint64_t pos)
    {
        while (!q_.empty() && q_.front().first + window_ <= pos) {
            auto it = last_.find(q_.front().second);
            if (it != last_.end() && it->second == q_.front().first) {
                last_.erase(it);
            }
            q_.pop_front();
        }
    }

    size_t size() const { return last_.size(); }

private:
    uint64_t window_;
    std::unordered_map<Key, uint64_t, KeyHash> last_;
    std::deque<std::pair<uint64_t, Key>> q_;
};

// --- reuse distance ---------------------------------------------------------------------------

// The number of distinct lines touched since a line's previous touch: a Fenwick tree over touch
// times, renumbered over the live lines whenever the times outgrow it, so what is held is one
// counter per distinct line and never the stream of touches.
class Reuse {
public:
    // -1 for a first touch.
    int64_t access(const Key &k)
    {
        if (t_ + 1 >= bit_.size()) {
            compact();
        }
        uint64_t now = ++t_;
        auto it = last_.find(k);
        int64_t d = -1;
        if (it != last_.end()) {
            d = (int64_t)(sum(now - 1) - sum(it->second));
            add(it->second, -1);
            it->second = now;
        } else {
            last_.emplace(k, now);
        }
        add(now, 1);
        return d;
    }

private:
    uint64_t sum(uint64_t i) const
    {
        int64_t s = 0;
        for (; i; i -= i & (~i + 1)) {
            s += bit_[i];
        }
        return (uint64_t)s;
    }

    void add(uint64_t i, int v)
    {
        for (; i < bit_.size(); i += i & (~i + 1)) {
            bit_[i] += v;
        }
    }

    void compact()
    {
        std::vector<std::pair<uint64_t, Key>> live;
        live.reserve(last_.size());
        for (const auto &e : last_) {
            live.push_back({e.second, e.first});
        }
        std::sort(live.begin(), live.end());
        bit_.assign(std::max<size_t>(1024, live.size() * 4 + 2), 0);
        t_ = 0;
        for (const auto &e : live) {
            last_[e.second] = ++t_;
            add(t_, 1);
        }
    }

    std::unordered_map<Key, uint64_t, KeyHash> last_;
    std::vector<int32_t> bit_ = std::vector<int32_t>(1024, 0);
    uint64_t t_ = 0;
};

// --- the access-pattern classifier --------------------------------------------------------------

enum Pat { PAT_NONE, PAT_REGULAR, PAT_IRREGULAR, PAT_RANDOM };

// The last addresses one static instruction touched, newest last.
struct PatState {
    std::array<uint64_t, 6> a{};
    uint8_t n = 0;
};

inline uint64_t absdiff(uint64_t x, uint64_t y)
{
    return x > y ? x - y : y - x;
}

// The class of one access, by the profile block's two tests over the instruction's address
// stream: the polynomial chain on magnitudes, and the geometric rescue.
// PLAN format §6: "Convergence at level 0 (|delta_n| == |delta_{n-1}|) ⇒ REGULAR; convergence
// at any deeper level ⇒ IRREGULAR."
// PLAN format §6: "At every level the polynomial walk descends past, run the exact-integer cross-
// multiply test"
inline Pat pat_class(PatState &s, uint64_t addr)
{
    if (s.n == s.a.size()) {
        std::rotate(s.a.begin(), s.a.begin() + 1, s.a.end());
        s.n--;
    }
    s.a[s.n++] = addr;
    if (s.n < 3) {
        return PAT_REGULAR;
    }
    std::array<uint64_t, 6> x{};
    size_t m = s.n - 1;
    for (size_t i = 0; i < m; i++) {
        x[i] = absdiff(s.a[i + 1], s.a[i]);
    }
    bool geo = false;
    for (int k = 0; k < 4 && m >= 2; k++) {
        if (x[m - 1] == x[m - 2]) {
            return k == 0 ? PAT_REGULAR : PAT_IRREGULAR;
        }
        if (m >= 3 && (unsigned __int128)x[m - 1] * x[m - 3] ==
                      (unsigned __int128)x[m - 2] * x[m - 2]) {
            geo = true;
        }
        for (size_t i = 0; i + 1 < m; i++) {
            x[i] = absdiff(x[i + 1], x[i]);
        }
        m--;
    }
    return geo ? PAT_IRREGULAR : PAT_RANDOM;
}

// --- buckets ----------------------------------------------------------------------------------

// A count's power-of-two bucket: 0, 1, 2-3, 4-7, ...; its key is the bucket's upper bound.
inline std::pair<double, std::string> log_bucket(uint64_t v)
{
    if (v == 0) {
        return {0, "0"};
    }
    int k = 63 - __builtin_clzll(v);
    uint64_t lo = (uint64_t)1 << k;
    uint64_t hi = lo * 2 - 1;
    if (lo == hi || k == 0) {
        return {1, "1"};
    }
    return {(double)hi, count_text((double)lo) + "-" + count_text((double)hi)};
}

} // namespace viz

#endif // CST_VISUALIZE_MODELS_H
