/*
 * ChampSim Tracer offline tools: cst_visualize, the metrics
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// One class per metric of the visualizer: each reads the entries in body order, keeps what its
// chart is made of in bins of the correct-path instruction count, and draws its panes at the end.
// PLAN 04 §4.2: "**`cst_visualize`** (new): the metrics of the golden's `visualizer.rst`."
// PLAN 01 §3.11: "`cst_decode` (disassembly dump), `cst_audit` (byte-budget breakdown),
// `cst_visualize` (metric charts)"

#ifndef CST_VISUALIZE_METRICS_H
#define CST_VISUALIZE_METRICS_H

#include <cmath>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "cst_visualize_chart.h"
#include "cst_visualize_models.h"

namespace viz {

// The models' parameters, from the command line.
struct Opts {
    std::vector<unsigned> history{0, 8, 16};
    unsigned pht_bits = 14;
    std::vector<unsigned> btb{256, 1024, 4096};
    unsigned block = 64;
    unsigned sets = 64;
    std::vector<unsigned> assoc{1, 2, 4, 8};
    Policy policy = Policy::LRU;
    uint64_t ws_window = 100000;
    unsigned rob = 256;
    size_t top_k = 8;
};

// One entry as every metric sees it: its correct-path block, its wrong-path chain, and the
// position of the block's first executed instruction on the correct-path instruction axis.
struct Step {
    const cst::EntryView &e;
    const Blk &cp;
    const std::vector<Blk> &wp;
    uint64_t pos;

    uint64_t last() const { return pos + cp.n() - 1; }
    uint64_t at(uint64_t i) const { return pos + (i - cp.lo); }
};

class Metric {
public:
    Metric(Bins &b, const TraceInfo &ti, const Opts &o) : bins_(b), ti_(ti), o_(o) {}
    virtual ~Metric() = default;
    Metric(const Metric &) = delete;
    Metric &operator=(const Metric &) = delete;

    virtual void entry(const Step &) {}
    virtual void thread(uint64_t /* id */, uint64_t /* pos */) {}
    virtual void devio_start(const cst::Devio &, uint64_t /* pos */) {}
    virtual void devio_stop(uint64_t /* id */, uint64_t /* pos */) {}
    virtual void finish(uint64_t /* end */) {}
    virtual bool grid() const { return false; }
    virtual Chart chart(size_t /* n */) { return Chart(); }
    virtual Grid canvas(const Segment &) { return Grid(); }

protected:
    // Count `n` instructions from `pos` into the bins they fall in.
    void spread(Table &t, const std::string &row, uint64_t pos, uint64_t n)
    {
        while (n) {
            long b = bins_.at(pos);
            uint64_t take = n;
            if (b >= 0) {
                uint64_t end = bins_.origin() + (uint64_t)(b + 1) * bins_.width();
                take = std::min(n, end - pos);
            } else {
                take = std::min(n, bins_.origin() - pos);
            }
            t.put(b, row, (double)take);
            pos += take;
            n -= take;
        }
    }

    // Each named row of `t` as a line; rates per `per` of `den` when a denominator is given.
    static std::vector<double> rate(const Table &num, const std::string &row, const Table &den,
                                    const std::string &drow, size_t n, double per)
    {
        std::vector<double> a = num.row(row, n, 0.0);
        std::vector<double> d = den.row(drow, n, 0.0);
        for (size_t i = 0; i < n; i++) {
            a[i] = d[i] > 0 ? per * a[i] / d[i] : NAN;
        }
        return a;
    }

    Bins &bins_;
    const TraceInfo &ti_;
    const Opts &o_;
};

inline Pane stacked(const std::string &title, const Table &t, size_t n,
                    const std::vector<std::pair<std::string, std::string>> &order)
{
    Pane p;
    p.title = title;
    p.ylabel = "share (%)";
    p.kind = Kind::STACKED;
    for (const auto &o : order) {
        p.lines.push_back(Line{o.first, o.second, t.row(o.first, n, 0.0), false});
    }
    return p;
}

// --- time-series breakdowns -------------------------------------------------------------------

// The class of a terminator that ran, by its kind and flags.
// PLAN format §5.6: "``1`` when the terminating branch transferred control, ``0`` when it fell
// through."
inline const char *branch_class(const TraceInfo &ti, const cst::InsnT &in, bool taken)
{
    BKind k = ti.kind(in);
    if (in.flags & ti.f_cond) {
        return taken ? "cond taken" : "cond not taken";
    }
    switch (k) {
    case BKind::REP:
        return "rep";
    case BKind::SYSCALL:
        return "syscall";
    case BKind::ERET:
        return "eret";
    default:
        break;
    }
    if (in.flags & ti.f_ret) {
        return "return";
    }
    if (k == BKind::DIRECT) {
        return in.flags & ti.f_call ? "call" : "jump";
    }
    return in.flags & ti.f_call ? "indirect call" : "indirect jump";
}

inline const std::vector<std::pair<std::string, std::string>> &branch_classes()
{
    static const std::vector<std::pair<std::string, std::string>> c = {
        {"cond taken", palette(0)}, {"cond not taken", palette(1)}, {"jump", palette(2)},
        {"indirect jump", palette(3)}, {"return", palette(4)}, {"call", palette(5)},
        {"indirect call", palette(6)}, {"syscall", palette(7)}, {"eret", palette(8)},
        {"rep", palette(9)},
    };
    return c;
}

class BranchDir final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        if (s.cp.has_term()) {
            note(cp_, s.cp, bins_.at(s.at((uint64_t)s.cp.t->term)));
        }
        long b = bins_.at(s.last());
        for (const Blk &w : s.wp) {
            note(wp_, w, b);
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "branch direction and class";
        c.panes.push_back(stacked("correct path", cp_, n, branch_classes()));
        c.panes.push_back(stacked("wrong path", wp_, n, branch_classes()));
        return c;
    }

private:
    void note(Table &t, const Blk &b, long bin)
    {
        if (!b.has_term()) {
            return;
        }
        const Obs &o = b.at((uint64_t)b.t->term);
        if (o.out) {
            t.put(bin, branch_class(ti_, b.term(), o.taken), 1);
        }
    }

    Table cp_{bins_, Merge::SUM};
    Table wp_{bins_, Merge::SUM};
};

inline const std::vector<std::pair<std::string, std::string>> &pattern_classes()
{
    static const std::vector<std::pair<std::string, std::string>> c = {
        {"none", "#d9d9d9"}, {"regular", palette(2)}, {"irregular", palette(1)},
        {"random", palette(3)},
    };
    return c;
}

// The access pattern of each instruction, from its effective addresses.
// PLAN 01 §3.3: "Every load and store carries its **effective address**; with data capture on,
// its **value**; always its **size**."
class MemPat final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            cp_.put(bins_.at(s.at(i)), cls(cps_, s.cp, i), 1);
        }
        long b = bins_.at(s.last());
        for (const Blk &w : s.wp) {
            for (uint64_t i = w.lo; i < w.hi; i++) {
                wp_.put(b, cls(wps_, w, i), 1);
            }
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "memory access pattern";
        c.panes.push_back(stacked("correct path", cp_, n, pattern_classes()));
        c.panes.push_back(stacked("wrong path", wp_, n, pattern_classes()));
        return c;
    }

private:
    // PLAN format §6: "``template_id`` is the sole identity of a template; ``start_pc`` is"
    const std::string &cls(std::unordered_map<Key, PatState, KeyHash> &st, const Blk &b,
                           uint64_t i)
    {
        const Obs &o = b.at(i);
        int worst = PAT_NONE;
        PatState &p = st[Key{b.t->id, i}];
        for (const auto *v : {&o.ld, &o.st}) {
            for (const Acc &a : *v) {
                worst = std::max(worst, (int)pat_class(p, a.addr));
            }
        }
        return pattern_classes()[(size_t)worst].first;
    }

    Table cp_{bins_, Merge::SUM};
    Table wp_{bins_, Merge::SUM};
    std::unordered_map<Key, PatState, KeyHash> cps_;
    std::unordered_map<Key, PatState, KeyHash> wps_;
};

// A colour pinned to an opcode: the common ones to the head of the palette by a fixed priority,
// the rest by their name.
inline std::string opcode_color(const std::string &op)
{
    static const char *const common[] = {
        "LOAD", "STORE", "MOV", "INT_ADD", "INT_SUB", "CMP", "BRANCH", "AND", "OR", "XOR",
    };
    for (size_t i = 0; i < sizeof(common) / sizeof(common[0]); i++) {
        if (op == common[i]) {
            return palette(i);
        }
    }
    return hashed(op, 10);
}

// A colour pinned to a register: its class picks the hue, its index within the class the shade.
// PLAN format §5.4: "Register IDs are one-byte ``GenericRegId`` values."
inline std::string register_color(const std::string &reg)
{
    static const std::pair<const char *, int> bands[] = {
        {"GPR", 210}, {"FPR", 120}, {"VEC", 30}, {"PRED", 280}, {"SP", 0}, {"LR", 330},
    };
    size_t digits = reg.find_first_of("0123456789");
    std::string stem = reg.substr(0, digits);
    int index = digits == std::string::npos ? 0 : std::atoi(reg.c_str() + digits);
    for (const auto &b : bands) {
        if (stem == b.first) {
            return "hsl(" + std::to_string(b.second + (index * 11) % 40) + ",70%," +
                   std::to_string(25 + (index * 13) % 50) + "%)";
        }
    }
    return hashed(reg, 0);
}

class GenOp final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            uint8_t op = s.cp.t->insns[i].opcode;
            t_.put(bins_.at(s.at(i)), ti_.name("opcode", op, "GEN_OP_"), 1);
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "generic opcode mix";
        Pane p;
        p.title = "correct-path instructions";
        p.ylabel = "share (%)";
        p.kind = Kind::STACKED;
        p.top_k = o_.top_k;
        for (const std::string &r : t_.order()) {
            p.lines.push_back(Line{r, opcode_color(r), t_.row(r, n, 0.0), false});
        }
        c.panes.push_back(p);
        return c;
    }

private:
    Table t_{bins_, Merge::SUM};
};

// The destination registers written, the architectural side-effect registers left out.
// PLAN format §5.4: "The header map, not this table, is authoritative for decoding names."
class GenReg final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            long b = bins_.at(s.at(i));
            for (uint8_t r : s.cp.t->insns[i].dst) {
                if (!ti_.side_regs[r]) {
                    t_.put(b, ti_.name("reg", r, "REG_"), 1);
                }
            }
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "destination register mix";
        Pane p;
        p.title = "correct-path destination writes";
        p.ylabel = "share (%)";
        p.kind = Kind::STACKED;
        p.top_k = o_.top_k;
        for (const std::string &r : t_.order()) {
            p.lines.push_back(Line{r, register_color(r), t_.row(r, n, 0.0), false});
        }
        c.panes.push_back(p);
        return c;
    }

private:
    Table t_{bins_, Merge::SUM};
};

// --- predictor and speculation rates ----------------------------------------------------------

inline std::string hist_label(unsigned h)
{
    return "history " + std::to_string(h);
}

// Mispredictions per 1000 correct-path instructions, by a predictor trained on the correct path
// alone and by one the wrong path's branches also train.
class BranchMpki final : public Metric {
public:
    BranchMpki(Bins &b, const TraceInfo &ti, const Opts &o) : Metric(b, ti, o)
    {
        for (unsigned h : o.history) {
            cp_.emplace_back(h, o.pht_bits);
            pol_.emplace_back(h, o.pht_bits);
        }
    }

    void entry(const Step &s) override
    {
        spread(ins_, "n", s.pos, s.cp.n());
        if (const Obs *o = cond_term(s.cp, ti_)) {
            uint64_t pc = s.cp.term().pc;
            long b = bins_.at(s.at((uint64_t)s.cp.t->term));
            for (size_t k = 0; k < cp_.size(); k++) {
                std::string l = hist_label(o_.history[k]);
                miss_cp_.put(b, l, cp_[k].predict(pc) != o->taken ? 1 : 0);
                miss_pol_.put(b, l, pol_[k].predict(pc) != o->taken ? 1 : 0);
                cp_[k].update(pc, o->taken);
                pol_[k].update(pc, o->taken);
            }
        }
        for (const Blk &w : s.wp) {
            const Obs *o = cond_term(w, ti_);
            for (size_t k = 0; o && k < pol_.size(); k++) {
                pol_[k].update(w.term().pc, o->taken);
            }
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "branch mispredictions per 1000 instructions (gshare)";
        c.panes.push_back(pane("correct-path predictor", miss_cp_, n));
        c.panes.push_back(pane("predictor the wrong path also trains", miss_pol_, n));
        return c;
    }

private:
    Pane pane(const std::string &title, const Table &t, size_t n) const
    {
        Pane p;
        p.title = title;
        p.ylabel = "MPKI";
        for (size_t k = 0; k < o_.history.size(); k++) {
            std::string l = hist_label(o_.history[k]);
            p.lines.push_back(Line{l, palette(k), rate(t, l, ins_, "n", n, 1000.0), false});
        }
        return p;
    }

    std::vector<Gshare> cp_;
    std::vector<Gshare> pol_;
    Table ins_{bins_, Merge::SUM};
    Table miss_cp_{bins_, Merge::SUM};
    Table miss_pol_{bins_, Merge::SUM};
};

// The miss rate of branch target buffers of each size, over the taken terminators.
class BtbMiss final : public Metric {
public:
    BtbMiss(Bins &b, const TraceInfo &ti, const Opts &o) : Metric(b, ti, o)
    {
        for (unsigned n : o.btb) {
            cp_.emplace_back(n);
            pol_.emplace_back(n);
        }
    }

    void entry(const Step &s) override
    {
        if (const Obs *o = taken(s.cp)) {
            uint64_t pc = s.cp.term().pc;
            long b = bins_.at(s.at((uint64_t)s.cp.t->term));
            for (size_t k = 0; k < cp_.size(); k++) {
                std::string l = label(k);
                look_.put(b, l, 1);
                miss_cp_.put(b, l, cp_[k].access(pc, o->target) ? 0 : 1);
                miss_pol_.put(b, l, pol_[k].access(pc, o->target) ? 0 : 1);
            }
        }
        for (const Blk &w : s.wp) {
            const Obs *o = taken(w);
            for (size_t k = 0; o && k < pol_.size(); k++) {
                pol_[k].access(w.term().pc, o->target);
            }
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "BTB miss rate";
        c.panes.push_back(pane("correct-path BTB", miss_cp_, n));
        c.panes.push_back(pane("BTB the wrong path also fills", miss_pol_, n));
        return c;
    }

private:
    std::string label(size_t k) const { return std::to_string(o_.btb[k]) + " entries"; }

    static const Obs *taken(const Blk &b)
    {
        if (!b.has_term()) {
            return nullptr;
        }
        const Obs &o = b.at((uint64_t)b.t->term);
        return o.out && o.taken ? &o : nullptr;
    }

    Pane pane(const std::string &title, const Table &t, size_t n) const
    {
        Pane p;
        p.title = title;
        p.ylabel = "miss rate (%)";
        for (size_t k = 0; k < o_.btb.size(); k++) {
            p.lines.push_back(Line{label(k), palette(k), rate(t, label(k), look_, label(k), n,
                                                              100.0), false});
        }
        return p;
    }

    std::vector<Btb> cp_;
    std::vector<Btb> pol_;
    Table look_{bins_, Merge::SUM};
    Table miss_cp_{bins_, Merge::SUM};
    Table miss_pol_{bins_, Merge::SUM};
};

// The lines an access covers, qualified by its address space.
template <class F>
void lines_of(const Obs &o, uint64_t space, unsigned block, F f)
{
    for (const auto *v : {&o.ld, &o.st}) {
        for (const Acc &a : *v) {
            uint64_t first = a.addr / block;
            uint64_t last = (a.addr + (a.size ? a.size - 1 : 0)) / block;
            for (uint64_t l = first; l <= last && l - first < 64; l++) {
                f(Key{space, l});
            }
        }
    }
}

// The correct path's miss rate in caches of each associativity, alone and with the wrong path's
// accesses also filling them.
class CacheMiss final : public Metric {
public:
    CacheMiss(Bins &b, const TraceInfo &ti, const Opts &o) : Metric(b, ti, o)
    {
        for (unsigned a : o.assoc) {
            cp_.emplace_back(o.sets, a, o.policy);
            pol_.emplace_back(o.sets, a, o.policy);
        }
    }

    void entry(const Step &s) override
    {
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            long b = bins_.at(s.at(i));
            lines_of(s.cp.at(i), s.e.space, o_.block, [&](const Key &k) {
                for (size_t j = 0; j < cp_.size(); j++) {
                    look_.put(b, label(j), 1);
                    miss_cp_.put(b, label(j), cp_[j].access(k) ? 0 : 1);
                    miss_pol_.put(b, label(j), pol_[j].access(k) ? 0 : 1);
                }
            });
        }
        for (const Blk &w : s.wp) {
            for (const Obs &o : w.obs) {
                lines_of(o, s.e.space, o_.block, [&](const Key &k) {
                    for (Cache &c : pol_) {
                        c.access(k);
                    }
                });
            }
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "cache miss rate (" + std::to_string(o_.block) + " B lines, " +
                  std::to_string(o_.sets) + " sets)";
        c.panes.push_back(pane("correct-path accesses", miss_cp_, n));
        c.panes.push_back(pane("cache the wrong path also fills", miss_pol_, n));
        return c;
    }

private:
    std::string label(size_t j) const { return std::to_string(o_.assoc[j]) + "-way"; }

    Pane pane(const std::string &title, const Table &t, size_t n) const
    {
        Pane p;
        p.title = title;
        p.ylabel = "correct-path miss rate (%)";
        for (size_t j = 0; j < o_.assoc.size(); j++) {
            p.lines.push_back(Line{label(j), palette(j), rate(t, label(j), look_, label(j), n,
                                                              100.0), false});
        }
        return p;
    }

    std::vector<Cache> cp_;
    std::vector<Cache> pol_;
    Table look_{bins_, Merge::SUM};
    Table miss_cp_{bins_, Merge::SUM};
    Table miss_pol_{bins_, Merge::SUM};
};

// The wrong-path instructions or memory operations a mispredicted conditional branch would have
// issued, per 1000 correct-path instructions.
// PLAN 03 §T6: "A wrong path ends for exactly two reasons (02 §6.4): the budget, or a fetch that
// would fault"
class WpWaste final : public Metric {
public:
    WpWaste(Bins &b, const TraceInfo &ti, const Opts &o, bool memops)
        : Metric(b, ti, o), memops_(memops)
    {
        for (unsigned h : o.history) {
            g_.emplace_back(h, o.pht_bits);
        }
    }

    void entry(const Step &s) override
    {
        spread(ins_, "n", s.pos, s.cp.n());
        const Obs *o = cond_term(s.cp, ti_);
        if (!o) {
            return;
        }
        double waste = 0;
        for (const Blk &w : s.wp) {
            waste += memops_ ? (double)w.memops() : (double)w.n();
        }
        uint64_t pc = s.cp.term().pc;
        long b = bins_.at(s.at((uint64_t)s.cp.t->term));
        for (size_t k = 0; k < g_.size(); k++) {
            w_.put(b, hist_label(o_.history[k]), g_[k].predict(pc) != o->taken ? waste : 0);
            g_[k].update(pc, o->taken);
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = memops_ ? "wasted wrong-path memory operations per 1000 instructions"
                          : "wasted wrong-path instructions per 1000 instructions";
        Pane p;
        p.title = "gated by gshare mispredictions";
        p.ylabel = memops_ ? "memops / 1000 insns" : "insns / 1000 insns";
        for (size_t k = 0; k < o_.history.size(); k++) {
            std::string l = hist_label(o_.history[k]);
            p.lines.push_back(Line{l, palette(k), rate(w_, l, ins_, "n", n, 1000.0), false});
        }
        c.panes.push_back(p);
        return c;
    }

private:
    bool memops_;
    std::vector<Gshare> g_;
    Table ins_{bins_, Merge::SUM};
    Table w_{bins_, Merge::SUM};
};

// How far into each recorded chain a predictor follows before its predicted direction leaves it.
class WpDivergence final : public Metric {
public:
    WpDivergence(Bins &b, const TraceInfo &ti, const Opts &o)
        : Metric(b, ti, o), g_(o.history.empty() ? 0 : o.history[0], o.pht_bits),
          h_(b, [](std::map<uint64_t, uint64_t> &a, const std::map<uint64_t, uint64_t> &x) {
              for (const auto &e : x) {
                  a[e.first] += e.second;
              }
          }) {}

    void entry(const Step &s) override
    {
        if (const Obs *o = cond_term(s.cp, ti_)) {
            g_.update(s.cp.term().pc, o->taken);
        }
        if (s.wp.empty()) {
            return;
        }
        uint64_t follow = 0;
        uint64_t ghr = g_.ghr;
        for (const Blk &w : s.wp) {
            follow += w.n();
            const Obs *o = cond_term(w, ti_);
            if (!o) {
                continue;
            }
            if (g_.predict_at(w.term().pc, ghr) != o->taken) {
                break;
            }
            ghr = ghr << 1 | (o->taken ? 1 : 0);
        }
        if (auto *m = h_.at(bins_.at(s.last()))) {
            (*m)[follow]++;
        }
    }

    Chart chart(size_t n) override;

private:
    Gshare g_;
    Binned<std::map<uint64_t, uint64_t>> h_;
};

// The min, median, mean and max of each bin's chain lengths.
inline Chart WpDivergence::chart(size_t n)
{
    std::vector<std::vector<double>> y(4, std::vector<double>(n, NAN));
    const auto &all = h_.all();
    for (size_t b = 0; b < n && b < all.size(); b++) {
        uint64_t total = 0;
        double sum = 0;
        for (const auto &e : all[b]) {
            total += e.second;
            sum += (double)e.first * (double)e.second;
        }
        if (!total) {
            continue;
        }
        uint64_t seen = 0;
        for (const auto &e : all[b]) {
            seen += e.second;
            if (seen * 2 >= total) {
                y[1][b] = (double)e.first;
                break;
            }
        }
        y[0][b] = (double)all[b].begin()->first;
        y[2][b] = sum / (double)total;
        y[3][b] = (double)all[b].rbegin()->first;
    }
    Chart c;
    c.title = "wrong-path instructions followed before the predictor diverges";
    Pane p;
    p.title = "per chain, history " + std::to_string(o_.history.empty() ? 0 : o_.history[0]);
    p.ylabel = "instructions";
    const char *names[] = {"min", "median", "mean", "max"};
    for (size_t k = 0; k < 4; k++) {
        p.lines.push_back(Line{names[k], palette(k), y[k], false});
    }
    c.panes.push_back(p);
    return c;
}

// --- dataflow ---------------------------------------------------------------------------------

inline Pane line_pane(const std::string &title, const std::string &ylabel)
{
    Pane p;
    p.title = title;
    p.ylabel = ylabel;
    return p;
}

// A count by key, for the bar charts.
struct Hist {
    std::map<double, std::pair<std::string, double>> b;

    void add(const std::pair<double, std::string> &k, double v)
    {
        auto &e = b[k.first];
        e.first = k.second;
        e.second += v;
    }
};

inline Pane bars(const std::string &title, const std::string &ylabel, const Hist &h, bool tail)
{
    Pane p;
    p.title = title;
    p.ylabel = ylabel;
    p.kind = Kind::BARS;
    p.tail = tail;
    Line l{"count", palette(0), {}, false};
    for (const auto &e : h.b) {
        p.cats.push_back({e.first, e.second.first});
        l.y.push_back(e.second.second);
    }
    p.lines.push_back(l);
    return p;
}

// The critical path of each reorder-buffer window (dep_depth), or the ideal instructions per
// cycle it allows with the distribution of issue cycles inside the windows (ilp).
// PLAN 01 §3.4: "per-instruction src/dst register sets, and per-memop → per-lane mappings."
class Dataflow final : public Metric {
public:
    Dataflow(Bins &b, const TraceInfo &ti, const Opts &o, bool ilp)
        : Metric(b, ti, o), ilp_(ilp), win_(o.rob) {}

    void entry(const Step &s) override
    {
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            uint32_t d = win_.step(s.e.thread, s.e.space, s.cp.t->insns[i], s.cp.at(i), ti_);
            if (ilp_ && bins_.at(s.at(i)) >= 0) {
                issue_.add(d > 64 ? std::make_pair(65.0, std::string(">64"))
                                  : std::make_pair((double)d, std::to_string(d)), 1);
            }
            if (win_.full()) {
                close(s.at(i));
            }
        }
    }

    void finish(uint64_t end) override
    {
        if (win_.count && end) {
            close(end - 1);
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        std::string rob = " (ROB " + std::to_string(o_.rob) + ")";
        if (!ilp_) {
            c.title = "dependency-chain depth" + rob;
            Pane p = line_pane("critical path per window, ideal rename", "cycles");
            p.lines.push_back(Line{"depth", palette(0), rate(t_, "depth", t_, "windows", n, 1.0),
                                   false});
            c.panes.push_back(p);
            return c;
        }
        c.title = "ideal IPC under perfect rename" + rob;
        c.xlabel = "trace position (top); issue cycle within the window (bottom)";
        Pane p = line_pane("instructions per cycle", "IPC");
        p.lines.push_back(Line{"IPC", palette(0), rate(t_, "insns", t_, "cycles", n, 1.0), false});
        c.panes.push_back(p);
        c.panes.push_back(bars("issue cycle within the window", "instructions", issue_, false));
        return c;
    }

private:
    void close(uint64_t pos)
    {
        long b = bins_.at(pos);
        t_.put(b, "depth", win_.depth);
        t_.put(b, "windows", 1);
        t_.put(b, "insns", win_.count);
        t_.put(b, "cycles", win_.depth);
        win_.reset();
    }

    bool ilp_;
    DepWindow win_;
    Table t_{bins_, Merge::SUM};
    Hist issue_;
};

// Distinct cache lines and 4 KiB pages touched in the last --ws-window instructions.
class WorkingSet final : public Metric {
public:
    WorkingSet(Bins &b, const TraceInfo &ti, const Opts &o)
        : Metric(b, ti, o), lines_(o.ws_window), pages_(o.ws_window) {}

    void entry(const Step &s) override
    {
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            uint64_t p = s.at(i);
            lines_of(s.cp.at(i), s.e.space, o_.block, [&](const Key &k) {
                lines_.touch(k, p);
            });
            lines_of(s.cp.at(i), s.e.space, 4096, [&](const Key &k) { pages_.touch(k, p); });
        }
        lines_.expire(s.last());
        pages_.expire(s.last());
        long b = bins_.at(s.last());
        t_.put(b, "lines", (double)lines_.size());
        t_.put(b, "pages", (double)pages_.size());
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "working set over the last " + count_text((double)o_.ws_window) +
                  " instructions";
        Pane p = line_pane("distinct lines and pages", "cache lines");
        p.ylabel_right = "4 KiB pages";
        p.lines.push_back(Line{"cache lines", palette(0), t_.row("lines", n, NAN), false});
        p.lines.push_back(Line{"4 KiB pages", palette(1), t_.row("pages", n, NAN), true});
        c.panes.push_back(p);
        return c;
    }

private:
    Sliding lines_;
    Sliding pages_;
    Table t_{bins_, Merge::LAST};
};

// --- distributions ----------------------------------------------------------------------------

// Blocks by length: one per template of the dictionary, and one per correct-path invocation.
// PLAN format §4.2: "the quantity that counts invocations is the number of records whose
// ``bb_start`` is ``0``."
class BbLength final : public Metric {
public:
    BbLength(Bins &b, const TraceInfo &ti, const Opts &o) : Metric(b, ti, o)
    {
        for (const auto &e : *ti.dict) {
            static_.add(key(e.second.num_insns), 1);
        }
    }

    void entry(const Step &s) override
    {
        if (s.cp.lo == 0 && bins_.at(s.pos) >= 0) {
            dyn_.add(key(s.cp.t->num_insns), 1);
        }
    }

    Chart chart(size_t) override
    {
        Chart c;
        c.title = "basic blocks by length";
        c.xlabel = "instructions per block";
        c.panes.push_back(bars("static templates", "templates", static_, true));
        c.panes.push_back(bars("weighted by correct-path executions", "executions", dyn_, true));
        return c;
    }

private:
    static std::pair<double, std::string> key(uint64_t n)
    {
        return {(double)n, std::to_string(n)};
    }

    Hist static_;
    Hist dyn_;
};

// Indirect branches by the number of distinct targets the correct path sent them to.
// PLAN format §6: "an indirect/return branch enumerates its distinct correct-path-observed
// targets."
class IndirectTargets final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        if (!s.cp.has_term() || ti_.kind(s.cp.term()) != BKind::INDIRECT) {
            return;
        }
        const Obs &o = s.cp.at((uint64_t)s.cp.t->term);
        if (!o.out || bins_.at(s.at((uint64_t)s.cp.t->term)) < 0) {
            return;
        }
        auto &e = pcs_[s.cp.term().pc];
        if (e.first.size() <= 32) {
            e.first.insert(o.target);
        }
        e.second++;
    }

    Chart chart(size_t) override
    {
        Hist st;
        Hist dyn;
        for (const auto &e : pcs_) {
            size_t d = e.second.first.size();
            auto k = d > 32 ? std::make_pair(33.0, std::string(">32")) : log_bucket(d);
            st.add(k, 1);
            dyn.add(k, (double)e.second.second);
        }
        Chart c;
        c.title = "indirect branches by distinct targets";
        c.xlabel = "distinct targets";
        c.panes.push_back(bars("static branches", "branches", st, false));
        c.panes.push_back(bars("weighted by executions", "executions", dyn, false));
        return c;
    }

private:
    std::map<uint64_t, std::pair<std::set<uint64_t>, uint64_t>> pcs_;
};

// Conditional branches by the entropy of their direction.
class BranchEntropy final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        const Obs *o = cond_term(s.cp, ti_);
        if (!o || bins_.at(s.at((uint64_t)s.cp.t->term)) < 0) {
            return;
        }
        auto &e = pcs_[s.cp.term().pc];
        e.first += o->taken ? 1 : 0;
        e.second++;
    }

    Chart chart(size_t) override
    {
        Hist st;
        Hist dyn;
        for (const auto &e : pcs_) {
            double p = (double)e.second.first / (double)e.second.second;
            double h = p <= 0 || p >= 1 ? 0 : -(p * std::log2(p) + (1 - p) * std::log2(1 - p));
            int k = std::min(9, (int)(h * 10));
            auto key = std::make_pair((double)k, fmt("%.1f", k / 10.0) + "-" +
                                      fmt("%.1f", (k + 1) / 10.0));
            st.add(key, 1);
            dyn.add(key, (double)e.second.second);
        }
        Chart c;
        c.title = "conditional branches by direction entropy";
        c.xlabel = "entropy (bits)";
        c.panes.push_back(bars("static branches", "branches", st, false));
        c.panes.push_back(bars("weighted by executions", "executions", dyn, false));
        return c;
    }

private:
    std::map<uint64_t, std::pair<uint64_t, uint64_t>> pcs_;
};

// The stack distance of every correct-path line touch, log-bucketed, first touches apart.
class ReuseDistance final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            bool in = bins_.at(s.at(i)) >= 0;
            lines_of(s.cp.at(i), s.e.space, o_.block, [&](const Key &k) {
                int64_t d = r_.access(k);
                if (in) {
                    h_.add(d < 0 ? std::make_pair(-1.0, std::string("cold"))
                                 : log_bucket((uint64_t)d), 1);
                }
            });
        }
    }

    Chart chart(size_t) override
    {
        Chart c;
        c.title = "reuse distance (" + std::to_string(o_.block) + " B lines)";
        c.xlabel = "distinct lines between two touches of a line";
        c.panes.push_back(bars("correct-path accesses", "accesses", h_, true));
        return c;
    }

private:
    Reuse r_;
    Hist h_;
};

// --- execution context --------------------------------------------------------------------------

// PLAN format §2: "``CST_INSN_FLAG_SYSTEM`` distinguishes the kernel instructions of a
// system-mode trace"
// PLAN format §2: "User-mode traces, and traces predating the flag, omit the name from the
// ``insn_flag`` map and never set the bit"
class UserKernel final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        bool kernel = (s.cp.t->insns[s.cp.lo].flags & ti_.f_system) != 0;
        spread(t_, kernel ? "kernel" : "user", s.pos, s.cp.n());
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "user and kernel instructions";
        c.panes.push_back(stacked("correct-path instructions", t_, n,
                                  {{"user", palette(0)}, {"kernel", palette(3)}}));
        return c;
    }

private:
    Table t_{bins_, Merge::SUM};
};

// PLAN format §4.2a: "``CST_FID_BB_FAULT_DEPTH`` (§5.7) is the exception-nesting depth at which
// this basic block executed"
class FaultRate final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        spread(t_, "n", s.pos, s.cp.n());
        long b = bins_.at(s.pos);
        uint64_t &last = depth_[s.e.thread];
        if (s.cp.depth > last) {
            t_.put(b, "starts", 1);
        }
        last = s.cp.depth;
        if (s.cp.depth) {
            t_.put(b, "depth", (double)s.cp.depth);
            t_.put(b, "handler", 1);
            max_.put(b, "max", (double)s.cp.depth);
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "synchronous-fault activity";
        Pane p = line_pane("fault-excursion starts", "per 1000 instructions");
        p.lines.push_back(Line{"starts", palette(3), rate(t_, "starts", t_, "n", n, 1000.0),
                               false});
        Pane q = line_pane("fault-nesting depth of handler entries", "depth");
        q.lines.push_back(Line{"mean", palette(0), rate(t_, "depth", t_, "handler", n, 1.0),
                               false});
        q.lines.push_back(Line{"max", palette(1), max_.row("max", n, NAN), false});
        c.panes.push_back(p);
        c.panes.push_back(q);
        return c;
    }

private:
    Table t_{bins_, Merge::SUM};
    Table max_{bins_, Merge::MAX};
    std::unordered_map<uint64_t, uint64_t> depth_;
};

// PLAN format §4.1: "Thread switches are sparse records in the body stream."
class ThreadSwitch final : public Metric {
public:
    ThreadSwitch(Bins &b, const TraceInfo &ti, const Opts &o)
        : Metric(b, ti, o), live_(b, [](std::set<uint64_t> &a, const std::set<uint64_t> &x) {
              a.insert(x.begin(), x.end());
          }) {}

    void thread(uint64_t id, uint64_t pos) override
    {
        if (have_ && id != cur_) {
            t_.put(bins_.at(pos), "switches", 1);
        }
        cur_ = id;
        have_ = true;
    }

    void entry(const Step &s) override
    {
        if (auto *set = live_.at(bins_.at(s.pos))) {
            set->insert(s.e.thread);
        }
    }

    Chart chart(size_t n) override
    {
        std::vector<double> live(n, NAN);
        for (size_t b = 0; b < n && b < live_.all().size(); b++) {
            if (!live_.all()[b].empty()) {
                live[b] = (double)live_.all()[b].size();
            }
        }
        Chart c;
        c.title = "thread switches and active threads";
        Pane p = line_pane("per window", "thread switches");
        p.ylabel_right = "distinct threads";
        p.lines.push_back(Line{"switches", palette(0), t_.row("switches", n, 0.0), false});
        p.lines.push_back(Line{"distinct threads", palette(1), live, true});
        c.panes.push_back(p);
        return c;
    }

private:
    Table t_{bins_, Merge::SUM};
    Binned<std::set<uint64_t>> live_;
    uint64_t cur_ = 0;
    bool have_ = false;
};

// PLAN format §4.1a: "Address-space switches are sparse records, sibling to the thread switch."
class AsidTimeline final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        spread(t_, "space " + std::to_string(s.e.space), s.pos, s.cp.n());
    }

    Chart chart(size_t n) override
    {
        std::vector<std::pair<std::string, std::string>> order;
        for (const std::string &r : t_.order()) {
            order.push_back({r, palette((size_t)std::atoi(r.c_str() + 6))});
        }
        Chart c;
        c.title = "instructions per address space";
        c.panes.push_back(stacked("correct-path instructions", t_, n, order));
        return c;
    }

private:
    Table t_{bins_, Merge::SUM};
};

// Outstanding disk requests and the bytes issued.
// PLAN format §4.1b: "a consumer derives whether a request blocked the issuer from the
// positional distance between its START and STOP"
class DevioQueue final : public Metric {
public:
    using Metric::Metric;

    void devio_start(const cst::Devio &d, uint64_t pos) override
    {
        long b = bins_.at(pos);
        open_.insert(d.id);
        note(b);
        if (d.rw < 2) {
            bytes_.put(b, d.rw == 1 ? "write" : "read", (double)d.bytes);
        }
    }

    void devio_stop(uint64_t id, uint64_t pos) override
    {
        open_.erase(id);
        note(bins_.at(pos));
    }

    Chart chart(size_t n) override;

private:
    void note(long b)
    {
        peak_.put(b, "peak", (double)open_.size());
        level_.put(b, "level", (double)open_.size());
    }

    std::set<uint64_t> open_;
    Table peak_{bins_, Merge::MAX};
    Table level_{bins_, Merge::LAST};
    Table bytes_{bins_, Merge::SUM};
};

// A bin with no request event holds the depth the last event left.
inline Chart DevioQueue::chart(size_t n)
{
    std::vector<double> peak = peak_.row("peak", n, NAN);
    std::vector<double> level = level_.row("level", n, NAN);
    double carry = 0;
    for (size_t b = 0; b < n; b++) {
        if (std::isnan(peak[b])) {
            peak[b] = carry;
        }
        carry = std::isnan(level[b]) ? carry : level[b];
    }
    Chart c;
    c.title = "disk requests";
    Pane p = line_pane("peak outstanding requests", "requests");
    p.lines.push_back(Line{"queue depth", palette(0), peak, false});
    Pane q = line_pane("bytes issued", "bytes");
    q.lines.push_back(Line{"read", palette(2), bytes_.row("read", n, 0.0), false});
    q.lines.push_back(Line{"write", palette(3), bytes_.row("write", n, 0.0), false});
    c.panes.push_back(p);
    c.panes.push_back(q);
    return c;
}

class DevioLatency final : public Metric {
public:
    using Metric::Metric;

    void devio_start(const cst::Devio &d, uint64_t pos) override { start_[d.id] = pos; }

    void devio_stop(uint64_t id, uint64_t pos) override
    {
        auto it = start_.find(id);
        if (it == start_.end()) {
            return;
        }
        if (bins_.at(it->second) >= 0) {
            h_.add(log_bucket(pos - it->second), 1);
        }
        start_.erase(it);
    }

    Chart chart(size_t) override
    {
        Chart c;
        c.title = "disk request latency";
        c.xlabel = "STOP - START, correct-path instructions";
        c.panes.push_back(bars("requests", "requests", h_, false));
        return c;
    }

private:
    std::unordered_map<uint64_t, uint64_t> start_;
    Hist h_;
};

inline const std::vector<std::pair<std::string, std::string>> &stop_classes()
{
    static const std::vector<std::pair<std::string, std::string>> c = {
        {"completed", palette(2)}, {"translation stop", palette(1)}, {"no fetch", palette(3)},
        {"short of budget", palette(4)},
    };
    return c;
}

// Why each wrong-path chain ended.
// PLAN format §4.4: "``CST_BB_FLAG_TRANSLATION_UNAVAIL`` marks its block as the excursion's"
// PLAN format §4.4: "``CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL`` on the CP entry says the excursion
// was kicked but its first fetch could not complete, so the chain is empty (``num_wp == 0``)."
class WpTermination final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        const char *why = nullptr;
        if (s.cp.flags & ti_.bb_first_unavail) {
            why = "no fetch";
        } else if (s.wp.empty()) {
            return;
        } else if (s.wp.back().flags & ti_.bb_tunavail) {
            why = "translation stop";
        } else {
            uint64_t ran = 0;
            for (const Blk &w : s.wp) {
                ran += w.n();
            }
            why = !ti_.wpdepth || ran >= *ti_.wpdepth ? "completed" : "short of budget";
        }
        t_.put(bins_.at(s.last()), why, 1);
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "wrong-path chain termination";
        c.panes.push_back(stacked("chains", t_, n, stop_classes()));
        return c;
    }

private:
    Table t_{bins_, Merge::SUM};
};

// The accesses that carry their physical page.
// PLAN format §5.1: "an OS remap (copy-on-write, page migration) self-corrects with a single
// delta on the next access."
template <class F>
void phys_of(const Obs &o, F f)
{
    for (const auto *v : {&o.ld, &o.st}) {
        for (const Acc &a : *v) {
            if (a.has_ppage) {
                f(a);
            }
        }
    }
}

class WsDivergence final : public Metric {
public:
    WsDivergence(Bins &b, const TraceInfo &ti, const Opts &o)
        : Metric(b, ti, o), v_(o.ws_window), p_(o.ws_window) {}

    void entry(const Step &s) override
    {
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            phys_of(s.cp.at(i), [&](const Acc &a) {
                v_.touch(Key{s.e.space, a.addr >> 12}, s.at(i));
                p_.touch(Key{0, a.ppage >> 12}, s.at(i));
            });
        }
        v_.expire(s.last());
        p_.expire(s.last());
        long b = bins_.at(s.last());
        t_.put(b, "virtual", (double)v_.size());
        t_.put(b, "physical", (double)p_.size());
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "virtual and physical pages over the last " +
                  count_text((double)o_.ws_window) + " instructions";
        Pane p = line_pane("distinct 4 KiB pages", "pages");
        p.lines.push_back(Line{"virtual pages", palette(0), t_.row("virtual", n, NAN), false});
        p.lines.push_back(Line{"physical pages", palette(1), t_.row("physical", n, NAN), false});
        c.panes.push_back(p);
        return c;
    }

private:
    Sliding v_;
    Sliding p_;
    Table t_{bins_, Merge::LAST};
};

class TranslationChurn final : public Metric {
public:
    using Metric::Metric;

    void entry(const Step &s) override
    {
        spread(t_, "n", s.pos, s.cp.n());
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            long b = bins_.at(s.at(i));
            phys_of(s.cp.at(i), [&](const Acc &a) {
                auto it = map_.find(Key{s.e.space, a.addr >> 12});
                if (it == map_.end()) {
                    map_.emplace(Key{s.e.space, a.addr >> 12}, a.ppage >> 12);
                    t_.put(b, "first", 1);
                } else if (it->second != a.ppage >> 12) {
                    it->second = a.ppage >> 12;
                    t_.put(b, "remap", 1);
                }
            });
        }
    }

    Chart chart(size_t n) override
    {
        Chart c;
        c.title = "virtual-to-physical translations";
        Pane p = line_pane("per 1000 instructions", "translations");
        p.lines.push_back(Line{"remaps", palette(3), rate(t_, "remap", t_, "n", n, 1000.0),
                               false});
        p.lines.push_back(Line{"first translations", palette(0),
                               rate(t_, "first", t_, "n", n, 1000.0), false});
        c.panes.push_back(p);
        return c;
    }

private:
    Table t_{bins_, Merge::SUM};
    std::unordered_map<Key, uint64_t, KeyHash> map_;
};

// --- canvases -----------------------------------------------------------------------------------

constexpr size_t GRID_ROWS = 256;

// Disk blocks against trace position.
// PLAN format §4.1b: "The **disk block number** is the request's byte offset within the backing
// image divided by the block layer's 512-byte sector unit"
class DevioLba final : public Metric {
public:
    DevioLba(Bins &b, const TraceInfo &ti, const Opts &o) : Metric(b, ti, o)
    {
        b.enroll([this] {
            for (auto &row : cells_) {
                std::map<long, uint8_t> half;
                for (const auto &c : row.second) {
                    half[c.first / 2] |= c.second;
                }
                row.second.swap(half);
            }
        });
    }

    bool grid() const override { return true; }

    void devio_start(const cst::Devio &d, uint64_t pos) override
    {
        long b = bins_.at(pos);
        if (b >= 0 && d.rw < 2) {
            cells_[d.block][b] |= d.rw == 1 ? 2 : 1;
        }
    }

    Grid canvas(const Segment &seg) override;

private:
    std::map<uint64_t, std::map<long, uint8_t>> cells_;
};

inline Grid DevioLba::canvas(const Segment &seg)
{
    Grid g;
    g.title = "disk blocks against trace position";
    g.seg = seg;
    size_t per = (cells_.size() + GRID_ROWS - 1) / GRID_ROWS;
    per = per ? per : 1;
    g.ylabel = "disk blocks, ascending (" + std::to_string(per) + " per row)";
    std::vector<std::vector<uint8_t>> bits;
    size_t k = 0;
    for (const auto &row : cells_) {
        size_t r = k++ / per;
        if (r >= g.rows.size()) {
            g.rows.push_back("block " + std::to_string(row.first));
            bits.push_back(std::vector<uint8_t>(seg.n, 0));
        }
        for (const auto &c : row.second) {
            if ((size_t)c.first < seg.n) {
                bits[r][(size_t)c.first] |= c.second;
            }
        }
    }
    static const int colour_of[] = {-1, 0, 3, 2};     // none, read, write, read+write
    for (const auto &row : bits) {
        g.color.push_back(std::vector<int>(seg.n, -1));
        g.outline.push_back(std::vector<char>(seg.n, 0));
        for (size_t b = 0; b < seg.n; b++) {
            g.color.back()[b] = colour_of[row[b] & 3];
        }
    }
    g.legend = {{"read", palette(0)}, {"write", palette(3)}, {"read+write", palette(2)}};
    return g;
}

// Virtual pages in first-touch order against trace position, coloured by the address space that
// touched them, outlined where the physical backing changed since the page's previous touch.
class Pagemap final : public Metric {
public:
    Pagemap(Bins &b, const TraceInfo &ti, const Opts &o) : Metric(b, ti, o)
    {
        b.enroll([this] {
            for (auto &row : rows_) {
                std::map<long, Cell> half;
                for (const auto &c : row) {
                    merge(half[c.first / 2], c.second);
                }
                row.swap(half);
            }
        });
    }

    bool grid() const override { return true; }

    void entry(const Step &s) override
    {
        for (uint64_t i = s.cp.lo; i < s.cp.hi; i++) {
            long b = bins_.at(s.at(i));
            for (const auto *v : {&s.cp.at(i).ld, &s.cp.at(i).st}) {
                for (const Acc &a : *v) {
                    touch(Key{s.e.space, a.addr >> 12}, a, b);
                }
            }
        }
    }

    Grid canvas(const Segment &seg) override;

private:
    struct Cell {
        long space = -1;
        bool changed = false;
    };

    static void merge(Cell &a, const Cell &b)
    {
        a.space = std::max(a.space, b.space);
        a.changed |= b.changed;
    }

    void touch(const Key &page, const Acc &a, long b);

    std::vector<std::map<long, Cell>> rows_;
    std::unordered_map<Key, uint64_t, KeyHash> rank_;
    std::unordered_map<Key, uint64_t, KeyHash> backing_;
    std::set<long> spaces_;
    uint64_t per_ = 1;
};

// Rows merge pairwise when the pages outgrow them, as the bins do along the other axis.
inline void Pagemap::touch(const Key &page, const Acc &a, long b)
{
    auto r = rank_.emplace(page, rank_.size()).first->second;
    bool changed = false;
    if (a.has_ppage) {
        auto it = backing_.find(page);
        changed = it != backing_.end() && it->second != a.ppage;
        backing_[page] = a.ppage;
    }
    if (b < 0) {
        return;
    }
    while (r / per_ >= GRID_ROWS) {
        std::vector<std::map<long, Cell>> half((rows_.size() + 1) / 2);
        for (size_t i = 0; i < rows_.size(); i++) {
            for (const auto &c : rows_[i]) {
                merge(half[i / 2][c.first], c.second);
            }
        }
        rows_.swap(half);
        per_ *= 2;
    }
    if (rows_.size() <= r / per_) {
        rows_.resize(r / per_ + 1);
    }
    Cell &c = rows_[r / per_][b];
    c.space = (long)page.a;
    c.changed |= changed;
    spaces_.insert(c.space);
}

inline Grid Pagemap::canvas(const Segment &seg)
{
    Grid g;
    g.title = "virtual page occupancy";
    g.seg = seg;
    g.ylabel = "virtual pages, first-touch order (" + std::to_string(per_) + " per row)";
    for (size_t r = 0; r < rows_.size(); r++) {
        g.rows.push_back("page " + std::to_string(r * per_));
        g.color.push_back(std::vector<int>(seg.n, -1));
        g.outline.push_back(std::vector<char>(seg.n, 0));
        for (const auto &c : rows_[r]) {
            if ((size_t)c.first < seg.n) {
                g.color[r][(size_t)c.first] = (int)((size_t)c.second.space % palette_size());
                g.outline[r][(size_t)c.first] = c.second.changed;
            }
        }
    }
    for (long sp : spaces_) {
        g.legend.push_back({"space " + std::to_string(sp), palette((size_t)sp)});
    }
    g.legend.push_back({"outlined: backing changed", "#ffffff"});
    return g;
}

} // namespace viz

#endif // CST_VISUALIZE_METRICS_H
