/*
 * ChampSim Tracer offline tools: cst_visualize, the bins, the chart model and its SVG and CSV
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// What a metric draws and how it is drawn.  A metric accumulates into bins of the correct-path
// instruction count; the bins widen by halving as the trace runs, so a chart is made of a bounded
// number of values whatever the trace's length, and nothing of the trace itself is kept.
// PLAN 04 §4.2: "**`cst_visualize`** (new): the metrics of the golden's `visualizer.rst`."
// PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
// judged the same way."

#ifndef CST_VISUALIZE_CHART_H
#define CST_VISUALIZE_CHART_H

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace viz {

// --- bins -------------------------------------------------------------------------------------

// The bins of one trace's instruction window: bin i holds positions [origin + i * width,
// origin + (i + 1) * width).  When a position falls past the last bin every enrolled table merges
// its bins pairwise and the width doubles, so at most `cap` bins exist at any time.
// PLAN format §4.2a: "The instruction count an entry contributes to the trace is ``bb_stop -
// bb_start``, not ``num_insns``."
class Bins {
public:
    explicit Bins(size_t cap) : cap_(cap < 2 ? 2 : cap) {}
    Bins(const Bins &) = delete;
    Bins &operator=(const Bins &) = delete;

    void origin(uint64_t o) { origin_ = o; }
    uint64_t origin() const { return origin_; }
    uint64_t width() const { return width_; }

    // The bin of a position; -1 before the origin.
    long at(uint64_t pos)
    {
        if (pos < origin_) {
            return -1;
        }
        uint64_t i = (pos - origin_) / width_;
        while (i >= cap_) {
            for (auto &h : halvers_) {
                h();
            }
            width_ *= 2;
            i = (pos - origin_) / width_;
        }
        return (long)i;
    }

    // The number of bins that cover [origin, end).
    size_t count(uint64_t end)
    {
        if (end <= origin_) {
            return 0;
        }
        return (size_t)at(end - 1) + 1;
    }

    void enroll(std::function<void()> h) { halvers_.push_back(std::move(h)); }

private:
    size_t cap_;
    uint64_t origin_ = 0;
    uint64_t width_ = 1;
    std::vector<std::function<void()>> halvers_;
};

// One value per bin, merged pairwise by `merge(into, from)` when the bins widen.
template <class T>
class Binned {
public:
    Binned(Bins &b, std::function<void(T &, const T &)> merge) : merge_(std::move(merge))
    {
        b.enroll([this] { halve(); });
    }
    Binned(const Binned &) = delete;
    Binned &operator=(const Binned &) = delete;

    // The value of a bin, created empty; null for a position before the origin.
    T *at(long bin)
    {
        if (bin < 0) {
            return nullptr;
        }
        if ((size_t)bin >= v_.size()) {
            v_.resize((size_t)bin + 1);
        }
        return &v_[(size_t)bin];
    }

    const std::vector<T> &all() const { return v_; }

private:
    void halve()
    {
        std::vector<T> out((v_.size() + 1) / 2);
        for (size_t i = 0; i < v_.size(); i++) {
            merge_(out[i / 2], v_[i]);
        }
        v_.swap(out);
    }

    std::function<void(T &, const T &)> merge_;
    std::vector<T> v_;
};

// How two bins' values combine into one.
enum class Merge { SUM, MAX, MIN, LAST };

struct Val {
    double v = 0;
    bool set = false;
};

// Named rows of values over the bins, in the order they first appeared.
class Table {
public:
    Table(Bins &b, Merge m) : bins_(b), m_(m) {}
    Table(const Table &) = delete;
    Table &operator=(const Table &) = delete;

    void put(long bin, const std::string &row, double v)
    {
        Val *c = slot(row).at(bin);
        if (c) {
            combine(*c, Val{v, true});
        }
    }

    // A row over n bins; `fill` where nothing was put.
    std::vector<double> row(const std::string &name, size_t n, double fill) const
    {
        std::vector<double> out(n, fill);
        auto it = rows_.find(name);
        if (it == rows_.end()) {
            return out;
        }
        const std::vector<Val> &v = it->second->all();
        for (size_t i = 0; i < n && i < v.size(); i++) {
            if (v[i].set) {
                out[i] = v[i].v;
            }
        }
        return out;
    }

    const std::vector<std::string> &order() const { return order_; }

private:
    Binned<Val> &slot(const std::string &row)
    {
        auto it = rows_.find(row);
        if (it != rows_.end()) {
            return *it->second;
        }
        order_.push_back(row);
        Merge m = m_;
        auto made = std::make_unique<Binned<Val>>(bins_, [m](Val &a, const Val &b) {
            merge(m, a, b);
        });
        return *rows_.emplace(row, std::move(made)).first->second;
    }

    void combine(Val &a, const Val &b) const { merge(m_, a, b); }

    static void merge(Merge m, Val &a, const Val &b)
    {
        if (!b.set) {
            return;
        }
        if (!a.set) {
            a = b;
            return;
        }
        switch (m) {
        case Merge::SUM:
            a.v += b.v;
            break;
        case Merge::MAX:
            a.v = std::max(a.v, b.v);
            break;
        case Merge::MIN:
            a.v = std::min(a.v, b.v);
            break;
        case Merge::LAST:
            a.v = b.v;
            break;
        }
    }

    Bins &bins_;
    Merge m_;
    std::map<std::string, std::unique_ptr<Binned<Val>>> rows_;
    std::vector<std::string> order_;
};

// --- the chart model --------------------------------------------------------------------------

enum class Kind { STACKED, LINES, BARS };

struct Line {
    std::string label;
    std::string color;
    std::vector<double> y;              // per bin (STACKED, LINES) or per category (BARS)
    bool right = false;                 // drawn against the right-hand axis
};

struct Pane {
    std::string title;
    std::string ylabel;
    std::string ylabel_right;
    Kind kind = Kind::LINES;
    std::vector<Line> lines;
    std::vector<std::pair<double, std::string>> cats;   // BARS: the categories, by key
    size_t top_k = 0;                   // STACKED: fold to this many named layers and "other"
    bool tail = false;                  // BARS: fold the sparse tail into one overflow bar
};

// One trace's stretch of the instruction axis: its bins cover [ins0, ins1) in steps of `width`,
// drawn over [x0, x1] of the plot.
struct Segment {
    std::string label;
    double x0 = 0;
    double x1 = 1;
    uint64_t ins0 = 0;
    uint64_t ins1 = 0;
    uint64_t width = 1;
    size_t n = 0;
    double weight = 1;
};

struct Chart {
    std::string metric;
    std::string title;
    std::string xlabel;
    std::vector<Pane> panes;
    std::vector<Segment> segs;
    bool has_warmup = false;
    uint64_t warmup = 0;                // the end-of-warmup position, single trace only
};

// A two-dimensional canvas: rows against the instruction axis, a colour per cell.
struct Grid {
    std::string metric;
    std::string title;
    std::string ylabel;
    Segment seg;
    std::vector<std::string> rows;
    std::vector<std::vector<int>> color;        // palette index, -1 empty
    std::vector<std::vector<char>> outline;
    std::vector<std::pair<std::string, std::string>> legend;   // label, colour
};

struct Look {
    int width = 960;
    int height = 540;
    size_t warmup_bins = 0;
    double tail_pct = 1.0;
    std::string title;
};

// --- colours ----------------------------------------------------------------------------------

constexpr const char *GREY = "#9e9e9e";

inline const char *palette(size_t i)
{
    static const char *const p[] = {
        "#1f77b4", "#ff7f0e", "#2ca02c", "#d62728", "#9467bd", "#8c564b", "#e377c2", "#17becf",
        "#bcbd22", "#393b79", "#ad494a", "#637939", "#7b4173", "#e7ba52", "#3182bd", "#31a354",
    };
    return p[i % (sizeof(p) / sizeof(p[0]))];
}

inline size_t palette_size() { return 16; }

// A colour fixed by a label's identity, never by its rank in one plot.
inline std::string hashed(const std::string &label, size_t skip)
{
    uint64_t h = 1469598103934665603ull;
    for (unsigned char c : label) {
        h = (h ^ c) * 1099511628211ull;
    }
    size_t span = palette_size() > skip ? palette_size() - skip : 1;
    return palette(skip + (size_t)(h % span));
}

// --- text -------------------------------------------------------------------------------------

inline std::string esc(const std::string &s)
{
    std::string out;
    for (char c : s) {
        switch (c) {
        case '<':
            out += "&lt;";
            break;
        case '>':
            out += "&gt;";
            break;
        case '&':
            out += "&amp;";
            break;
        case '"':
            out += "&quot;";
            break;
        default:
            out += c;
        }
    }
    return out;
}

inline std::string fmt(const char *f, double v)
{
    char buf[64];
    std::snprintf(buf, sizeof(buf), f, v);
    return buf;
}

// An instruction count, short: 12, 3.4K, 5.6M, 7.8G.
inline std::string count_text(double v)
{
    static const char *const unit[] = {"", "K", "M", "G", "T"};
    int u = 0;
    while (std::fabs(v) >= 1000 && u < 4) {
        v /= 1000;
        u++;
    }
    return fmt(u ? "%.1f" : "%.0f", v) + unit[u];
}

// --- folds ------------------------------------------------------------------------------------

// The share of each line over the bins of each segment, weighted by the segment's weight: the
// rank that decides which layers keep their names.
// PLAN format §Step2: "The fraction of whole-program execution this segment represents, so a
// consumer can rebuild a whole-program metric as the weighted sum over the per-simpoint traces."
inline std::vector<double> weighted_share(const Pane &p, const std::vector<Segment> &segs)
{
    std::vector<double> score(p.lines.size(), 0.0);
    size_t b0 = 0;
    for (const Segment &s : segs) {
        double total = 0;
        std::vector<double> part(p.lines.size(), 0.0);
        for (size_t l = 0; l < p.lines.size(); l++) {
            for (size_t b = b0; b < b0 + s.n && b < p.lines[l].y.size(); b++) {
                part[l] += p.lines[l].y[b];
            }
            total += part[l];
        }
        for (size_t l = 0; total > 0 && l < p.lines.size(); l++) {
            score[l] += s.weight * part[l] / total;
        }
        b0 += s.n;
    }
    return score;
}

// Keep the top_k layers by weighted share, the rest summed into a grey "other".
inline void fold_top_k(Pane &p, const std::vector<Segment> &segs)
{
    if (!p.top_k || p.lines.size() <= p.top_k) {
        return;
    }
    std::vector<double> score = weighted_share(p, segs);
    std::vector<size_t> idx(p.lines.size());
    for (size_t i = 0; i < idx.size(); i++) {
        idx[i] = i;
    }
    std::stable_sort(idx.begin(), idx.end(), [&](size_t a, size_t b) {
        return score[a] > score[b];
    });
    std::vector<Line> kept;
    Line other{"other", GREY, std::vector<double>(p.lines[0].y.size(), 0.0), false};
    for (size_t r = 0; r < idx.size(); r++) {
        const Line &l = p.lines[idx[r]];
        if (r < p.top_k) {
            kept.push_back(l);
            continue;
        }
        for (size_t b = 0; b < other.y.size() && b < l.y.size(); b++) {
            other.y[b] += l.y[b];
        }
    }
    kept.push_back(other);
    p.lines.swap(kept);
}

// Fold the categories past the point where what remains is below tail_pct of the whole into
// one ">key" bar.
inline void fold_tail(Pane &p, double tail_pct)
{
    size_t n = p.cats.size();
    if (!p.tail || n < 3) {
        return;
    }
    std::vector<double> per(n, 0.0);
    double total = 0;
    for (const Line &l : p.lines) {
        for (size_t c = 0; c < n && c < l.y.size(); c++) {
            per[c] += l.y[c];
            total += l.y[c];
        }
    }
    size_t j = n;
    double suffix = 0;
    while (j > 1 && suffix + per[j - 1] < total * tail_pct / 100.0) {
        suffix += per[--j];
    }
    if (j >= n - 1) {
        return;
    }
    for (Line &l : p.lines) {
        l.y.resize(n, 0.0);
        for (size_t c = j + 1; c < n; c++) {
            l.y[j] += l.y[c];
        }
        l.y.resize(j + 1);
    }
    p.cats[j].second = ">" + count_text(p.cats[j - 1].first);
    p.cats.resize(j + 1);
}

// --- SVG --------------------------------------------------------------------------------------

struct Box {
    double x = 0;
    double y = 0;
    double w = 0;
    double h = 0;
};

class Svg {
public:
    Svg(int w, int h)
    {
        out_ += "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" + std::to_string(w) +
                "\" height=\"" + std::to_string(h) + "\" font-family=\"sans-serif\" " +
                "font-size=\"11\">\n<rect width=\"100%\" height=\"100%\" fill=\"white\"/>\n";
    }

    void rect(double x, double y, double w, double h, const std::string &fill,
              const std::string &extra = "")
    {
        out_ += "<rect x=\"" + num(x) + "\" y=\"" + num(y) + "\" width=\"" + num(w) +
                "\" height=\"" + num(h) + "\" fill=\"" + fill + "\" " + extra + "/>\n";
    }

    void line(double x0, double y0, double x1, double y1, const std::string &stroke,
              const std::string &extra = "")
    {
        out_ += "<line x1=\"" + num(x0) + "\" y1=\"" + num(y0) + "\" x2=\"" + num(x1) +
                "\" y2=\"" + num(y1) + "\" stroke=\"" + stroke + "\" " + extra + "/>\n";
    }

    void text(double x, double y, const std::string &s, const std::string &extra = "")
    {
        out_ += "<text x=\"" + num(x) + "\" y=\"" + num(y) + "\" " + extra + ">" + esc(s) +
                "</text>\n";
    }

    void polyline(const std::vector<std::pair<double, double>> &pts, const std::string &stroke)
    {
        if (pts.empty()) {
            return;
        }
        out_ += "<polyline fill=\"none\" stroke-width=\"1.5\" stroke=\"" + stroke +
                "\" points=\"";
        for (const auto &p : pts) {
            out_ += num(p.first) + "," + num(p.second) + " ";
        }
        out_ += "\"/>\n";
    }

    std::string done() { return out_ + "</svg>\n"; }

private:
    static std::string num(double v) { return fmt("%.2f", v); }

    std::string out_;
};

// The instruction range of bin b of a segment, mapped onto the plot's x.
inline std::pair<double, double> bin_x(const Segment &s, size_t b, const Box &box)
{
    double span = s.ins1 > s.ins0 ? (double)(s.ins1 - s.ins0) : 1.0;
    double lo = (double)(b * s.width);
    double hi = std::min((double)((b + 1) * s.width), span);
    double sx = box.w * (s.x1 - s.x0);
    double base = box.x + box.w * s.x0;
    return {base + sx * lo / span, base + sx * hi / span};
}

// The y range a line pane is scaled to: its values outside the leading warm-up bins.
inline double pane_max(const Pane &p, const std::vector<Segment> &segs, size_t warm, bool right)
{
    double top = 0;
    for (const Line &l : p.lines) {
        if (l.right != right) {
            continue;
        }
        size_t b0 = 0;
        for (const Segment &s : segs) {
            for (size_t b = b0 + std::min(warm, s.n); b < b0 + s.n && b < l.y.size(); b++) {
                if (!std::isnan(l.y[b])) {
                    top = std::max(top, l.y[b]);
                }
            }
            b0 += s.n;
        }
    }
    return top > 0 ? top * 1.05 : 1.0;
}

inline void y_axis(Svg &svg, const Box &box, double top, bool right, const std::string &label,
                   const std::string &tint)
{
    double x = right ? box.x + box.w : box.x;
    svg.line(x, box.y, x, box.y + box.h, tint);
    for (int t = 0; t <= 4; t++) {
        double v = top * t / 4;
        double y = box.y + box.h - box.h * t / 4;
        svg.line(x, y, right ? x + 4 : x - 4, y, tint);
        std::string txt = v >= 1000 ? count_text(v) : fmt("%.3g", v);
        svg.text(right ? x + 6 : x - 6, y + 4, txt,
                 std::string("text-anchor=\"") + (right ? "start" : "end") + "\" fill=\"" +
                 tint + "\"");
    }
    double lx = right ? x + 48 : x - 50;
    double ly = box.y + box.h / 2;
    svg.text(lx, ly, label, "text-anchor=\"middle\" fill=\"" + tint + "\" transform=\"rotate(-90 " +
             fmt("%.1f", lx) + " " + fmt("%.1f", ly) + ")\"");
}

// The x axis: instruction counts for one trace, the traces' labels and separators for several.
inline void x_axis(Svg &svg, const Box &box, const std::vector<Segment> &segs, bool labels)
{
    double y = box.y + box.h;
    svg.line(box.x, y, box.x + box.w, y, "black");
    if (segs.size() == 1) {
        const Segment &s = segs[0];
        for (int t = 0; labels && t <= 5; t++) {
            double x = box.x + box.w * t / 5;
            svg.line(x, y, x, y + 4, "black");
            double ins = (double)s.ins0 + (double)(s.ins1 - s.ins0) * t / 5;
            svg.text(x, y + 16, count_text(ins), "text-anchor=\"middle\"");
        }
        return;
    }
    for (size_t i = 0; i < segs.size(); i++) {
        double x0 = box.x + box.w * segs[i].x0;
        double x1 = box.x + box.w * segs[i].x1;
        if (i) {
            svg.line(x0, box.y, x0, y, "black", "stroke-width=\"1.5\"");
        }
        if (labels) {
            svg.text((x0 + x1) / 2, y + 16, segs[i].label, "text-anchor=\"middle\"");
        }
    }
}

// The faint overlay over each segment's leading warm-up bins.
inline void warm_overlay(Svg &svg, const Box &box, const std::vector<Segment> &segs, size_t warm)
{
    for (const Segment &s : segs) {
        if (!warm || !s.n) {
            continue;
        }
        double x0 = bin_x(s, 0, box).first;
        double x1 = bin_x(s, std::min(warm, s.n) - 1, box).second;
        svg.rect(x0, box.y, x1 - x0, box.h, "#000000", "fill-opacity=\"0.06\"");
    }
}

inline void legend(Svg &svg, double x, double y, const std::vector<Line> &lines)
{
    for (size_t i = 0; i < lines.size() && i < 24; i++) {
        double ly = y + 16.0 * (double)i;
        svg.rect(x, ly - 9, 10, 10, lines[i].color);
        svg.text(x + 14, ly, lines[i].label + (lines[i].right ? " (right axis)" : ""));
    }
}

// STACKED: each bin's layers as shares of the bin's whole.
inline void draw_stacked(Svg &svg, const Box &box, const Pane &p, const std::vector<Segment> &segs)
{
    size_t b0 = 0;
    for (const Segment &s : segs) {
        for (size_t b = 0; b < s.n; b++) {
            double total = 0;
            for (const Line &l : p.lines) {
                total += b0 + b < l.y.size() ? l.y[b0 + b] : 0;
            }
            if (total <= 0) {
                continue;
            }
            auto x = bin_x(s, b, box);
            double acc = 0;
            for (const Line &l : p.lines) {
                double v = b0 + b < l.y.size() ? l.y[b0 + b] : 0;
                double h = box.h * v / total;
                svg.rect(x.first, box.y + box.h - acc - h, x.second - x.first + 0.3, h, l.color);
                acc += h;
            }
        }
        b0 += s.n;
    }
}

// LINES: one polyline per run of bins that hold a value.
inline void draw_lines(Svg &svg, const Box &box, const Pane &p, const std::vector<Segment> &segs,
                       double top, double top_right)
{
    for (const Line &l : p.lines) {
        double t = l.right ? top_right : top;
        size_t b0 = 0;
        for (const Segment &s : segs) {
            std::vector<std::pair<double, double>> run;
            for (size_t b = 0; b < s.n; b++) {
                double v = b0 + b < l.y.size() ? l.y[b0 + b] : NAN;
                if (std::isnan(v)) {
                    svg.polyline(run, l.color);
                    run.clear();
                    continue;
                }
                auto x = bin_x(s, b, box);
                run.push_back({(x.first + x.second) / 2, box.y + box.h - box.h * v / t});
            }
            svg.polyline(run, l.color);
            b0 += s.n;
        }
    }
}

// BARS: one bar per category, the lines stacked inside it.
inline void draw_bars(Svg &svg, const Box &box, const Pane &p)
{
    size_t n = p.cats.size();
    double top = 0;
    for (size_t c = 0; c < n; c++) {
        double sum = 0;
        for (const Line &l : p.lines) {
            sum += c < l.y.size() ? l.y[c] : 0;
        }
        top = std::max(top, sum);
    }
    top = top > 0 ? top * 1.05 : 1.0;
    y_axis(svg, box, top, false, p.ylabel, "black");
    svg.line(box.x, box.y + box.h, box.x + box.w, box.y + box.h, "black");
    double bw = n ? box.w / (double)n : box.w;
    for (size_t c = 0; c < n; c++) {
        double acc = 0;
        for (const Line &l : p.lines) {
            double h = box.h * (c < l.y.size() ? l.y[c] : 0) / top;
            svg.rect(box.x + bw * (double)c + 1, box.y + box.h - acc - h, bw - 2, h, l.color);
            acc += h;
        }
        if (n <= 40 || c % (n / 20 + 1) == 0) {
            svg.text(box.x + bw * ((double)c + 0.5), box.y + box.h + 14, p.cats[c].second,
                     "text-anchor=\"middle\" font-size=\"9\"");
        }
    }
}

inline void draw_pane(Svg &svg, const Box &box, const Pane &p, const Chart &c, const Look &look)
{
    svg.text(box.x, box.y - 6, p.title, "font-weight=\"bold\"");
    if (p.kind == Kind::BARS) {
        draw_bars(svg, box, p);
        return;
    }
    double top = p.kind == Kind::STACKED ? 1.0 : pane_max(p, c.segs, look.warmup_bins, false);
    double top_r = pane_max(p, c.segs, look.warmup_bins, true);
    y_axis(svg, box, p.kind == Kind::STACKED ? 100.0 : top, false, p.ylabel, "black");
    bool any_right = false;
    for (const Line &l : p.lines) {
        any_right |= l.right;
    }
    if (any_right) {
        y_axis(svg, box, top_r, true, p.ylabel_right, "#555555");
    }
    if (p.kind == Kind::STACKED) {
        draw_stacked(svg, box, p, c.segs);
    } else {
        draw_lines(svg, box, p, c.segs, top, top_r);
    }
    warm_overlay(svg, box, c.segs, look.warmup_bins);
    x_axis(svg, box, c.segs, true);
}

// The dashed rule at the trace's warmup boundary.
// PLAN format §Step2: "A consumer walking body records and summing range widths enters the
// simulation phase at the first entry whose preceding sum equals this value."
inline void warmup_rule(Svg &svg, const Box &box, const Chart &c)
{
    if (!c.has_warmup || c.segs.size() != 1) {
        return;
    }
    const Segment &s = c.segs[0];
    if (c.warmup <= s.ins0 || c.warmup >= s.ins1) {
        return;
    }
    double x = box.x + box.w * (double)(c.warmup - s.ins0) / (double)(s.ins1 - s.ins0);
    svg.line(x, box.y, x, box.y + box.h, "black", "stroke-dasharray=\"5,4\"");
    svg.text(x + 3, box.y + 10, "end of warmup", "font-size=\"9\"");
}

inline std::string svg_chart(const Chart &c, const Look &look)
{
    Svg svg(look.width, look.height);
    svg.text(look.width / 2.0, 20, look.title.empty() ? c.title : look.title,
             "text-anchor=\"middle\" font-size=\"14\" font-weight=\"bold\"");
    size_t n = c.panes.size() ? c.panes.size() : 1;
    double top = 44;
    double left = 80;
    double right = 230;
    double gap = 46;
    double ph = (look.height - top - 40 - gap * (double)(n - 1)) / (double)n;
    for (size_t i = 0; i < c.panes.size(); i++) {
        Box box{left, top + (ph + gap) * (double)i, look.width - left - right, ph};
        draw_pane(svg, box, c.panes[i], c, look);
        if (c.panes[i].kind != Kind::BARS) {
            warmup_rule(svg, box, c);
        }
        legend(svg, box.x + box.w + 60, box.y + 8, c.panes[i].lines);
    }
    svg.text(left + (look.width - left - right) / 2, look.height - 6, c.xlabel,
             "text-anchor=\"middle\"");
    return svg.done();
}

// --- CSV --------------------------------------------------------------------------------------

inline std::string csv_field(const std::string &s)
{
    return "\"" + [&] {
        std::string o;
        for (char ch : s) {
            o += ch == '"' ? std::string("\"\"") : std::string(1, ch);
        }
        return o;
    }() + "\"";
}

inline void csv_bars(std::string &out, const Pane &p)
{
    for (const Line &l : p.lines) {
        for (size_t c = 0; c < p.cats.size(); c++) {
            out += csv_field(p.title) + "," + csv_field(l.label) + ",," +
                   csv_field(p.cats[c].second) + ",,," +
                   fmt("%.17g", c < l.y.size() ? l.y[c] : 0.0) + "\n";
        }
    }
}

// pane, series, segment, bin or category, the bin's instruction range, value.
inline std::string csv_chart(const Chart &c)
{
    std::string out = "pane,series,segment,bin,ins_start,ins_end,value\n";
    for (const Pane &p : c.panes) {
        if (p.kind == Kind::BARS) {
            csv_bars(out, p);
            continue;
        }
        for (const Line &l : p.lines) {
            size_t b0 = 0;
            for (const Segment &s : c.segs) {
                for (size_t b = 0; b < s.n && b0 + b < l.y.size(); b++) {
                    uint64_t lo = s.ins0 + b * s.width;
                    uint64_t hi = std::min(lo + s.width, s.ins1);
                    out += csv_field(p.title) + "," + csv_field(l.label) + "," +
                           csv_field(s.label) + "," + std::to_string(b) + "," +
                           std::to_string(lo) + "," + std::to_string(hi) + "," +
                           fmt("%.17g", l.y[b0 + b]) + "\n";
                }
                b0 += s.n;
            }
        }
    }
    return out;
}

// --- grids ------------------------------------------------------------------------------------

inline std::string svg_grid(const Grid &g, const Look &look)
{
    Svg svg(look.width, look.height);
    svg.text(look.width / 2.0, 20, look.title.empty() ? g.title : look.title,
             "text-anchor=\"middle\" font-size=\"14\" font-weight=\"bold\"");
    Box box{80, 44, look.width - 80.0 - 230, look.height - 44.0 - 50};
    size_t rows = g.rows.size();
    double rh = rows ? box.h / (double)rows : box.h;
    for (size_t r = 0; r < rows; r++) {
        for (size_t b = 0; b < g.color[r].size(); b++) {
            if (g.color[r][b] < 0) {
                continue;
            }
            auto x = bin_x(g.seg, b, box);
            std::string extra = g.outline[r][b] ? "stroke=\"black\" stroke-width=\"0.8\"" : "";
            svg.rect(x.first, box.y + rh * (double)r, x.second - x.first, rh,
                     palette((size_t)g.color[r][b]), extra);
        }
    }
    if (rows) {
        svg.text(box.x - 6, box.y + 10, g.rows.front(), "text-anchor=\"end\" font-size=\"9\"");
        svg.text(box.x - 6, box.y + box.h, g.rows.back(), "text-anchor=\"end\" font-size=\"9\"");
    }
    std::string turn = "rotate(-90 " + fmt("%.1f", box.x - 50) + " " +
                       fmt("%.1f", box.y + box.h / 2) + ")";
    svg.text(box.x - 50, box.y + box.h / 2, g.ylabel,
             "text-anchor=\"middle\" transform=\"" + turn + "\"");
    x_axis(svg, box, std::vector<Segment>{g.seg}, true);
    std::vector<Line> keys;
    for (const auto &k : g.legend) {
        keys.push_back(Line{k.first, k.second, {}, false});
    }
    legend(svg, box.x + box.w + 20, box.y + 8, keys);
    svg.text(box.x + box.w / 2, look.height - 6, "trace position (correct-path instructions)",
             "text-anchor=\"middle\"");
    return svg.done();
}

} // namespace viz

#endif // CST_VISUALIZE_CHART_H
